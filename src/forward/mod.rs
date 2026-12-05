//! Port forwarding (TCP/UDP streams, with optional TLS SNI routing) and DNS
//! forwarding. Every listener is identified by its port and protocol.
//!
//! Changes are applied "bind first": the new port is opened before the change
//! is saved, so a port that is already in use is reported to the user instead
//! of failing silently in the background.

pub mod dns;
pub mod sni;
pub mod stream;

use crate::db::{self, DbPool};
use crate::state::AppState;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Proto::Tcp),
            "udp" => Some(Proto::Udp),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// A listening port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ListenKey {
    pub port: u16,
    pub proto: Proto,
}

impl ListenKey {
    pub fn new(port: u16, proto: Proto) -> Self {
        Self { port, proto }
    }
}

impl fmt::Display for ListenKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.port, self.proto.as_str())
    }
}

/// Where traffic is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    /// `host:port`, with brackets around IPv6 addresses.
    pub fn addr(&self) -> String {
        dns::upstream::socket_addr_string(&self.host, self.port)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.addr())
    }
}

/// Checks a host name or IP address typed by a user. IPv6 brackets are removed.
pub fn normalize_target_host(host: &str) -> Result<String, String> {
    let trimmed = host.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    sni::normalize_host(bare)
        .filter(|h| !h.starts_with('-') && !h.ends_with('-'))
        .ok_or_else(|| format!("'{trimmed}' is not a valid host name or IP address"))
}

/// Blocks clients by the global block list and by a stream's access list.
#[derive(Clone)]
pub struct Guard {
    state: Arc<AppState>,
    blocked: Arc<HashSet<IpAddr>>,
}

impl Guard {
    pub fn new(state: Arc<AppState>, blocked: HashSet<IpAddr>) -> Self {
        Self {
            state,
            blocked: Arc::new(blocked),
        }
    }

    /// Whether a client may use a forward. Access lists apply their IP rules
    /// (as for hosts); user/password entries do not apply to raw TCP/UDP.
    pub fn allows(&self, ip: IpAddr, access_list_id: Option<i64>) -> bool {
        let ip = ip.to_canonical();
        if self.blocked.contains(&ip) {
            return false;
        }
        access_list_id
            .and_then(|id| self.state.access_list_allows_ip(id, ip))
            .unwrap_or(true)
    }
}

/// A TCP/UDP stream as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamConfig {
    pub listen_port: u16,
    pub protocol: Proto,
    pub default_target: Option<Target>,
    /// (pattern, target), TCP only.
    pub sni_routes: Vec<(String, Target)>,
    pub access_list_id: Option<i64>,
}

impl StreamConfig {
    pub fn key(&self) -> ListenKey {
        ListenKey::new(self.listen_port, self.protocol)
    }

    pub fn from_row(row: &db::StreamRow, routes: &[db::SniRouteRow]) -> Option<Self> {
        let listen_port = u16::try_from(row.listen_port).ok()?;
        let protocol = Proto::parse(&row.protocol)?;
        let default_target = match (&row.forward_host, row.forward_port) {
            (Some(host), Some(port)) if !host.is_empty() => Some(Target {
                host: host.clone(),
                port: u16::try_from(port).ok()?,
            }),
            _ => None,
        };
        let sni_routes = routes
            .iter()
            .filter(|r| r.stream_id == row.id)
            .filter_map(|r| {
                Some((
                    r.pattern.clone(),
                    Target {
                        host: r.forward_host.clone(),
                        port: u16::try_from(r.forward_port).ok()?,
                    },
                ))
            })
            .collect();
        Some(Self {
            listen_port,
            protocol,
            default_target,
            sni_routes,
            access_list_id: row.access_list_id,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamConfig {
    Udp {
        host: String,
        port: u16,
    },
    Tcp {
        host: String,
        port: u16,
    },
    Tls {
        host: String,
        port: u16,
        tls_name: String,
    },
    Https {
        url: String,
    },
}

impl UpstreamConfig {
    pub fn kind(&self) -> &'static str {
        match self {
            UpstreamConfig::Udp { .. } => "udp",
            UpstreamConfig::Tcp { .. } => "tcp",
            UpstreamConfig::Tls { .. } => "dot",
            UpstreamConfig::Https { .. } => "doh",
        }
    }

    fn label(&self) -> String {
        match self {
            UpstreamConfig::Udp { host, port } => {
                format!("udp://{}", dns::upstream::socket_addr_string(host, *port))
            }
            UpstreamConfig::Tcp { host, port } => {
                format!("tcp://{}", dns::upstream::socket_addr_string(host, *port))
            }
            UpstreamConfig::Tls {
                host,
                port,
                tls_name,
            } => format!(
                "tls://{} ({tls_name})",
                dns::upstream::socket_addr_string(host, *port)
            ),
            UpstreamConfig::Https { url } => url.clone(),
        }
    }

    fn build(&self) -> Result<dns::Upstream, String> {
        Ok(match self {
            UpstreamConfig::Udp { host, port } => dns::Upstream::udp(host, *port),
            UpstreamConfig::Tcp { host, port } => dns::Upstream::tcp(host, *port),
            UpstreamConfig::Tls {
                host,
                port,
                tls_name,
            } => dns::Upstream::tls(host, *port, tls_name)?,
            UpstreamConfig::Https { url } => dns::Upstream::https(url)?,
        })
    }
}

/// A DNS forward as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsForwardConfig {
    pub listen_port: u16,
    pub listen_udp: bool,
    pub listen_tcp: bool,
    pub upstream: UpstreamConfig,
    pub access_list_id: Option<i64>,
}

impl DnsForwardConfig {
    pub fn keys(&self) -> Vec<ListenKey> {
        let mut keys = Vec::new();
        if self.listen_udp {
            keys.push(ListenKey::new(self.listen_port, Proto::Udp));
        }
        if self.listen_tcp {
            keys.push(ListenKey::new(self.listen_port, Proto::Tcp));
        }
        keys
    }

    pub fn from_row(row: &db::DnsForwardRow) -> Option<Self> {
        let listen_port = u16::try_from(row.listen_port).ok()?;
        let (listen_udp, listen_tcp) = match row.listen_protocol.as_str() {
            "udp" => (true, false),
            "tcp" => (false, true),
            "both" => (true, true),
            _ => return None,
        };
        let port = |default: u16| -> Option<u16> {
            match row.upstream_port {
                Some(p) => u16::try_from(p).ok(),
                None => Some(default),
            }
        };
        let host = row.upstream.clone();
        let upstream = match row.upstream_type.as_str() {
            "udp" => UpstreamConfig::Udp {
                host,
                port: port(53)?,
            },
            "tcp" => UpstreamConfig::Tcp {
                host,
                port: port(53)?,
            },
            "dot" => UpstreamConfig::Tls {
                tls_name: row
                    .tls_name
                    .clone()
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| host.clone()),
                host,
                port: port(853)?,
            },
            "doh" => UpstreamConfig::Https { url: host },
            _ => return None,
        };
        Some(Self {
            listen_port,
            listen_udp,
            listen_tcp,
            upstream,
            access_list_id: row.access_list_id,
        })
    }
}

/// State of one listener, as shown in the dashboard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "error", rename_all = "lowercase")]
pub enum ListenerStatus {
    Running,
    Error(String),
    Stopped,
}

enum Bound {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

async fn bind(key: ListenKey) -> Result<Bound, String> {
    let addr = format!("0.0.0.0:{}", key.port);
    let result = match key.proto {
        Proto::Tcp => TcpListener::bind(&addr).await.map(Bound::Tcp),
        Proto::Udp => UdpSocket::bind(&addr).await.map(Bound::Udp),
    };
    result.map_err(|e| format!("Port {key} could not be opened: {e}"))
}

/// What a listener does with its traffic.
#[derive(Clone)]
enum Service {
    Stream(Arc<stream::StreamSpec>),
    Dns(Arc<dns::DnsSpec>),
}

/// Starts, stops and tracks all stream and DNS listeners.
pub struct ForwardManager {
    db_pool: DbPool,
    guard: Guard,
    tasks: Mutex<HashMap<ListenKey, JoinHandle<()>>>,
    errors: Mutex<HashMap<ListenKey, String>>,
}

impl ForwardManager {
    pub fn new(db_pool: DbPool, state: Arc<AppState>, blocked: HashSet<IpAddr>) -> Self {
        Self {
            db_pool,
            guard: Guard::new(state, blocked),
            tasks: Mutex::new(HashMap::new()),
            errors: Mutex::new(HashMap::new()),
        }
    }

    /// Starts every stream and DNS forward saved in the database.
    pub async fn start_all(&self) {
        match (
            db::get_all_streams(&self.db_pool).await,
            db::get_all_sni_routes(&self.db_pool).await,
        ) {
            (Ok(streams), Ok(routes)) => {
                for row in &streams {
                    match StreamConfig::from_row(row, &routes) {
                        Some(config) => self.start_stream(&config).await,
                        None => tracing::error!(
                            "❌ Stream on port {} has an invalid configuration",
                            row.listen_port
                        ),
                    }
                }
                tracing::info!("✅ Loaded {} streams", streams.len());
            }
            (Err(e), _) | (_, Err(e)) => tracing::error!("❌ Failed to load streams: {}", e),
        }
        match db::get_all_dns_forwards(&self.db_pool).await {
            Ok(forwards) => {
                for row in &forwards {
                    match DnsForwardConfig::from_row(row) {
                        Some(config) => self.start_dns(&config).await,
                        None => tracing::error!(
                            "❌ DNS forward on port {} has an invalid configuration",
                            row.listen_port
                        ),
                    }
                }
                tracing::info!("✅ Loaded {} DNS forwards", forwards.len());
            }
            Err(e) => tracing::error!("❌ Failed to load DNS forwards: {}", e),
        }
    }

    pub fn status(&self, key: ListenKey) -> ListenerStatus {
        if let Some(error) = self.errors.lock().get(&key) {
            return ListenerStatus::Error(error.clone());
        }
        match self.tasks.lock().get(&key) {
            Some(task) if task.is_finished() => {
                ListenerStatus::Error("The listener stopped unexpectedly; see the logs.".into())
            }
            Some(_) => ListenerStatus::Running,
            None => ListenerStatus::Stopped,
        }
    }

    /// Ports currently open by streams and DNS forwards.
    pub fn running(&self) -> Vec<ListenKey> {
        let mut keys: Vec<_> = self
            .tasks
            .lock()
            .iter()
            .filter(|(_, task)| !task.is_finished())
            .map(|(key, _)| *key)
            .collect();
        keys.sort_by_key(|k| (k.port, k.proto.as_str()));
        keys
    }

    /// Stops a listener and waits until its port is closed.
    async fn stop(&self, key: ListenKey) {
        self.errors.lock().remove(&key);
        let task = self.tasks.lock().remove(&key);
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
            tracing::info!("⏹️ Stopped listener on {}", key);
        }
    }

    fn run(&self, key: ListenKey, bound: Bound, service: Service) {
        let guard = self.guard.clone();
        let task = match (bound, service) {
            (Bound::Tcp(l), Service::Stream(s)) => tokio::spawn(stream::serve_tcp(l, s, guard)),
            (Bound::Udp(u), Service::Stream(s)) => tokio::spawn(stream::serve_udp(u, s, guard)),
            (Bound::Tcp(l), Service::Dns(s)) => tokio::spawn(dns::serve_tcp(l, s, guard)),
            (Bound::Udp(u), Service::Dns(s)) => tokio::spawn(dns::serve_udp(u, s, guard)),
        };
        self.errors.lock().remove(&key);
        if let Some(old) = self.tasks.lock().insert(key, task) {
            old.abort();
        }
    }

    fn stream_service(config: &StreamConfig) -> Service {
        Service::Stream(Arc::new(stream::StreamSpec {
            listen_port: config.listen_port,
            default_target: config.default_target.clone(),
            routes: sni::SniRouter::new(config.sni_routes.clone()),
            access_list_id: config.access_list_id,
        }))
    }

    fn dns_service(config: &DnsForwardConfig) -> Result<Service, String> {
        Ok(Service::Dns(Arc::new(dns::DnsSpec::new(
            config.listen_port,
            config.upstream.build()?,
            config.upstream.label(),
            config.access_list_id,
        ))))
    }

    fn log_stream(config: &StreamConfig) {
        let default = config
            .default_target
            .as_ref()
            .map(|t| t.to_string())
            .unwrap_or_else(|| "-".into());
        tracing::info!(
            "▶️ Stream :{} -> {} ({} SNI routes)",
            config.key(),
            default,
            config.sni_routes.len()
        );
    }

    /// Starts a stream, recording (not returning) a failure. Used at startup.
    async fn start_stream(&self, config: &StreamConfig) {
        let key = config.key();
        match bind(key).await {
            Ok(bound) => {
                Self::log_stream(config);
                self.run(key, bound, Self::stream_service(config));
            }
            Err(e) => {
                tracing::error!("❌ Stream: {}", e);
                self.errors.lock().insert(key, e);
            }
        }
    }

    /// Starts a DNS forward, recording (not returning) a failure.
    async fn start_dns(&self, config: &DnsForwardConfig) {
        if let Err(e) = self.try_start_dns(config).await {
            tracing::error!("❌ DNS forward :{}: {}", config.listen_port, e);
            for key in config.keys() {
                self.errors.lock().insert(key, e.clone());
            }
        }
    }

    async fn try_start_dns(&self, config: &DnsForwardConfig) -> Result<(), String> {
        let service = Self::dns_service(config)?;
        let mut bound = Vec::new();
        for key in config.keys() {
            bound.push((key, bind(key).await?)); // dropping `bound` on error closes the others
        }
        tracing::info!(
            "▶️ DNS forward :{} ({}) -> {}",
            config.listen_port,
            config
                .keys()
                .iter()
                .map(|k| k.proto.as_str())
                .collect::<Vec<_>>()
                .join("+"),
            config.upstream.label()
        );
        for (key, b) in bound {
            self.run(key, b, service.clone());
        }
        Ok(())
    }

    /// Replaces `old` with `new` (either may be absent). If `new` cannot be
    /// started, `old` is started again and the error is returned.
    pub async fn replace_stream(
        &self,
        old: Option<&StreamConfig>,
        new: Option<&StreamConfig>,
    ) -> Result<(), String> {
        if let Some(old) = old {
            self.stop(old.key()).await;
        }
        let Some(new) = new else { return Ok(()) };
        match bind(new.key()).await {
            Ok(bound) => {
                Self::log_stream(new);
                self.run(new.key(), bound, Self::stream_service(new));
                Ok(())
            }
            Err(e) => {
                if let Some(old) = old {
                    self.start_stream(old).await;
                }
                Err(e)
            }
        }
    }

    /// Like [`replace_stream`](Self::replace_stream), for DNS forwards.
    pub async fn replace_dns(
        &self,
        old: Option<&DnsForwardConfig>,
        new: Option<&DnsForwardConfig>,
    ) -> Result<(), String> {
        if let Some(old) = old {
            for key in old.keys() {
                self.stop(key).await;
            }
        }
        let Some(new) = new else { return Ok(()) };
        match self.try_start_dns(new).await {
            Ok(()) => Ok(()),
            Err(e) => {
                if let Some(old) = old {
                    self.start_dns(old).await;
                }
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests;
