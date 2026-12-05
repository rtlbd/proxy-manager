//! Port forwarding (TCP/UDP streams, with optional TLS SNI routing) and DNS
//! forwarding. Every listener is identified by its port and protocol.
//!
//! Changes are applied "bind first": the new port is opened before the change
//! is saved, so a port that is already in use is reported to the user instead
//! of failing silently in the background.

pub mod dns;
pub mod firewall;
pub mod health;
pub mod sni;
pub mod stream;

use crate::constants::dns as dns_limits;
use crate::db::{self, DbPool};
use crate::notify::Notifier;
use crate::state::AppState;
use health::{Balance, Balancer, Member};
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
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
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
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
    /// Default destinations; empty when the stream only forwards by SNI route.
    /// A UDP stream has exactly one.
    pub targets: Vec<Target>,
    /// (pattern, destinations), TCP only.
    pub sni_routes: Vec<(String, Vec<Target>)>,
    pub balance: Balance,
    /// Seconds between health checks (TCP only); `None`: no checks.
    pub check_secs: Option<u32>,
    pub access_list_id: Option<i64>,
}

fn row_target(host: &str, port: i64) -> Option<Target> {
    Some(Target {
        host: host.to_string(),
        port: u16::try_from(port).ok().filter(|p| *p != 0)?,
    })
}

/// The full list of destinations if it still starts with the one kept in the
/// older columns (an older version may have changed those), else just that one.
fn full_list<T: PartialEq>(first: Option<T>, list: Vec<T>) -> Vec<T> {
    match first {
        Some(first) if list.first() == Some(&first) => list,
        Some(first) => vec![first],
        None => Vec::new(),
    }
}

impl StreamConfig {
    pub fn key(&self) -> ListenKey {
        ListenKey::new(self.listen_port, self.protocol)
    }

    /// Every destination once, in order.
    pub fn unique_targets(&self) -> Vec<Target> {
        let mut seen = HashSet::new();
        self.targets
            .iter()
            .chain(self.sni_routes.iter().flat_map(|(_, t)| t))
            .filter(|t| seen.insert((*t).clone()))
            .cloned()
            .collect()
    }

    pub fn from_rows(
        row: &db::StreamRow,
        routes: &[db::SniRouteRow],
        targets: &[db::StreamTargetRow],
    ) -> Option<Self> {
        let listen_port = u16::try_from(row.listen_port).ok()?;
        let protocol = Proto::parse(&row.protocol)?;
        let listed = |pattern: &str| -> Vec<Target> {
            targets
                .iter()
                .filter(|t| t.stream_id == row.id && t.pattern == pattern)
                .filter_map(|t| row_target(&t.host, t.port))
                .collect()
        };
        let first = match (&row.forward_host, row.forward_port) {
            (Some(host), Some(port)) if !host.is_empty() => Some(row_target(host, port)?),
            _ => None,
        };
        let sni_routes = routes
            .iter()
            .filter(|r| r.stream_id == row.id)
            .filter_map(|r| {
                let first = row_target(&r.forward_host, r.forward_port)?;
                Some((
                    r.pattern.clone(),
                    full_list(Some(first), listed(&r.pattern)),
                ))
            })
            .collect();
        Some(Self {
            listen_port,
            protocol,
            targets: full_list(first, listed("")),
            sni_routes,
            balance: row
                .balance
                .as_deref()
                .and_then(Balance::parse)
                .unwrap_or_default(),
            check_secs: row
                .health_check_secs
                .and_then(|s| u32::try_from(s).ok())
                .filter(|s| *s > 0),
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

    pub fn label(&self) -> String {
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

    pub(crate) fn build(&self) -> Result<dns::Upstream, String> {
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

impl UpstreamConfig {
    /// Builds an upstream from its saved form; ports default to 53 (853 for DoT).
    pub fn from_parts(
        kind: &str,
        upstream: &str,
        port: Option<i64>,
        tls_name: Option<&str>,
    ) -> Option<Self> {
        let port = |default: u16| -> Option<u16> {
            match port {
                Some(p) => u16::try_from(p).ok(),
                None => Some(default),
            }
        };
        let host = upstream.to_string();
        Some(match kind {
            "udp" => UpstreamConfig::Udp {
                host,
                port: port(53)?,
            },
            "tcp" => UpstreamConfig::Tcp {
                host,
                port: port(53)?,
            },
            "dot" => UpstreamConfig::Tls {
                tls_name: tls_name
                    .filter(|n| !n.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| host.clone()),
                host,
                port: port(853)?,
            },
            "doh" => UpstreamConfig::Https { url: host },
            _ => return None,
        })
    }

    /// (type, host or URL, port, TLS name) as saved and shown.
    pub fn parts(&self) -> (&'static str, &str, Option<u16>, Option<&str>) {
        match self {
            UpstreamConfig::Udp { host, port } | UpstreamConfig::Tcp { host, port } => {
                (self.kind(), host, Some(*port), None)
            }
            UpstreamConfig::Tls {
                host,
                port,
                tls_name,
            } => (self.kind(), host, Some(*port), Some(tls_name)),
            UpstreamConfig::Https { url } => (self.kind(), url, None, None),
        }
    }
}

/// A DNS forward as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsForwardConfig {
    pub listen_port: u16,
    pub listen_udp: bool,
    pub listen_tcp: bool,
    /// At least one.
    pub upstreams: Vec<UpstreamConfig>,
    pub balance: Balance,
    /// The name health checks look up.
    pub check_name: String,
    /// Seconds between health checks; `None`: no checks.
    pub check_secs: Option<u32>,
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

    pub fn listen_protocol(&self) -> &'static str {
        match (self.listen_udp, self.listen_tcp) {
            (true, true) => "both",
            (false, true) => "tcp",
            _ => "udp",
        }
    }

    pub fn from_rows(row: &db::DnsForwardRow, upstreams: &[db::DnsUpstreamRow]) -> Option<Self> {
        let listen_port = u16::try_from(row.listen_port).ok()?;
        let (listen_udp, listen_tcp) = match row.listen_protocol.as_str() {
            "udp" => (true, false),
            "tcp" => (false, true),
            "both" => (true, true),
            _ => return None,
        };
        let first = UpstreamConfig::from_parts(
            &row.upstream_type,
            &row.upstream,
            row.upstream_port,
            row.tls_name.as_deref(),
        )?;
        let listed: Vec<UpstreamConfig> = upstreams
            .iter()
            .filter(|u| u.forward_id == row.id)
            .filter_map(|u| {
                UpstreamConfig::from_parts(
                    &u.upstream_type,
                    &u.upstream,
                    u.upstream_port,
                    u.tls_name.as_deref(),
                )
            })
            .collect();
        Some(Self {
            listen_port,
            listen_udp,
            listen_tcp,
            upstreams: full_list(Some(first), listed),
            balance: row
                .balance
                .as_deref()
                .and_then(Balance::parse)
                .unwrap_or_default(),
            check_name: row
                .health_check_name
                .clone()
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| dns_limits::CHECK_NAME.to_string()),
            check_secs: match row.health_check_secs {
                None => Some(dns_limits::CHECK_INTERVAL_SECS),
                Some(secs) => u32::try_from(secs).ok().filter(|s| *s > 0),
            },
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

/// The running form of a stream: one health record per destination, shared
/// by the default destinations and the SNI routes that list it.
fn build_stream_spec(config: &StreamConfig, notifier: &Notifier) -> stream::StreamSpec {
    let context = format!("Stream :{}", config.key());
    let members: Vec<(Target, Arc<Member>)> = config
        .unique_targets()
        .into_iter()
        .map(|t| {
            let member = Member::new(context.clone(), t.to_string(), notifier.clone());
            (t, Arc::new(member))
        })
        .collect();
    let balancer = |targets: &[Target]| -> Balancer<Target> {
        let items = targets
            .iter()
            .filter_map(|t| {
                let (_, member) = members.iter().find(|(m, _)| m == t)?;
                Some((t.clone(), member.clone()))
            })
            .collect();
        Balancer::new(config.balance, items)
    };
    stream::StreamSpec {
        listen_port: config.listen_port,
        default: (!config.targets.is_empty()).then(|| balancer(&config.targets)),
        routes: sni::SniRouter::new(
            config
                .sni_routes
                .iter()
                .map(|(pattern, targets)| (pattern.clone(), balancer(targets))),
        ),
        members: members.clone(),
        access_list_id: config.access_list_id,
        counters: Arc::default(),
    }
}

/// A background health check loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Monitor {
    Stream(ListenKey),
    Dns(u16),
}

/// Starts, stops and tracks all stream and DNS listeners, and the health
/// checks of their destinations.
pub struct ForwardManager {
    db_pool: DbPool,
    guard: Guard,
    notifier: Notifier,
    tasks: Mutex<HashMap<ListenKey, JoinHandle<()>>>,
    errors: Mutex<HashMap<ListenKey, String>>,
    streams: Mutex<HashMap<ListenKey, Arc<stream::StreamSpec>>>,
    dns: Mutex<HashMap<u16, Arc<dns::DnsSpec>>>,
    monitors: Mutex<HashMap<Monitor, JoinHandle<()>>>,
    /// Opens the running listeners' ports in the host firewall.
    pub firewall: Arc<firewall::Firewall>,
}

impl ForwardManager {
    pub fn new(
        db_pool: DbPool,
        state: Arc<AppState>,
        blocked: HashSet<IpAddr>,
        notifier: Notifier,
        firewall_mode: firewall::Mode,
    ) -> Self {
        Self {
            db_pool,
            guard: Guard::new(state, blocked),
            notifier,
            tasks: Mutex::new(HashMap::new()),
            errors: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            dns: Mutex::new(HashMap::new()),
            monitors: Mutex::new(HashMap::new()),
            firewall: Arc::new(firewall::Firewall::new(firewall_mode)),
        }
    }

    /// Keeps the firewall in step with the running listeners: after every
    /// change and every [`firewall::RESYNC`]. With mode `off`, the rules added
    /// by an earlier run are removed once.
    pub fn start_firewall(self: &Arc<Self>) {
        let manager = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(m) = manager.upgrade() else { return };
                let (firewall, ports) = (m.firewall.clone(), m.running());
                drop(m);
                firewall.sync(&ports).await;
                if firewall.mode() == firewall::Mode::Off {
                    return;
                }
                firewall.wait().await;
            }
        });
    }

    /// Syncs the firewall now and returns its state.
    pub async fn sync_firewall(&self) -> firewall::FirewallStatus {
        if self.firewall.mode() == firewall::Mode::Auto {
            self.firewall.sync(&self.running()).await;
        }
        self.firewall.status()
    }

    /// Starts every stream and DNS forward saved in the database.
    pub async fn start_all(&self) {
        let loaded = async {
            Ok::<_, sqlx::Error>((
                db::get_all_streams(&self.db_pool).await?,
                db::get_all_sni_routes(&self.db_pool).await?,
                db::get_all_stream_targets(&self.db_pool).await?,
            ))
        };
        match loaded.await {
            Ok((streams, routes, targets)) => {
                for row in &streams {
                    match StreamConfig::from_rows(row, &routes, &targets) {
                        Some(config) => self.start_stream(&config).await,
                        None => tracing::error!(
                            "❌ Stream on port {} has an invalid configuration",
                            row.listen_port
                        ),
                    }
                }
                tracing::info!("✅ Loaded {} streams", streams.len());
            }
            Err(e) => tracing::error!("❌ Failed to load streams: {}", e),
        }
        let loaded = async {
            Ok::<_, sqlx::Error>((
                db::get_all_dns_forwards(&self.db_pool).await?,
                db::get_all_dns_upstreams(&self.db_pool).await?,
            ))
        };
        match loaded.await {
            Ok((forwards, upstreams)) => {
                for row in &forwards {
                    match DnsForwardConfig::from_rows(row, &upstreams) {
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
        self.firewall.request_sync();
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

    /// The running stream on a port, with its destinations' health and traffic.
    pub fn stream(&self, key: ListenKey) -> Option<Arc<stream::StreamSpec>> {
        self.streams.lock().get(&key).cloned()
    }

    /// The running DNS forward on a port, with its upstreams' health.
    pub fn dns(&self, port: u16) -> Option<Arc<dns::DnsSpec>> {
        self.dns.lock().get(&port).cloned()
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

    async fn stop_stream(&self, key: ListenKey) {
        self.stop_monitor(Monitor::Stream(key)).await;
        self.streams.lock().remove(&key);
        self.stop(key).await;
    }

    async fn stop_dns(&self, config: &DnsForwardConfig) {
        self.stop_monitor(Monitor::Dns(config.listen_port)).await;
        self.dns.lock().remove(&config.listen_port);
        for key in config.keys() {
            self.stop(key).await;
        }
    }

    fn start_monitor(&self, which: Monitor, work: impl Future<Output = ()> + Send + 'static) {
        if let Some(old) = self.monitors.lock().insert(which, tokio::spawn(work)) {
            old.abort();
        }
    }

    async fn stop_monitor(&self, which: Monitor) {
        let task = self.monitors.lock().remove(&which);
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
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

    fn stream_spec(&self, config: &StreamConfig) -> Arc<stream::StreamSpec> {
        Arc::new(build_stream_spec(config, &self.notifier))
    }

    fn dns_spec(&self, config: &DnsForwardConfig) -> Result<Arc<dns::DnsSpec>, String> {
        let context = format!("DNS forward :{}", config.listen_port);
        let mut items = Vec::new();
        for upstream in &config.upstreams {
            let member = Member::new(context.clone(), upstream.label(), self.notifier.clone());
            items.push((upstream.build()?, Arc::new(member)));
        }
        Ok(Arc::new(dns::DnsSpec::new(
            config.listen_port,
            Balancer::new(config.balance, items),
            config.access_list_id,
            config.check_name.clone(),
        )))
    }

    fn log_stream(config: &StreamConfig) {
        let list = |targets: &[Target]| {
            if targets.is_empty() {
                "-".to_string()
            } else {
                targets
                    .iter()
                    .map(|t| t.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        tracing::info!(
            "▶️ Stream :{} -> {} ({} SNI routes, {}, health checks {})",
            config.key(),
            list(&config.targets),
            config.sni_routes.len(),
            config.balance.as_str(),
            config
                .check_secs
                .map(|s| format!("every {s}s"))
                .unwrap_or_else(|| "off".into())
        );
    }

    /// Runs a stream on an open port, with its health checks.
    fn run_stream(&self, config: &StreamConfig, bound: Bound) {
        let key = config.key();
        Self::log_stream(config);
        let spec = self.stream_spec(config);
        self.streams.lock().insert(key, spec.clone());
        if config.protocol == Proto::Tcp
            && let Some(secs) = config.check_secs
        {
            let every = Duration::from_secs(u64::from(secs));
            self.start_monitor(Monitor::Stream(key), stream::monitor(spec.clone(), every));
        }
        self.run(key, bound, Service::Stream(spec));
    }

    /// Starts a stream, recording (not returning) a failure. Used at startup.
    async fn start_stream(&self, config: &StreamConfig) {
        let key = config.key();
        match bind(key).await {
            Ok(bound) => self.run_stream(config, bound),
            Err(e) => {
                tracing::error!("❌ Stream: {}", e);
                self.notifier
                    .alert(format!("🔴 Stream :{key} could not start: {e}"));
                self.errors.lock().insert(key, e);
            }
        }
    }

    /// Starts a DNS forward, recording (not returning) a failure.
    async fn start_dns(&self, config: &DnsForwardConfig) {
        if let Err(e) = self.try_start_dns(config).await {
            tracing::error!("❌ DNS forward :{}: {}", config.listen_port, e);
            self.notifier.alert(format!(
                "🔴 DNS forward :{} could not start: {e}",
                config.listen_port
            ));
            for key in config.keys() {
                self.errors.lock().insert(key, e.clone());
            }
        }
    }

    async fn try_start_dns(&self, config: &DnsForwardConfig) -> Result<(), String> {
        let spec = self.dns_spec(config)?;
        let mut bound = Vec::new();
        for key in config.keys() {
            bound.push((key, bind(key).await?)); // dropping `bound` on error closes the others
        }
        tracing::info!(
            "▶️ DNS forward :{} ({}) -> {} ({}, health checks {})",
            config.listen_port,
            config
                .keys()
                .iter()
                .map(|k| k.proto.as_str())
                .collect::<Vec<_>>()
                .join("+"),
            config
                .upstreams
                .iter()
                .map(UpstreamConfig::label)
                .collect::<Vec<_>>()
                .join(", "),
            config.balance.as_str(),
            config
                .check_secs
                .map(|s| format!("every {s}s"))
                .unwrap_or_else(|| "off".into())
        );
        self.dns.lock().insert(config.listen_port, spec.clone());
        if let Some(secs) = config.check_secs {
            let every = Duration::from_secs(u64::from(secs));
            self.start_monitor(
                Monitor::Dns(config.listen_port),
                dns::monitor(spec.clone(), every),
            );
        }
        for (key, b) in bound {
            self.run(key, b, Service::Dns(spec.clone()));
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
        let result = self.swap_stream(old, new).await;
        self.firewall.request_sync();
        result
    }

    async fn swap_stream(
        &self,
        old: Option<&StreamConfig>,
        new: Option<&StreamConfig>,
    ) -> Result<(), String> {
        if let Some(old) = old {
            self.stop_stream(old.key()).await;
        }
        let Some(new) = new else { return Ok(()) };
        match bind(new.key()).await {
            Ok(bound) => {
                self.run_stream(new, bound);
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
        let result = self.swap_dns(old, new).await;
        self.firewall.request_sync();
        result
    }

    async fn swap_dns(
        &self,
        old: Option<&DnsForwardConfig>,
        new: Option<&DnsForwardConfig>,
    ) -> Result<(), String> {
        if let Some(old) = old {
            self.stop_dns(old).await;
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
