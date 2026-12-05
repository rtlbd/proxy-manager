//! Where DNS queries are sent: plain UDP or TCP, DNS over TLS (RFC 7858) or
//! DNS over HTTPS (RFC 8484).

use super::wire;
use crate::constants::dns as limits;
use openssl::ssl::{SslConnector, SslConnectorBuilder, SslMethod};
use parking_lot::Mutex;
use std::io;
use std::pin::Pin;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};
use tokio_openssl::SslStream;

trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}

fn err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// `host:port`, with brackets around IPv6 addresses.
pub fn socket_addr_string(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// How a pooled connection is opened.
enum Dialer {
    Plain {
        addr: String,
    },
    Tls {
        addr: String,
        name: String,
        connector: SslConnector,
    },
}

impl Dialer {
    async fn dial(&self) -> io::Result<Box<dyn Conn>> {
        let addr = match self {
            Dialer::Plain { addr } | Dialer::Tls { addr, .. } => addr,
        };
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        match self {
            Dialer::Plain { .. } => Ok(Box::new(tcp)),
            Dialer::Tls {
                name, connector, ..
            } => {
                // Sets SNI and checks the certificate against `name` (host name or IP).
                let ssl = connector
                    .configure()
                    .and_then(|c| c.into_ssl(name))
                    .map_err(|e| err(format!("TLS setup failed: {e}")))?;
                let mut stream = SslStream::new(ssl, tcp).map_err(|e| err(e.to_string()))?;
                Pin::new(&mut stream)
                    .connect()
                    .await
                    .map_err(|e| err(format!("TLS handshake with {addr} ({name}) failed: {e}")))?;
                Ok(Box::new(stream))
            }
        }
    }
}

/// Reuses TCP/TLS connections for a few seconds so DoT does not need a new
/// handshake for every query.
pub struct Pool {
    dialer: Dialer,
    idle: Mutex<Vec<(Box<dyn Conn>, Instant)>>,
    in_flight: Semaphore,
}

impl Pool {
    fn new(dialer: Dialer) -> Self {
        Self {
            dialer,
            idle: Mutex::new(Vec::new()),
            in_flight: Semaphore::new(limits::UPSTREAM_MAX_CONNS),
        }
    }

    fn take_idle(&self) -> Option<Box<dyn Conn>> {
        let max_age = Duration::from_secs(limits::POOL_IDLE_SECS);
        let mut idle = self.idle.lock();
        while let Some((conn, since)) = idle.pop() {
            if since.elapsed() < max_age {
                return Some(conn);
            }
        }
        None
    }

    fn put_back(&self, conn: Box<dyn Conn>) {
        let mut idle = self.idle.lock();
        if idle.len() < limits::POOL_MAX_IDLE {
            idle.push((conn, Instant::now()));
        }
    }

    async fn query(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let _permit = self
            .in_flight
            .acquire()
            .await
            .map_err(|_| err("upstream closed"))?;
        // A reused connection may have been closed by the server; try one, then a new one.
        if let Some(mut conn) = self.take_idle()
            && let Ok(answer) = exchange(&mut conn, query).await
        {
            self.put_back(conn);
            return Ok(answer);
        }
        let mut conn = self.dialer.dial().await?;
        let answer = exchange(&mut conn, query).await?;
        self.put_back(conn);
        Ok(answer)
    }
}

/// Sends one length-prefixed message (RFC 1035 4.2.2) and reads the answer.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    conn: &mut S,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let len = u16::try_from(query.len()).map_err(|_| err("query too large"))?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(query);
    conn.write_all(&framed).await?;
    conn.flush().await?;

    let mut len = [0u8; 2];
    conn.read_exact(&mut len).await?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len))];
    conn.read_exact(&mut answer).await?;
    if !wire::is_response(&answer) || wire::id(&answer) != wire::id(query) {
        return Err(err("upstream sent an unexpected answer"));
    }
    Ok(answer)
}

async fn udp_exchange(addr: &str, query: &[u8]) -> io::Result<Vec<u8>> {
    let target = lookup_host(addr)
        .await?
        .next()
        .ok_or_else(|| err(format!("{addr} did not resolve")))?;
    let local = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(target).await?;
    socket.send(query).await?;
    let mut buf = vec![0u8; 65535];
    loop {
        let n = socket.recv(&mut buf).await?;
        let answer = &buf[..n];
        // Ignore anything that is not the answer to this query.
        if wire::is_response(answer) && wire::id(answer) == wire::id(query) {
            return Ok(answer.to_vec());
        }
    }
}

/// A DNS server queries are forwarded to.
pub enum Upstream {
    Udp {
        addr: String,
    },
    Tcp(Pool),
    Tls(Pool),
    Https {
        url: String,
        client: reqwest::Client,
    },
}

/// The bundled OpenSSL looks for CA certificates where it was built
/// (`/usr/local/ssl`), not where the system keeps them (`/etc/ssl` on Alpine
/// and Debian), so they are loaded from the usual places here, as native-tls
/// does for DoH. `SSL_CERT_FILE` and `SSL_CERT_DIR` still win.
pub(crate) fn load_system_roots(builder: &mut SslConnectorBuilder) {
    static ROOTS: LazyLock<openssl_probe::ProbeResult> = LazyLock::new(openssl_probe::probe);
    if let Some(file) = &ROOTS.cert_file
        && let Err(e) = builder.load_verify_locations(Some(file), None)
    {
        tracing::debug!(
            "Could not load CA certificates from {}: {e}",
            file.display()
        );
    }
    for dir in &ROOTS.cert_dir {
        if let Err(e) = builder.load_verify_locations(None, Some(dir)) {
            tracing::debug!("Could not load CA certificates from {}: {e}", dir.display());
        }
    }
}

impl Upstream {
    pub fn udp(host: &str, port: u16) -> Self {
        Upstream::Udp {
            addr: socket_addr_string(host, port),
        }
    }

    pub fn tcp(host: &str, port: u16) -> Self {
        Upstream::Tcp(Pool::new(Dialer::Plain {
            addr: socket_addr_string(host, port),
        }))
    }

    /// DNS over TLS. `tls_name` is the name the certificate must match.
    pub fn tls(host: &str, port: u16, tls_name: &str) -> Result<Self, String> {
        let mut builder = SslConnector::builder(SslMethod::tls_client())
            .map_err(|e| format!("TLS setup failed: {e}"))?;
        load_system_roots(&mut builder);
        Ok(Self::tls_with(host, port, tls_name, builder.build()))
    }

    pub(crate) fn tls_with(host: &str, port: u16, tls_name: &str, connector: SslConnector) -> Self {
        Upstream::Tls(Pool::new(Dialer::Tls {
            addr: socket_addr_string(host, port),
            name: tls_name.to_string(),
            connector,
        }))
    }

    /// DNS over HTTPS (POST, application/dns-message).
    pub fn https(url: &str) -> Result<Self, String> {
        Self::https_with(url, reqwest::Client::builder())
    }

    pub(crate) fn https_with(url: &str, builder: reqwest::ClientBuilder) -> Result<Self, String> {
        let client = builder
            .no_proxy()
            .connect_timeout(Duration::from_secs(limits::QUERY_TIMEOUT_SECS))
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| format!("HTTPS client setup failed: {e}"))?;
        Ok(Upstream::Https {
            url: url.to_string(),
            client,
        })
    }

    /// Sends `query` and returns the upstream's answer. `for_udp_client` is
    /// false when the client asked over TCP, so a truncated UDP answer is
    /// retried over TCP to give it the full answer.
    #[cfg(test)]
    pub async fn query(&self, query: &[u8], for_udp_client: bool) -> io::Result<Vec<u8>> {
        self.query_within(
            query,
            for_udp_client,
            Duration::from_secs(limits::QUERY_TIMEOUT_SECS),
        )
        .await
    }

    /// Like [`query`](Self::query) with a time limit. Running out of time
    /// gives an error of kind [`io::ErrorKind::TimedOut`].
    pub async fn query_within(
        &self,
        query: &[u8],
        for_udp_client: bool,
        limit: Duration,
    ) -> io::Result<Vec<u8>> {
        let work = async {
            match self {
                Upstream::Udp { addr } => {
                    let answer = udp_exchange(addr, query).await?;
                    if !for_udp_client && wire::is_truncated(&answer) {
                        let mut conn = Dialer::Plain { addr: addr.clone() }.dial().await?;
                        return exchange(&mut conn, query).await;
                    }
                    Ok(answer)
                }
                Upstream::Tcp(pool) | Upstream::Tls(pool) => pool.query(query).await,
                Upstream::Https { url, client } => {
                    let res = client
                        .post(url)
                        .header("content-type", "application/dns-message")
                        .header("accept", "application/dns-message")
                        .body(query.to_vec())
                        .send()
                        .await
                        .map_err(|e| err(format!("DoH request to {url} failed: {e}")))?;
                    if !res.status().is_success() {
                        return Err(err(format!("DoH server {url} answered {}", res.status())));
                    }
                    let body = res
                        .bytes()
                        .await
                        .map_err(|e| err(format!("DoH response from {url}: {e}")))?;
                    if body.len() > usize::from(u16::MAX) || !wire::is_response(&body) {
                        return Err(err(format!("DoH server {url} sent an invalid answer")));
                    }
                    Ok(body.to_vec())
                }
            }
        };
        timeout(limit, work).await.map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "upstream did not answer in time")
        })?
    }
}
