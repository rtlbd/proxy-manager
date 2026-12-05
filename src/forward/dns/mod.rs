//! DNS forwarder: listens for DNS queries over UDP and/or TCP and forwards
//! them to one upstream over UDP, TCP, DNS over TLS or DNS over HTTPS.

pub mod upstream;
pub mod wire;

use super::Guard;
use crate::constants::dns as limits;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;
pub use upstream::Upstream;

/// A running DNS forward.
pub struct DnsSpec {
    pub listen_port: u16,
    pub upstream: Upstream,
    /// Human-readable upstream, for logs.
    pub upstream_label: String,
    pub access_list_id: Option<i64>,
    last_warning: AtomicU64,
}

impl DnsSpec {
    pub fn new(
        listen_port: u16,
        upstream: Upstream,
        upstream_label: String,
        access_list_id: Option<i64>,
    ) -> Self {
        Self {
            listen_port,
            upstream,
            upstream_label,
            access_list_id,
            last_warning: AtomicU64::new(0),
        }
    }

    /// Logs an upstream failure at most once every 30 seconds.
    fn warn_upstream(&self, error: &std::io::Error) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last = self.last_warning.load(Ordering::Relaxed);
        if now >= last + 30
            && self
                .last_warning
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                "DNS forward :{} -> {}: {} (answering SERVFAIL)",
                self.listen_port,
                self.upstream_label,
                error
            );
        } else {
            tracing::debug!(
                "DNS forward :{} -> {}: {}",
                self.listen_port,
                self.upstream_label,
                error
            );
        }
    }

    /// Forwards one query and returns the answer to send back to the client.
    async fn answer(&self, query: &[u8], for_udp_client: bool) -> Vec<u8> {
        let mut answer = match self.upstream.query(query, for_udp_client).await {
            Ok(answer) => answer,
            Err(e) => {
                self.warn_upstream(&e);
                wire::servfail(query)
            }
        };
        wire::set_id(&mut answer, wire::id(query));
        if for_udp_client && answer.len() > wire::udp_limit(query) {
            answer = wire::truncated(query, &answer);
        }
        answer
    }
}

/// Serves DNS over UDP until the task is cancelled.
pub async fn serve_udp(socket: UdpSocket, spec: Arc<DnsSpec>, guard: Guard) {
    // Only this task owns the socket, so stopping the forward frees the port at once.
    let (tx, mut rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(1024);
    let in_flight = Arc::new(Semaphore::new(limits::MAX_IN_FLIGHT));
    let mut tasks = JoinSet::new();
    let mut buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                let Ok((n, client)) = received else { continue };
                let query = &buf[..n];
                if !wire::is_query(query) || !guard.allows(client.ip(), spec.access_list_id) {
                    continue;
                }
                // Drop queries when overloaded; the client will retry.
                let Ok(permit) = in_flight.clone().try_acquire_owned() else { continue };
                let query = query.to_vec();
                let spec = spec.clone();
                let tx = tx.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let answer = spec.answer(&query, true).await;
                    let _ = tx.send((answer, client)).await;
                });
            }
            Some((answer, client)) = rx.recv() => {
                if let Err(e) = socket.send_to(&answer, client).await {
                    tracing::debug!("DNS forward :{}: reply to {} failed: {}", spec.listen_port, client, e);
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

/// Serves DNS over TCP until the task is cancelled.
pub async fn serve_tcp(listener: TcpListener, spec: Arc<DnsSpec>, guard: Guard) {
    let connections = Arc::new(Semaphore::new(limits::MAX_TCP_CONNS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, client)) => {
                    if !guard.allows(client.ip(), spec.access_list_id) {
                        continue;
                    }
                    let Ok(permit) = connections.clone().try_acquire_owned() else { continue };
                    let spec = spec.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        handle_tcp_client(stream, &spec).await;
                    });
                }
                Err(e) => {
                    tracing::warn!("DNS forward :{}/tcp: accept failed: {}", spec.listen_port, e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

/// Answers length-prefixed queries on one TCP connection, one at a time.
async fn handle_tcp_client(mut stream: TcpStream, spec: &DnsSpec) {
    let _ = stream.set_nodelay(true);
    let idle = Duration::from_secs(limits::TCP_IDLE_SECS);
    let io_limit = Duration::from_secs(limits::QUERY_TIMEOUT_SECS * 2);
    loop {
        let mut len = [0u8; 2];
        if !matches!(timeout(idle, stream.read_exact(&mut len)).await, Ok(Ok(_))) {
            return;
        }
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if !matches!(
            timeout(io_limit, stream.read_exact(&mut query)).await,
            Ok(Ok(_))
        ) || !wire::is_query(&query)
        {
            return;
        }
        let answer = spec.answer(&query, false).await;
        let Ok(answer_len) = u16::try_from(answer.len()) else {
            return;
        };
        let mut framed = Vec::with_capacity(2 + answer.len());
        framed.extend_from_slice(&answer_len.to_be_bytes());
        framed.extend_from_slice(&answer);
        if !matches!(
            timeout(io_limit, stream.write_all(&framed)).await,
            Ok(Ok(_))
        ) {
            return;
        }
    }
}
