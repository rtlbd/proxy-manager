//! DNS forwarder: listens for DNS queries over UDP and/or TCP and forwards
//! them to one or more upstreams over UDP, TCP, DNS over TLS or DNS over
//! HTTPS. With several upstreams, each query goes to the best healthy one
//! (see [`Balance`](super::health::Balance)) and moves on to the next when it
//! fails.

pub mod upstream;
pub mod wire;

use super::Guard;
use super::health::{Balancer, Member, Source};
use crate::constants::dns as limits;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
pub use upstream::Upstream;

/// A running DNS forward.
pub struct DnsSpec {
    pub listen_port: u16,
    pub upstreams: Balancer<Upstream>,
    pub access_list_id: Option<i64>,
    /// The name health checks look up.
    pub check_name: String,
    last_warning: AtomicU64,
}

impl DnsSpec {
    pub fn new(
        listen_port: u16,
        upstreams: Balancer<Upstream>,
        access_list_id: Option<i64>,
        check_name: String,
    ) -> Self {
        Self {
            listen_port,
            upstreams,
            access_list_id,
            check_name,
            last_warning: AtomicU64::new(0),
        }
    }

    /// Logs a failed query at most once every 30 seconds.
    fn warn_upstream(&self, error: &io::Error) {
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
                "DNS forward :{}: no upstream answered: {} (answering SERVFAIL)",
                self.listen_port,
                error
            );
        } else {
            tracing::debug!("DNS forward :{}: {}", self.listen_port, error);
        }
    }

    /// Sends a query to the upstreams in turn until one answers, within the
    /// overall time limit. An upstream that answers SERVFAIL or REFUSED is
    /// passed over for the next one; if none answers better, the first such
    /// answer is returned.
    async fn ask_upstreams(&self, query: &[u8], for_udp_client: bool) -> io::Result<Vec<u8>> {
        let order = self.upstreams.order();
        let budget = Duration::from_secs(limits::QUERY_TIMEOUT_SECS);
        let started = Instant::now();
        let mut last_error = io::Error::other("no upstream configured");
        let mut fallback = None;
        for (i, (upstream, member)) in order.iter().enumerate() {
            let remaining = budget.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                break;
            }
            // Leave time for the others when this one does not answer.
            let limit = if i + 1 < order.len() {
                remaining.min(Duration::from_secs(limits::ATTEMPT_TIMEOUT_SECS))
            } else {
                remaining
            };
            let sent = Instant::now();
            match upstream.query_within(query, for_udp_client, limit).await {
                Ok(answer) => match wire::rcode(&answer) {
                    // This upstream will not answer us: a failure.
                    Some(wire::RCODE_REFUSED) => {
                        member.failure("refused a query", Source::Traffic);
                        fallback.get_or_insert(answer);
                    }
                    // The upstream may be broken, or the domain may be: try
                    // the others, but leave the upstream's health to the checks.
                    Some(wire::RCODE_SERVFAIL) => {
                        fallback.get_or_insert(answer);
                    }
                    _ => {
                        member.success(sent.elapsed(), Source::Traffic);
                        return Ok(answer);
                    }
                },
                Err(e) => {
                    // A slow answer can be the upstream resolving a broken
                    // domain, not the upstream failing: only health checks
                    // count timeouts.
                    if e.kind() != io::ErrorKind::TimedOut {
                        member.failure(e.to_string(), Source::Traffic);
                    }
                    last_error = e;
                }
            }
        }
        fallback.ok_or(last_error)
    }

    /// Forwards one query and returns the answer to send back to the client.
    async fn answer(&self, query: &[u8], for_udp_client: bool) -> Vec<u8> {
        let mut answer = match self.ask_upstreams(query, for_udp_client).await {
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

    /// Asks every upstream for [`check_name`](Self::check_name), at the same time.
    pub async fn check_all(self: &Arc<Self>) {
        let mut checks = JoinSet::new();
        for i in 0..self.upstreams.items.len() {
            let spec = self.clone();
            checks.spawn(async move {
                let (upstream, member) = &spec.upstreams.items[i];
                check_upstream(upstream, member, &spec.check_name).await;
            });
        }
        while checks.join_next().await.is_some() {}
    }
}

/// One health check: a real query, which must get an answer (NOERROR, or
/// NXDOMAIN for a name that does not exist) in time.
pub async fn check_upstream(upstream: &Upstream, member: &Member, name: &str) {
    let Some(query) = wire::build_query(rand::random(), name) else {
        member.failure(format!("'{name}' is not a valid name"), Source::Check);
        return;
    };
    let sent = Instant::now();
    let limit = Duration::from_secs(limits::QUERY_TIMEOUT_SECS);
    match upstream.query_within(&query, true, limit).await {
        Ok(answer) => match wire::rcode(&answer) {
            Some(wire::RCODE_NOERROR | wire::RCODE_NXDOMAIN) => {
                member.success(sent.elapsed(), Source::Check)
            }
            Some(code) => member.failure(
                format!("answered {} for {name}", wire::rcode_name(code)),
                Source::Check,
            ),
            None => member.failure("sent an invalid answer", Source::Check),
        },
        Err(e) => member.failure(e.to_string(), Source::Check),
    }
}

/// Checks the upstreams of a forward every `every` until cancelled.
pub async fn monitor(spec: Arc<DnsSpec>, every: Duration) {
    loop {
        spec.check_all().await;
        sleep(every).await;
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
