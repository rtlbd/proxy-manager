//! Layer 4 port forwarding: TCP (optionally routed by TLS SNI, with several
//! destinations to choose from) and UDP.

use super::health::{Balancer, Member, Source};
use super::sni::{self, SniRouter};
use super::{Guard, Target};
use crate::constants::forward as limits;
use serde::Serialize;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A running TCP or UDP stream.
pub struct StreamSpec {
    pub listen_port: u16,
    /// Where connections go when no SNI route matches (or there are no routes).
    pub default: Option<Balancer<Target>>,
    pub routes: SniRouter<Balancer<Target>>,
    /// Every destination once, with its health (shared by the balancers).
    pub members: Vec<(Target, Arc<Member>)>,
    pub access_list_id: Option<i64>,
    pub counters: Arc<Counters>,
}

impl StreamSpec {
    pub fn member(&self, target: &Target) -> Option<&Arc<Member>> {
        self.members
            .iter()
            .find(|(t, _)| t == target)
            .map(|(_, m)| m)
    }

    /// Opens (and closes) a TCP connection to every destination at the same time.
    pub async fn check_all(self: &Arc<Self>) {
        let mut checks = JoinSet::new();
        for i in 0..self.members.len() {
            let spec = self.clone();
            checks.spawn(async move {
                let (target, member) = &spec.members[i];
                check_target(target, member).await;
            });
        }
        while checks.join_next().await.is_some() {}
    }
}

/// One health check: the destination must accept a TCP connection in time.
pub async fn check_target(target: &Target, member: &Member) {
    let started = Instant::now();
    match timeout(
        Duration::from_secs(limits::CHECK_TIMEOUT_SECS),
        TcpStream::connect(target.addr()),
    )
    .await
    {
        Ok(Ok(_)) => member.success(started.elapsed(), Source::Check),
        Ok(Err(e)) => member.failure(e.to_string(), Source::Check),
        Err(_) => member.failure("connection timed out", Source::Check),
    }
}

/// Checks the destinations of a TCP stream every `every` until cancelled.
pub async fn monitor(spec: Arc<StreamSpec>, every: Duration) {
    loop {
        spec.check_all().await;
        sleep(every).await;
    }
}

/// Live traffic counters of one stream.
#[derive(Default)]
pub struct Counters {
    active: AtomicU64,
    total: AtomicU64,
    failed: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    last_at: AtomicU64,
    last_reply: AtomicU64,
}

/// What the dashboard shows about a stream's traffic.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    /// Open TCP connections or UDP sessions.
    pub active: u64,
    /// Connections or sessions since the stream started.
    pub total: u64,
    /// Connections that could not reach any destination (TCP).
    pub failed: u64,
    /// Bytes sent by clients, and bytes sent back to them.
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Unix time of the newest connection or session.
    pub last_at: Option<u64>,
    /// Unix time of the newest datagram from the destination (UDP).
    pub last_reply: Option<u64>,
}

impl Counters {
    pub fn stats(&self) -> Stats {
        let time = |a: &AtomicU64| Some(a.load(Ordering::Relaxed)).filter(|t| *t > 0);
        Stats {
            active: self.active.load(Ordering::Relaxed),
            total: self.total.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            last_at: time(&self.last_at),
            last_reply: time(&self.last_reply),
        }
    }

    /// Counts a new connection; it stays active until the guard is dropped.
    fn open(self: &Arc<Self>) -> ActiveGuard {
        self.active.fetch_add(1, Ordering::Relaxed);
        self.total.fetch_add(1, Ordering::Relaxed);
        self.last_at.store(unix_now(), Ordering::Relaxed);
        ActiveGuard(self.clone())
    }
}

/// Keeps a connection counted as active, also when its task is cancelled.
struct ActiveGuard(Arc<Counters>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------- TCP

/// Accepts TCP connections until the task is cancelled. Cancelling it also
/// closes every connection it accepted.
pub async fn serve_tcp(listener: TcpListener, spec: Arc<StreamSpec>, guard: Guard) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((client, peer)) => {
                    if !guard.allows(peer.ip(), spec.access_list_id) {
                        tracing::debug!("Stream :{}/tcp: {} refused by access rules", spec.listen_port, peer);
                        continue;
                    }
                    let spec = spec.clone();
                    connections.spawn(async move { handle_tcp(client, peer, &spec).await });
                }
                Err(e) => {
                    // For example too many open files: keep the listener alive.
                    tracing::warn!("Stream :{}/tcp: accept failed: {}", spec.listen_port, e);
                    sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn handle_tcp(mut client: TcpStream, peer: SocketAddr, spec: &StreamSpec) {
    let _ = client.set_nodelay(true);

    let (balancer, first_bytes) = if spec.routes.is_empty() {
        (spec.default.as_ref(), Vec::new())
    } else {
        let hello =
            sni::read_client_hello(&mut client, Duration::from_secs(limits::SNI_WAIT_SECS)).await;
        if hello.closed && hello.buf.is_empty() {
            return;
        }
        let routed = hello
            .sni
            .as_deref()
            .and_then(|name| spec.routes.lookup(name));
        if routed.is_none() && spec.default.is_none() {
            tracing::debug!(
                "Stream :{}/tcp: no route for {} (SNI {:?}), closing",
                spec.listen_port,
                peer,
                hello.sni
            );
            return;
        }
        (routed.or(spec.default.as_ref()), hello.buf)
    };
    let Some(balancer) = balancer else { return };
    let _active = spec.counters.open();

    let Some((mut upstream, target)) = connect_first(balancer, spec.listen_port).await else {
        spec.counters.failed.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let _ = upstream.set_nodelay(true);
    if !first_bytes.is_empty() {
        if upstream.write_all(&first_bytes).await.is_err() {
            return;
        }
        spec.counters
            .bytes_in
            .fetch_add(first_bytes.len() as u64, Ordering::Relaxed);
    }

    let idle = Duration::from_secs(limits::TCP_IDLE_TIMEOUT_SECS);
    let counted = Some(spec.counters.clone());
    match copy_counted(client, upstream, idle, counted).await {
        Some(Ok((up, down))) => tracing::debug!(
            "Stream :{}/tcp: {} -> {} closed ({} bytes up, {} down)",
            spec.listen_port,
            peer,
            target,
            up,
            down
        ),
        Some(Err(e)) => tracing::debug!("Stream :{}/tcp: {} closed: {}", spec.listen_port, peer, e),
        None => tracing::debug!("Stream :{}/tcp: {} idle, closed", spec.listen_port, peer),
    }
}

/// Connects to the first destination that accepts, in the balancer's order.
async fn connect_first(balancer: &Balancer<Target>, port: u16) -> Option<(TcpStream, Target)> {
    let order = balancer.order();
    for (i, (target, member)) in order.iter().enumerate() {
        // Leave time for the others when this one does not answer.
        let limit = if i + 1 < order.len() {
            limits::ATTEMPT_CONNECT_SECS
        } else {
            limits::CONNECT_TIMEOUT_SECS
        };
        let addr = target.addr();
        let started = Instant::now();
        match timeout(Duration::from_secs(limit), TcpStream::connect(&addr)).await {
            Ok(Ok(stream)) => {
                member.success(started.elapsed(), Source::Traffic);
                return Some((stream, target.clone()));
            }
            Ok(Err(e)) => {
                tracing::warn!("Stream :{}/tcp: cannot reach {}: {}", port, addr, e);
                member.failure(e.to_string(), Source::Traffic);
            }
            Err(_) => {
                tracing::warn!("Stream :{}/tcp: connecting to {} timed out", port, addr);
                member.failure("connection timed out", Source::Traffic);
            }
        }
    }
    None
}

/// Copies both ways until both sides finish, or nothing has moved for `idle`.
/// Returns `None` when the idle limit closed the connection.
#[cfg(test)]
pub(crate) async fn copy_until_idle<A, B>(
    a: A,
    b: B,
    idle: Duration,
) -> Option<io::Result<(u64, u64)>>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    copy_counted(a, b, idle, None).await
}

/// [`copy_until_idle`] that also adds the bytes read from `a` (the client)
/// and from `b` to `counters` as they move.
async fn copy_counted<A, B>(
    a: A,
    b: B,
    idle: Duration,
    counters: Option<Arc<Counters>>,
) -> Option<io::Result<(u64, u64)>>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let activity = Activity::new();
    let mut a = Tracked {
        inner: a,
        activity: activity.clone(),
        counters: counters.clone(),
        from_client: true,
    };
    let mut b = Tracked {
        inner: b,
        activity: activity.clone(),
        counters,
        from_client: false,
    };
    tokio::select! {
        result = tokio::io::copy_bidirectional(&mut a, &mut b) => Some(result),
        _ = activity.idle_for(idle) => None,
    }
}

/// Time of the last byte read on either side, in milliseconds since `start`.
#[derive(Clone)]
struct Activity {
    start: Instant,
    last_ms: Arc<AtomicU64>,
}

impl Activity {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            last_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn touch(&self) {
        let ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, Ordering::Relaxed);
    }

    /// Completes once nothing has been read for `idle`.
    async fn idle_for(&self, idle: Duration) {
        loop {
            let last = self.start + Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
            let deadline = last + idle;
            if Instant::now() >= deadline {
                return;
            }
            sleep_until(deadline).await;
        }
    }
}

struct Tracked<S> {
    inner: S,
    activity: Activity,
    counters: Option<Arc<Counters>>,
    /// Bytes read here come from the client (else from the destination).
    from_client: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        let read = buf.filled().len().saturating_sub(before);
        if matches!(result, Poll::Ready(Ok(()))) && read > 0 {
            self.activity.touch();
            if let Some(counters) = &self.counters {
                let total = if self.from_client {
                    &counters.bytes_in
                } else {
                    &counters.bytes_out
                };
                total.fetch_add(read as u64, Ordering::Relaxed);
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

// ---------------------------------------------------------------- UDP

/// Forwards UDP datagrams until the task is cancelled. Each client address
/// gets its own upstream socket, closed after a minute without traffic.
pub async fn serve_udp(socket: UdpSocket, spec: Arc<StreamSpec>, guard: Guard) {
    // A UDP stream has one destination.
    let Some((target, member)) = spec.members.first().cloned() else {
        return;
    };
    // Sessions send replies through this channel so that only this task owns
    // the listening socket: stopping the stream frees the port at once.
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(1024);
    let mut sessions: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut session_tasks = JoinSet::new();
    let mut sweep = tokio::time::interval(Duration::from_secs(30));
    let mut buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                let Ok((n, client)) = received else { continue };
                let datagram = buf[..n].to_vec();
                if let Some(session) = sessions.get(&client) {
                    match session.try_send(datagram) {
                        Ok(()) => continue,
                        Err(mpsc::error::TrySendError::Full(_)) => continue, // drop, UDP is lossy
                        Err(mpsc::error::TrySendError::Closed(d)) => {
                            sessions.remove(&client);
                            start_udp_session(&spec, &guard, (&target, &member), client, d, &reply_tx, &mut sessions, &mut session_tasks);
                        }
                    }
                } else {
                    start_udp_session(&spec, &guard, (&target, &member), client, datagram, &reply_tx, &mut sessions, &mut session_tasks);
                }
            }
            Some((reply, client)) = reply_rx.recv() => {
                if let Err(e) = socket.send_to(&reply, client).await {
                    tracing::debug!("Stream :{}/udp: reply to {} failed: {}", spec.listen_port, client, e);
                }
            }
            _ = sweep.tick() => sessions.retain(|_, session| !session.is_closed()),
            Some(_) = session_tasks.join_next(), if !session_tasks.is_empty() => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn start_udp_session(
    spec: &StreamSpec,
    guard: &Guard,
    (target, member): (&Target, &Arc<Member>),
    client: SocketAddr,
    first: Vec<u8>,
    reply_tx: &mpsc::Sender<(Vec<u8>, SocketAddr)>,
    sessions: &mut HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>,
    tasks: &mut JoinSet<()>,
) {
    if !guard.allows(client.ip(), spec.access_list_id) {
        tracing::debug!(
            "Stream :{}/udp: {} refused by access rules",
            spec.listen_port,
            client
        );
        return;
    }
    if sessions.len() >= limits::MAX_UDP_SESSIONS {
        sessions.retain(|_, session| !session.is_closed());
        if sessions.len() >= limits::MAX_UDP_SESSIONS {
            return;
        }
    }
    let (tx, rx) = mpsc::channel(256);
    let _ = tx.try_send(first);
    sessions.insert(client, tx);
    let addr = target.addr();
    let reply_tx = reply_tx.clone();
    let port = spec.listen_port;
    let counters = spec.counters.clone();
    let member = member.clone();
    tasks.spawn(async move {
        let _active = counters.open();
        let session = UdpSession {
            addr: &addr,
            client,
            counters: &counters,
            member: &member,
        };
        if let Err(e) = session.run(rx, reply_tx).await {
            tracing::warn!("Stream :{}/udp: {} -> {}: {}", port, client, addr, e);
        }
    });
}

struct UdpSession<'a> {
    addr: &'a str,
    client: SocketAddr,
    counters: &'a Counters,
    member: &'a Member,
}

impl UdpSession<'_> {
    async fn run(
        &self,
        mut from_client: mpsc::Receiver<Vec<u8>>,
        to_client: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    ) -> io::Result<()> {
        let started = Instant::now();
        let target = match lookup_host(self.addr).await {
            Ok(mut addrs) => addrs.next(),
            Err(e) => {
                self.member.failure(e.to_string(), Source::Traffic);
                return Err(e);
            }
        };
        let Some(target) = target else {
            let e = format!("{} did not resolve", self.addr);
            self.member.failure(e.clone(), Source::Traffic);
            return Err(io::Error::other(e));
        };
        let local = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let upstream = UdpSocket::bind(local).await?;
        upstream.connect(target).await?;
        let idle = Duration::from_secs(limits::UDP_IDLE_TIMEOUT_SECS);
        let mut buf = vec![0u8; 65535];
        let mut answered = false;
        loop {
            tokio::select! {
                datagram = from_client.recv() => match datagram {
                    Some(d) => {
                        self.counters.bytes_in.fetch_add(d.len() as u64, Ordering::Relaxed);
                        let _ = upstream.send(&d).await;
                    }
                    None => return Ok(()),
                },
                received = upstream.recv(&mut buf) => {
                    // Errors such as "connection refused" (ICMP) are not fatal for UDP.
                    let Ok(n) = received else { continue };
                    self.counters.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
                    self.counters.last_reply.store(unix_now(), Ordering::Relaxed);
                    if !answered {
                        // UDP has no connection: a reply is the only sign of life.
                        answered = true;
                        self.member.success(started.elapsed(), Source::Traffic);
                    }
                    if to_client.send((buf[..n].to_vec(), self.client)).await.is_err() {
                        return Ok(());
                    }
                }
                _ = sleep(idle) => return Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

    #[tokio::test]
    async fn copy_moves_data_and_closes() {
        let (mut a_out, a_in) = duplex(1024);
        let (b_in, mut b_out) = duplex(1024);
        let task = tokio::spawn(copy_until_idle(a_in, b_in, Duration::from_secs(5)));
        a_out.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        b_out.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        b_out.write_all(b"pong").await.unwrap();
        a_out.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong");
        drop(a_out);
        drop(b_out);
        let result = task.await.unwrap();
        assert!(matches!(result, Some(Ok(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connection_is_closed_but_busy_one_is_not() {
        let (mut a_out, a_in) = duplex(1024);
        let (b_in, mut b_out) = duplex(1024);
        let task = tokio::spawn(copy_until_idle(a_in, b_in, Duration::from_secs(10)));
        // Keep traffic flowing for 30s (longer than the idle limit).
        for _ in 0..6 {
            sleep(Duration::from_secs(5)).await;
            a_out.write_all(b"x").await.unwrap();
            let mut one = [0u8; 1];
            b_out.read_exact(&mut one).await.unwrap();
        }
        assert!(!task.is_finished(), "busy connection must stay open");
        sleep(Duration::from_secs(11)).await;
        let result = task.await.unwrap();
        assert!(result.is_none(), "idle connection must be closed");
    }
}
