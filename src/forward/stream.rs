//! Layer 4 port forwarding: TCP (optionally routed by TLS SNI) and UDP.

use super::sni::{self, SniRouter};
use super::{Guard, Target};
use crate::constants::forward as limits;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout};

/// A running TCP or UDP stream.
pub struct StreamSpec {
    pub listen_port: u16,
    /// Where connections go when no SNI route matches (or there are no routes).
    pub default_target: Option<Target>,
    pub routes: SniRouter<Target>,
    pub access_list_id: Option<i64>,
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

    let (target, first_bytes) = if spec.routes.is_empty() {
        (spec.default_target.as_ref(), Vec::new())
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
        if routed.is_none() && spec.default_target.is_none() {
            tracing::debug!(
                "Stream :{}/tcp: no route for {} (SNI {:?}), closing",
                spec.listen_port,
                peer,
                hello.sni
            );
            return;
        }
        (routed.or(spec.default_target.as_ref()), hello.buf)
    };
    let Some(target) = target else { return };

    let addr = target.addr();
    let mut upstream = match timeout(
        Duration::from_secs(limits::CONNECT_TIMEOUT_SECS),
        TcpStream::connect(&addr),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            tracing::warn!(
                "Stream :{}/tcp: cannot reach {}: {}",
                spec.listen_port,
                addr,
                e
            );
            return;
        }
        Err(_) => {
            tracing::warn!(
                "Stream :{}/tcp: connecting to {} timed out",
                spec.listen_port,
                addr
            );
            return;
        }
    };
    let _ = upstream.set_nodelay(true);
    if !first_bytes.is_empty() && upstream.write_all(&first_bytes).await.is_err() {
        return;
    }

    let idle = Duration::from_secs(limits::TCP_IDLE_TIMEOUT_SECS);
    match copy_until_idle(client, upstream, idle).await {
        Some(Ok((up, down))) => tracing::debug!(
            "Stream :{}/tcp: {} -> {} closed ({} bytes up, {} down)",
            spec.listen_port,
            peer,
            addr,
            up,
            down
        ),
        Some(Err(e)) => tracing::debug!("Stream :{}/tcp: {} closed: {}", spec.listen_port, peer, e),
        None => tracing::debug!("Stream :{}/tcp: {} idle, closed", spec.listen_port, peer),
    }
}

/// Copies both ways until both sides finish, or nothing has moved for `idle`.
/// Returns `None` when the idle limit closed the connection.
pub(crate) async fn copy_until_idle<A, B>(
    a: A,
    b: B,
    idle: Duration,
) -> Option<io::Result<(u64, u64)>>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let activity = Activity::new();
    let mut a = Tracked {
        inner: a,
        activity: activity.clone(),
    };
    let mut b = Tracked {
        inner: b,
        activity: activity.clone(),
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
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.touch();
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
    let Some(target) = spec.default_target.clone() else {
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
                            start_udp_session(&spec, &guard, &target, client, d, &reply_tx, &mut sessions, &mut session_tasks);
                        }
                    }
                } else {
                    start_udp_session(&spec, &guard, &target, client, datagram, &reply_tx, &mut sessions, &mut session_tasks);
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
    target: &Target,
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
    tasks.spawn(async move {
        if let Err(e) = udp_session(&addr, client, rx, reply_tx).await {
            tracing::warn!("Stream :{}/udp: {} -> {}: {}", port, client, addr, e);
        }
    });
}

async fn udp_session(
    addr: &str,
    client: SocketAddr,
    mut from_client: mpsc::Receiver<Vec<u8>>,
    to_client: mpsc::Sender<(Vec<u8>, SocketAddr)>,
) -> io::Result<()> {
    let target = lookup_host(addr)
        .await?
        .next()
        .ok_or_else(|| io::Error::other(format!("{addr} did not resolve")))?;
    let local = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let upstream = UdpSocket::bind(local).await?;
    upstream.connect(target).await?;
    let idle = Duration::from_secs(limits::UDP_IDLE_TIMEOUT_SECS);
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            datagram = from_client.recv() => match datagram {
                Some(d) => { let _ = upstream.send(&d).await; }
                None => return Ok(()),
            },
            received = upstream.recv(&mut buf) => {
                // Errors such as "connection refused" (ICMP) are not fatal for UDP.
                if let Ok(n) = received
                    && to_client.send((buf[..n].to_vec(), client)).await.is_err()
                {
                    return Ok(());
                }
            }
            _ = sleep(idle) => return Ok(()),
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
