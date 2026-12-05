//! Port check: resolves a host and opens a TCP connection to each address.

use serde::Serialize;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{Instant, timeout};

/// Addresses tried per check.
pub const MAX_ADDRESSES: usize = 8;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Attempt {
    pub address: String,
    /// "open", "refused", "timeout", "unreachable" or "error"
    pub result: &'static str,
    pub elapsed_ms: f64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortReport {
    pub host: String,
    pub port: u16,
    /// Time to resolve the name; `None` for an IP address.
    pub resolve_ms: Option<f64>,
    pub open: bool,
    pub attempts: Vec<Attempt>,
}

pub fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 100_000.0).round() / 100.0
}

/// A short word for a connect error, as the UI shows it.
pub fn error_kind(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => "refused",
        io::ErrorKind::TimedOut => "timeout",
        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => "unreachable",
        _ => "error",
    }
}

/// Resolves `host` (an IP address is used as is). Returns the addresses,
/// IPv4 and IPv6 interleaved as the system gave them, and the time it took.
pub async fn resolve(
    host: &str,
    port: u16,
    limit: Duration,
) -> Result<(Vec<SocketAddr>, Option<Duration>), String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((vec![SocketAddr::new(ip, port)], None));
    }
    let started = Instant::now();
    let found = timeout(limit, lookup_host((host, port)))
        .await
        .map_err(|_| format!("Looking up {host} took too long"))?
        .map_err(|e| format!("{host} could not be resolved: {e}"))?;
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for a in found {
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    if addrs.is_empty() {
        return Err(format!("{host} has no addresses"));
    }
    Ok((addrs, Some(started.elapsed())))
}

/// Opens a TCP connection to `addr` within `limit`.
pub async fn connect(addr: SocketAddr, limit: Duration) -> (io::Result<TcpStream>, Duration) {
    let started = Instant::now();
    let result = match timeout(limit, TcpStream::connect(addr)).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time")),
    };
    (result, started.elapsed())
}

pub async fn check(host: &str, port: u16, limit: Duration) -> Result<PortReport, String> {
    let (addrs, resolve_time) = resolve(host, port, limit).await?;
    let tries = addrs
        .into_iter()
        .take(MAX_ADDRESSES)
        .map(|addr| async move {
            let (result, elapsed) = connect(addr, limit).await;
            match result {
                Ok(_) => Attempt {
                    address: addr.to_string(),
                    result: "open",
                    elapsed_ms: ms(elapsed),
                    error: None,
                },
                Err(e) => Attempt {
                    address: addr.to_string(),
                    result: error_kind(&e),
                    elapsed_ms: ms(elapsed),
                    error: Some(e.to_string()),
                },
            }
        });
    let attempts = futures_join_all(tries).await;
    Ok(PortReport {
        host: host.to_string(),
        port,
        resolve_ms: resolve_time.map(ms),
        open: attempts.iter().any(|a| a.result == "open"),
        attempts,
    })
}

/// Runs futures at once and keeps their order (without the futures crate).
pub async fn futures_join_all<F>(futures: impl IntoIterator<Item = F>) -> Vec<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let handles: Vec<_> = futures.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        match h.await {
            Ok(v) => out.push(v),
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn open_and_closed_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        let r = check("127.0.0.1", open, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(r.open);
        assert_eq!(r.resolve_ms, None);
        assert_eq!(r.attempts.len(), 1);
        assert_eq!(r.attempts[0].result, "open");
        assert_eq!(r.attempts[0].address, format!("127.0.0.1:{open}"));

        drop(listener);
        let r = check("127.0.0.1", open, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!r.open);
        assert_eq!(r.attempts[0].result, "refused");
        assert!(r.attempts[0].error.is_some());
    }

    #[tokio::test]
    async fn names_are_resolved() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let r = check("localhost", port, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(r.resolve_ms.is_some());
        assert!(r.open, "{:?}", r.attempts);
        assert!(
            check("name.invalid", 80, Duration::from_secs(2))
                .await
                .is_err()
        );
    }

    #[test]
    fn millis() {
        assert_eq!(ms(Duration::from_micros(1234)), 1.23);
    }
}
