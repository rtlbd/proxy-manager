use async_trait::async_trait;
use pingora::listeners::ConnectionFilter;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug)]
pub struct IpBlockConnectionFilter {
    blocked_ips: HashSet<IpAddr>,
}

/// Addresses listed in `PROXY_MANAGER_BLOCKED_IPS` (comma separated).
pub fn blocked_ips_from_env() -> HashSet<IpAddr> {
    let raw = crate::config::env::var("BLOCKED_IPS", &["BLOCKED_IPS"]).unwrap_or_default();
    raw.split(',')
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .collect()
}

impl IpBlockConnectionFilter {
    pub fn from_env() -> Self {
        let blocked_ips = blocked_ips_from_env();

        if !blocked_ips.is_empty() {
            tracing::info!(
                "Connection filter enabled with {} blocked IP(s)",
                blocked_ips.len()
            );
        }

        Self { blocked_ips }
    }
}

#[async_trait]
impl ConnectionFilter for IpBlockConnectionFilter {
    async fn should_accept(&self, addr: Option<&SocketAddr>) -> bool {
        match addr {
            Some(socket_addr) => !self.blocked_ips.contains(&socket_addr.ip().to_canonical()),
            None => true,
        }
    }
}
