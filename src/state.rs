use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocationConfig {
    pub path: String,
    // Changed: target -> targets for load balancing
    pub targets: Vec<String>,
    pub scheme: String,
    #[serde(default)]
    pub rewrite: bool,
    #[serde(default = "default_verify_ssl")]
    pub verify_ssl: bool,
    pub upstream_sni: Option<String>,
    pub connection_timeout_ms: Option<u64>,
    pub read_timeout_ms: Option<u64>,
    pub write_timeout_ms: Option<u64>,
    pub max_request_body_bytes: Option<u64>,
}

/// Configuration for a specific virtual host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostConfig {
    pub id: i64,
    // Changed: target -> targets for load balancing
    pub targets: Vec<String>,
    pub scheme: String, // "http" or "https"
    #[serde(default)]
    pub locations: Vec<LocationConfig>,
    #[serde(default)]
    pub ssl_forced: bool,
    #[serde(default = "default_verify_ssl")]
    pub verify_ssl: bool,
    pub upstream_sni: Option<String>,
    pub connection_timeout_ms: Option<u64>,
    pub read_timeout_ms: Option<u64>,
    pub write_timeout_ms: Option<u64>,
    pub max_request_body_bytes: Option<u64>,
    pub redirect_to: Option<String>,
    #[serde(default = "default_redirect_status")]
    pub redirect_status: u16,
    /// Append the request path and query to `redirect_to`.
    #[serde(default = "default_true")]
    pub redirect_keep_path: bool,
    pub access_list_id: Option<i64>,
    #[serde(default)]
    pub headers: Vec<HeaderConfig>,
}

fn default_redirect_status() -> u16 {
    301
}

fn default_true() -> bool {
    true
}

fn default_verify_ssl() -> bool {
    true
}

// --- New Config Structs ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessListConfig {
    pub id: i64,
    pub name: String,
    pub clients: Vec<AccessListClientConfig>, // Basic Auth users
    pub ips: Vec<AccessListIpConfig>,
}

impl AccessListConfig {
    /// The first IP rule naming `ip`.
    pub fn rule_for(&self, ip: IpAddr) -> Option<&AccessListIpConfig> {
        let ip = ip.to_canonical();
        self.ips
            .iter()
            .find(|rule| match rule.ip.trim().parse::<IpAddr>() {
                Ok(rule_ip) => rule_ip.to_canonical() == ip,
                Err(_) => rule.ip.trim() == ip.to_string(),
            })
    }

    pub fn has_allow_rules(&self) -> bool {
        self.ips.iter().any(|rule| rule.action == "allow")
    }

    /// Applies the IP rules: the first rule naming the address decides; when
    /// none does, the address is refused if there are any "allow" rules.
    /// Hosts, port forwards and DNS forwards all decide this way.
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        match self.rule_for(ip) {
            Some(rule) => rule.action == "allow",
            None => !self.has_allow_rules(),
        }
    }

    /// Like [`allows_ip`](Self::allows_ip); a client whose address is not
    /// known matches no rule.
    pub fn allows_client(&self, ip: Option<IpAddr>) -> bool {
        match ip {
            Some(ip) => self.allows_ip(ip),
            None => !self.has_allow_rules(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessListClientConfig {
    pub username: String,
    pub password_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessListIpConfig {
    pub ip: String,
    pub action: String, // allow/deny
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderConfig {
    pub id: i64,
    pub name: String,
    pub value: String,
    pub target: String, // request/response
}

/// Proxy routing and security configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// Domain name to host configuration mapping.
    pub hosts: HashMap<String, HostConfig>,
    /// Access List ID to configuration mapping.
    #[serde(skip)]
    pub access_lists: HashMap<i64, AccessListConfig>,
    /// Host ID to header configurations mapping.
    #[serde(skip)]
    pub headers: HashMap<i64, Vec<HeaderConfig>>,
}

/// Real-time traffic metrics using atomic counters.
#[derive(Debug, Default)]
pub struct Metrics {
    pub total_requests: AtomicU64,
    pub total_bytes: AtomicU64,
    pub status_2xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_5xx: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    // Read the current values and reset the counters to 0 (for flushing)
    pub fn reset(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.total_requests.swap(0, Ordering::Relaxed),
            self.total_bytes.swap(0, Ordering::Relaxed),
            self.status_2xx.swap(0, Ordering::Relaxed),
            self.status_4xx.swap(0, Ordering::Relaxed),
            self.status_5xx.swap(0, Ordering::Relaxed),
        )
    }
}

/// Global application state shared across threads.
#[derive(Clone)]
pub struct AppState {
    /// Thread-safe, lock-free access to proxy configuration.
    pub config: Arc<ArcSwap<ProxyConfig>>,

    /// Real-time traffic statistics.
    pub metrics: Arc<Metrics>,

    /// HTML template for custom error pages.
    pub error_template: Arc<ArcSwap<String>>,
}

impl AppState {
    pub fn new() -> Self {
        let error_template_str = fs::read_to_string("data/templates/error.html")
            .unwrap_or_else(|_| "<h1>502 Bad Gateway</h1><p>proxy-manager</p>".to_string());

        Self {
            config: Arc::new(ArcSwap::from_pointee(ProxyConfig::default())),
            metrics: Arc::new(Metrics::new()),
            error_template: Arc::new(ArcSwap::from_pointee(error_template_str)),
        }
    }

    /// Looks up the configuration for a given host.
    pub fn get_host_config(&self, host: &str) -> Option<HostConfig> {
        let config = self.config.load();
        config.hosts.get(host).cloned()
    }

    pub fn get_access_list(&self, id: i64) -> Option<AccessListConfig> {
        let config = self.config.load();
        config.access_lists.get(&id).cloned()
    }

    /// The IP decision of an access list, or `None` if the list does not exist.
    pub fn access_list_allows_ip(&self, id: i64, ip: IpAddr) -> Option<bool> {
        let config = self.config.load();
        config.access_lists.get(&id).map(|list| list.allows_ip(ip))
    }

    /// Looks up the header list for a given host ID.
    pub fn get_headers(&self, host_id: i64) -> Vec<HeaderConfig> {
        let config = self.config.load();
        config.headers.get(&host_id).cloned().unwrap_or_default()
    }

    /// Replaces the whole configuration atomically.
    pub fn update_config(&self, new_config: ProxyConfig) {
        self.config.store(Arc::new(new_config));
    }

    /// Update the error template
    pub fn update_error_template(&self, new_template: String) {
        self.error_template.store(Arc::new(new_template));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(rules: &[(&str, &str)]) -> AccessListConfig {
        AccessListConfig {
            id: 1,
            name: "t".into(),
            clients: vec![],
            ips: rules
                .iter()
                .map(|(ip, action)| AccessListIpConfig {
                    ip: ip.to_string(),
                    action: action.to_string(),
                })
                .collect(),
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn empty_list_allows_everyone() {
        assert!(list(&[]).allows_ip(ip("1.2.3.4")));
    }

    #[test]
    fn deny_rules_only() {
        let l = list(&[("1.2.3.4", "deny")]);
        assert!(!l.allows_ip(ip("1.2.3.4")));
        assert!(l.allows_ip(ip("5.6.7.8")));
    }

    #[test]
    fn allow_rules_refuse_others() {
        let l = list(&[("1.2.3.4", "allow"), ("9.9.9.9", "deny")]);
        assert!(l.allows_ip(ip("1.2.3.4")));
        assert!(!l.allows_ip(ip("9.9.9.9")));
        assert!(!l.allows_ip(ip("5.6.7.8")));
    }

    #[test]
    fn first_matching_rule_wins() {
        let l = list(&[("1.2.3.4", "deny"), ("1.2.3.4", "allow")]);
        assert!(!l.allows_ip(ip("1.2.3.4")));
    }

    #[test]
    fn unknown_client() {
        assert!(list(&[("1.2.3.4", "deny")]).allows_client(None));
        assert!(!list(&[("1.2.3.4", "allow")]).allows_client(None));
        let l = list(&[(" 1.2.3.4 ", "deny"), ("5.6.7.8", "allow")]);
        assert_eq!(l.rule_for(ip("1.2.3.4")).unwrap().action, "deny");
        assert!(l.rule_for(ip("9.9.9.9")).is_none());
    }

    #[test]
    fn ipv4_mapped_addresses_match() {
        let l = list(&[("1.2.3.4", "allow")]);
        assert!(l.allows_ip(ip("::ffff:1.2.3.4")));
    }
}
