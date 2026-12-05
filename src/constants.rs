/// HTTP Status Codes
pub mod http {
    use http::StatusCode;

    pub const OK: u16 = StatusCode::OK.as_u16();
    pub const FORBIDDEN: u16 = StatusCode::FORBIDDEN.as_u16();
    pub const NOT_FOUND: u16 = StatusCode::NOT_FOUND.as_u16();
    pub const INTERNAL_ERROR: u16 = StatusCode::INTERNAL_SERVER_ERROR.as_u16();
    pub const UNAUTHORIZED: u16 = StatusCode::UNAUTHORIZED.as_u16();
    pub const PAYLOAD_TOO_LARGE: u16 = StatusCode::PAYLOAD_TOO_LARGE.as_u16();
}

/// Network Configuration
pub mod network {
    pub const API_PORT: u16 = 2030;
    pub const PROXY_PORT: u16 = 8080;
    pub const TLS_PORT: u16 = 443;
    pub const API_PORT_STR: &str = "0.0.0.0:2030";
    pub const PROXY_PORT_STR: &str = "0.0.0.0:8080";
    pub const TLS_PORT_STR: &str = "0.0.0.0:443";
}

/// Certificate Settings
pub mod cert {
    /// Where certificates are kept: `<name>.crt` and `<name>.key`.
    pub const DIR: &str = "data/certs";
    pub const RSA_BITS: u32 = 2048;
    pub const VALIDITY_DAYS: u32 = 3650; // 10 years
    /// Seconds a loaded certificate is cached before being re-read from disk.
    pub const CACHE_TTL_SECS: u64 = 300;
}

/// Timeouts (milliseconds/seconds)
pub mod timeout {
    pub const CONNECTION_MS: u64 = 500;
    pub const READ_SECS: u64 = 10;
    pub const WRITE_SECS: u64 = 5;
}

/// Port forwarding (streams)
pub mod forward {
    /// Giving up on connecting to the forward target.
    pub const CONNECT_TIMEOUT_SECS: u64 = 10;
    /// A TCP connection is closed after this long without data either way.
    pub const TCP_IDLE_TIMEOUT_SECS: u64 = 600;
    /// A UDP session is forgotten after this long without datagrams.
    pub const UDP_IDLE_TIMEOUT_SECS: u64 = 60;
    /// How long to wait for a TLS ClientHello on a stream with SNI routes.
    pub const SNI_WAIT_SECS: u64 = 5;
    pub const MAX_UDP_SESSIONS: usize = 4096;
    /// Time for one destination when there are others to try after it.
    pub const ATTEMPT_CONNECT_SECS: u64 = 3;
    /// A health check connection must open within this time.
    pub const CHECK_TIMEOUT_SECS: u64 = 3;
    /// Destinations per stream or SNI route.
    pub const MAX_TARGETS: usize = 16;
}

/// Health checks of stream destinations and DNS upstreams.
pub mod health {
    /// Shortest and longest time between checks (0 turns them off).
    pub const MIN_CHECK_SECS: u32 = 5;
    pub const MAX_CHECK_SECS: u32 = 3600;
}

/// DNS forwarding
pub mod dns {
    /// Time allowed for the upstream to answer one query.
    pub const QUERY_TIMEOUT_SECS: u64 = 5;
    /// Time for one upstream when there are others to try after it.
    pub const ATTEMPT_TIMEOUT_SECS: u64 = 2;
    /// Health checks: every 10 seconds unless set otherwise.
    pub const CHECK_INTERVAL_SECS: u32 = 10;
    pub const CHECK_NAME: &str = "example.com";
    pub const MAX_UPSTREAMS: usize = 8;
    /// A client TCP connection is closed after this long without a query.
    pub const TCP_IDLE_SECS: u64 = 30;
    /// Queries being answered at once per UDP listener.
    pub const MAX_IN_FLIGHT: usize = 1024;
    /// Client TCP connections at once per listener.
    pub const MAX_TCP_CONNS: usize = 512;
    /// Upstream TCP/TLS connections in use at once.
    pub const UPSTREAM_MAX_CONNS: usize = 64;
    /// Idle upstream connections kept for reuse, and for how long.
    pub const POOL_MAX_IDLE: usize = 16;
    pub const POOL_IDLE_SECS: u64 = 8;
}
