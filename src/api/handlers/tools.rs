//! Diagnostic tools: DNS lookup, port check, HTTP tester, TLS inspector,
//! Let's Encrypt pre-flight and route tester. Operators and admins only;
//! every run is limited per user and written to the audit log.

use super::streams::upstream_config;
use crate::api::{ApiState, types::DnsUpstreamReq};
use crate::auth::Claims;
use crate::constants;
use crate::db;
use crate::error::AppError;
use crate::forward::normalize_target_host;
use crate::proxy::connection_filter::blocked_ips_from_env;
use crate::tools::{
    self, Rate,
    dns::{self, Lookup, Server},
    http::{self as http_tool, ConnectTo, HttpRequest},
    port, preflight, route, tls,
};
use axum::extract::{Json, State};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

/// Most record types asked in one run.
pub const MAX_DNS_TYPES: usize = 4;
/// Most servers asked in one run (compare mode).
pub const MAX_DNS_SERVERS: usize = 6;
/// Most queries in one run: servers × types.
pub const MAX_DNS_QUERIES: usize = 12;

const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const MAX_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_HTTP_TIMEOUT_MS: u64 = 10_000;
const MAX_HTTP_TIMEOUT_MS: u64 = 30_000;
/// Each step of the pre-flight check.
const PREFLIGHT_STEP: Duration = Duration::from_secs(5);

/// Headers the HTTP client sets itself from the body and the connection.
const FORBIDDEN_HEADERS: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

fn require_operator(claims: &Claims) -> Result<(), AppError> {
    if claims.can_manage_hosts() {
        Ok(())
    } else {
        Err(AppError::Forbidden("Insufficient permissions".to_string()))
    }
}

fn limit(
    state: &ApiState,
    claims: &Claims,
    bucket: &'static str,
    cost: usize,
    rates: &[Rate],
) -> Result<(), AppError> {
    state
        .tools
        .take(claims.user_id, bucket, cost, rates)
        .map_err(AppError::TooManyRequests)
}

/// Writes the run to the audit log, unless the same run was written in the
/// last minute (a DNS lookup repeated 50 times is one entry).
async fn audit(state: &ApiState, claims: &Claims, action: &str, target: &str, details: String) {
    let target = tools::clip(target, 200);
    let details = tools::clip(&details, 500);
    if !state
        .tools
        .should_audit(claims.user_id, &format!("{action} {target} {details}"))
    {
        return;
    }
    let _ = db::insert_audit_log(
        &state.db_pool,
        &claims.sub,
        Some(claims.user_id),
        action,
        "tool",
        Some(&target),
        Some(&details),
        None,
    )
    .await;
}

fn timeout(ms: Option<u64>, default: u64, max: u64) -> Result<Duration, AppError> {
    let ms = ms.unwrap_or(default);
    if !(500..=max).contains(&ms) {
        return Err(AppError::BadRequest(format!(
            "Timeout must be 500-{max} ms"
        )));
    }
    Ok(Duration::from_millis(ms))
}

fn host(raw: &str) -> Result<String, AppError> {
    if raw.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Enter a host name or IP address".into(),
        ));
    }
    normalize_target_host(raw).map_err(AppError::BadRequest)
}

fn port_number(port: Option<u16>, default: Option<u16>) -> Result<u16, AppError> {
    match port.or(default) {
        Some(p) if p > 0 => Ok(p),
        _ => Err(AppError::BadRequest("Port must be 1-65535".into())),
    }
}

/// A failure that is the answer, not a bad request (e.g. the name does not
/// resolve): sent as `{ "error": ... }`.
fn failed(error: String) -> Json<Value> {
    Json(json!({ "error": error }))
}

// ---------------------------------------------------------------- DNS lookup

#[derive(Deserialize, Debug)]
pub struct ToolDnsServerReq {
    /// "system", "udp", "tcp", "dot" or "doh"
    #[serde(rename = "type")]
    pub kind: String,
    /// Host or IP address, or for "doh" the https:// URL
    #[serde(default)]
    pub host: String,
    pub port: Option<u16>,
    /// DoT only: the name the certificate must match (default: host)
    pub tls_name: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct ToolDnsReq {
    pub name: String,
    pub types: Vec<String>,
    pub servers: Vec<ToolDnsServerReq>,
    #[serde(default)]
    pub dnssec: bool,
    #[serde(default = "yes")]
    pub recursion: bool,
    pub timeout_ms: Option<u64>,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Debug)]
pub struct ToolDnsResult {
    /// Index into the request's `servers`.
    pub server_index: usize,
    #[serde(flatten)]
    pub lookup: Lookup,
}

#[derive(Serialize, Debug)]
pub struct ToolDnsRes {
    /// The name asked, in ASCII (an IP address becomes its reverse name).
    pub name: String,
    /// An IP address was given: a PTR lookup was made.
    pub reverse: bool,
    pub results: Vec<ToolDnsResult>,
}

fn dns_server(s: &ToolDnsServerReq) -> Result<Server, AppError> {
    let kind = s.kind.trim().to_ascii_lowercase();
    if kind == "system" {
        return Ok(Server::System);
    }
    if s.host.trim().is_empty() {
        return Err(AppError::BadRequest(if kind == "doh" {
            "Enter the DNS over HTTPS URL".into()
        } else {
            "Enter the DNS server's address".into()
        }));
    }
    upstream_config(&DnsUpstreamReq {
        upstream_type: kind,
        upstream: s.host.clone(),
        upstream_port: s.port,
        tls_name: s.tls_name.clone(),
    })
    .map(Server::Upstream)
}

/// The record types asked: those requested, or PTR for an IP address.
fn dns_types(requested: &[String], reverse: bool) -> Result<Vec<u16>, AppError> {
    if reverse {
        return Ok(vec![dns::query_type("PTR").expect("PTR is a query type")]);
    }
    if requested.is_empty() {
        return Err(AppError::BadRequest("Choose a record type".into()));
    }
    if requested.len() > MAX_DNS_TYPES {
        return Err(AppError::BadRequest(format!(
            "Choose at most {MAX_DNS_TYPES} record types"
        )));
    }
    let mut types = Vec::new();
    for t in requested {
        let code = dns::query_type(t)
            .ok_or_else(|| AppError::BadRequest(format!("Unknown record type '{t}'")))?;
        if !types.contains(&code) {
            types.push(code);
        }
    }
    Ok(types)
}

pub async fn tool_dns(
    claims: Claims,
    State(state): State<ApiState>,
    Json(payload): Json<ToolDnsReq>,
) -> Result<Json<ToolDnsRes>, AppError> {
    require_operator(&claims)?;
    let (name, reverse) = dns::normalize_name(&payload.name).map_err(AppError::BadRequest)?;
    let types = dns_types(&payload.types, reverse)?;
    if payload.servers.is_empty() {
        return Err(AppError::BadRequest("Choose a DNS server".into()));
    }
    if payload.servers.len() > MAX_DNS_SERVERS {
        return Err(AppError::BadRequest(format!(
            "Compare at most {MAX_DNS_SERVERS} servers"
        )));
    }
    let servers = payload
        .servers
        .iter()
        .map(dns_server)
        .collect::<Result<Vec<_>, _>>()?;
    let queries = servers.len() * types.len();
    if queries > MAX_DNS_QUERIES {
        return Err(AppError::BadRequest(format!(
            "At most {MAX_DNS_QUERIES} queries at once (servers × record types)"
        )));
    }
    let limit_time = timeout(payload.timeout_ms, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS)?;
    limit(
        &state,
        &claims,
        "dns",
        queries,
        &[tools::DNS_PER_SECOND, tools::DNS_PER_MINUTE],
    )?;

    let type_names: Vec<String> = payload
        .types
        .iter()
        .map(|t| t.trim().to_ascii_uppercase())
        .collect();
    let server_labels: Vec<String> = servers.iter().map(Server::label).collect();
    audit(
        &state,
        &claims,
        "tool_dns",
        &name,
        format!(
            "{} via {}",
            if reverse {
                "PTR".to_string()
            } else {
                type_names.join(",")
            },
            server_labels.join(", ")
        ),
    )
    .await;

    let mut jobs = Vec::with_capacity(queries);
    for (server_index, server) in servers.iter().enumerate() {
        for &qtype in &types {
            let server = server.clone();
            let name = name.clone();
            let (recursion, dnssec) = (payload.recursion, payload.dnssec);
            jobs.push(async move {
                let lookup =
                    dns::lookup(&server, &name, qtype, recursion, dnssec, limit_time).await;
                ToolDnsResult {
                    server_index,
                    lookup,
                }
            });
        }
    }
    let results = port::futures_join_all(jobs).await;
    Ok(Json(ToolDnsRes {
        name,
        reverse,
        results,
    }))
}

// ---------------------------------------------------------------- Port check

#[derive(Deserialize, Debug)]
pub struct ToolPortReq {
    pub host: String,
    pub port: Option<u16>,
    pub timeout_ms: Option<u64>,
}

pub async fn tool_port(
    claims: Claims,
    State(state): State<ApiState>,
    Json(payload): Json<ToolPortReq>,
) -> Result<Json<Value>, AppError> {
    require_operator(&claims)?;
    let host = host(&payload.host)?;
    let port = port_number(payload.port, None)?;
    let limit_time = timeout(payload.timeout_ms, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS)?;
    limit(&state, &claims, "run", 1, &[tools::RUNS_PER_MINUTE])?;
    audit(
        &state,
        &claims,
        "tool_port",
        &format!("{host}:{port}"),
        String::new(),
    )
    .await;
    Ok(match port::check(&host, port, limit_time).await {
        Ok(report) => Json(serde_json::to_value(report).unwrap_or_default()),
        Err(e) => failed(e),
    })
}

// ---------------------------------------------------------------- HTTP tester

#[derive(Deserialize, Debug)]
pub struct ToolHeaderReq {
    pub name: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Deserialize, Debug)]
pub struct ToolHttpReq {
    pub url: String,
    pub method: Option<String>,
    #[serde(default)]
    pub headers: Vec<ToolHeaderReq>,
    pub body: Option<String>,
    /// Connect here instead of where DNS points: `IP`, `IP:port`,
    /// `[IPv6]:port`, `host` or `host:port` (like `curl --connect-to`).
    pub connect_to: Option<String>,
    #[serde(default = "yes")]
    pub follow_redirects: bool,
    #[serde(default = "yes")]
    pub verify_tls: bool,
    pub timeout_ms: Option<u64>,
}

fn http_method(raw: Option<&str>) -> Result<Method, AppError> {
    let m = raw.unwrap_or("GET").trim().to_ascii_uppercase();
    if !http_tool::METHODS.contains(&m.as_str()) {
        return Err(AppError::BadRequest(format!(
            "Method must be one of {}",
            http_tool::METHODS.join(", ")
        )));
    }
    Method::from_bytes(m.as_bytes()).map_err(|_| AppError::BadRequest("Invalid method".into()))
}

fn http_headers(list: &[ToolHeaderReq]) -> Result<Vec<(HeaderName, HeaderValue)>, AppError> {
    let mut out = Vec::new();
    for h in list {
        let name = h.name.trim();
        if name.is_empty() {
            if h.value.trim().is_empty() {
                continue; // an empty row
            }
            return Err(AppError::BadRequest(
                "A header has a value but no name".into(),
            ));
        }
        let parsed = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| AppError::BadRequest(format!("'{name}' is not a valid header name")))?;
        if FORBIDDEN_HEADERS.contains(&parsed.as_str()) {
            return Err(AppError::BadRequest(format!(
                "The {name} header is set automatically"
            )));
        }
        let value = HeaderValue::from_str(h.value.trim())
            .map_err(|_| AppError::BadRequest(format!("The value of {name} is not valid")))?;
        out.push((parsed, value));
    }
    if out.len() > http_tool::MAX_HEADERS {
        return Err(AppError::BadRequest(format!(
            "At most {} headers",
            http_tool::MAX_HEADERS
        )));
    }
    Ok(out)
}

/// Where to connect instead of what DNS says, for the URL's host: with a
/// port, for the URL's port only; an address or name alone applies to every
/// port, so a redirect to https on the same host goes there too.
async fn connect_to(
    raw: &str,
    url: &reqwest::Url,
    limit_time: Duration,
) -> Result<ConnectTo, String> {
    let url_host = url
        .host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let url_port = url.port_or_known_default().unwrap_or(80);
    let raw = raw.trim();
    // (addresses, whether a port was given)
    let (addrs, port_given) = if let Ok(addr) = raw.parse::<SocketAddr>() {
        (vec![addr], true)
    } else if let Ok(ip) = raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        (vec![SocketAddr::new(ip, url_port)], false)
    } else {
        let (name, port) = match raw.rsplit_once(':') {
            Some((h, p)) => (
                h,
                Some(
                    p.parse::<u16>()
                        .ok()
                        .filter(|p| *p > 0)
                        .ok_or_else(|| format!("'{p}' is not a valid port"))?,
                ),
            ),
            None => (raw, None),
        };
        let name = normalize_target_host(name)?;
        let found = port::resolve(&name, port.unwrap_or(url_port), limit_time)
            .await?
            .0;
        (found, port.is_some())
    };
    if addrs.iter().any(|a| a.port() == 0) {
        return Err("Port must be 1-65535".into());
    }
    Ok(ConnectTo {
        host: url_host,
        port: port_given.then_some(url_port),
        addrs,
    })
}

pub async fn tool_http(
    claims: Claims,
    State(state): State<ApiState>,
    Json(payload): Json<ToolHttpReq>,
) -> Result<Json<Value>, AppError> {
    require_operator(&claims)?;
    let url = route::parse_url(&payload.url).map_err(AppError::BadRequest)?;
    let method = http_method(payload.method.as_deref())?;
    let headers = http_headers(&payload.headers)?;
    let body = payload.body.unwrap_or_default();
    if body.len() > http_tool::MAX_REQUEST_BODY {
        return Err(AppError::BadRequest(format!(
            "The body can be at most {} KB",
            http_tool::MAX_REQUEST_BODY / 1024
        )));
    }
    let limit_time = timeout(
        payload.timeout_ms,
        DEFAULT_HTTP_TIMEOUT_MS,
        MAX_HTTP_TIMEOUT_MS,
    )?;
    let connect_raw = payload
        .connect_to
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    limit(&state, &claims, "run", 1, &[tools::RUNS_PER_MINUTE])?;
    audit(
        &state,
        &claims,
        "tool_http",
        url.as_str(),
        match connect_raw {
            Some(c) => format!("{method} via {c}"),
            None => method.to_string(),
        },
    )
    .await;

    let connect_to = match connect_raw {
        Some(raw) => match connect_to(raw, &url, limit_time).await {
            Ok(c) => Some(c),
            Err(e) => return Ok(failed(format!("Connect to: {e}"))),
        },
        None => None,
    };
    let report = http_tool::run(HttpRequest {
        url,
        method,
        headers,
        body: Bytes::from(body),
        connect_to,
        follow_redirects: payload.follow_redirects,
        verify_tls: payload.verify_tls,
        timeout: limit_time,
    })
    .await;
    Ok(Json(serde_json::to_value(report).unwrap_or_default()))
}

// ---------------------------------------------------------------- TLS inspector

#[derive(Deserialize, Debug)]
pub struct ToolTlsReq {
    pub host: String,
    pub port: Option<u16>,
    /// The name sent in SNI and checked (default: host)
    pub sni: Option<String>,
    pub timeout_ms: Option<u64>,
}

pub async fn tool_tls(
    claims: Claims,
    State(state): State<ApiState>,
    Json(payload): Json<ToolTlsReq>,
) -> Result<Json<Value>, AppError> {
    require_operator(&claims)?;
    let host = host(&payload.host)?;
    let port = port_number(payload.port, Some(443))?;
    let sni = match payload
        .sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => {
            Some(normalize_target_host(s).map_err(|e| AppError::BadRequest(format!("SNI: {e}")))?)
        }
        None => None,
    };
    let limit_time = timeout(payload.timeout_ms, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS)?;
    limit(&state, &claims, "run", 1, &[tools::RUNS_PER_MINUTE])?;
    audit(
        &state,
        &claims,
        "tool_tls",
        &format!("{host}:{port}"),
        sni.as_deref()
            .map(|s| format!("SNI {s}"))
            .unwrap_or_default(),
    )
    .await;
    Ok(
        match tls::inspect(&host, port, sni.as_deref(), limit_time).await {
            Ok(report) => Json(serde_json::to_value(report).unwrap_or_default()),
            Err(e) => failed(e),
        },
    )
}

// ---------------------------------------------------------------- Pre-flight

#[derive(Deserialize, Debug)]
pub struct ToolPreflightReq {
    pub domain: String,
}

/// Whether a proxy host is set up for the name: the name itself, or for a
/// wildcard any host one label below it.
fn host_exists(state: &ApiState, input: &str) -> bool {
    let Ok((domain, wildcard)) = preflight::domain_name(input) else {
        return false;
    };
    let config = state.app_state.config.load();
    if !wildcard {
        return config.hosts.contains_key(&domain);
    }
    let suffix = format!(".{domain}");
    config.hosts.keys().any(|k| {
        k.strip_suffix(&suffix)
            .is_some_and(|label| !label.is_empty() && !label.contains('.'))
    })
}

pub async fn tool_preflight(
    claims: Claims,
    State(state): State<ApiState>,
    Json(payload): Json<ToolPreflightReq>,
) -> Result<Json<preflight::PreflightReport>, AppError> {
    require_operator(&claims)?;
    if payload.domain.trim().is_empty() {
        return Err(AppError::BadRequest("Enter a domain name".into()));
    }
    limit(&state, &claims, "run", 1, &[tools::RUNS_PER_MINUTE])?;
    audit(
        &state,
        &claims,
        "tool_preflight",
        payload.domain.trim(),
        String::new(),
    )
    .await;
    let exists = host_exists(&state, &payload.domain);
    let providers = db::get_all_dns_providers(&state.db_pool)
        .await
        .map(|p| p.len())
        .unwrap_or(0);
    let report = preflight::run(
        &payload.domain,
        exists,
        providers,
        Path::new(constants::cert::DIR),
        PREFLIGHT_STEP,
    )
    .await;
    Ok(Json(report))
}

// ---------------------------------------------------------------- Route tester

#[derive(Deserialize, Debug)]
pub struct ToolRouteReq {
    pub url: String,
    /// The client address to test the access list and block list with.
    pub client_ip: Option<String>,
}

pub async fn tool_route(
    claims: Claims,
    State(state): State<ApiState>,
    Json(payload): Json<ToolRouteReq>,
) -> Result<Json<route::RouteReport>, AppError> {
    require_operator(&claims)?;
    let url = route::parse_url(&payload.url).map_err(AppError::BadRequest)?;
    let client_ip = match payload
        .client_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            raw.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .map_err(|_| AppError::BadRequest(format!("'{raw}' is not a valid IP address")))?,
        ),
        None => None,
    };
    limit(&state, &claims, "route", 1, &[tools::ROUTES_PER_MINUTE])?;
    audit(
        &state,
        &claims,
        "tool_route",
        url.as_str(),
        client_ip
            .map(|ip| format!("client {ip}"))
            .unwrap_or_default(),
    )
    .await;
    let report = route::test_route(
        &state.app_state,
        &blocked_ips_from_env(),
        Path::new(constants::cert::DIR),
        &url,
        client_ip,
    );
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> ToolHeaderReq {
        ToolHeaderReq {
            name: name.into(),
            value: value.into(),
        }
    }

    #[test]
    fn methods() {
        assert_eq!(http_method(None).unwrap(), Method::GET);
        assert_eq!(http_method(Some(" post ")).unwrap(), Method::POST);
        assert!(http_method(Some("CONNECT")).is_err());
        assert!(http_method(Some("TRACE")).is_err());
    }

    #[test]
    fn headers() {
        let h = http_headers(&[
            header("X-Test", " yes "),
            header("", ""),
            header("Host", "site.example"),
        ])
        .unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].0, "x-test");
        assert_eq!(h[0].1, "yes");
        assert!(http_headers(&[header("Content-Length", "1")]).is_err());
        assert!(http_headers(&[header("Transfer-Encoding", "chunked")]).is_err());
        assert!(http_headers(&[header("bad name", "1")]).is_err());
        assert!(http_headers(&[header("X-A", "a\r\nX-B: b")]).is_err());
        assert!(http_headers(&[header("", "value")]).is_err());
        let many: Vec<_> = (0..=http_tool::MAX_HEADERS)
            .map(|i| header(&format!("x-{i}"), "1"))
            .collect();
        assert!(http_headers(&many).is_err());
    }

    #[test]
    fn dns_types_and_servers() {
        let t = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            dns_types(&t(&["A", "aaaa", "A"]), false).unwrap(),
            vec![1, 28]
        );
        assert_eq!(dns_types(&t(&["A"]), true).unwrap(), vec![12]);
        assert!(dns_types(&t(&[]), false).is_err());
        assert!(dns_types(&t(&["ANY"]), false).is_err());
        assert!(dns_types(&t(&["A", "AAAA", "MX", "TXT", "NS"]), false).is_err());

        let server = |kind: &str, host: &str| ToolDnsServerReq {
            kind: kind.into(),
            host: host.into(),
            port: None,
            tls_name: None,
        };
        assert!(matches!(
            dns_server(&server("system", "")).unwrap(),
            Server::System
        ));
        assert_eq!(
            dns_server(&server("udp", "1.1.1.1")).unwrap().label(),
            crate::forward::UpstreamConfig::Udp {
                host: "1.1.1.1".into(),
                port: 53
            }
            .label()
        );
        assert!(dns_server(&server("udp", "")).is_err());
        assert!(dns_server(&server("doh", "http://dns.example/q")).is_err());
        assert!(dns_server(&server("quic", "1.1.1.1")).is_err());
        assert!(dns_server(&server("dot", "dns.example")).is_ok());
    }

    #[test]
    fn timeouts() {
        assert_eq!(
            timeout(None, 5_000, 10_000).unwrap(),
            Duration::from_secs(5)
        );
        assert!(timeout(Some(100), 5_000, 10_000).is_err());
        assert!(timeout(Some(10_001), 5_000, 10_000).is_err());
        assert!(port_number(None, None).is_err());
        assert!(port_number(Some(0), Some(443)).is_err());
        assert_eq!(port_number(None, Some(443)).unwrap(), 443);
    }

    #[tokio::test]
    async fn connect_to_forms() {
        let url = reqwest::Url::parse("https://site.example/x").unwrap();
        let limit = Duration::from_secs(2);
        // An address alone applies to every port of the host.
        let c = connect_to("10.0.0.5", &url, limit).await.unwrap();
        assert_eq!((c.host.as_str(), c.port), ("site.example", None));
        assert_eq!(c.addrs, vec!["10.0.0.5:443".parse().unwrap()]);
        // With a port, to the URL's port only.
        let c = connect_to("10.0.0.5:8443", &url, limit).await.unwrap();
        assert_eq!(c.port, Some(443));
        assert_eq!(c.addrs, vec!["10.0.0.5:8443".parse().unwrap()]);
        let c = connect_to("[::1]:8443", &url, limit).await.unwrap();
        assert_eq!(c.addrs, vec!["[::1]:8443".parse().unwrap()]);
        let c = connect_to("::1", &url, limit).await.unwrap();
        assert_eq!(c.addrs, vec!["[::1]:443".parse().unwrap()]);
        let c = connect_to("localhost", &url, limit).await.unwrap();
        assert_eq!(c.port, None);
        assert!(
            c.addrs
                .iter()
                .all(|a| a.port() == 443 && a.ip().is_loopback())
        );
        let c = connect_to("localhost:9000", &url, limit).await.unwrap();
        assert_eq!(c.port, Some(443));
        assert!(
            c.addrs
                .iter()
                .all(|a| a.port() == 9000 && a.ip().is_loopback())
        );
        assert!(connect_to("localhost:0", &url, limit).await.is_err());
        assert!(connect_to("10.0.0.5:0", &url, limit).await.is_err());
        assert!(connect_to("bad host", &url, limit).await.is_err());
        let v6 = reqwest::Url::parse("http://[2001:db8::1]:8080/").unwrap();
        let c = connect_to("127.0.0.1", &v6, limit).await.unwrap();
        assert_eq!((c.host.as_str(), c.port), ("2001:db8::1", None));
        assert_eq!(c.addrs, vec!["127.0.0.1:8080".parse().unwrap()]);
    }
}
