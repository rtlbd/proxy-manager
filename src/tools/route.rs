//! Route tester: what the proxy would do with a request for a URL, worked out
//! with the same functions the proxy uses. Reads the configuration only.

use crate::acme::HTTP01_CHALLENGE_PREFIX;
use crate::constants;
use crate::proxy::resolve_effective_upstream_config;
use crate::proxy::routing;
use crate::state::AppState;
use crate::tls_manager::{cert_names, is_safe_cert_name};
use serde::Serialize;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RedirectInfo {
    pub status: u16,
    pub location: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AccessInfo {
    pub id: i64,
    /// `None` when the list no longer exists (then nothing is checked).
    pub name: Option<String>,
    pub ip_rules: usize,
    /// "allowed", "denied" or "no_rules"
    pub ip_result: &'static str,
    /// The rule that decided: (address, action).
    pub matched_rule: Option<(String, String)>,
    /// The list has "allow" rules and no client address was given, so the
    /// result is for a client that matches no rule.
    pub client_ip_unknown: bool,
    pub basic_auth_users: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TargetUrl {
    pub target: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UpstreamInfo {
    pub scheme: String,
    /// One is picked at random per request; another is tried if it cannot be reached.
    pub targets: Vec<TargetUrl>,
    /// Path and query sent upstream.
    pub path: String,
    pub rewritten: bool,
    pub verify_tls: bool,
    /// Server name sent to an https upstream.
    pub sni: Option<String>,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: Option<u64>,
    pub write_timeout_ms: Option<u64>,
    pub max_body_bytes: Option<u64>,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CertChoice {
    /// The certificate file served: the host, `*.parent` or "default".
    pub name: String,
    pub not_after: Option<i64>,
    pub days_left: Option<i64>,
    /// The certificate is valid for the host.
    pub covers_host: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Outcome {
    /// "blocked", "acme", "not_found", "force_https", "redirect", "forbidden",
    /// "auth", "no_targets" or "proxy"
    pub kind: &'static str,
    pub status: Option<u16>,
    pub location: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RouteReport {
    pub url: String,
    pub scheme: String,
    /// The host as the proxy reads it from the request.
    pub host: String,
    pub path: String,
    pub query: Option<String>,
    pub client_ip: Option<String>,
    pub blocked: bool,
    pub acme: bool,
    pub host_found: bool,
    /// Configured hosts that look like the one asked for.
    pub suggestions: Vec<String>,
    pub force_https: Option<String>,
    pub redirect: Option<RedirectInfo>,
    pub access: Option<AccessInfo>,
    pub location: Option<String>,
    pub upstream: Option<UpstreamInfo>,
    pub certificate: Option<CertChoice>,
    pub outcome: Outcome,
}

/// Parses what the user typed; a missing scheme means http.
pub fn parse_url(input: &str) -> Result<reqwest::Url, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("Enter a URL".into());
    }
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    let url =
        reqwest::Url::parse(&with_scheme).map_err(|_| format!("'{raw}' is not a valid URL"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err("The URL must start with http:// or https:// and have a host".into());
    }
    Ok(url)
}

fn suggestions(state: &AppState, host: &str) -> Vec<String> {
    let bare = |h: &str| {
        h.to_ascii_lowercase()
            .trim_start_matches("www.")
            .to_string()
    };
    let wanted = bare(host);
    let config = state.config.load();
    let mut found: Vec<String> = config
        .hosts
        .keys()
        .filter(|k| k.as_str() != host && bare(k) == wanted)
        .cloned()
        .collect();
    found.sort();
    found.truncate(5);
    found
}

/// The certificate the TLS listener would serve for `host`, from the files
/// in `cert_dir`.
pub fn certificate_for(cert_dir: &Path, host: &str) -> CertChoice {
    let sni = host.parse::<IpAddr>().is_err().then_some(host);
    let chosen = sni.and_then(|h| {
        cert_names(h).into_iter().find(|name| {
            is_safe_cert_name(name)
                && cert_dir.join(format!("{name}.crt")).is_file()
                && cert_dir.join(format!("{name}.key")).is_file()
        })
    });
    let name = chosen.unwrap_or_else(|| "default".to_string());
    let cert = std::fs::read(cert_dir.join(format!("{name}.crt")))
        .ok()
        .and_then(|pem| openssl::x509::X509::from_pem(&pem).ok());
    match cert {
        Some(cert) => {
            let info = super::tls::cert_info(&cert);
            CertChoice {
                covers_host: super::tls::name_matches(
                    &info.sans,
                    info.common_name.as_deref(),
                    host,
                ),
                name,
                not_after: Some(info.not_after),
                days_left: Some(info.days_left),
            }
        }
        None => CertChoice {
            name,
            not_after: None,
            days_left: None,
            covers_host: false,
        },
    }
}

pub fn test_route(
    state: &AppState,
    blocked_ips: &HashSet<IpAddr>,
    cert_dir: &Path,
    url: &reqwest::Url,
    client_ip: Option<IpAddr>,
) -> RouteReport {
    let path = url.path().to_string();
    let query = url.query().map(str::to_string);
    let authority = match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    };
    // HTTP/1.1 clients send the host in the Host header.
    let host = routing::request_host(None, Some(&authority));
    let https = url.scheme() == "https";
    let mut report = RouteReport {
        url: url.to_string(),
        scheme: url.scheme().to_string(),
        host: host.clone(),
        path: path.clone(),
        query: query.clone(),
        client_ip: client_ip.map(|ip| ip.to_string()),
        blocked: client_ip.is_some_and(|ip| blocked_ips.contains(&ip.to_canonical())),
        acme: path.starts_with(HTTP01_CHALLENGE_PREFIX),
        host_found: false,
        suggestions: Vec::new(),
        force_https: None,
        redirect: None,
        access: None,
        location: None,
        upstream: None,
        certificate: https.then(|| certificate_for(cert_dir, &host)),
        outcome: Outcome {
            kind: "proxy",
            status: None,
            location: None,
        },
    };
    // The connection is refused before anything is read.
    if report.blocked {
        report.outcome.kind = "blocked";
        return report;
    }
    // ACME challenges are answered for every host, before the host is looked up.
    if report.acme {
        report.outcome.kind = "acme";
        return report;
    }
    let Some(host_config) = state.get_host_config(&host) else {
        report.suggestions = suggestions(state, &host);
        report.outcome = Outcome {
            kind: "not_found",
            status: Some(constants::http::NOT_FOUND),
            location: None,
        };
        return report;
    };
    report.host_found = true;

    // The filters run in this order: Force HTTPS, redirect, access list.
    if host_config.ssl_forced && !https {
        let location = routing::https_redirect_url(&host, &path, query.as_deref());
        report.force_https = Some(location.clone());
        report.outcome = Outcome {
            kind: "force_https",
            status: Some(301),
            location: Some(location),
        };
        return report;
    }
    if let Some(target) = &host_config.redirect_to {
        let location = routing::redirect_url(
            target,
            host_config.redirect_keep_path,
            &path,
            query.as_deref(),
        );
        report.redirect = Some(RedirectInfo {
            status: host_config.redirect_status,
            location: location.clone(),
        });
        report.outcome = Outcome {
            kind: "redirect",
            status: Some(host_config.redirect_status),
            location: Some(location),
        };
        return report;
    }

    let mut needs_login = false;
    if let Some(id) = host_config.access_list_id {
        let list = state.get_access_list(id);
        let info = match &list {
            None => AccessInfo {
                id,
                name: None,
                ip_rules: 0,
                ip_result: "no_rules",
                matched_rule: None,
                client_ip_unknown: false,
                basic_auth_users: 0,
            },
            Some(list) => {
                let rule = client_ip.and_then(|ip| list.rule_for(ip));
                AccessInfo {
                    id,
                    name: Some(list.name.clone()),
                    ip_rules: list.ips.len(),
                    ip_result: if list.ips.is_empty() {
                        "no_rules"
                    } else if list.allows_client(client_ip) {
                        "allowed"
                    } else {
                        "denied"
                    },
                    matched_rule: rule.map(|r| (r.ip.clone(), r.action.clone())),
                    client_ip_unknown: client_ip.is_none() && list.has_allow_rules(),
                    basic_auth_users: list.clients.len(),
                }
            }
        };
        let denied = info.ip_result == "denied";
        needs_login = info.basic_auth_users > 0;
        report.access = Some(info);
        if denied {
            report.outcome = Outcome {
                kind: "forbidden",
                status: Some(constants::http::FORBIDDEN),
                location: None,
            };
            return report;
        }
    }

    // Where it goes (also shown when a login is needed first).
    let location = routing::match_location(&host_config, &path);
    report.location = location.map(|l| l.path.clone());
    let plan = routing::upstream_plan(&host_config, location);
    let rewritten = location
        .filter(|l| l.rewrite)
        .and_then(|l| routing::rewrite_path(&l.path, &path));
    let sent_path = rewritten.clone().unwrap_or_else(|| path.clone());
    let sent = match &query {
        Some(q) => format!("{sent_path}?{q}"),
        None => sent_path,
    };
    let effective = resolve_effective_upstream_config(&host_config, location, false);
    let headers = state.get_headers(host_config.id);
    let pick = |target: &str| {
        headers
            .iter()
            .filter(|h| h.target == target)
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect::<Vec<_>>()
    };
    let tls_upstream = plan.scheme == "https";
    report.upstream = Some(UpstreamInfo {
        scheme: plan.scheme.to_string(),
        targets: plan
            .targets
            .iter()
            .map(|t| TargetUrl {
                target: t.clone(),
                url: format!("{}://{t}{sent}", plan.scheme),
            })
            .collect(),
        path: sent,
        rewritten: rewritten.is_some(),
        verify_tls: plan.verify_ssl,
        sni: tls_upstream.then(|| plan.upstream_sni.cloned().unwrap_or_else(|| host.clone())),
        connect_timeout_ms: effective.connection_timeout_ms,
        read_timeout_ms: effective.read_timeout_ms,
        write_timeout_ms: effective.write_timeout_ms,
        max_body_bytes: effective.max_request_body_bytes,
        request_headers: pick("request"),
        response_headers: pick("response"),
    });
    report.outcome = if needs_login {
        Outcome {
            kind: "auth",
            status: Some(constants::http::UNAUTHORIZED),
            location: None,
        }
    } else if plan.targets.is_empty() {
        Outcome {
            kind: "no_targets",
            status: Some(constants::http::INTERNAL_ERROR),
            location: None,
        }
    } else {
        Outcome {
            kind: "proxy",
            status: None,
            location: None,
        }
    };
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{
        AccessListClientConfig, AccessListConfig, AccessListIpConfig, HeaderConfig, HostConfig,
        LocationConfig, ProxyConfig,
    };

    fn host(id: i64, targets: &[&str]) -> HostConfig {
        let mut h: HostConfig = serde_json::from_value(serde_json::json!({
            "id": id, "targets": targets, "scheme": "http",
        }))
        .unwrap();
        h.redirect_status = 301;
        h
    }

    fn location(path: &str, target: &str, rewrite: bool) -> LocationConfig {
        LocationConfig {
            path: path.into(),
            targets: vec![target.into()],
            scheme: "https".into(),
            rewrite,
            verify_ssl: false,
            upstream_sni: Some("internal.example".into()),
            connection_timeout_ms: Some(1500),
            read_timeout_ms: None,
            write_timeout_ms: None,
            max_request_body_bytes: Some(1024),
        }
    }

    fn state() -> AppState {
        let state = AppState::new();
        let mut config = ProxyConfig::default();
        let mut app = host(1, &["10.0.0.1:3000", "10.0.0.2:3000"]);
        app.locations = vec![location("/api", "10.0.0.9:8443", true)];
        app.headers = vec![];
        config.hosts.insert("app.example.com".into(), app);
        let mut secure = host(2, &["10.0.0.3:80"]);
        secure.ssl_forced = true;
        secure.access_list_id = Some(7);
        config.hosts.insert("secure.example.com".into(), secure);
        let mut old = host(3, &[]);
        old.redirect_to = Some("https://new.example.com/".into());
        old.redirect_status = 308;
        config.hosts.insert("old.example.com".into(), old);
        config
            .hosts
            .insert("www.shop.example".into(), host(4, &["10.0.0.4:80"]));
        config.access_lists.insert(
            7,
            AccessListConfig {
                id: 7,
                name: "office".into(),
                clients: vec![AccessListClientConfig {
                    username: "u".into(),
                    password_hash: "x".into(),
                }],
                ips: vec![
                    AccessListIpConfig {
                        ip: "203.0.113.9".into(),
                        action: "deny".into(),
                    },
                    AccessListIpConfig {
                        ip: "198.51.100.1".into(),
                        action: "allow".into(),
                    },
                ],
            },
        );
        config.headers.insert(
            1,
            vec![
                HeaderConfig {
                    id: 1,
                    name: "X-Req".into(),
                    value: "a".into(),
                    target: "request".into(),
                },
                HeaderConfig {
                    id: 2,
                    name: "X-Res".into(),
                    value: "b".into(),
                    target: "response".into(),
                },
            ],
        );
        state.update_config(config);
        state
    }

    fn run(url: &str, ip: Option<&str>) -> RouteReport {
        let blocked: HashSet<IpAddr> = ["192.0.2.66".parse().unwrap()].into();
        test_route(
            &state(),
            &blocked,
            Path::new("/nonexistent"),
            &parse_url(url).unwrap(),
            ip.map(|i| i.parse().unwrap()),
        )
    }

    #[test]
    fn proxied_with_location_rewrite_and_headers() {
        let r = run("http://app.example.com/api/users?x=1", None);
        assert!(r.host_found);
        assert_eq!(r.outcome.kind, "proxy");
        assert_eq!(r.location.as_deref(), Some("/api"));
        let u = r.upstream.unwrap();
        assert_eq!(u.path, "/users?x=1");
        assert!(u.rewritten);
        assert_eq!(u.targets[0].url, "https://10.0.0.9:8443/users?x=1");
        assert_eq!(u.sni.as_deref(), Some("internal.example"));
        assert!(!u.verify_tls);
        assert_eq!(u.connect_timeout_ms, 1500);
        assert_eq!(u.max_body_bytes, Some(1024));
        assert_eq!(
            u.request_headers,
            vec![("X-Req".to_string(), "a".to_string())]
        );
        assert_eq!(
            u.response_headers,
            vec![("X-Res".to_string(), "b".to_string())]
        );

        let r = run("app.example.com/home", None);
        let u = r.upstream.unwrap();
        assert_eq!(r.location, None);
        assert_eq!(u.targets.len(), 2);
        assert_eq!(u.targets[1].url, "http://10.0.0.2:3000/home");
        assert_eq!(u.sni, None);
        assert_eq!(u.connect_timeout_ms, constants::timeout::CONNECTION_MS);
        assert!(r.certificate.is_none(), "plain http");
    }

    #[test]
    fn https_certificate_and_ports() {
        let r = run("https://APP.example.com:8443/", None);
        assert_eq!(
            r.host, "app.example.com",
            "URL hosts are lower-cased like browsers do"
        );
        assert!(r.host_found);
        let c = r.certificate.unwrap();
        assert_eq!(c.name, "default");
        assert!(!c.covers_host);
    }

    #[test]
    fn force_https_then_access_list() {
        let r = run("http://secure.example.com/a?b=c", Some("198.51.100.1"));
        assert_eq!(r.outcome.kind, "force_https");
        assert_eq!(r.outcome.status, Some(301));
        assert_eq!(
            r.force_https.as_deref(),
            Some("https://secure.example.com/a?b=c")
        );
        assert!(r.access.is_none(), "the redirect comes first");

        let r = run("https://secure.example.com/", Some("203.0.113.9"));
        assert_eq!(r.outcome.kind, "forbidden");
        let a = r.access.unwrap();
        assert_eq!(a.ip_result, "denied");
        assert_eq!(a.matched_rule, Some(("203.0.113.9".into(), "deny".into())));

        let r = run("https://secure.example.com/", Some("198.51.100.1"));
        assert_eq!(r.outcome.kind, "auth");
        assert_eq!(r.outcome.status, Some(401));
        assert_eq!(r.access.as_ref().unwrap().ip_result, "allowed");
        assert!(r.upstream.is_some(), "where it goes after the login");

        // Another address is refused: the list has allow rules.
        let r = run("https://secure.example.com/", Some("192.0.2.1"));
        assert_eq!(r.outcome.kind, "forbidden");
        // No address given: judged as one that matches no rule.
        let r = run("https://secure.example.com/", None);
        assert_eq!(r.outcome.kind, "forbidden");
        assert!(r.access.unwrap().client_ip_unknown);
    }

    #[test]
    fn redirects_blocks_acme_and_unknown_hosts() {
        let r = run("http://old.example.com/a/b?c=d", None);
        assert_eq!(r.outcome.kind, "redirect");
        assert_eq!(r.outcome.status, Some(308));
        assert_eq!(
            r.outcome.location.as_deref(),
            Some("https://new.example.com/a/b?c=d")
        );

        let r = run("http://app.example.com/", Some("192.0.2.66"));
        assert_eq!(r.outcome.kind, "blocked");

        let r = run(
            "http://unknown.example/.well-known/acme-challenge/abc",
            None,
        );
        assert_eq!(r.outcome.kind, "acme");

        let r = run("http://shop.example/", None);
        assert_eq!(r.outcome.kind, "not_found");
        assert_eq!(r.outcome.status, Some(404));
        assert_eq!(r.suggestions, vec!["www.shop.example"]);
    }

    #[test]
    fn urls() {
        assert!(parse_url("").is_err());
        assert!(parse_url("ftp://x.example/").is_err());
        assert_eq!(
            parse_url("x.example").unwrap().as_str(),
            "http://x.example/"
        );
    }

    #[test]
    fn certificate_files() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = crate::tools::tls::tests::self_signed(&["*.example.com"], 40);
        std::fs::write(dir.path().join("*.example.com.crt"), cert.to_pem().unwrap()).unwrap();
        std::fs::write(
            dir.path().join("*.example.com.key"),
            key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        let c = certificate_for(dir.path(), "app.example.com");
        assert_eq!(c.name, "*.example.com");
        assert!(c.covers_host);
        assert!((39..=40).contains(&c.days_left.unwrap()));
        // An exact certificate wins over the wildcard.
        let (cert, key) = crate::tools::tls::tests::self_signed(&["app.example.com"], 5);
        std::fs::write(
            dir.path().join("app.example.com.crt"),
            cert.to_pem().unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("app.example.com.key"),
            key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        assert_eq!(
            certificate_for(dir.path(), "app.example.com").name,
            "app.example.com"
        );
        // An IP address sends no SNI: the default certificate.
        assert_eq!(certificate_for(dir.path(), "10.0.0.1").name, "default");
    }
}
