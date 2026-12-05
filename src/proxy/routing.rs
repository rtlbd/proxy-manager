//! Routing decisions shared by the proxy and the route tester, so the tester
//! always answers what the proxy really does.

use crate::state::{HostConfig, LocationConfig};

/// The host a request is for: the URI's host (HTTP/2 `:authority` or an
/// absolute URI), else the `Host` header without its port.
pub fn request_host(uri_host: Option<&str>, host_header: Option<&str>) -> String {
    if let Some(h) = uri_host {
        return h.to_string();
    }
    host_header
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// The location with the longest path that `path` starts with. Of two with
/// the same length, the first one wins.
pub fn match_location<'a>(host: &'a HostConfig, path: &str) -> Option<&'a LocationConfig> {
    let mut best: Option<&LocationConfig> = None;
    for loc in &host.locations {
        if path.starts_with(&loc.path) && loc.path.len() > best.map_or(0, |b| b.path.len()) {
            best = Some(loc);
        }
    }
    best
}

/// The path sent upstream by a location that rewrites: its prefix removed,
/// keeping a leading `/`. `None` when `path` is not under the location.
pub fn rewrite_path(location_path: &str, path: &str) -> Option<String> {
    let suffix = path.strip_prefix(location_path)?;
    Some(if suffix.is_empty() {
        "/".to_string()
    } else if suffix.starts_with('/') {
        suffix.to_string()
    } else {
        format!("/{suffix}")
    })
}

/// Where "Force HTTPS" sends a plain HTTP request.
pub fn https_redirect_url(host: &str, path: &str, query: Option<&str>) -> String {
    let query = query.map(|q| format!("?{q}")).unwrap_or_default();
    format!("https://{host}{path}{query}")
}

/// The `Location` for a host that redirects: the target URL, followed by the
/// request path and query when `keep_path` is set.
pub fn redirect_url(target: &str, keep_path: bool, path: &str, query: Option<&str>) -> String {
    if !keep_path {
        return target.to_string();
    }
    let base = if target.ends_with('/') && path.starts_with('/') {
        &target[..target.len() - 1]
    } else {
        target
    };
    let query = query.map(|q| format!("?{q}")).unwrap_or_default();
    format!("{base}{path}{query}")
}

/// Where a request goes: the matched location's settings, else the host's.
pub struct UpstreamPlan<'a> {
    pub targets: &'a [String],
    pub scheme: &'a str,
    pub verify_ssl: bool,
    pub upstream_sni: Option<&'a String>,
}

pub fn upstream_plan<'a>(
    host: &'a HostConfig,
    location: Option<&'a LocationConfig>,
) -> UpstreamPlan<'a> {
    match location {
        Some(loc) => UpstreamPlan {
            targets: &loc.targets,
            scheme: &loc.scheme,
            verify_ssl: loc.verify_ssl,
            upstream_sni: loc.upstream_sni.as_ref(),
        },
        None => UpstreamPlan {
            targets: &host.targets,
            scheme: &host.scheme,
            verify_ssl: host.verify_ssl,
            upstream_sni: host.upstream_sni.as_ref(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc(path: &str) -> LocationConfig {
        LocationConfig {
            path: path.into(),
            targets: vec![format!("{}:1", path.len())],
            scheme: "http".into(),
            rewrite: false,
            verify_ssl: true,
            upstream_sni: None,
            connection_timeout_ms: None,
            read_timeout_ms: None,
            write_timeout_ms: None,
            max_request_body_bytes: None,
        }
    }

    fn host(locations: Vec<LocationConfig>) -> HostConfig {
        serde_json::from_value(serde_json::json!({
            "id": 1, "targets": ["10.0.0.1:80"], "scheme": "http",
            "upstream_sni": null, "connection_timeout_ms": null, "read_timeout_ms": null,
            "write_timeout_ms": null, "max_request_body_bytes": null, "redirect_to": null,
            "access_list_id": null,
        }))
        .map(|mut h: HostConfig| {
            h.locations = locations;
            h
        })
        .unwrap()
    }

    #[test]
    fn hosts() {
        assert_eq!(
            request_host(Some("a.example"), Some("b.example")),
            "a.example"
        );
        assert_eq!(request_host(None, Some("b.example:8080")), "b.example");
        assert_eq!(request_host(None, None), "");
    }

    #[test]
    fn longest_location_wins() {
        let h = host(vec![loc("/api"), loc("/api/v2"), loc("/"), loc("/api/v2")]);
        assert_eq!(match_location(&h, "/api/v2/users").unwrap().path, "/api/v2");
        assert_eq!(match_location(&h, "/api").unwrap().path, "/api");
        assert_eq!(match_location(&h, "/other").unwrap().path, "/");
        // Prefix match on the text, as the proxy does: /apiary is under /api.
        assert_eq!(match_location(&h, "/apiary").unwrap().path, "/api");
        assert!(match_location(&host(vec![loc("/x")]), "/y").is_none());
        // An empty path never matches.
        assert!(match_location(&host(vec![loc("")]), "/y").is_none());
        let plan = upstream_plan(&h, match_location(&h, "/api/v2/x"));
        assert_eq!(plan.targets, ["7:1"]);
        let plan = upstream_plan(&h, None);
        assert_eq!(plan.targets, ["10.0.0.1:80"]);
    }

    #[test]
    fn rewrites() {
        assert_eq!(rewrite_path("/api", "/api").as_deref(), Some("/"));
        assert_eq!(
            rewrite_path("/api", "/api/users").as_deref(),
            Some("/users")
        );
        assert_eq!(
            rewrite_path("/api/", "/api/users").as_deref(),
            Some("/users")
        );
        assert_eq!(rewrite_path("/api", "/apiary").as_deref(), Some("/ary"));
        assert_eq!(rewrite_path("/api", "/other"), None);
    }

    #[test]
    fn redirects() {
        assert_eq!(
            https_redirect_url("a.example", "/x", Some("q=1")),
            "https://a.example/x?q=1"
        );
        assert_eq!(
            redirect_url("https://new.example", true, "/a/b", Some("x=1")),
            "https://new.example/a/b?x=1"
        );
        assert_eq!(
            redirect_url("https://new.example/", true, "/a", None),
            "https://new.example/a"
        );
        assert_eq!(
            redirect_url("https://new.example/landing", false, "/a/b", Some("x=1")),
            "https://new.example/landing"
        );
    }
}
