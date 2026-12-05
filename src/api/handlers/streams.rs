//! Port forwarding (streams, with SNI routes) and DNS forwarding.

use crate::api::{
    ApiState,
    types::{
        CreateDnsForwardReq, CreateStreamReq, DnsForwardRes, ListenerStatusRes, SniRouteDto,
        StreamRes,
    },
};
use crate::auth::Claims;
use crate::constants::network;
use crate::db;
use crate::error::AppError;
use crate::forward::{
    DnsForwardConfig, ListenKey, ListenerStatus, Proto, StreamConfig, Target, UpstreamConfig,
    normalize_target_host, sni,
};
use axum::{
    extract::{Json, Path as AxumPath, State},
    http::StatusCode,
};
use std::collections::HashSet;

fn require_operator(claims: &Claims) -> Result<(), AppError> {
    if claims.can_manage_hosts() {
        Ok(())
    } else {
        Err(AppError::Forbidden("Insufficient permissions".to_string()))
    }
}

fn status_parts(status: ListenerStatus) -> (String, Option<String>) {
    match status {
        ListenerStatus::Running => ("running".into(), None),
        ListenerStatus::Stopped => ("stopped".into(), None),
        ListenerStatus::Error(e) => ("error".into(), Some(e)),
    }
}

fn target(host: &str, port: u16, what: &str) -> Result<Target, AppError> {
    if port == 0 {
        return Err(AppError::BadRequest(format!(
            "{what}: port must be 1-65535"
        )));
    }
    let host =
        normalize_target_host(host).map_err(|e| AppError::BadRequest(format!("{what}: {e}")))?;
    Ok(Target { host, port })
}

async fn saved_streams(state: &ApiState) -> Result<Vec<(i64, StreamConfig)>, AppError> {
    let rows = db::get_all_streams(&state.db_pool).await?;
    let routes = db::get_all_sni_routes(&state.db_pool).await?;
    Ok(rows
        .iter()
        .filter_map(|row| StreamConfig::from_row(row, &routes).map(|c| (row.id, c)))
        .collect())
}

async fn saved_dns_forwards(state: &ApiState) -> Result<Vec<(i64, DnsForwardConfig)>, AppError> {
    let rows = db::get_all_dns_forwards(&state.db_pool).await?;
    Ok(rows
        .iter()
        .filter_map(|row| DnsForwardConfig::from_row(row).map(|c| (row.id, c)))
        .collect())
}

/// Refuses ports proxy-manager itself uses, and ports taken by the other kind
/// of forward (a stream and a DNS forward cannot share a port and protocol).
async fn ensure_ports_free(
    state: &ApiState,
    keys: &[ListenKey],
    for_dns: bool,
) -> Result<(), AppError> {
    for key in keys {
        if key.port == 0 {
            return Err(AppError::BadRequest("Listen port must be 1-65535".into()));
        }
        if key.proto == Proto::Tcp
            && [network::API_PORT, network::PROXY_PORT, network::TLS_PORT].contains(&key.port)
        {
            return Err(AppError::BadRequest(format!(
                "Port {key} is used by proxy-manager itself"
            )));
        }
    }
    if for_dns {
        for (_, stream) in saved_streams(state).await? {
            if keys.contains(&stream.key()) {
                return Err(AppError::BadRequest(format!(
                    "Port {} is already used by a stream",
                    stream.key()
                )));
            }
        }
    } else {
        for (_, forward) in saved_dns_forwards(state).await? {
            if let Some(key) = forward.keys().into_iter().find(|k| keys.contains(k)) {
                return Err(AppError::BadRequest(format!(
                    "Port {key} is already used by a DNS forward"
                )));
            }
        }
    }
    Ok(())
}

/// Refuses an access list that does not exist: the forward would be open to everyone.
fn ensure_access_list(state: &ApiState, id: Option<i64>) -> Result<(), AppError> {
    match id {
        Some(id) if state.app_state.get_access_list(id).is_none() => Err(AppError::BadRequest(
            format!("Access list {id} does not exist"),
        )),
        _ => Ok(()),
    }
}

async fn audit(
    state: &ApiState,
    claims: &Claims,
    action: &str,
    kind: &str,
    id: String,
    details: String,
) {
    let _ = db::insert_audit_log(
        &state.db_pool,
        &claims.sub,
        Some(claims.user_id),
        action,
        kind,
        Some(&id),
        Some(&details),
        None,
    )
    .await;
}

// ---------------------------------------------------------------- streams

pub async fn list_streams(
    _: Claims,
    State(state): State<ApiState>,
) -> Result<Json<Vec<StreamRes>>, AppError> {
    let res = saved_streams(&state)
        .await?
        .into_iter()
        .map(|(id, c)| {
            let (status, error) = status_parts(state.forward_manager.status(c.key()));
            StreamRes {
                id,
                listen_port: c.listen_port,
                protocol: c.protocol.as_str().to_string(),
                forward_host: c.default_target.as_ref().map(|t| t.host.clone()),
                forward_port: c.default_target.as_ref().map(|t| t.port),
                access_list_id: c.access_list_id,
                sni_routes: c
                    .sni_routes
                    .iter()
                    .map(|(pattern, t)| SniRouteDto {
                        pattern: pattern.clone(),
                        forward_host: t.host.clone(),
                        forward_port: t.port,
                    })
                    .collect(),
                status,
                error,
            }
        })
        .collect();
    Ok(Json(res))
}

fn stream_config(payload: &CreateStreamReq) -> Result<StreamConfig, AppError> {
    let protocol = Proto::parse(payload.protocol.as_deref().unwrap_or("tcp"))
        .ok_or_else(|| AppError::BadRequest("Protocol must be tcp or udp".into()))?;
    let host = payload
        .forward_host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty());
    let default_target = match (host, payload.forward_port) {
        (Some(host), Some(port)) => Some(target(host, port, "Forward")?),
        (Some(_), None) => return Err(AppError::BadRequest("Forward port is required".into())),
        (None, _) => None,
    };

    let mut seen = HashSet::new();
    let mut sni_routes = Vec::new();
    for route in &payload.sni_routes {
        let pattern = sni::normalize_pattern(&route.pattern).map_err(AppError::BadRequest)?;
        if !seen.insert(pattern.clone()) {
            return Err(AppError::BadRequest(format!(
                "SNI pattern '{pattern}' is listed twice"
            )));
        }
        let t = target(
            &route.forward_host,
            route.forward_port,
            &format!("SNI route {pattern}"),
        )?;
        sni_routes.push((pattern, t));
    }

    if protocol == Proto::Udp && !sni_routes.is_empty() {
        return Err(AppError::BadRequest("SNI routes only work with TCP".into()));
    }
    if default_target.is_none() && sni_routes.is_empty() {
        return Err(AppError::BadRequest(
            "Give a forward host and port, or at least one SNI route".into(),
        ));
    }
    Ok(StreamConfig {
        listen_port: payload.listen_port,
        protocol,
        default_target,
        sni_routes,
        access_list_id: payload.access_list_id,
    })
}

pub async fn add_stream(
    claims: Claims,
    State(state): State<ApiState>,
    Json(payload): Json<CreateStreamReq>,
) -> Result<StatusCode, AppError> {
    require_operator(&claims)?;
    let new = stream_config(&payload)?;
    ensure_access_list(&state, new.access_list_id)?;
    ensure_ports_free(&state, &[new.key()], false).await?;

    let old = saved_streams(&state)
        .await?
        .into_iter()
        .map(|(_, c)| c)
        .find(|c| c.key() == new.key());

    // Open the port first so a port in use is reported instead of saved.
    state
        .forward_manager
        .replace_stream(old.as_ref(), Some(&new))
        .await
        .map_err(AppError::BadRequest)?;

    let routes: Vec<(String, String, i64)> = new
        .sni_routes
        .iter()
        .map(|(p, t)| (p.clone(), t.host.clone(), i64::from(t.port)))
        .collect();
    let saved = db::save_stream(
        &state.db_pool,
        &db::SaveStream {
            listen_port: i64::from(new.listen_port),
            protocol: new.protocol.as_str(),
            forward_host: new.default_target.as_ref().map(|t| t.host.as_str()),
            forward_port: new.default_target.as_ref().map(|t| i64::from(t.port)),
            access_list_id: new.access_list_id,
            sni_routes: &routes,
        },
    )
    .await;
    if let Err(e) = saved {
        let _ = state
            .forward_manager
            .replace_stream(Some(&new), old.as_ref())
            .await;
        return Err(e.into());
    }

    let default = new
        .default_target
        .as_ref()
        .map(|t| t.to_string())
        .unwrap_or_else(|| "-".into());
    let routes = new
        .sni_routes
        .iter()
        .map(|(p, t)| format!("{p}=>{t}"))
        .collect::<Vec<_>>()
        .join(" ");
    audit(
        &state,
        &claims,
        if old.is_some() { "update" } else { "create" },
        "stream",
        new.key().to_string(),
        format!(
            "listen={}, forward={}, sni_routes=[{}], access_list_id={:?}",
            new.key(),
            default,
            routes,
            new.access_list_id
        ),
    )
    .await;
    Ok(StatusCode::CREATED)
}

async fn delete_streams(
    state: &ApiState,
    claims: &Claims,
    port: u16,
    protocol: Option<Proto>,
) -> Result<StatusCode, AppError> {
    require_operator(claims)?;
    let doomed: Vec<StreamConfig> = saved_streams(state)
        .await?
        .into_iter()
        .map(|(_, c)| c)
        .filter(|c| c.listen_port == port && protocol.is_none_or(|p| p == c.protocol))
        .collect();
    if doomed.is_empty() {
        let what = match protocol {
            Some(p) => format!("{port}/{}", p.as_str()),
            None => format!("port {port}"),
        };
        return Err(AppError::NotFound(format!("No stream on {what}")));
    }
    db::delete_stream(&state.db_pool, i64::from(port), protocol.map(Proto::as_str)).await?;
    for config in &doomed {
        let _ = state
            .forward_manager
            .replace_stream(Some(config), None)
            .await;
        audit(
            state,
            claims,
            "delete",
            "stream",
            config.key().to_string(),
            format!("Deleted stream on {}", config.key()),
        )
        .await;
    }
    Ok(StatusCode::OK)
}

/// Deletes the streams on a port (TCP and UDP).
pub async fn delete_stream_handler(
    claims: Claims,
    State(state): State<ApiState>,
    AxumPath(port): AxumPath<u16>,
) -> Result<StatusCode, AppError> {
    delete_streams(&state, &claims, port, None).await
}

/// Deletes the stream on one port and protocol.
pub async fn delete_stream_protocol_handler(
    claims: Claims,
    State(state): State<ApiState>,
    AxumPath((port, protocol)): AxumPath<(u16, String)>,
) -> Result<StatusCode, AppError> {
    let protocol = Proto::parse(&protocol)
        .ok_or_else(|| AppError::BadRequest("Protocol must be tcp or udp".into()))?;
    delete_streams(&state, &claims, port, Some(protocol)).await
}

// ---------------------------------------------------------------- DNS

fn dns_res(state: &ApiState, id: i64, c: &DnsForwardConfig) -> DnsForwardRes {
    let listen_protocol = match (c.listen_udp, c.listen_tcp) {
        (true, true) => "both",
        (false, true) => "tcp",
        _ => "udp",
    };
    let (upstream, upstream_port, tls_name) = match &c.upstream {
        UpstreamConfig::Udp { host, port } | UpstreamConfig::Tcp { host, port } => {
            (host.clone(), Some(*port), None)
        }
        UpstreamConfig::Tls {
            host,
            port,
            tls_name,
        } => (host.clone(), Some(*port), Some(tls_name.clone())),
        UpstreamConfig::Https { url } => (url.clone(), None, None),
    };
    DnsForwardRes {
        id,
        listen_port: c.listen_port,
        listen_protocol: listen_protocol.into(),
        upstream_type: c.upstream.kind().into(),
        upstream,
        upstream_port,
        tls_name,
        access_list_id: c.access_list_id,
        listeners: c
            .keys()
            .into_iter()
            .map(|key| {
                let (status, error) = status_parts(state.forward_manager.status(key));
                ListenerStatusRes {
                    protocol: key.proto.as_str().into(),
                    status,
                    error,
                }
            })
            .collect(),
    }
}

pub async fn list_dns_forwards(
    _: Claims,
    State(state): State<ApiState>,
) -> Result<Json<Vec<DnsForwardRes>>, AppError> {
    Ok(Json(
        saved_dns_forwards(&state)
            .await?
            .iter()
            .map(|(id, c)| dns_res(&state, *id, c))
            .collect(),
    ))
}

fn dns_config(payload: &CreateDnsForwardReq) -> Result<DnsForwardConfig, AppError> {
    let (listen_udp, listen_tcp) = match payload
        .listen_protocol
        .as_deref()
        .unwrap_or("both")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "udp" => (true, false),
        "tcp" => (false, true),
        "both" => (true, true),
        _ => {
            return Err(AppError::BadRequest(
                "Listen protocol must be udp, tcp or both".into(),
            ));
        }
    };
    let kind = payload.upstream_type.trim().to_ascii_lowercase();
    let upstream = if kind == "doh" {
        let raw = payload.upstream.trim();
        let url = reqwest::Url::parse(raw)
            .map_err(|_| AppError::BadRequest(format!("'{raw}' is not a valid URL")))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err(AppError::BadRequest(
                "A DNS over HTTPS server needs an https:// URL, for example https://cloudflare-dns.com/dns-query".into(),
            ));
        }
        UpstreamConfig::Https {
            url: url.to_string(),
        }
    } else {
        let default_port = if kind == "dot" { 853 } else { 53 };
        let t = target(
            &payload.upstream,
            payload.upstream_port.unwrap_or(default_port),
            "Upstream",
        )?;
        match kind.as_str() {
            "udp" => UpstreamConfig::Udp {
                host: t.host,
                port: t.port,
            },
            "tcp" => UpstreamConfig::Tcp {
                host: t.host,
                port: t.port,
            },
            "dot" => {
                let tls_name = match payload
                    .tls_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                {
                    Some(name) => normalize_target_host(name)
                        .map_err(|e| AppError::BadRequest(format!("TLS name: {e}")))?,
                    None => t.host.clone(),
                };
                UpstreamConfig::Tls {
                    host: t.host,
                    port: t.port,
                    tls_name,
                }
            }
            _ => {
                return Err(AppError::BadRequest(
                    "Upstream type must be udp, tcp, dot or doh".into(),
                ));
            }
        }
    };
    Ok(DnsForwardConfig {
        listen_port: payload.listen_port,
        listen_udp,
        listen_tcp,
        upstream,
        access_list_id: payload.access_list_id,
    })
}

pub async fn add_dns_forward(
    claims: Claims,
    State(state): State<ApiState>,
    Json(payload): Json<CreateDnsForwardReq>,
) -> Result<StatusCode, AppError> {
    require_operator(&claims)?;
    let new = dns_config(&payload)?;
    ensure_access_list(&state, new.access_list_id)?;
    ensure_ports_free(&state, &new.keys(), true).await?;

    let old = saved_dns_forwards(&state)
        .await?
        .into_iter()
        .map(|(_, c)| c)
        .find(|c| c.listen_port == new.listen_port);

    state
        .forward_manager
        .replace_dns(old.as_ref(), Some(&new))
        .await
        .map_err(AppError::BadRequest)?;

    let res = dns_res(&state, 0, &new);
    let listen_protocol = res.listen_protocol.clone();
    let saved = db::save_dns_forward(
        &state.db_pool,
        &db::SaveDnsForward {
            listen_port: i64::from(new.listen_port),
            listen_protocol: &listen_protocol,
            upstream_type: new.upstream.kind(),
            upstream: &res.upstream,
            upstream_port: res.upstream_port.map(i64::from),
            tls_name: res.tls_name.as_deref(),
            access_list_id: new.access_list_id,
        },
    )
    .await;
    if let Err(e) = saved {
        let _ = state
            .forward_manager
            .replace_dns(Some(&new), old.as_ref())
            .await;
        return Err(e.into());
    }

    audit(
        &state,
        &claims,
        if old.is_some() { "update" } else { "create" },
        "dns_forward",
        new.listen_port.to_string(),
        format!(
            "listen={}/{}, upstream={} {}{}{}, access_list_id={:?}",
            new.listen_port,
            listen_protocol,
            new.upstream.kind(),
            res.upstream,
            res.upstream_port
                .map(|p| format!(":{p}"))
                .unwrap_or_default(),
            res.tls_name
                .as_deref()
                .map(|n| format!(" (tls name {n})"))
                .unwrap_or_default(),
            new.access_list_id
        ),
    )
    .await;
    Ok(StatusCode::CREATED)
}

pub async fn delete_dns_forward_handler(
    claims: Claims,
    State(state): State<ApiState>,
    AxumPath(port): AxumPath<u16>,
) -> Result<StatusCode, AppError> {
    require_operator(&claims)?;
    let Some(old) = saved_dns_forwards(&state)
        .await?
        .into_iter()
        .map(|(_, c)| c)
        .find(|c| c.listen_port == port)
    else {
        return Err(AppError::NotFound(format!("No DNS forward on port {port}")));
    };
    db::delete_dns_forward(&state.db_pool, i64::from(port)).await?;
    let _ = state.forward_manager.replace_dns(Some(&old), None).await;
    audit(
        &state,
        &claims,
        "delete",
        "dns_forward",
        port.to_string(),
        format!("Deleted DNS forward on port {port}"),
    )
    .await;
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::types::SniRouteDto;

    fn stream_req(
        protocol: &str,
        host: Option<&str>,
        routes: &[(&str, &str, u16)],
    ) -> CreateStreamReq {
        CreateStreamReq {
            listen_port: 5353,
            protocol: Some(protocol.into()),
            forward_host: host.map(Into::into),
            forward_port: host.map(|_| 443),
            access_list_id: None,
            sni_routes: routes
                .iter()
                .map(|(p, h, port)| SniRouteDto {
                    pattern: (*p).into(),
                    forward_host: (*h).into(),
                    forward_port: *port,
                })
                .collect(),
        }
    }

    #[test]
    fn stream_validation() {
        let ok = stream_config(&stream_req("tcp", None, &[("*.Bka.sh", "10.0.0.1", 443)])).unwrap();
        assert!(ok.default_target.is_none());
        assert_eq!(ok.sni_routes[0].0, "*.bka.sh");

        let ok = stream_config(&stream_req("TCP", Some("[2001:db8::1]"), &[])).unwrap();
        assert_eq!(ok.default_target.unwrap().addr(), "[2001:db8::1]:443");

        assert!(
            stream_config(&stream_req("tcp", None, &[])).is_err(),
            "needs a target"
        );
        assert!(
            stream_config(&stream_req(
                "udp",
                Some("1.1.1.1"),
                &[("a.com", "1.1.1.1", 1)]
            ))
            .is_err()
        );
        assert!(stream_config(&stream_req("sctp", Some("1.1.1.1"), &[])).is_err());
        assert!(stream_config(&stream_req("tcp", Some("bad host"), &[])).is_err());
        assert!(stream_config(&stream_req("tcp", None, &[("a.com", "x.com", 0)])).is_err());
        assert!(
            stream_config(&stream_req(
                "tcp",
                None,
                &[("a.com", "x.com", 1), ("A.com", "y.com", 2)]
            ))
            .is_err(),
            "duplicate pattern"
        );
    }

    fn dns_req(
        listen: &str,
        kind: &str,
        upstream: &str,
        port: Option<u16>,
        tls: Option<&str>,
    ) -> CreateDnsForwardReq {
        CreateDnsForwardReq {
            listen_port: 53,
            listen_protocol: Some(listen.into()),
            upstream_type: kind.into(),
            upstream: upstream.into(),
            upstream_port: port,
            tls_name: tls.map(Into::into),
            access_list_id: None,
        }
    }

    #[test]
    fn dns_validation() {
        let c = dns_config(&dns_req(
            "both",
            "dot",
            "1.1.1.1",
            None,
            Some("cloudflare-dns.com"),
        ))
        .unwrap();
        assert_eq!(c.keys().len(), 2);
        assert_eq!(
            c.upstream,
            UpstreamConfig::Tls {
                host: "1.1.1.1".into(),
                port: 853,
                tls_name: "cloudflare-dns.com".into()
            }
        );
        let c = dns_config(&dns_req("udp", "dot", "dns.google", None, None)).unwrap();
        assert!(
            matches!(c.upstream, UpstreamConfig::Tls { ref tls_name, .. } if tls_name == "dns.google")
        );
        let c = dns_config(&dns_req("tcp", "udp", "9.9.9.9", None, None)).unwrap();
        assert_eq!(
            c.upstream,
            UpstreamConfig::Udp {
                host: "9.9.9.9".into(),
                port: 53
            }
        );
        let c = dns_config(&dns_req(
            "both",
            "doh",
            "https://dns.google/dns-query",
            None,
            None,
        ))
        .unwrap();
        assert_eq!(
            c.upstream,
            UpstreamConfig::Https {
                url: "https://dns.google/dns-query".into()
            }
        );

        assert!(
            dns_config(&dns_req(
                "both",
                "doh",
                "http://dns.google/dns-query",
                None,
                None
            ))
            .is_err()
        );
        assert!(dns_config(&dns_req("both", "doh", "dns.google", None, None)).is_err());
        assert!(dns_config(&dns_req("sctp", "udp", "9.9.9.9", None, None)).is_err());
        assert!(dns_config(&dns_req("both", "quic", "9.9.9.9", None, None)).is_err());
        assert!(dns_config(&dns_req("both", "udp", "not a host", None, None)).is_err());
        assert!(dns_config(&dns_req("both", "udp", "9.9.9.9", Some(0), None)).is_err());
    }
}
