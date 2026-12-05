//! Port forwarding (streams, with SNI routes and several destinations) and
//! DNS forwarding (with several upstreams), with their health.

use crate::api::{
    ApiState,
    types::{
        CreateDnsForwardReq, CreateStreamReq, DnsForwardRes, DnsUpstreamReq, DnsUpstreamRes,
        ListenerStatusRes, SniRouteRes, StreamRes, TargetDto, TargetRes,
    },
};
use crate::auth::Claims;
use crate::constants::{dns as dns_limits, forward as limits, health as check_limits, network};
use crate::db;
use crate::error::AppError;
use crate::forward::{
    DnsForwardConfig, ListenKey, ListenerStatus, Proto, StreamConfig, Target, UpstreamConfig,
    dns::{DnsSpec, wire},
    health::Balance,
    normalize_target_host, sni,
    stream::StreamSpec,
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

/// A list of destinations, or the older single `host`/`port` when the list is empty.
fn target_list(
    list: &[TargetDto],
    host: Option<&str>,
    port: Option<u16>,
    what: &str,
) -> Result<Vec<Target>, AppError> {
    let mut targets = Vec::new();
    if list.is_empty() {
        match (host.map(str::trim).filter(|h| !h.is_empty()), port) {
            (Some(host), Some(port)) => targets.push(target(host, port, what)?),
            (Some(_), None) => {
                return Err(AppError::BadRequest(format!("{what}: port is required")));
            }
            (None, _) => {}
        }
    }
    for t in list {
        let t = target(&t.host, t.port, what)?;
        if targets.contains(&t) {
            return Err(AppError::BadRequest(format!("{what}: {t} is listed twice")));
        }
        targets.push(t);
    }
    if targets.len() > limits::MAX_TARGETS {
        return Err(AppError::BadRequest(format!(
            "{what}: at most {} destinations",
            limits::MAX_TARGETS
        )));
    }
    Ok(targets)
}

fn parse_balance(value: Option<&str>, old: Option<Balance>) -> Result<Balance, AppError> {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(old.unwrap_or_default()),
        Some(v) => Balance::parse(v).ok_or_else(|| {
            AppError::BadRequest("Balance must be fastest, round_robin or failover".into())
        }),
    }
}

/// Seconds between health checks: 0 (none) or 5 to 3600.
fn check_interval(secs: u32) -> Result<Option<u32>, AppError> {
    match secs {
        0 => Ok(None),
        s if (check_limits::MIN_CHECK_SECS..=check_limits::MAX_CHECK_SECS).contains(&s) => {
            Ok(Some(s))
        }
        _ => Err(AppError::BadRequest(format!(
            "Health check interval must be 0 (off) or {}-{} seconds",
            check_limits::MIN_CHECK_SECS,
            check_limits::MAX_CHECK_SECS
        ))),
    }
}

fn interval_text(secs: Option<u32>) -> String {
    secs.map(|s| format!("{s}s"))
        .unwrap_or_else(|| "off".into())
}

async fn saved_streams(state: &ApiState) -> Result<Vec<(i64, StreamConfig)>, AppError> {
    let rows = db::get_all_streams(&state.db_pool).await?;
    let routes = db::get_all_sni_routes(&state.db_pool).await?;
    let targets = db::get_all_stream_targets(&state.db_pool).await?;
    Ok(rows
        .iter()
        .filter_map(|row| StreamConfig::from_rows(row, &routes, &targets).map(|c| (row.id, c)))
        .collect())
}

async fn saved_dns_forwards(state: &ApiState) -> Result<Vec<(i64, DnsForwardConfig)>, AppError> {
    let rows = db::get_all_dns_forwards(&state.db_pool).await?;
    let upstreams = db::get_all_dns_upstreams(&state.db_pool).await?;
    Ok(rows
        .iter()
        .filter_map(|row| DnsForwardConfig::from_rows(row, &upstreams).map(|c| (row.id, c)))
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

fn target_res(t: &Target, spec: Option<&StreamSpec>) -> TargetRes {
    TargetRes {
        host: t.host.clone(),
        port: t.port,
        health: spec.and_then(|s| s.member(t)).map(|m| m.health()),
    }
}

fn stream_res(state: &ApiState, id: i64, c: &StreamConfig) -> StreamRes {
    let (status, error) = status_parts(state.forward_manager.status(c.key()));
    let spec = state.forward_manager.stream(c.key());
    let spec = spec.as_deref();
    let first = c.targets.first();
    StreamRes {
        id,
        listen_port: c.listen_port,
        protocol: c.protocol.as_str().to_string(),
        forward_host: first.map(|t| t.host.clone()),
        forward_port: first.map(|t| t.port),
        targets: c.targets.iter().map(|t| target_res(t, spec)).collect(),
        access_list_id: c.access_list_id,
        sni_routes: c
            .sni_routes
            .iter()
            .filter_map(|(pattern, targets)| {
                let first = targets.first()?;
                Some(SniRouteRes {
                    pattern: pattern.clone(),
                    forward_host: first.host.clone(),
                    forward_port: first.port,
                    targets: targets.iter().map(|t| target_res(t, spec)).collect(),
                })
            })
            .collect(),
        balance: c.balance.as_str().into(),
        health_check_secs: c.check_secs.unwrap_or(0),
        status,
        error,
        stats: spec.map(|s| s.counters.stats()),
    }
}

pub async fn list_streams(
    _: Claims,
    State(state): State<ApiState>,
) -> Result<Json<Vec<StreamRes>>, AppError> {
    Ok(Json(
        saved_streams(&state)
            .await?
            .iter()
            .map(|(id, c)| stream_res(&state, *id, c))
            .collect(),
    ))
}

/// Checks a stream request. `old` is the saved stream on the same port and
/// protocol: settings left out of the request keep its values.
fn stream_config(
    payload: &CreateStreamReq,
    old: Option<&StreamConfig>,
) -> Result<StreamConfig, AppError> {
    let protocol = Proto::parse(payload.protocol.as_deref().unwrap_or("tcp"))
        .ok_or_else(|| AppError::BadRequest("Protocol must be tcp or udp".into()))?;
    let old = old.filter(|o| o.protocol == protocol);
    let targets = target_list(
        &payload.targets,
        payload.forward_host.as_deref(),
        payload.forward_port,
        "Forward",
    )?;

    let mut seen = HashSet::new();
    let mut sni_routes = Vec::new();
    for route in &payload.sni_routes {
        let pattern = sni::normalize_pattern(&route.pattern).map_err(AppError::BadRequest)?;
        if !seen.insert(pattern.clone()) {
            return Err(AppError::BadRequest(format!(
                "SNI pattern '{pattern}' is listed twice"
            )));
        }
        let what = format!("SNI route {pattern}");
        let targets = target_list(
            &route.targets,
            route.forward_host.as_deref(),
            route.forward_port,
            &what,
        )?;
        if targets.is_empty() {
            return Err(AppError::BadRequest(format!("{what}: give a destination")));
        }
        sni_routes.push((pattern, targets));
    }

    let check_secs = match payload.health_check_secs {
        Some(secs) => check_interval(secs)?,
        None => old.and_then(|o| o.check_secs),
    };
    if protocol == Proto::Udp {
        if !sni_routes.is_empty() {
            return Err(AppError::BadRequest("SNI routes only work with TCP".into()));
        }
        if targets.len() > 1 {
            return Err(AppError::BadRequest(
                "A UDP stream has one destination; several work with TCP".into(),
            ));
        }
        if check_secs.is_some() {
            return Err(AppError::BadRequest(
                "Health checks work with TCP; a UDP stream shows when its destination replies"
                    .into(),
            ));
        }
    }
    if targets.is_empty() && sni_routes.is_empty() {
        return Err(AppError::BadRequest(
            "Give a destination, or at least one SNI route".into(),
        ));
    }
    Ok(StreamConfig {
        listen_port: payload.listen_port,
        protocol,
        targets,
        sni_routes,
        balance: parse_balance(payload.balance.as_deref(), old.map(|o| o.balance))?,
        check_secs,
        access_list_id: payload.access_list_id,
    })
}

fn list_text(targets: &[Target]) -> String {
    if targets.is_empty() {
        return "-".into();
    }
    targets
        .iter()
        .map(Target::to_string)
        .collect::<Vec<_>>()
        .join("|")
}

fn pairs(targets: &[Target]) -> Vec<(String, i64)> {
    targets
        .iter()
        .map(|t| (t.host.clone(), i64::from(t.port)))
        .collect()
}

pub async fn add_stream(
    claims: Claims,
    State(state): State<ApiState>,
    Json(payload): Json<CreateStreamReq>,
) -> Result<StatusCode, AppError> {
    require_operator(&claims)?;
    let protocol = Proto::parse(payload.protocol.as_deref().unwrap_or("tcp"));
    let old = saved_streams(&state)
        .await?
        .into_iter()
        .map(|(_, c)| c)
        .find(|c| c.listen_port == payload.listen_port && Some(c.protocol) == protocol);
    let new = stream_config(&payload, old.as_ref())?;
    ensure_access_list(&state, new.access_list_id)?;
    ensure_ports_free(&state, &[new.key()], false).await?;

    // Open the port first so a port in use is reported instead of saved.
    state
        .forward_manager
        .replace_stream(old.as_ref(), Some(&new))
        .await
        .map_err(AppError::BadRequest)?;

    let targets = pairs(&new.targets);
    let routes: Vec<(String, Vec<(String, i64)>)> = new
        .sni_routes
        .iter()
        .map(|(p, t)| (p.clone(), pairs(t)))
        .collect();
    let saved = db::save_stream(
        &state.db_pool,
        &db::SaveStream {
            listen_port: i64::from(new.listen_port),
            protocol: new.protocol.as_str(),
            targets: &targets,
            sni_routes: &routes,
            balance: new.balance.as_str(),
            health_check_secs: Some(i64::from(new.check_secs.unwrap_or(0))),
            access_list_id: new.access_list_id,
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

    let routes = new
        .sni_routes
        .iter()
        .map(|(p, t)| format!("{p}=>{}", list_text(t)))
        .collect::<Vec<_>>()
        .join(" ");
    audit(
        &state,
        &claims,
        if old.is_some() { "update" } else { "create" },
        "stream",
        new.key().to_string(),
        format!(
            "listen={}, forward={}, sni_routes=[{}], balance={}, health_check={}, access_list_id={:?}",
            new.key(),
            list_text(&new.targets),
            routes,
            new.balance.as_str(),
            interval_text(new.check_secs),
            new.access_list_id
        ),
    )
    .await;
    Ok(StatusCode::CREATED)
}

/// Checks every destination of a TCP stream now and returns the result.
pub async fn check_stream_handler(
    claims: Claims,
    State(state): State<ApiState>,
    AxumPath((port, protocol)): AxumPath<(u16, String)>,
) -> Result<Json<StreamRes>, AppError> {
    require_operator(&claims)?;
    let protocol = Proto::parse(&protocol)
        .ok_or_else(|| AppError::BadRequest("Protocol must be tcp or udp".into()))?;
    let key = ListenKey::new(port, protocol);
    let Some((id, config)) = saved_streams(&state)
        .await?
        .into_iter()
        .find(|(_, c)| c.key() == key)
    else {
        return Err(AppError::NotFound(format!("No stream on {key}")));
    };
    if protocol == Proto::Udp {
        return Err(AppError::BadRequest(
            "Health checks work with TCP; a UDP stream shows when its destination replies".into(),
        ));
    }
    let Some(spec) = state.forward_manager.stream(key) else {
        return Err(AppError::BadRequest(format!(
            "The stream on {key} is not running"
        )));
    };
    spec.check_all().await;
    Ok(Json(stream_res(&state, id, &config)))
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
    let spec: Option<std::sync::Arc<DnsSpec>> = state.forward_manager.dns(c.listen_port);
    let upstreams: Vec<DnsUpstreamRes> = c
        .upstreams
        .iter()
        .map(|u| {
            let (kind, upstream, port, tls_name) = u.parts();
            let label = u.label();
            let health = spec.as_ref().and_then(|s| {
                s.upstreams
                    .items
                    .iter()
                    .find(|(_, m)| m.label == label)
                    .map(|(_, m)| m.health())
            });
            DnsUpstreamRes {
                upstream_type: kind.into(),
                upstream: upstream.into(),
                upstream_port: port,
                tls_name: tls_name.map(Into::into),
                label,
                health,
            }
        })
        .collect();
    let first = upstreams.first();
    DnsForwardRes {
        id,
        listen_port: c.listen_port,
        listen_protocol: c.listen_protocol().into(),
        upstream_type: first.map(|u| u.upstream_type.clone()).unwrap_or_default(),
        upstream: first.map(|u| u.upstream.clone()).unwrap_or_default(),
        upstream_port: first.and_then(|u| u.upstream_port),
        tls_name: first.and_then(|u| u.tls_name.clone()),
        balance: c.balance.as_str().into(),
        health_check_name: c.check_name.clone(),
        health_check_secs: c.check_secs.unwrap_or(0),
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
        upstreams,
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

pub(crate) fn upstream_config(u: &DnsUpstreamReq) -> Result<UpstreamConfig, AppError> {
    let kind = u.upstream_type.trim().to_ascii_lowercase();
    if kind == "doh" {
        let raw = u.upstream.trim();
        let url = reqwest::Url::parse(raw)
            .map_err(|_| AppError::BadRequest(format!("'{raw}' is not a valid URL")))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err(AppError::BadRequest(
                "A DNS over HTTPS server needs an https:// URL, for example https://cloudflare-dns.com/dns-query".into(),
            ));
        }
        return Ok(UpstreamConfig::Https {
            url: url.to_string(),
        });
    }
    let default_port = if kind == "dot" { 853 } else { 53 };
    let t = target(
        &u.upstream,
        u.upstream_port.unwrap_or(default_port),
        "Upstream",
    )?;
    Ok(match kind.as_str() {
        "udp" => UpstreamConfig::Udp {
            host: t.host,
            port: t.port,
        },
        "tcp" => UpstreamConfig::Tcp {
            host: t.host,
            port: t.port,
        },
        "dot" => {
            let tls_name = match u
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
    })
}

/// The name health checks look up, lower case, without the trailing dot.
fn check_name(name: &str) -> Result<String, AppError> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty()
        || wire::build_query(0, &name).is_none()
        || name.contains(char::is_whitespace)
    {
        return Err(AppError::BadRequest(format!(
            "'{name}' is not a valid name to look up"
        )));
    }
    Ok(name)
}

/// Checks a DNS forward request. `old` is the saved forward on the same
/// port: settings left out of the request keep its values.
fn dns_config(
    payload: &CreateDnsForwardReq,
    old: Option<&DnsForwardConfig>,
) -> Result<DnsForwardConfig, AppError> {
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
    let legacy;
    let requested: &[DnsUpstreamReq] = if payload.upstreams.is_empty() {
        match (&payload.upstream_type, &payload.upstream) {
            (Some(kind), Some(upstream)) => {
                legacy = [DnsUpstreamReq {
                    upstream_type: kind.clone(),
                    upstream: upstream.clone(),
                    upstream_port: payload.upstream_port,
                    tls_name: payload.tls_name.clone(),
                }];
                &legacy
            }
            _ => &[],
        }
    } else {
        &payload.upstreams
    };
    if requested.is_empty() {
        return Err(AppError::BadRequest("Give at least one upstream".into()));
    }
    if requested.len() > dns_limits::MAX_UPSTREAMS {
        return Err(AppError::BadRequest(format!(
            "At most {} upstreams",
            dns_limits::MAX_UPSTREAMS
        )));
    }
    let mut upstreams: Vec<UpstreamConfig> = Vec::new();
    for u in requested {
        let u = upstream_config(u)?;
        if upstreams.contains(&u) {
            return Err(AppError::BadRequest(format!(
                "Upstream {} is listed twice",
                u.label()
            )));
        }
        upstreams.push(u);
    }
    let check_name = match payload
        .health_check_name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        Some(name) => check_name(name)?,
        None => old
            .map(|o| o.check_name.clone())
            .unwrap_or_else(|| dns_limits::CHECK_NAME.into()),
    };
    let check_secs = match payload.health_check_secs {
        Some(secs) => check_interval(secs)?,
        None => old
            .map(|o| o.check_secs)
            .unwrap_or(Some(dns_limits::CHECK_INTERVAL_SECS)),
    };
    Ok(DnsForwardConfig {
        listen_port: payload.listen_port,
        listen_udp,
        listen_tcp,
        upstreams,
        balance: parse_balance(payload.balance.as_deref(), old.map(|o| o.balance))?,
        check_name,
        check_secs,
        access_list_id: payload.access_list_id,
    })
}

pub async fn add_dns_forward(
    claims: Claims,
    State(state): State<ApiState>,
    Json(payload): Json<CreateDnsForwardReq>,
) -> Result<StatusCode, AppError> {
    require_operator(&claims)?;
    let old = saved_dns_forwards(&state)
        .await?
        .into_iter()
        .map(|(_, c)| c)
        .find(|c| c.listen_port == payload.listen_port);
    let new = dns_config(&payload, old.as_ref())?;
    ensure_access_list(&state, new.access_list_id)?;
    ensure_ports_free(&state, &new.keys(), true).await?;

    state
        .forward_manager
        .replace_dns(old.as_ref(), Some(&new))
        .await
        .map_err(AppError::BadRequest)?;

    let upstreams: Vec<db::SaveDnsUpstream> = new
        .upstreams
        .iter()
        .map(|u| {
            let (kind, upstream, port, tls_name) = u.parts();
            db::SaveDnsUpstream {
                upstream_type: kind,
                upstream,
                upstream_port: port.map(i64::from),
                tls_name,
            }
        })
        .collect();
    let saved = db::save_dns_forward(
        &state.db_pool,
        &db::SaveDnsForward {
            listen_port: i64::from(new.listen_port),
            listen_protocol: new.listen_protocol(),
            upstreams: &upstreams,
            balance: new.balance.as_str(),
            health_check_name: &new.check_name,
            health_check_secs: i64::from(new.check_secs.unwrap_or(0)),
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
            "listen={}/{}, upstreams=[{}], balance={}, health_check={} {}, access_list_id={:?}",
            new.listen_port,
            new.listen_protocol(),
            new.upstreams
                .iter()
                .map(UpstreamConfig::label)
                .collect::<Vec<_>>()
                .join(" | "),
            new.balance.as_str(),
            interval_text(new.check_secs),
            new.check_name,
            new.access_list_id
        ),
    )
    .await;
    Ok(StatusCode::CREATED)
}

/// Checks every upstream of a DNS forward now and returns the result.
pub async fn check_dns_forward_handler(
    claims: Claims,
    State(state): State<ApiState>,
    AxumPath(port): AxumPath<u16>,
) -> Result<Json<DnsForwardRes>, AppError> {
    require_operator(&claims)?;
    let Some((id, config)) = saved_dns_forwards(&state)
        .await?
        .into_iter()
        .find(|(_, c)| c.listen_port == port)
    else {
        return Err(AppError::NotFound(format!("No DNS forward on port {port}")));
    };
    let Some(spec) = state.forward_manager.dns(port) else {
        return Err(AppError::BadRequest(format!(
            "The DNS forward on port {port} is not running"
        )));
    };
    spec.check_all().await;
    Ok(Json(dns_res(&state, id, &config)))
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

/// Whether the forwards' ports are open in the host firewall.
pub async fn get_firewall_status(
    _: Claims,
    State(state): State<ApiState>,
) -> Json<crate::forward::firewall::FirewallStatus> {
    Json(state.forward_manager.firewall.status())
}

/// Checks the firewall now (e.g. after `ufw reload`) and returns its state.
pub async fn sync_firewall(
    claims: Claims,
    State(state): State<ApiState>,
) -> Result<Json<crate::forward::firewall::FirewallStatus>, AppError> {
    require_operator(&claims)?;
    Ok(Json(state.forward_manager.sync_firewall().await))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::types::SniRouteReq;

    fn t(host: &str, port: u16) -> TargetDto {
        TargetDto {
            host: host.into(),
            port,
        }
    }

    fn stream_req(
        protocol: &str,
        host: Option<&str>,
        routes: &[(&str, &str, u16)],
    ) -> CreateStreamReq {
        CreateStreamReq {
            listen_port: 5353,
            protocol: Some(protocol.into()),
            targets: Vec::new(),
            forward_host: host.map(Into::into),
            forward_port: host.map(|_| 443),
            access_list_id: None,
            sni_routes: routes
                .iter()
                .map(|(p, h, port)| SniRouteReq {
                    pattern: (*p).into(),
                    targets: Vec::new(),
                    forward_host: Some((*h).into()),
                    forward_port: Some(*port),
                })
                .collect(),
            balance: None,
            health_check_secs: None,
        }
    }

    #[test]
    fn stream_validation() {
        let ok = stream_config(
            &stream_req("tcp", None, &[("*.Bka.sh", "10.0.0.1", 443)]),
            None,
        )
        .unwrap();
        assert!(ok.targets.is_empty());
        assert_eq!(ok.sni_routes[0].0, "*.bka.sh");
        assert_eq!(ok.balance, Balance::Fastest);
        assert_eq!(ok.check_secs, None);

        let ok = stream_config(&stream_req("TCP", Some("[2001:db8::1]"), &[]), None).unwrap();
        assert_eq!(ok.targets[0].addr(), "[2001:db8::1]:443");

        assert!(
            stream_config(&stream_req("tcp", None, &[]), None).is_err(),
            "needs a target"
        );
        assert!(
            stream_config(
                &stream_req("udp", Some("1.1.1.1"), &[("a.com", "1.1.1.1", 1)]),
                None
            )
            .is_err()
        );
        assert!(stream_config(&stream_req("sctp", Some("1.1.1.1"), &[]), None).is_err());
        assert!(stream_config(&stream_req("tcp", Some("bad host"), &[]), None).is_err());
        assert!(stream_config(&stream_req("tcp", None, &[("a.com", "x.com", 0)]), None).is_err());
        assert!(
            stream_config(
                &stream_req("tcp", None, &[("a.com", "x.com", 1), ("A.com", "y.com", 2)]),
                None
            )
            .is_err(),
            "duplicate pattern"
        );
    }

    #[test]
    fn stream_lists_balance_and_checks() {
        let mut req = stream_req("tcp", None, &[]);
        req.targets = vec![t("10.0.0.1", 22), t("10.0.0.2", 22)];
        req.sni_routes = vec![SniRouteReq {
            pattern: "a.com".into(),
            targets: vec![t("10.0.1.1", 443), t("10.0.1.2", 443)],
            forward_host: None,
            forward_port: None,
        }];
        req.balance = Some("round_robin".into());
        req.health_check_secs = Some(30);
        let c = stream_config(&req, None).unwrap();
        assert_eq!(c.targets.len(), 2);
        assert_eq!(c.sni_routes[0].1.len(), 2);
        assert_eq!(c.balance, Balance::RoundRobin);
        assert_eq!(c.check_secs, Some(30));

        // Left out: the saved values stay.
        let mut again = stream_req("tcp", Some("10.0.0.1"), &[]);
        again.balance = None;
        again.health_check_secs = None;
        let kept = stream_config(&again, Some(&c)).unwrap();
        assert_eq!(kept.balance, Balance::RoundRobin);
        assert_eq!(kept.check_secs, Some(30));
        again.health_check_secs = Some(0);
        assert_eq!(stream_config(&again, Some(&c)).unwrap().check_secs, None);

        for bad in [1, 4, 3601] {
            req.health_check_secs = Some(bad);
            assert!(stream_config(&req, None).is_err(), "interval {bad}");
        }
        req.health_check_secs = None;
        req.balance = Some("random".into());
        assert!(stream_config(&req, None).is_err());
        req.balance = None;
        req.targets = vec![t("10.0.0.1", 22), t("10.0.0.1", 22)];
        assert!(stream_config(&req, None).is_err(), "duplicate destination");
        req.targets = (0..17).map(|i| t("10.0.0.1", 1000 + i)).collect();
        assert!(stream_config(&req, None).is_err(), "too many");
        req.targets = Vec::new();
        req.sni_routes[0].targets = Vec::new();
        assert!(
            stream_config(&req, None).is_err(),
            "route without destination"
        );

        // UDP: one destination, no health checks.
        let mut udp = stream_req("udp", None, &[]);
        udp.targets = vec![t("10.0.0.1", 53)];
        assert!(stream_config(&udp, None).is_ok());
        udp.health_check_secs = Some(30);
        assert!(stream_config(&udp, None).is_err());
        udp.health_check_secs = Some(0);
        assert!(stream_config(&udp, None).is_ok());
        udp.targets.push(t("10.0.0.2", 53));
        assert!(stream_config(&udp, None).is_err());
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
            upstreams: Vec::new(),
            upstream_type: Some(kind.into()),
            upstream: Some(upstream.into()),
            upstream_port: port,
            tls_name: tls.map(Into::into),
            access_list_id: None,
            balance: None,
            health_check_name: None,
            health_check_secs: None,
        }
    }

    fn one(c: &DnsForwardConfig) -> &UpstreamConfig {
        assert_eq!(c.upstreams.len(), 1);
        &c.upstreams[0]
    }

    #[test]
    fn dns_validation() {
        let c = dns_config(
            &dns_req("both", "dot", "1.1.1.1", None, Some("cloudflare-dns.com")),
            None,
        )
        .unwrap();
        assert_eq!(c.keys().len(), 2);
        assert_eq!(
            one(&c),
            &UpstreamConfig::Tls {
                host: "1.1.1.1".into(),
                port: 853,
                tls_name: "cloudflare-dns.com".into()
            }
        );
        assert_eq!(c.balance, Balance::Fastest);
        assert_eq!(c.check_name, "example.com");
        assert_eq!(c.check_secs, Some(10));
        let c = dns_config(&dns_req("udp", "dot", "dns.google", None, None), None).unwrap();
        assert!(
            matches!(one(&c), UpstreamConfig::Tls { tls_name, .. } if tls_name == "dns.google")
        );
        let c = dns_config(&dns_req("tcp", "udp", "9.9.9.9", None, None), None).unwrap();
        assert_eq!(
            one(&c),
            &UpstreamConfig::Udp {
                host: "9.9.9.9".into(),
                port: 53
            }
        );
        let c = dns_config(
            &dns_req("both", "doh", "https://dns.google/dns-query", None, None),
            None,
        )
        .unwrap();
        assert_eq!(
            one(&c),
            &UpstreamConfig::Https {
                url: "https://dns.google/dns-query".into()
            }
        );

        let bad = [
            dns_req("both", "doh", "http://dns.google/dns-query", None, None),
            dns_req("both", "doh", "dns.google", None, None),
            dns_req("sctp", "udp", "9.9.9.9", None, None),
            dns_req("both", "quic", "9.9.9.9", None, None),
            dns_req("both", "udp", "not a host", None, None),
            dns_req("both", "udp", "9.9.9.9", Some(0), None),
        ];
        for req in &bad {
            assert!(dns_config(req, None).is_err(), "{req:?}");
        }
    }

    fn upstream(kind: &str, host: &str) -> DnsUpstreamReq {
        DnsUpstreamReq {
            upstream_type: kind.into(),
            upstream: host.into(),
            upstream_port: None,
            tls_name: None,
        }
    }

    #[test]
    fn dns_upstream_lists() {
        let mut req = dns_req("both", "udp", "ignored.example", None, None);
        req.upstreams = vec![
            upstream("udp", "1.1.1.1"),
            upstream("dot", "9.9.9.9"),
            upstream("doh", "https://dns.google/dns-query"),
        ];
        req.balance = Some("failover".into());
        req.health_check_name = Some(" Probe.Example.NET. ".into());
        req.health_check_secs = Some(60);
        let c = dns_config(&req, None).unwrap();
        assert_eq!(c.upstreams.len(), 3);
        assert_eq!(c.upstreams[0].label(), "udp://1.1.1.1:53");
        assert_eq!(c.balance, Balance::Failover);
        assert_eq!(c.check_name, "probe.example.net");
        assert_eq!(c.check_secs, Some(60));

        // Left out: the saved values stay; 0 turns checks off.
        let mut again = dns_req("both", "udp", "1.1.1.1", None, None);
        let kept = dns_config(&again, Some(&c)).unwrap();
        assert_eq!(kept.balance, Balance::Failover);
        assert_eq!(kept.check_name, "probe.example.net");
        assert_eq!(kept.check_secs, Some(60));
        again.health_check_secs = Some(0);
        assert_eq!(dns_config(&again, Some(&c)).unwrap().check_secs, None);

        req.upstreams.push(upstream("udp", "1.1.1.1"));
        assert!(dns_config(&req, None).is_err(), "duplicate");
        req.upstreams = (1..=9)
            .map(|i| upstream("udp", &format!("10.0.0.{i}")))
            .collect();
        assert!(dns_config(&req, None).is_err(), "too many");
        req.upstreams.truncate(2);
        req.health_check_name = Some("bad name".into());
        assert!(dns_config(&req, None).is_err());
        req.health_check_name = Some("a..b".into());
        assert!(dns_config(&req, None).is_err());
        req.health_check_name = None;
        req.health_check_secs = Some(2);
        assert!(dns_config(&req, None).is_err());

        let mut empty = dns_req("both", "udp", "1.1.1.1", None, None);
        empty.upstream_type = None;
        empty.upstream = None;
        assert!(dns_config(&empty, None).is_err(), "no upstream");
    }
}
