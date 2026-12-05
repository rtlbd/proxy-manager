//! Streams (port forwards, with SNI routes and several destinations) and DNS
//! forwards (with several upstreams).
//!
//! The full lists live in `stream_targets` and `dns_upstreams`. The first
//! destination or upstream is also written to the older columns, so an older
//! version of proxy-manager still finds a working configuration.

use super::DbPool;

#[derive(sqlx::FromRow, Debug, Clone)]
pub struct StreamRow {
    pub id: i64,
    pub listen_port: i64,
    pub protocol: String,
    /// First default destination; `None` when the stream only forwards by SNI route.
    pub forward_host: Option<String>,
    pub forward_port: Option<i64>,
    pub access_list_id: Option<i64>,
    pub balance: Option<String>,
    /// `None` or 0: no health checks.
    pub health_check_secs: Option<i64>,
}

#[derive(sqlx::FromRow, Debug, Clone)]
pub struct SniRouteRow {
    pub stream_id: i64,
    pub pattern: String,
    /// First destination of the route.
    pub forward_host: String,
    pub forward_port: i64,
}

#[derive(sqlx::FromRow, Debug, Clone)]
pub struct StreamTargetRow {
    pub stream_id: i64,
    /// '' for the default destinations, else the SNI route's pattern.
    pub pattern: String,
    pub host: String,
    pub port: i64,
}

/// A stream to save, with its destinations and SNI routes.
pub struct SaveStream<'a> {
    pub listen_port: i64,
    pub protocol: &'a str,
    /// Default destinations (host, port), in order. May be empty with SNI routes.
    pub targets: &'a [(String, i64)],
    /// (pattern, destinations)
    pub sni_routes: &'a [(String, Vec<(String, i64)>)],
    pub balance: &'a str,
    pub health_check_secs: Option<i64>,
    pub access_list_id: Option<i64>,
}

/// Retrieves all configured streams, ordered by port.
pub async fn get_all_streams(pool: &DbPool) -> Result<Vec<StreamRow>, sqlx::Error> {
    sqlx::query_as::<_, StreamRow>(
        "SELECT id, listen_port, protocol, forward_host, forward_port, access_list_id,
                balance, health_check_secs
         FROM streams ORDER BY listen_port, protocol",
    )
    .fetch_all(pool)
    .await
}

/// Retrieves the SNI routes of all streams.
pub async fn get_all_sni_routes(pool: &DbPool) -> Result<Vec<SniRouteRow>, sqlx::Error> {
    sqlx::query_as::<_, SniRouteRow>(
        "SELECT stream_id, pattern, forward_host, forward_port FROM stream_sni_routes ORDER BY id",
    )
    .fetch_all(pool)
    .await
}

/// Retrieves the destinations of all streams, in order.
pub async fn get_all_stream_targets(pool: &DbPool) -> Result<Vec<StreamTargetRow>, sqlx::Error> {
    sqlx::query_as::<_, StreamTargetRow>(
        "SELECT stream_id, pattern, host, port FROM stream_targets
         ORDER BY stream_id, pattern, position",
    )
    .fetch_all(pool)
    .await
}

/// Inserts or replaces the stream on (listen_port, protocol) together with
/// its SNI routes and destinations.
pub async fn save_stream(pool: &DbPool, stream: &SaveStream<'_>) -> Result<i64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let first = stream.targets.first();
    let id: i64 = sqlx::query_scalar(
        r#"
        INSERT INTO streams
            (listen_port, protocol, forward_host, forward_port, access_list_id, balance, health_check_secs)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(listen_port, protocol) DO UPDATE SET
            forward_host = excluded.forward_host,
            forward_port = excluded.forward_port,
            access_list_id = excluded.access_list_id,
            balance = excluded.balance,
            health_check_secs = excluded.health_check_secs
        RETURNING id
        "#,
    )
    .bind(stream.listen_port)
    .bind(stream.protocol)
    .bind(first.map(|(host, _)| host.as_str()))
    .bind(first.map(|(_, port)| *port))
    .bind(stream.access_list_id)
    .bind(stream.balance)
    .bind(stream.health_check_secs)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("DELETE FROM stream_sni_routes WHERE stream_id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM stream_targets WHERE stream_id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let groups = std::iter::once(("", stream.targets)).chain(
        stream
            .sni_routes
            .iter()
            .map(|(pattern, targets)| (pattern.as_str(), targets.as_slice())),
    );
    for (pattern, targets) in groups {
        if !pattern.is_empty()
            && let Some((host, port)) = targets.first()
        {
            sqlx::query(
                "INSERT INTO stream_sni_routes (stream_id, pattern, forward_host, forward_port)
                 VALUES (?, ?, ?, ?)",
            )
            .bind(id)
            .bind(pattern)
            .bind(host)
            .bind(port)
            .execute(&mut *tx)
            .await?;
        }
        for (position, (host, port)) in targets.iter().enumerate() {
            sqlx::query(
                "INSERT INTO stream_targets (stream_id, pattern, position, host, port)
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(pattern)
            .bind(position as i64)
            .bind(host)
            .bind(port)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    Ok(id)
}

/// Deletes the stream on a port (one protocol, or both when `protocol` is `None`).
pub async fn delete_stream(
    pool: &DbPool,
    listen_port: i64,
    protocol: Option<&str>,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "DELETE FROM stream_sni_routes WHERE stream_id IN
         (SELECT id FROM streams WHERE listen_port = ? AND (? IS NULL OR protocol = ?))",
    )
    .bind(listen_port)
    .bind(protocol)
    .bind(protocol)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM stream_targets WHERE stream_id IN
         (SELECT id FROM streams WHERE listen_port = ? AND (? IS NULL OR protocol = ?))",
    )
    .bind(listen_port)
    .bind(protocol)
    .bind(protocol)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM streams WHERE listen_port = ? AND (? IS NULL OR protocol = ?)")
        .bind(listen_port)
        .bind(protocol)
        .bind(protocol)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(sqlx::FromRow, Debug, Clone)]
pub struct DnsForwardRow {
    pub id: i64,
    pub listen_port: i64,
    /// 'udp', 'tcp' or 'both'
    pub listen_protocol: String,
    /// First upstream: 'udp', 'tcp', 'dot' or 'doh'
    pub upstream_type: String,
    /// Host or IP (udp/tcp/dot) or URL (doh)
    pub upstream: String,
    pub upstream_port: Option<i64>,
    pub tls_name: Option<String>,
    pub access_list_id: Option<i64>,
    pub balance: Option<String>,
    pub health_check_name: Option<String>,
    /// `None`: the default interval; 0: no health checks.
    pub health_check_secs: Option<i64>,
}

#[derive(sqlx::FromRow, Debug, Clone, PartialEq, Eq)]
pub struct DnsUpstreamRow {
    pub forward_id: i64,
    pub upstream_type: String,
    pub upstream: String,
    pub upstream_port: Option<i64>,
    pub tls_name: Option<String>,
}

/// One upstream to save.
pub struct SaveDnsUpstream<'a> {
    pub upstream_type: &'a str,
    pub upstream: &'a str,
    pub upstream_port: Option<i64>,
    pub tls_name: Option<&'a str>,
}

/// A DNS forward to save.
pub struct SaveDnsForward<'a> {
    pub listen_port: i64,
    pub listen_protocol: &'a str,
    /// At least one.
    pub upstreams: &'a [SaveDnsUpstream<'a>],
    pub balance: &'a str,
    pub health_check_name: &'a str,
    /// 0: no health checks.
    pub health_check_secs: i64,
    pub access_list_id: Option<i64>,
}

pub async fn get_all_dns_forwards(pool: &DbPool) -> Result<Vec<DnsForwardRow>, sqlx::Error> {
    sqlx::query_as::<_, DnsForwardRow>(
        "SELECT id, listen_port, listen_protocol, upstream_type, upstream, upstream_port,
                tls_name, access_list_id, balance, health_check_name, health_check_secs
         FROM dns_forwards ORDER BY listen_port",
    )
    .fetch_all(pool)
    .await
}

/// Retrieves the upstreams of all DNS forwards, in order.
pub async fn get_all_dns_upstreams(pool: &DbPool) -> Result<Vec<DnsUpstreamRow>, sqlx::Error> {
    sqlx::query_as::<_, DnsUpstreamRow>(
        "SELECT forward_id, upstream_type, upstream, upstream_port, tls_name
         FROM dns_upstreams ORDER BY forward_id, position",
    )
    .fetch_all(pool)
    .await
}

/// Inserts or replaces the DNS forward on a port, with its upstreams.
pub async fn save_dns_forward(
    pool: &DbPool,
    forward: &SaveDnsForward<'_>,
) -> Result<i64, sqlx::Error> {
    let Some(first) = forward.upstreams.first() else {
        return Err(sqlx::Error::Protocol(
            "a DNS forward needs an upstream".into(),
        ));
    };
    let mut tx = pool.begin().await?;
    let id: i64 = sqlx::query_scalar(
        r#"
        INSERT INTO dns_forwards
            (listen_port, listen_protocol, upstream_type, upstream, upstream_port, tls_name,
             access_list_id, balance, health_check_name, health_check_secs)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(listen_port) DO UPDATE SET
            listen_protocol = excluded.listen_protocol,
            upstream_type = excluded.upstream_type,
            upstream = excluded.upstream,
            upstream_port = excluded.upstream_port,
            tls_name = excluded.tls_name,
            access_list_id = excluded.access_list_id,
            balance = excluded.balance,
            health_check_name = excluded.health_check_name,
            health_check_secs = excluded.health_check_secs
        RETURNING id
        "#,
    )
    .bind(forward.listen_port)
    .bind(forward.listen_protocol)
    .bind(first.upstream_type)
    .bind(first.upstream)
    .bind(first.upstream_port)
    .bind(first.tls_name)
    .bind(forward.access_list_id)
    .bind(forward.balance)
    .bind(forward.health_check_name)
    .bind(forward.health_check_secs)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("DELETE FROM dns_upstreams WHERE forward_id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    for (position, u) in forward.upstreams.iter().enumerate() {
        sqlx::query(
            "INSERT INTO dns_upstreams
                (forward_id, position, upstream_type, upstream, upstream_port, tls_name)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(position as i64)
        .bind(u.upstream_type)
        .bind(u.upstream)
        .bind(u.upstream_port)
        .bind(u.tls_name)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(id)
}

pub async fn delete_dns_forward(pool: &DbPool, listen_port: i64) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "DELETE FROM dns_upstreams WHERE forward_id IN
         (SELECT id FROM dns_forwards WHERE listen_port = ?)",
    )
    .bind(listen_port)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM dns_forwards WHERE listen_port = ?")
        .bind(listen_port)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}
