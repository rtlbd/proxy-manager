use super::DbPool;

#[derive(sqlx::FromRow, Debug, Clone)]
pub struct StreamRow {
    pub id: i64,
    pub listen_port: i64,
    pub protocol: String,
    /// `None` when the stream only forwards by SNI route.
    pub forward_host: Option<String>,
    pub forward_port: Option<i64>,
    pub access_list_id: Option<i64>,
}

#[derive(sqlx::FromRow, Debug, Clone)]
pub struct SniRouteRow {
    pub stream_id: i64,
    pub pattern: String,
    pub forward_host: String,
    pub forward_port: i64,
}

/// A stream to save, with its SNI routes.
pub struct SaveStream<'a> {
    pub listen_port: i64,
    pub protocol: &'a str,
    pub forward_host: Option<&'a str>,
    pub forward_port: Option<i64>,
    pub access_list_id: Option<i64>,
    /// (pattern, host, port)
    pub sni_routes: &'a [(String, String, i64)],
}

/// Retrieves all configured L4 streams, ordered by port.
pub async fn get_all_streams(pool: &DbPool) -> Result<Vec<StreamRow>, sqlx::Error> {
    sqlx::query_as::<_, StreamRow>(
        "SELECT id, listen_port, protocol, forward_host, forward_port, access_list_id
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

/// Inserts or replaces the stream on (listen_port, protocol) together with its SNI routes.
pub async fn save_stream(pool: &DbPool, stream: &SaveStream<'_>) -> Result<i64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let id: i64 = sqlx::query_scalar(
        r#"
        INSERT INTO streams (listen_port, protocol, forward_host, forward_port, access_list_id)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(listen_port, protocol) DO UPDATE SET
            forward_host = excluded.forward_host,
            forward_port = excluded.forward_port,
            access_list_id = excluded.access_list_id
        RETURNING id
        "#,
    )
    .bind(stream.listen_port)
    .bind(stream.protocol)
    .bind(stream.forward_host)
    .bind(stream.forward_port)
    .bind(stream.access_list_id)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("DELETE FROM stream_sni_routes WHERE stream_id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    for (pattern, host, port) in stream.sni_routes {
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
    /// 'udp', 'tcp', 'dot' or 'doh'
    pub upstream_type: String,
    /// Host or IP (udp/tcp/dot) or URL (doh)
    pub upstream: String,
    pub upstream_port: Option<i64>,
    pub tls_name: Option<String>,
    pub access_list_id: Option<i64>,
}

/// A DNS forward to save.
pub struct SaveDnsForward<'a> {
    pub listen_port: i64,
    pub listen_protocol: &'a str,
    pub upstream_type: &'a str,
    pub upstream: &'a str,
    pub upstream_port: Option<i64>,
    pub tls_name: Option<&'a str>,
    pub access_list_id: Option<i64>,
}

pub async fn get_all_dns_forwards(pool: &DbPool) -> Result<Vec<DnsForwardRow>, sqlx::Error> {
    sqlx::query_as::<_, DnsForwardRow>(
        "SELECT id, listen_port, listen_protocol, upstream_type, upstream, upstream_port,
                tls_name, access_list_id
         FROM dns_forwards ORDER BY listen_port",
    )
    .fetch_all(pool)
    .await
}

/// Inserts or replaces the DNS forward on a port.
pub async fn save_dns_forward(
    pool: &DbPool,
    forward: &SaveDnsForward<'_>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        r#"
        INSERT INTO dns_forwards
            (listen_port, listen_protocol, upstream_type, upstream, upstream_port, tls_name, access_list_id)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(listen_port) DO UPDATE SET
            listen_protocol = excluded.listen_protocol,
            upstream_type = excluded.upstream_type,
            upstream = excluded.upstream,
            upstream_port = excluded.upstream_port,
            tls_name = excluded.tls_name,
            access_list_id = excluded.access_list_id
        RETURNING id
        "#,
    )
    .bind(forward.listen_port)
    .bind(forward.listen_protocol)
    .bind(forward.upstream_type)
    .bind(forward.upstream)
    .bind(forward.upstream_port)
    .bind(forward.tls_name)
    .bind(forward.access_list_id)
    .fetch_one(pool)
    .await
}

pub async fn delete_dns_forward(pool: &DbPool, listen_port: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM dns_forwards WHERE listen_port = ?")
        .bind(listen_port)
        .execute(pool)
        .await?;
    Ok(())
}
