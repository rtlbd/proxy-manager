//! Read-only system information (admin only).

use crate::api::ApiState;
use crate::auth::Claims;
use crate::config;
use crate::constants::network;
use crate::error::AppError;
use crate::system::{self, Snapshot};
use axum::{Json, extract::State};
use serde::Serialize;
use std::path::Path;
use std::sync::Arc;

#[derive(Serialize)]
pub struct Ports {
    pub dashboard: u16,
    pub http: u16,
    pub https: u16,
    /// Ports opened by streams and DNS forwards, like "53/udp"
    pub forwards: Vec<String>,
}

#[derive(Serialize)]
pub struct Settings {
    pub log_level: String,
    pub trusted_proxies: usize,
    pub blocked_ips: usize,
    /// Partly hidden
    pub acme_email: Option<String>,
    pub jwt_secret_set: bool,
    pub upstream_body_throttle_ms: Option<String>,
}

#[derive(Serialize)]
pub struct Storage {
    pub data_dir: String,
    pub database_bytes: u64,
    pub certificates_bytes: u64,
    pub logs_bytes: u64,
}

#[derive(Serialize, Default, sqlx::FromRow)]
pub struct Counts {
    pub hosts: i64,
    pub redirects: i64,
    pub streams: i64,
    pub dns_forwards: i64,
    pub access_lists: i64,
    pub users: i64,
    pub certificates: i64,
}

#[derive(Serialize)]
pub struct SystemRes {
    #[serde(flatten)]
    pub snapshot: Arc<Snapshot>,
    pub ports: Ports,
    pub settings: Settings,
    pub storage: Storage,
    pub counts: Counts,
}

fn count_list(name: &str) -> usize {
    config::env::var(name, &[name])
        .map(|v| v.split(',').filter(|s| !s.trim().is_empty()).count())
        .unwrap_or(0)
}

fn file_size(path: &str) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

pub async fn get_system_info(
    claims: Claims,
    State(state): State<ApiState>,
) -> Result<Json<SystemRes>, AppError> {
    if !claims.is_admin() {
        return Err(AppError::Forbidden("Admin only".to_string()));
    }
    let snapshot = state
        .system_monitor
        .latest()
        .ok_or_else(|| AppError::Config("System information is not ready yet".to_string()))?;

    let counts = sqlx::query_as::<_, Counts>(
        r#"SELECT
            (SELECT COUNT(*) FROM hosts) AS hosts,
            (SELECT COUNT(*) FROM hosts WHERE redirect_to IS NOT NULL AND redirect_to != '') AS redirects,
            (SELECT COUNT(*) FROM streams) AS streams,
            (SELECT COUNT(*) FROM dns_forwards) AS dns_forwards,
            (SELECT COUNT(*) FROM access_lists) AS access_lists,
            (SELECT COUNT(*) FROM users) AS users,
            (SELECT COUNT(*) FROM certs) + (SELECT COUNT(*) FROM custom_certs) AS certificates"#,
    )
    .fetch_one(&state.db_pool)
    .await?;

    let storage = tokio::task::spawn_blocking(|| Storage {
        data_dir: std::fs::canonicalize("data")
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "data".into()),
        database_bytes: ["data/data.db", "data/data.db-wal", "data/data.db-shm"]
            .iter()
            .map(|p| file_size(p))
            .sum(),
        certificates_bytes: system::dir_size(Path::new("data/certs")),
        logs_bytes: system::dir_size(Path::new("logs")),
    })
    .await
    .map_err(|e| AppError::Config(e.to_string()))?;

    let settings = Settings {
        log_level: std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()),
        trusted_proxies: count_list("TRUSTED_PROXY_IPS"),
        blocked_ips: count_list("BLOCKED_IPS"),
        acme_email: config::env::plain("ACME_CONTACT_EMAIL")
            .or_else(|| config::env::plain("ACME_EMAIL"))
            .map(|e| system::mask_email(&e)),
        jwt_secret_set: crate::auth::jwt_secret_configured(),
        upstream_body_throttle_ms: config::env::var("UPSTREAM_BODY_THROTTLE_MS", &[]),
    };

    let ports = Ports {
        dashboard: network::API_PORT,
        http: network::PROXY_PORT,
        https: network::TLS_PORT,
        forwards: state
            .forward_manager
            .running()
            .iter()
            .map(|k| k.to_string())
            .collect(),
    };

    Ok(Json(SystemRes {
        snapshot,
        ports,
        settings,
        storage,
        counts,
    }))
}
