pub mod handlers;
pub mod types;

use crate::db::DbPool;
use crate::forward::ForwardManager;
use crate::state::AppState;
use crate::system::SystemMonitor;
use axum::{
    Router,
    routing::{delete, get, post, put},
};
use metrics_exporter_prometheus::PrometheusHandle;
use std::sync::Arc;
use tower_http::{
    cors::CorsLayer,
    services::{ServeDir, ServeFile},
};

// Handlers
use handlers::access_lists::*;
use handlers::auth::*;
use handlers::certs::*;
use handlers::hosts::*;
use handlers::settings::*;
use handlers::stats::*;
use handlers::streams::*;
use handlers::system::*;
use handlers::tools::*;
use handlers::users::*;

#[derive(Clone)]
pub struct ApiState {
    pub app_state: Arc<AppState>,
    pub db_pool: DbPool,
    pub prometheus_handle: PrometheusHandle,
    pub forward_manager: Arc<ForwardManager>,
    pub system_monitor: Arc<SystemMonitor>,
    /// Per-user limits of the diagnostic tools.
    pub tools: Arc<crate::tools::ToolsState>,
}

pub fn router(
    app_state: Arc<AppState>,
    db_pool: DbPool,
    prometheus_handle: PrometheusHandle,
    forward_manager: Arc<ForwardManager>,
    system_monitor: Arc<SystemMonitor>,
) -> Router {
    let state = ApiState {
        app_state,
        db_pool,
        prometheus_handle,
        forward_manager,
        system_monitor,
        tools: Arc::default(),
    };

    let serve_dir = ServeDir::new("static").not_found_service(ServeFile::new("static/index.html"));

    // API routes that require authentication
    let protected_api = Router::new()
        // Hosts
        .route("/hosts", get(list_hosts).post(add_host))
        .route("/hosts/{domain}", delete(delete_host_handler))
        .route(
            "/hosts/{domain}/locations",
            post(add_location).delete(delete_location_handler),
        )
        .route(
            "/hosts/{domain}/headers",
            get(list_host_headers).post(add_header_to_host),
        )
        .route(
            "/hosts/{domain}/headers/{header_id}",
            delete(delete_host_header),
        )
        // Certs
        .route("/certs", get(list_certs).post(request_cert))
        .route("/certs/upload", post(upload_cert))
        // Stats & Logs
        .route("/stats/realtime", get(get_realtime_stats))
        .route("/stats/history", get(get_history_stats))
        .route("/logs", get(get_logs))
        // System information
        .route("/system", get(get_system_info))
        // Streams
        .route("/streams", get(list_streams).post(add_stream))
        .route("/streams/{port}", delete(delete_stream_handler))
        .route(
            "/streams/{port}/{protocol}",
            delete(delete_stream_protocol_handler),
        )
        .route(
            "/streams/{port}/{protocol}/check",
            post(check_stream_handler),
        )
        // DNS forwards
        .route(
            "/dns-forwards",
            get(list_dns_forwards).post(add_dns_forward),
        )
        .route("/dns-forwards/{port}", delete(delete_dns_forward_handler))
        .route(
            "/dns-forwards/{port}/check",
            post(check_dns_forward_handler),
        )
        // Host firewall (ports of streams and DNS forwards)
        .route("/firewall", get(get_firewall_status))
        .route("/firewall/sync", post(sync_firewall))
        // Settings
        .route(
            "/settings/error-page",
            get(get_error_page).post(update_error_page),
        )
        .route(
            "/settings/telegram",
            get(get_telegram_settings).post(save_telegram_settings),
        )
        .route("/settings/telegram/test", post(test_telegram_settings))
        // Access Lists
        .route(
            "/access-lists",
            get(list_access_lists).post(create_access_list),
        )
        .route("/access-lists/{id}", delete(delete_access_list_handler))
        .route(
            "/access-lists/{id}/clients",
            post(add_access_list_client_handler),
        )
        .route(
            "/access-lists/{id}/clients/{username}",
            delete(delete_access_list_client_handler),
        )
        .route("/access-lists/{id}/ips", post(add_access_list_ip_handler))
        .route(
            "/access-lists/{id}/ips/{ip}",
            delete(delete_access_list_ip_handler),
        )
        // DNS Providers
        .route(
            "/dns-providers",
            get(list_dns_providers).post(create_dns_provider_handler),
        )
        .route("/dns-providers/{id}", delete(delete_dns_provider_handler))
        // User Management (Admin only)
        .route("/users", get(list_users).post(create_user_handler))
        .route(
            "/users/{id}",
            put(update_user_handler).delete(delete_user_handler),
        )
        .route("/users/me", get(get_current_user))
        .route("/users/me/password", put(change_own_password))
        // Audit Logs
        .route("/audit-logs", get(get_audit_logs_handler))
        // Diagnostic tools (operators and admins)
        .route("/tools/dns", post(tool_dns))
        .route("/tools/port", post(tool_port))
        .route("/tools/http", post(tool_http))
        .route("/tools/tls", post(tool_tls))
        .route("/tools/preflight", post(tool_preflight))
        .route("/tools/route", post(tool_route));

    // Assemble the full router
    Router::new()
        .route("/api/login", post(login_handler))
        .route("/metrics", get(metrics_handler))
        .nest("/api", protected_api)
        .fallback_service(serve_dir)
        .layer(CorsLayer::permissive())
        .with_state(state)
}

// Shared helper function used by handlers
pub(crate) async fn sync_state(state: &ApiState) {
    match crate::config::loader::ConfigLoader::load_from_db(&state.db_pool).await {
        Ok(config) => {
            state.app_state.update_config(config);
            tracing::info!("♻️ State synced with DB");
        }
        Err(e) => {
            tracing::error!("❌ Failed to sync state from DB: {}", e);
        }
    }
}
