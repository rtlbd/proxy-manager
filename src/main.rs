mod acme;
mod api;
mod auth;
mod bootstrap;
mod config;
mod constants;
mod db;
mod error;
mod forward;
mod notify;
mod proxy;
mod state;
mod system;
mod tls_manager;
mod tools;

use crate::forward::ForwardManager;
use crate::proxy::DynamicProxy;
use crate::proxy::connection_filter::IpBlockConnectionFilter;
use crate::state::AppState;
use crate::tls_manager::SharedCertManager;
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::*;
use std::sync::Arc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 0. Load the .env file (runs first)
    dotenvy::dotenv().ok();

    // 1. Initialize logging (file + stdout)
    let _guard = bootstrap::logging::init_logging();

    tracing::info!("Starting proxy-manager...");

    if !auth::jwt_secret_configured() {
        tracing::warn!(
            "⚠️ JWT_SECRET is not set; using a built-in default. Anyone who knows it can forge login tokens. Set JWT_SECRET in .env for production."
        );
    }

    // Initialize the metrics recorder
    let recorder_handle = bootstrap::metrics::init_metrics()?;

    // Start the Tokio runtime
    let rt = tokio::runtime::Runtime::new()?;

    // Shared state
    let state = Arc::new(AppState::new());

    // Clone of state for initialization (the main state is used by the Pingora proxy below)
    let state_for_init = state.clone();

    rt.block_on(async move {
        // 2. Initialize the database
        let db_url = "sqlite:data/data.db?mode=rwc";
        let pool = bootstrap::db::init_db(db_url).await?;

        // 3. Load the initial state
        match crate::config::loader::ConfigLoader::load_from_db(&pool).await {
            Ok(config) => {
                state_for_init.update_config(config);
                tracing::info!("✅ Initial configuration loaded from DB");
            }
            Err(e) => {
                tracing::warn!("⚠️ Failed to load initial configuration from DB: {}", e);
            }
        }

        // Start the port and DNS forwards
        let forward_manager = Arc::new(ForwardManager::new(
            pool.clone(),
            state_for_init.clone(),
            crate::proxy::connection_filter::blocked_ips_from_env(),
            notify::Notifier::start(pool.clone()),
            crate::forward::firewall::Mode::from_env(),
        ));
        forward_manager.start_all().await;
        forward_manager.start_firewall();

        // 4. Start the API server (port 2030)
        let pool_for_api = pool.clone();
        let state_for_api = state_for_init.clone();
        let recorder_handle_for_api = recorder_handle.clone();
        let forward_manager_for_api = forward_manager.clone();
        let system_monitor = system::SystemMonitor::start();

        tokio::spawn(async move {
            let app = api::router(
                state_for_api,
                pool_for_api,
                recorder_handle_for_api,
                forward_manager_for_api,
                system_monitor,
            );
            let listener =
                match tokio::net::TcpListener::bind(constants::network::API_PORT_STR).await {
                    Ok(listener) => listener,
                    Err(e) => {
                        tracing::error!("❌ Failed to bind API listener: {}", e);
                        return;
                    }
                };
            tracing::info!(
                "🎮 Control Plane (API) running on {}",
                constants::network::API_PORT_STR
            );
            if let Err(e) = axum::serve(listener, app).await {
                tracing::error!("❌ API server stopped with error: {}", e);
            }
        });

        // 5. Certificate auto-renewal scheduler (checks every hour)
        let pool_for_acme = pool.clone();
        tokio::spawn(async move {
            let acme_contact_email = config::env::plain("ACME_CONTACT_EMAIL")
                .or_else(|| config::env::plain("ACME_EMAIL"))
                .unwrap_or_else(|| {
                    tracing::warn!(
                        "⚠️ ACME contact email is not configured. Falling back to admin@example.com"
                    );
                    "admin@example.com".to_string()
                });

            let acme_manager = acme::AcmeManager::new(pool_for_acme.clone(), acme_contact_email);

            loop {
                tokio::time::sleep(tokio::time::Duration::from_secs(3600)).await;

                tracing::info!("⏰ Checking for expiring certificates...");
                let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                    Ok(duration) => duration.as_secs() as i64,
                    Err(e) => {
                        tracing::error!(
                            "❌ Failed to compute current timestamp for renewal: {}",
                            e
                        );
                        continue;
                    }
                };
                let renewal_threshold = now + 30 * 24 * 60 * 60;

                match db::get_expiring_certs(&pool_for_acme, renewal_threshold).await {
                    Ok(certs) => {
                        for (domain, provider_id) in certs {
                            tracing::info!(
                                "♻️ Renewing certificate for {} (Provider: {:?})",
                                domain,
                                provider_id
                            );
                            if let Err(e) =
                                acme_manager.request_certificate(&domain, provider_id).await
                            {
                                tracing::error!(
                                    "❌ Failed to renew certificate for {}: {}",
                                    domain,
                                    e
                                );
                            }
                        }
                    }
                    Err(e) => tracing::error!("❌ Failed to check expiring certificates: {}", e),
                }
            }
        });

        // 6. Metrics collection scheduler (saves to the database every minute)
        let pool_for_stats = pool.clone();
        let state_for_stats = state_for_init.clone();
        tokio::spawn(async move {
            loop {
                // Wait one minute (not aligned to the top of the minute)
                tokio::time::sleep(tokio::time::Duration::from_secs(60)).await;

                let (reqs, bytes, s2xx, s4xx, s5xx) = state_for_stats.metrics.reset();

                // Only save when there is data
                if reqs > 0 {
                    let now =
                        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                            Ok(duration) => duration.as_secs() as i64,
                            Err(e) => {
                                tracing::error!(
                                    "❌ Failed to compute current timestamp for metrics: {}",
                                    e
                                );
                                continue;
                            }
                        };
                    if let Err(e) =
                        db::insert_traffic_stat(&pool_for_stats, now, reqs, bytes, s2xx, s4xx, s5xx)
                            .await
                    {
                        tracing::error!("❌ Failed to save traffic stats: {}", e);
                    } else {
                        tracing::debug!("📊 Traffic stats saved: {} reqs", reqs);
                    }
                }
            }
        });
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;

    // 7. Run the Pingora server (blocks the main thread)
    let mut my_server = Server::new(None)?;
    my_server.bootstrap();

    let mut my_proxy = http_proxy_service(
        &my_server.configuration,
        DynamicProxy {
            state: state.clone(), // Share the same state that the API updates
        },
    );

    my_proxy.set_connection_filter(Arc::new(IpBlockConnectionFilter::from_env()));

    my_proxy.add_tcp(constants::network::PROXY_PORT_STR);

    // Configure SNI-based dynamic certificate selection
    let cert_manager = match tls_manager::DynamicCertManager::new(
        constants::cert::DIR,
        "data/certs/default.crt",
        "data/certs/default.key",
    ) {
        Ok(manager) => {
            // Preload existing certificates
            if let Err(e) = manager.preload_certs() {
                tracing::warn!("⚠️ Failed to preload certificates: {}", e);
            }
            Some(SharedCertManager::new(manager))
        }
        Err(e) => {
            tracing::warn!(
                "⚠️ Failed to initialize dynamic cert manager: {}. Using static default cert.",
                e
            );
            None
        }
    };

    if let Some(cert_manager) = cert_manager {
        // Use SNI-based dynamic certificate selection
        match TlsSettings::with_callbacks(Box::new(cert_manager)) {
            Ok(mut tls_settings) => {
                tls_settings.enable_h2();
                my_proxy.add_tls_with_settings(
                    constants::network::TLS_PORT_STR,
                    None,
                    tls_settings,
                );
                tracing::info!("🔐 TLS with SNI-based dynamic certificate selection enabled");
            }
            Err(e) => {
                tracing::warn!(
                    "⚠️ Failed to create TLS callback settings: {}. Falling back to static TLS cert.",
                    e
                );
                my_proxy.add_tls(
                    constants::network::TLS_PORT_STR,
                    "data/certs/default.crt",
                    "data/certs/default.key",
                )?;
            }
        }
    } else {
        // Fallback: use only the default certificate
        my_proxy.add_tls(
            constants::network::TLS_PORT_STR,
            "data/certs/default.crt",
            "data/certs/default.key",
        )?;
        tracing::info!("🔐 TLS with static default certificate enabled");
    }

    my_server.add_service(my_proxy);
    tracing::info!("🚀 Data Plane (Proxy) running on port 8080 (HTTP) and 443 (HTTPS)");
    my_server.run_forever();
}
