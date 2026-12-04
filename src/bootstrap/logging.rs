use tracing_subscriber::{EnvFilter, Layer, layer::SubscriberExt, util::SubscriberInitExt};

/// Log filter from `RUST_LOG` (e.g. `info`, `debug`, `proxy_manager=debug`), defaulting to `info`.
fn log_filter() -> EnvFilter {
    let directives = crate::config::env::plain("RUST_LOG").unwrap_or_else(|| "info".to_string());
    EnvFilter::try_new(&directives).unwrap_or_else(|e| {
        eprintln!("Invalid RUST_LOG value {directives:?} ({e}); falling back to info");
        EnvFilter::new("info")
    })
}

pub fn init_logging() -> tracing_appender::non_blocking::WorkerGuard {
    // 1. Initialize logging (file + stdout)
    let file_appender = tracing_appender::rolling::daily("logs", "access.log");
    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stdout)
                .with_filter(log_filter()),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(non_blocking)
                .json() // Write JSON to the file (structured logs)
                .with_filter(log_filter()),
        )
        .init();

    guard
}
