use sqlx::{Pool, Sqlite, sqlite::SqlitePoolOptions};
use std::error::Error;

pub type DbPool = Pool<Sqlite>;

pub mod access_lists;
pub mod certs;
pub mod hosts;
pub mod settings;
pub mod stats;
pub mod streams;
pub mod users;

pub use access_lists::*;
pub use certs::*;
pub use hosts::*;
pub use settings::*;
pub use stats::*;
pub use streams::*;
pub use users::*;

/// Initialize the database and create the schema
pub async fn init_db(db_url: &str) -> Result<DbPool, Box<dyn Error>> {
    // Create the database connection pool
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect(db_url)
        .await?;

    // Create the hosts table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL UNIQUE,
            target TEXT NOT NULL,
            scheme TEXT NOT NULL DEFAULT 'http',
            ssl_forced BOOLEAN NOT NULL DEFAULT 0,
            verify_ssl BOOLEAN NOT NULL DEFAULT 1,
            connection_timeout_ms INTEGER,
            read_timeout_ms INTEGER,
            write_timeout_ms INTEGER,
            max_request_body_bytes INTEGER,
            redirect_to TEXT,
            redirect_status INTEGER NOT NULL DEFAULT 301,
            redirect_keep_path BOOLEAN NOT NULL DEFAULT 1,
            access_list_id INTEGER,
            upstream_sni TEXT,
            FOREIGN KEY(access_list_id) REFERENCES access_lists(id)
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Migration: add access_list_id column if missing (compatibility with existing databases)
    let _ = sqlx::query("ALTER TABLE hosts ADD COLUMN access_list_id INTEGER")
        .execute(&pool)
        .await;

    // Migration: add verify_ssl column
    let _ = sqlx::query("ALTER TABLE hosts ADD COLUMN verify_ssl BOOLEAN NOT NULL DEFAULT 1")
        .execute(&pool)
        .await;

    // Migration: add redirect_keep_path column
    let _ =
        sqlx::query("ALTER TABLE hosts ADD COLUMN redirect_keep_path BOOLEAN NOT NULL DEFAULT 1")
            .execute(&pool)
            .await;

    // Migration: add upstream_sni column
    let _ = sqlx::query("ALTER TABLE hosts ADD COLUMN upstream_sni TEXT")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE hosts ADD COLUMN connection_timeout_ms INTEGER")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE hosts ADD COLUMN read_timeout_ms INTEGER")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE hosts ADD COLUMN write_timeout_ms INTEGER")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE hosts ADD COLUMN max_request_body_bytes INTEGER")
        .execute(&pool)
        .await;

    // Create the locations (path-based routing) table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS locations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id INTEGER NOT NULL,
            path TEXT NOT NULL,
            target TEXT NOT NULL,
            scheme TEXT NOT NULL DEFAULT 'http',
            rewrite BOOLEAN NOT NULL DEFAULT 0,
            verify_ssl BOOLEAN NOT NULL DEFAULT 1,
            upstream_sni TEXT,
            connection_timeout_ms INTEGER,
            read_timeout_ms INTEGER,
            write_timeout_ms INTEGER,
            max_request_body_bytes INTEGER,
            FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Migration: add verify_ssl column for locations
    let _ = sqlx::query("ALTER TABLE locations ADD COLUMN verify_ssl BOOLEAN NOT NULL DEFAULT 1")
        .execute(&pool)
        .await;

    // Migration: add upstream_sni column for locations
    let _ = sqlx::query("ALTER TABLE locations ADD COLUMN upstream_sni TEXT")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE locations ADD COLUMN connection_timeout_ms INTEGER")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE locations ADD COLUMN read_timeout_ms INTEGER")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE locations ADD COLUMN write_timeout_ms INTEGER")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE locations ADD COLUMN max_request_body_bytes INTEGER")
        .execute(&pool)
        .await;

    // Streams (TCP/UDP port forwarding). One stream per port and protocol.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS streams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            listen_port INTEGER NOT NULL,
            protocol TEXT NOT NULL DEFAULT 'tcp',
            forward_host TEXT,
            forward_port INTEGER,
            access_list_id INTEGER,
            UNIQUE(listen_port, protocol)
        );
        "#,
    )
    .execute(&pool)
    .await?;
    migrate_streams_table(&pool).await?;
    // How a stream picks among several destinations, and how often they are
    // checked (NULL: no health checks).
    let _ = sqlx::query("ALTER TABLE streams ADD COLUMN balance TEXT")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE streams ADD COLUMN health_check_secs INTEGER")
        .execute(&pool)
        .await;

    // SNI routes of TCP streams
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS stream_sni_routes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            stream_id INTEGER NOT NULL,
            pattern TEXT NOT NULL,
            forward_host TEXT NOT NULL,
            forward_port INTEGER NOT NULL,
            UNIQUE(stream_id, pattern),
            FOREIGN KEY(stream_id) REFERENCES streams(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Every destination of a stream, in order. `pattern` is '' for the default
    // destinations, else the SNI route's pattern. The first destination is
    // also kept in streams / stream_sni_routes.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS stream_targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            stream_id INTEGER NOT NULL,
            pattern TEXT NOT NULL DEFAULT '',
            position INTEGER NOT NULL,
            host TEXT NOT NULL,
            port INTEGER NOT NULL,
            FOREIGN KEY(stream_id) REFERENCES streams(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // DNS forwards
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_forwards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            listen_port INTEGER NOT NULL UNIQUE,
            listen_protocol TEXT NOT NULL DEFAULT 'both'
                CHECK(listen_protocol IN ('udp', 'tcp', 'both')),
            upstream_type TEXT NOT NULL CHECK(upstream_type IN ('udp', 'tcp', 'dot', 'doh')),
            upstream TEXT NOT NULL,
            upstream_port INTEGER,
            tls_name TEXT,
            access_list_id INTEGER
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Several upstreams per DNS forward (the first one is also kept in dns_forwards)
    let _ = sqlx::query("ALTER TABLE dns_forwards ADD COLUMN balance TEXT")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE dns_forwards ADD COLUMN health_check_name TEXT")
        .execute(&pool)
        .await;
    // NULL: the default interval; 0: no health checks.
    let _ = sqlx::query("ALTER TABLE dns_forwards ADD COLUMN health_check_secs INTEGER")
        .execute(&pool)
        .await;
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_upstreams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            forward_id INTEGER NOT NULL,
            position INTEGER NOT NULL,
            upstream_type TEXT NOT NULL CHECK(upstream_type IN ('udp', 'tcp', 'dot', 'doh')),
            upstream TEXT NOT NULL,
            upstream_port INTEGER,
            tls_name TEXT,
            FOREIGN KEY(forward_id) REFERENCES dns_forwards(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Key/value settings (Telegram alerts, ...)
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Access lists table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS access_lists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Access List Clients (Basic Auth)
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS access_list_clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            list_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            FOREIGN KEY(list_id) REFERENCES access_lists(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Access List IPs (Allow/Deny)
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS access_list_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            list_id INTEGER NOT NULL,
            ip_address TEXT NOT NULL,
            action TEXT NOT NULL CHECK(action IN ('allow', 'deny')),
            FOREIGN KEY(list_id) REFERENCES access_lists(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Headers (Custom Headers)
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS headers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            value TEXT NOT NULL,
            target TEXT NOT NULL CHECK(target IN ('request', 'response')),
            FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // DNS Providers (Certbot DNS Plugins)
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_providers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            provider_type TEXT NOT NULL,
            credentials TEXT NOT NULL,
            created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Custom Certs
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS custom_certs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL UNIQUE,
            cert_path TEXT NOT NULL,
            key_path TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Certificates table (for Let's Encrypt)
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS certs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL UNIQUE,
            expires_at INTEGER NOT NULL,
            provider_id INTEGER
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Migration: add provider_id column
    let _ = sqlx::query("ALTER TABLE certs ADD COLUMN provider_id INTEGER")
        .execute(&pool)
        .await;

    // Create the users table (for login), including role
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'viewer',
            created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
            last_login INTEGER
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Migration: add role column (compatibility with existing databases)
    let _ = sqlx::query("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
        .execute(&pool)
        .await;
    let _ = sqlx::query(
        "ALTER TABLE users ADD COLUMN created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))",
    )
    .execute(&pool)
    .await;
    let _ = sqlx::query("ALTER TABLE users ADD COLUMN last_login INTEGER")
        .execute(&pool)
        .await;

    // Create the audit log table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
            user_id INTEGER,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            resource_type TEXT NOT NULL,
            resource_id TEXT,
            details TEXT,
            ip_address TEXT
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Add indexes (faster lookups)
    let _ = sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp);",
    )
    .execute(&pool)
    .await;
    let _ =
        sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_logs_username ON audit_logs (username);")
            .execute(&pool)
            .await;

    // Create the traffic stats table (time series)
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS traffic_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp INTEGER NOT NULL,
            total_requests INTEGER NOT NULL,
            total_bytes INTEGER NOT NULL,
            status_2xx INTEGER NOT NULL,
            status_4xx INTEGER NOT NULL,
            status_5xx INTEGER NOT NULL
        );
        "#,
    )
    .execute(&pool)
    .await?;

    // Add indexes (faster lookups)
    let _ = sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_traffic_stats_timestamp ON traffic_stats (timestamp);",
    )
    .execute(&pool)
    .await;

    Ok(pool)
}

/// Databases from before v1.5 allowed one stream per port (TCP or UDP) and
/// required a forward host. Rebuild the table with the current layout.
async fn migrate_streams_table(pool: &DbPool) -> Result<(), sqlx::Error> {
    let sql: Option<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'streams'",
    )
    .fetch_optional(pool)
    .await?;
    let Some(sql) = sql else { return Ok(()) };
    if sql.contains("UNIQUE(listen_port, protocol)") {
        return Ok(());
    }
    tracing::info!("Upgrading the streams table (one stream per port and protocol)");
    let mut tx = pool.begin().await?;
    for statement in [
        r#"CREATE TABLE streams_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            listen_port INTEGER NOT NULL,
            protocol TEXT NOT NULL DEFAULT 'tcp',
            forward_host TEXT,
            forward_port INTEGER,
            access_list_id INTEGER,
            UNIQUE(listen_port, protocol)
        )"#,
        r#"INSERT INTO streams_new (id, listen_port, protocol, forward_host, forward_port)
           SELECT id, listen_port, lower(protocol), forward_host, forward_port FROM streams"#,
        "DROP TABLE streams",
        "ALTER TABLE streams_new RENAME TO streams",
    ] {
        sqlx::query(statement).execute(&mut *tx).await?;
    }
    tx.commit().await
}
