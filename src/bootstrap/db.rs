use crate::auth;
use crate::config::env;
use crate::db;
use tracing;

const DEFAULT_ADMIN_USERNAME: &str = "admin";
const DEFAULT_ADMIN_PASSWORD: &str = "changeme";

pub async fn init_db(db_url: &str) -> Result<crate::db::DbPool, Box<dyn std::error::Error>> {
    // Ensure database directory exists
    if let Some(path_str) = db_url.strip_prefix("sqlite:") {
        let path_part = path_str.split("?").next().unwrap_or(path_str);
        let path = std::path::Path::new(path_part);
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent)?;
            tracing::info!("📂 Created database directory: {:?}", parent);
        }
    }

    // 2. Initialize the database
    let pool = db::init_db(db_url).await?;

    // Create the initial admin account, only when the database has no users yet.
    // PROXY_MANAGER_ADMIN_USERNAME / PROXY_MANAGER_ADMIN_PASSWORD are used for this
    // first account only; later changes are made in the dashboard.
    if db::count_users(&pool).await? == 0 {
        let username = env::var("ADMIN_USERNAME", &[])
            .map(|u| u.trim().to_string())
            .unwrap_or_else(|| DEFAULT_ADMIN_USERNAME.to_string());
        let password = env::var("ADMIN_PASSWORD", &[]);
        let hash = auth::hash_password(password.as_deref().unwrap_or(DEFAULT_ADMIN_PASSWORD))?;
        db::create_user(&pool, &username, &hash).await?;

        if password.is_some() {
            tracing::info!(
                "👤 Created initial admin user '{}' (password from {}ADMIN_PASSWORD)",
                username,
                env::PREFIX
            );
        } else {
            tracing::warn!(
                "👤 Created initial admin user '{}' with the default password '{}'. Set {}ADMIN_PASSWORD or change the password after logging in.",
                username,
                DEFAULT_ADMIN_PASSWORD,
                env::PREFIX
            );
        }
    }

    Ok(pool)
}
