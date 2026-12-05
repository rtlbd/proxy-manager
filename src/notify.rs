//! Alerts: forwards that go down or come back (and listeners that cannot
//! start) are sent to a Telegram chat, if one is configured in Settings.
//!
//! Alerts that happen close together are sent as one message.

use crate::db::{self, DbPool};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};

pub const TELEGRAM_API: &str = "https://api.telegram.org";
/// Alerts within this time of the first one go into the same message.
const BATCH_WINDOW: Duration = Duration::from_secs(5);
const MAX_LINES: usize = 40;
/// Telegram allows 4096 characters per message.
const MAX_CHARS: usize = 4000;

pub const KEY_ENABLED: &str = "telegram_enabled";
pub const KEY_TOKEN: &str = "telegram_bot_token";
pub const KEY_CHAT: &str = "telegram_chat_id";

/// The Telegram API address: `PROXY_MANAGER_TELEGRAM_API_URL` (for a
/// self-hosted Bot API server) or the public one.
pub fn api_base() -> String {
    std::env::var("PROXY_MANAGER_TELEGRAM_API_URL")
        .ok()
        .map(|url| url.trim().trim_end_matches('/').to_string())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| TELEGRAM_API.to_string())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TelegramConfig {
    pub enabled: bool,
    pub bot_token: Option<String>,
    pub chat_id: Option<String>,
}

impl TelegramConfig {
    pub async fn load(pool: &DbPool) -> Result<Self, sqlx::Error> {
        Ok(Self {
            enabled: db::get_setting(pool, KEY_ENABLED).await?.as_deref() == Some("1"),
            bot_token: db::get_setting(pool, KEY_TOKEN).await?,
            chat_id: db::get_setting(pool, KEY_CHAT).await?,
        })
    }

    /// The token and chat when alerts are on and both are set.
    pub fn ready(&self) -> Option<(&str, &str)> {
        match (&self.bot_token, &self.chat_id) {
            (Some(token), Some(chat)) if self.enabled => Some((token, chat)),
            _ => None,
        }
    }
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap_or_default()
}

/// Sends one message. The error never contains the bot token.
pub async fn send_telegram(
    client: &reqwest::Client,
    api_base: &str,
    token: &str,
    chat_id: &str,
    text: &str,
) -> Result<(), String> {
    let body = serde_json::json!({
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": true,
    });
    let res = client
        .post(format!("{api_base}/bot{token}/sendMessage"))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        // The URL holds the token: leave it out of the message.
        .map_err(|e| format!("Telegram could not be reached: {}", e.without_url()))?;
    let status = res.status();
    let reply: serde_json::Value = res
        .bytes()
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if status.is_success() && reply["ok"] == true {
        return Ok(());
    }
    let reason = reply["description"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("HTTP {status}"));
    Err(format!("Telegram refused the message: {reason}"))
}

/// The text of an alert message: a header with the server name, then one line per alert.
pub fn compose(hostname: &str, lines: &[String]) -> String {
    let mut text = format!("proxy-manager · {hostname}\n");
    for line in lines {
        if text.chars().count() + line.chars().count() + 1 > MAX_CHARS {
            text.push('…');
            break;
        }
        text.push('\n');
        text.push_str(line);
    }
    text
}

/// Hands alerts to the background sender. Cheap to clone.
#[derive(Clone)]
pub struct Notifier {
    tx: Option<mpsc::Sender<String>>,
}

impl Notifier {
    /// Drops every alert (they are still logged by the caller).
    #[cfg(test)]
    pub fn disabled() -> Self {
        Self { tx: None }
    }

    /// Starts the background sender.
    pub fn start(pool: DbPool) -> Self {
        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(run(pool, api_base(), rx));
        Self { tx: Some(tx) }
    }

    pub fn alert(&self, message: String) {
        if let Some(tx) = &self.tx
            && tx.try_send(message).is_err()
        {
            tracing::debug!("Alert queue is full; alert dropped");
        }
    }

    #[cfg(test)]
    pub fn for_tests() -> (Self, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel(256);
        (Self { tx: Some(tx) }, rx)
    }
}

async fn run(pool: DbPool, api_base: String, mut rx: mpsc::Receiver<String>) {
    let client = http_client();
    let hostname = sysinfo::System::host_name()
        .ok()
        .filter(|h: &String| !h.is_empty())
        .unwrap_or_else(|| "server".into());
    while let Some(first) = rx.recv().await {
        let mut lines = vec![first];
        let deadline = Instant::now() + BATCH_WINDOW;
        while lines.len() < MAX_LINES {
            match timeout_at(deadline, rx.recv()).await {
                Ok(Some(line)) => lines.push(line),
                Ok(None) | Err(_) => break,
            }
        }
        let config = match TelegramConfig::load(&pool).await {
            Ok(config) => config,
            Err(e) => {
                tracing::warn!("Could not read the Telegram settings: {}", e);
                continue;
            }
        };
        let Some((token, chat)) = config.ready() else {
            continue;
        };
        let text = compose(&hostname, &lines);
        match send_telegram(&client, &api_base, token, chat, &text).await {
            Ok(()) => tracing::info!("📨 Sent {} alert(s) to Telegram", lines.len()),
            Err(e) => tracing::warn!("Telegram alert not sent: {}", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_text() {
        let text = compose("edge-1", &["🔴 a".to_string(), "🟢 b".to_string()]);
        assert_eq!(text, "proxy-manager · edge-1\n\n🔴 a\n🟢 b");
        let long: Vec<String> = (0..100)
            .map(|i| format!("{i} {}", "x".repeat(100)))
            .collect();
        let text = compose("h", &long);
        assert!(text.chars().count() <= MAX_CHARS + 1);
        assert!(text.ends_with('…'));
    }

    #[test]
    fn ready_needs_everything() {
        let mut c = TelegramConfig {
            enabled: true,
            bot_token: Some("1:abc".into()),
            chat_id: Some("42".into()),
        };
        assert_eq!(c.ready(), Some(("1:abc", "42")));
        c.enabled = false;
        assert_eq!(c.ready(), None);
        c.enabled = true;
        c.chat_id = None;
        assert_eq!(c.ready(), None);
    }
}
