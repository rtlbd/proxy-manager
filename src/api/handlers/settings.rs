//! Settings: Telegram alerts (admin only).

use crate::api::{
    ApiState,
    types::{TelegramSettingsReq, TelegramSettingsRes},
};
use crate::auth::Claims;
use crate::db;
use crate::error::AppError;
use crate::notify::{self, KEY_CHAT, KEY_ENABLED, KEY_TOKEN, TelegramConfig};
use axum::extract::{Json, State};

fn require_admin(claims: &Claims) -> Result<(), AppError> {
    if claims.is_admin() {
        Ok(())
    } else {
        Err(AppError::Forbidden("Admin access required".to_string()))
    }
}

/// A bot token from @BotFather looks like `123456789:AA...`.
fn valid_token(token: &str) -> bool {
    match token.split_once(':') {
        Some((id, secret)) => {
            !id.is_empty()
                && id.len() <= 20
                && id.bytes().all(|b| b.is_ascii_digit())
                && (20..=100).contains(&secret.len())
                && secret
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }
        None => false,
    }
}

/// A chat id is a number (negative for groups) or a public @channelname.
fn valid_chat(chat: &str) -> bool {
    if let Some(name) = chat.strip_prefix('@') {
        return (4..=64).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    let digits = chat.strip_prefix('-').unwrap_or(chat);
    !digits.is_empty() && digits.len() <= 20 && digits.bytes().all(|b| b.is_ascii_digit())
}

fn settings_res(config: &TelegramConfig) -> TelegramSettingsRes {
    TelegramSettingsRes {
        enabled: config.enabled,
        chat_id: config.chat_id.clone(),
        token_set: config.bot_token.is_some(),
        token_hint: config
            .bot_token
            .as_deref()
            .and_then(|t| t.split_once(':'))
            .map(|(id, _)| format!("{id}:…")),
    }
}

/// The settings with the changes asked for. An empty token keeps the saved one.
fn merged(saved: TelegramConfig, req: &TelegramSettingsReq) -> Result<TelegramConfig, AppError> {
    let token = req
        .bot_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());
    if let Some(token) = token
        && !valid_token(token)
    {
        return Err(AppError::BadRequest(
            "The bot token should look like 123456789:AAF... (from @BotFather)".into(),
        ));
    }
    let chat = req
        .chat_id
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty());
    if let Some(chat) = chat
        && !valid_chat(chat)
    {
        return Err(AppError::BadRequest(
            "The chat id should be a number like 123456789 or -1001234567890, or @channelname"
                .into(),
        ));
    }
    Ok(TelegramConfig {
        enabled: req.enabled,
        bot_token: token.map(str::to_string).or(saved.bot_token),
        chat_id: chat.map(str::to_string),
    })
}

pub async fn get_telegram_settings(
    claims: Claims,
    State(state): State<ApiState>,
) -> Result<Json<TelegramSettingsRes>, AppError> {
    require_admin(&claims)?;
    let config = TelegramConfig::load(&state.db_pool).await?;
    Ok(Json(settings_res(&config)))
}

pub async fn save_telegram_settings(
    claims: Claims,
    State(state): State<ApiState>,
    Json(req): Json<TelegramSettingsReq>,
) -> Result<Json<TelegramSettingsRes>, AppError> {
    require_admin(&claims)?;
    let saved = TelegramConfig::load(&state.db_pool).await?;
    let token_changed = req
        .bot_token
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty());
    let config = merged(saved, &req)?;
    if config.enabled && (config.bot_token.is_none() || config.chat_id.is_none()) {
        return Err(AppError::BadRequest(
            "Alerts need both a bot token and a chat id".into(),
        ));
    }
    db::set_settings(
        &state.db_pool,
        &[
            (KEY_ENABLED, Some(if config.enabled { "1" } else { "0" })),
            (KEY_TOKEN, config.bot_token.as_deref()),
            (KEY_CHAT, config.chat_id.as_deref()),
        ],
    )
    .await?;
    let _ = db::insert_audit_log(
        &state.db_pool,
        &claims.sub,
        Some(claims.user_id),
        "update",
        "settings",
        Some("telegram"),
        Some(&format!(
            "enabled={}, chat_id={}, bot_token={}",
            config.enabled,
            config.chat_id.as_deref().unwrap_or("-"),
            if token_changed {
                "changed"
            } else {
                "unchanged"
            }
        )),
        None,
    )
    .await;
    Ok(Json(settings_res(&config)))
}

/// Sends a test message with the settings in the form (the saved token when
/// the form leaves it empty), whether or not alerts are turned on.
pub async fn test_telegram_settings(
    claims: Claims,
    State(state): State<ApiState>,
    Json(req): Json<TelegramSettingsReq>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_admin(&claims)?;
    let saved = TelegramConfig::load(&state.db_pool).await?;
    let config = merged(saved, &req)?;
    let (Some(token), Some(chat)) = (config.bot_token.as_deref(), config.chat_id.as_deref()) else {
        return Err(AppError::BadRequest(
            "Give a bot token and a chat id first".into(),
        ));
    };
    let hostname = sysinfo::System::host_name()
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "server".into());
    let text = notify::compose(
        &hostname,
        &["✅ Test message: alerts will arrive in this chat.".to_string()],
    );
    notify::send_telegram(
        &notify::http_client(),
        &notify::api_base(),
        token,
        chat,
        &text,
    )
    .await
    .map_err(AppError::BadRequest)?;
    Ok(Json(serde_json::json!({ "sent": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_and_chats() {
        assert!(valid_token("123456789:AAFabcdefghijklmnopqrstuvwxyz_-01"));
        assert!(!valid_token("123456789"));
        assert!(!valid_token("abc:AAFabcdefghijklmnopqrstuvwxyz"));
        assert!(!valid_token("123:short"));
        assert!(!valid_token("123:AAFabcdefghijklmnopqrst uvwxyz"));
        assert!(!valid_token("123:AAFabcdefghijklmnopqrstuvwxyz/x"));

        assert!(valid_chat("123456789"));
        assert!(valid_chat("-1001234567890"));
        assert!(valid_chat("@my_channel"));
        assert!(!valid_chat("@ab"));
        assert!(!valid_chat("-"));
        assert!(!valid_chat("12a"));
        assert!(!valid_chat("@bad-name"));
    }

    #[test]
    fn empty_token_keeps_saved() {
        let saved = TelegramConfig {
            enabled: false,
            bot_token: Some("1:AAFabcdefghijklmnopqrstuvwxyz".into()),
            chat_id: Some("42".into()),
        };
        let req = TelegramSettingsReq {
            enabled: true,
            bot_token: Some("  ".into()),
            chat_id: Some(" 43 ".into()),
        };
        let c = merged(saved.clone(), &req).unwrap();
        assert!(c.enabled);
        assert_eq!(c.bot_token, saved.bot_token);
        assert_eq!(c.chat_id.as_deref(), Some("43"));
        let res = settings_res(&c);
        assert_eq!(res.token_hint.as_deref(), Some("1:…"));
        assert!(res.token_set);

        let req = TelegramSettingsReq {
            enabled: false,
            bot_token: None,
            chat_id: None,
        };
        assert_eq!(merged(saved, &req).unwrap().chat_id, None);
    }
}
