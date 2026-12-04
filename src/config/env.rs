//! Environment variable lookup for proxy-manager settings.
//!
//! Settings use the `PROXY_MANAGER_` prefix (for example
//! `PROXY_MANAGER_TRUSTED_PROXY_IPS`). Empty or whitespace-only values are
//! treated as unset, so blank lines in a `.env` file do not override defaults.

/// Prefix for all proxy-manager environment variables.
pub const PREFIX: &str = "PROXY_MANAGER_";

/// Reads `PROXY_MANAGER_<name>`, falling back to any extra unprefixed names
/// given in `fallbacks`.
pub fn var(name: &str, fallbacks: &[&str]) -> Option<String> {
    lookup(name, fallbacks, read)
}

/// Reads an unprefixed variable such as `JWT_SECRET`, treating empty values as unset.
pub fn plain(key: &str) -> Option<String> {
    read(key)
}

fn read(key: &str) -> Option<String> {
    non_empty(std::env::var(key).ok())
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

fn lookup(name: &str, fallbacks: &[&str], get: impl Fn(&str) -> Option<String>) -> Option<String> {
    std::iter::once(format!("{PREFIX}{name}"))
        .chain(fallbacks.iter().map(|k| (*k).to_string()))
        .find_map(|key| get(&key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn prefers_prefixed_name() {
        let get = env(&[
            ("PROXY_MANAGER_BLOCKED_IPS", "1.1.1.1"),
            ("BLOCKED_IPS", "3.3.3.3"),
        ]);
        assert_eq!(
            lookup("BLOCKED_IPS", &["BLOCKED_IPS"], get).as_deref(),
            Some("1.1.1.1")
        );
    }

    #[test]
    fn falls_back_to_unprefixed_name() {
        let get = env(&[("TRUSTED_PROXY_IPS", "10.0.0.1")]);
        assert_eq!(
            lookup("TRUSTED_PROXY_IPS", &["TRUSTED_PROXY_IPS"], get).as_deref(),
            Some("10.0.0.1")
        );
    }

    #[test]
    fn ignores_old_ppm_prefix() {
        let get = env(&[("PPM_BLOCKED_IPS", "2.2.2.2")]);
        assert_eq!(lookup("BLOCKED_IPS", &["BLOCKED_IPS"], get), None);
    }

    #[test]
    fn empty_values_count_as_unset() {
        assert_eq!(non_empty(Some("x".into())).as_deref(), Some("x"));
        assert_eq!(non_empty(Some(String::new())), None);
        assert_eq!(non_empty(Some("   ".into())), None);
        assert_eq!(non_empty(None), None);
    }

    #[test]
    fn missing_returns_none() {
        assert_eq!(lookup("UPSTREAM_BODY_THROTTLE_MS", &[], env(&[])), None);
    }
}
