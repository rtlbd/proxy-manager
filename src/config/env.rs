//! Environment variable lookup for proxy-manager settings.
//!
//! Settings use the `PROXY_MANAGER_` prefix (for example
//! `PROXY_MANAGER_TRUSTED_PROXY_IPS`). The old `PPM_` prefix is still read as a
//! fallback so existing deployments keep working, but it logs a deprecation
//! warning asking for the variable to be renamed.

/// Prefix for all proxy-manager environment variables.
pub const PREFIX: &str = "PROXY_MANAGER_";
/// Deprecated prefix from before the rename.
pub const LEGACY_PREFIX: &str = "PPM_";

/// Reads `PROXY_MANAGER_<name>`, falling back to the deprecated `PPM_<name>`
/// and then to any extra unprefixed names given in `fallbacks`.
pub fn var(name: &str, fallbacks: &[&str]) -> Option<String> {
    let found = lookup(name, fallbacks, |key| std::env::var(key).ok())?;
    if found.key.starts_with(LEGACY_PREFIX) {
        tracing::warn!(
            "Environment variable {} is deprecated; rename it to {}{}",
            found.key,
            PREFIX,
            name
        );
    }
    Some(found.value)
}

#[derive(Debug, PartialEq, Eq)]
struct Found {
    key: String,
    value: String,
}

fn lookup(name: &str, fallbacks: &[&str], get: impl Fn(&str) -> Option<String>) -> Option<Found> {
    let keys = [format!("{PREFIX}{name}"), format!("{LEGACY_PREFIX}{name}")]
        .into_iter()
        .chain(fallbacks.iter().map(|k| (*k).to_string()));
    for key in keys {
        if let Some(value) = get(&key) {
            return Some(Found { key, value });
        }
    }
    None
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
    fn prefers_new_prefix() {
        let get = env(&[
            ("PROXY_MANAGER_BLOCKED_IPS", "1.1.1.1"),
            ("PPM_BLOCKED_IPS", "2.2.2.2"),
            ("BLOCKED_IPS", "3.3.3.3"),
        ]);
        let found = lookup("BLOCKED_IPS", &["BLOCKED_IPS"], get).unwrap();
        assert_eq!(found.key, "PROXY_MANAGER_BLOCKED_IPS");
        assert_eq!(found.value, "1.1.1.1");
    }

    #[test]
    fn falls_back_to_legacy_prefix() {
        let get = env(&[("PPM_BLOCKED_IPS", "2.2.2.2"), ("BLOCKED_IPS", "3.3.3.3")]);
        let found = lookup("BLOCKED_IPS", &["BLOCKED_IPS"], get).unwrap();
        assert_eq!(found.key, "PPM_BLOCKED_IPS");
        assert_eq!(found.value, "2.2.2.2");
    }

    #[test]
    fn falls_back_to_unprefixed_name() {
        let get = env(&[("TRUSTED_PROXY_IPS", "10.0.0.1")]);
        let found = lookup("TRUSTED_PROXY_IPS", &["TRUSTED_PROXY_IPS"], get).unwrap();
        assert_eq!(found.key, "TRUSTED_PROXY_IPS");
    }

    #[test]
    fn missing_returns_none() {
        assert_eq!(lookup("UPSTREAM_BODY_THROTTLE_MS", &[], env(&[])), None);
    }
}
