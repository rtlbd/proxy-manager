//! Diagnostic tools run from the server: DNS lookups, port and HTTP checks,
//! TLS certificate inspection, a Let's Encrypt pre-flight check and a route
//! tester. Each run is limited per user, so the server cannot be used to
//! flood another host.

pub mod dns;
pub mod http;
pub mod port;
pub mod preflight;
pub mod route;
pub mod tls;

use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// What a user may do in a time window.
#[derive(Clone, Copy, Debug)]
pub struct Rate {
    pub max: usize,
    pub per: Duration,
}

/// DNS queries: at most 20 a second and 300 a minute per user.
pub const DNS_PER_SECOND: Rate = Rate {
    max: 20,
    per: Duration::from_secs(1),
};
pub const DNS_PER_MINUTE: Rate = Rate {
    max: 300,
    per: Duration::from_secs(60),
};
/// Port checks, HTTP requests, TLS inspections and pre-flight checks.
pub const RUNS_PER_MINUTE: Rate = Rate {
    max: 30,
    per: Duration::from_secs(60),
};
/// The route tester only reads the configuration.
pub const ROUTES_PER_MINUTE: Rate = Rate {
    max: 120,
    per: Duration::from_secs(60),
};

/// The same run is written to the audit log once per this time, so a DNS
/// lookup repeated 50 times is one entry.
const AUDIT_REPEAT: Duration = Duration::from_secs(60);

/// Per-user limits and the audit log throttle. Kept in memory.
#[derive(Default)]
pub struct ToolsState {
    /// (user id, bucket) -> times of the recent uses
    uses: Mutex<HashMap<(i64, &'static str), VecDeque<Instant>>>,
    /// (user id, what was run) -> when it was last written to the audit log
    audited: Mutex<HashMap<(i64, String), Instant>>,
}

impl ToolsState {
    /// Takes `cost` uses from every limit at once, or none when any of them
    /// would be exceeded. Returns the seconds to wait in that case.
    pub fn take(
        &self,
        user_id: i64,
        bucket: &'static str,
        cost: usize,
        rates: &[Rate],
    ) -> Result<(), u64> {
        self.take_at(Instant::now(), user_id, bucket, cost, rates)
    }

    fn take_at(
        &self,
        now: Instant,
        user_id: i64,
        bucket: &'static str,
        cost: usize,
        rates: &[Rate],
    ) -> Result<(), u64> {
        let longest = rates.iter().map(|r| r.per).max().unwrap_or_default();
        let mut uses = self.uses.lock();
        // Forget users that have been idle, so the map does not grow.
        if uses.len() > 1024 {
            uses.retain(|_, times| times.back().is_some_and(|t| now - *t < longest));
        }
        let times = uses.entry((user_id, bucket)).or_default();
        while times.front().is_some_and(|t| now - *t >= longest) {
            times.pop_front();
        }
        for rate in rates {
            if cost > rate.max {
                return Err(rate.per.as_secs().max(1));
            }
            let recent: Vec<&Instant> = times.iter().filter(|t| now - **t < rate.per).collect();
            if recent.len() + cost > rate.max {
                // The use that has to expire before `cost` more fit.
                let oldest = recent[recent.len() + cost - rate.max - 1];
                let wait = rate.per.saturating_sub(now - *oldest);
                return Err(wait.as_secs_f64().ceil().max(1.0) as u64);
            }
        }
        times.extend(std::iter::repeat_n(now, cost));
        Ok(())
    }

    /// Whether this run should be written to the audit log: not when the same
    /// user ran the same thing within the last minute.
    pub fn should_audit(&self, user_id: i64, what: &str) -> bool {
        self.should_audit_at(Instant::now(), user_id, what)
    }

    fn should_audit_at(&self, now: Instant, user_id: i64, what: &str) -> bool {
        let mut audited = self.audited.lock();
        if audited.len() > 1024 {
            audited.retain(|_, at| now - *at < AUDIT_REPEAT);
        }
        let key = (user_id, what.to_string());
        match audited.get(&key) {
            Some(at) if now - *at < AUDIT_REPEAT => false,
            _ => {
                audited.insert(key, now);
                true
            }
        }
    }
}

/// Shortens text for the audit log and error messages.
pub fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_per_window() {
        let s = ToolsState::default();
        let t0 = Instant::now();
        let rates = [DNS_PER_SECOND, DNS_PER_MINUTE];
        assert!(s.take_at(t0, 1, "dns", 20, &rates).is_ok());
        // The second is full, another user is not affected.
        assert_eq!(s.take_at(t0, 1, "dns", 1, &rates), Err(1));
        assert!(s.take_at(t0, 2, "dns", 1, &rates).is_ok());
        // A second later there is room again.
        let t1 = t0 + Duration::from_secs(1);
        assert!(s.take_at(t1, 1, "dns", 20, &rates).is_ok());
        // Fill the minute: 40 used, 260 more in 13 seconds.
        let mut t = t1;
        for _ in 0..13 {
            t += Duration::from_secs(1);
            assert!(s.take_at(t, 1, "dns", 20, &rates).is_ok());
        }
        t += Duration::from_secs(1);
        let wait = s.take_at(t, 1, "dns", 1, &rates).unwrap_err();
        assert!((1..=60).contains(&wait), "wait {wait}");
        // After the minute has passed since the first uses, there is room.
        assert!(
            s.take_at(t0 + Duration::from_secs(61), 1, "dns", 20, &rates)
                .is_ok()
        );
        // More than a limit at once is never allowed.
        assert!(s.take_at(t0, 3, "dns", 21, &rates).is_err());
    }

    #[test]
    fn a_refused_take_uses_nothing() {
        let s = ToolsState::default();
        let t0 = Instant::now();
        let rates = [RUNS_PER_MINUTE];
        assert!(s.take_at(t0, 1, "run", 29, &rates).is_ok());
        assert!(s.take_at(t0, 1, "run", 2, &rates).is_err());
        assert!(s.take_at(t0, 1, "run", 1, &rates).is_ok());
        assert!(s.take_at(t0, 1, "run", 1, &rates).is_err());
    }

    #[test]
    fn audit_once_a_minute() {
        let s = ToolsState::default();
        let t0 = Instant::now();
        assert!(s.should_audit_at(t0, 1, "dns example.com"));
        assert!(!s.should_audit_at(t0 + Duration::from_secs(5), 1, "dns example.com"));
        assert!(s.should_audit_at(t0, 2, "dns example.com"));
        assert!(s.should_audit_at(t0, 1, "dns example.org"));
        assert!(s.should_audit_at(t0 + Duration::from_secs(61), 1, "dns example.com"));
    }

    #[test]
    fn clipping() {
        assert_eq!(clip("abc", 5), "abc");
        assert_eq!(clip("abcdef", 3), "abc…");
        assert_eq!(clip("বাংলা", 2), "বা…");
    }
}
