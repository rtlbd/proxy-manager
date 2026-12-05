//! Health of forward destinations (DNS upstreams and TCP targets) and the
//! choice of which one to use.
//!
//! A destination goes down after [`FAILS_TO_DOWN`] failures in a row, from
//! health checks or real traffic, and comes back after [`OKS_TO_UP`] successes
//! in a row. Each change is logged and sent as an alert.

use crate::notify::Notifier;
use parking_lot::Mutex;
use serde::Serialize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const FAILS_TO_DOWN: u32 = 3;
pub const OKS_TO_UP: u32 = 2;
/// Weight of the newest sample in the latency average.
const LATENCY_WEIGHT: f64 = 0.3;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// How a destination is picked when there are several.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Balance {
    /// The healthy one with the lowest latency.
    #[default]
    Fastest,
    /// Each healthy one in turn.
    RoundRobin,
    /// The first healthy one in the list.
    Failover,
}

impl Balance {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fastest" => Some(Balance::Fastest),
            "round_robin" => Some(Balance::RoundRobin),
            "failover" => Some(Balance::Failover),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Balance::Fastest => "fastest",
            Balance::RoundRobin => "round_robin",
            Balance::Failover => "failover",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Nothing known yet: counts as healthy.
    Unknown,
    Up,
    Down,
}

#[derive(Default)]
struct Inner {
    down: bool,
    known: bool,
    fails: u32,
    oks: u32,
    latency_ms: Option<f64>,
    last_check: Option<u64>,
    last_ok: Option<u64>,
    last_error: Option<String>,
    since: Option<u64>,
    requests: u64,
    failures: u64,
}

/// What the dashboard shows for one destination.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Health {
    pub state: State,
    /// Average response (DNS) or connect (TCP) time.
    pub latency_ms: Option<f64>,
    /// Unix time of the last health check.
    pub last_check: Option<u64>,
    /// Unix time of the last success (check or traffic).
    pub last_ok: Option<u64>,
    /// The last failure, kept until the next success.
    pub last_error: Option<String>,
    /// Unix time of the last change between up and down.
    pub since: Option<u64>,
    /// Queries or connections from clients, and how many of them failed here.
    pub requests: u64,
    pub failures: u64,
}

/// One destination's health. Shared between traffic, health checks and the API.
pub struct Member {
    /// Where it belongs, for alerts, e.g. "DNS forward :53".
    context: String,
    /// The destination, e.g. "10.0.0.5:22" or "tls://1.1.1.1:853".
    pub label: String,
    inner: Mutex<Inner>,
    notifier: Notifier,
}

/// Whether a result came from a health check or from client traffic.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Check,
    Traffic,
}

impl Member {
    pub fn new(context: impl Into<String>, label: impl Into<String>, notifier: Notifier) -> Self {
        Self {
            context: context.into(),
            label: label.into(),
            inner: Mutex::new(Inner::default()),
            notifier,
        }
    }

    pub fn is_down(&self) -> bool {
        self.inner.lock().down
    }

    fn latency(&self) -> Option<f64> {
        self.inner.lock().latency_ms
    }

    pub fn success(&self, took: Duration, source: Source) {
        let now = unix_now();
        let came_back = {
            let mut s = self.inner.lock();
            s.known = true;
            s.fails = 0;
            s.oks = s.oks.saturating_add(1);
            let sample = ms(took);
            s.latency_ms = Some(match s.latency_ms {
                Some(avg) => avg + LATENCY_WEIGHT * (sample - avg),
                None => sample,
            });
            s.last_ok = Some(now);
            s.last_error = None;
            match source {
                Source::Check => s.last_check = Some(now),
                Source::Traffic => s.requests += 1,
            }
            if s.down && s.oks >= OKS_TO_UP {
                s.down = false;
                let was_down = s.since.map(|t| now.saturating_sub(t));
                s.since = Some(now);
                Some((s.latency_ms.unwrap_or(sample), was_down))
            } else {
                None
            }
        };
        if let Some((latency, was_down)) = came_back {
            let after = was_down
                .map(|secs| format!(", down for {}", human_duration(secs)))
                .unwrap_or_default();
            self.announce(format!(
                "🟢 {}: {} is up again ({latency:.0} ms{after})",
                self.context, self.label
            ));
        }
    }

    pub fn failure(&self, error: impl Into<String>, source: Source) {
        let error = error.into();
        let now = unix_now();
        let went_down = {
            let mut s = self.inner.lock();
            s.known = true;
            s.oks = 0;
            s.fails = s.fails.saturating_add(1);
            s.last_error = Some(error.clone());
            match source {
                Source::Check => s.last_check = Some(now),
                Source::Traffic => {
                    s.requests += 1;
                    s.failures += 1;
                }
            }
            if !s.down && s.fails >= FAILS_TO_DOWN {
                s.down = true;
                s.since = Some(now);
                true
            } else {
                false
            }
        };
        if went_down {
            self.announce(format!(
                "🔴 {}: {} is down: {error}",
                self.context, self.label
            ));
        }
    }

    fn announce(&self, message: String) {
        tracing::warn!("{}", message);
        self.notifier.alert(message);
    }

    pub fn health(&self) -> Health {
        let s = self.inner.lock();
        Health {
            state: match (s.known, s.down) {
                (_, true) => State::Down,
                (true, false) => State::Up,
                (false, false) => State::Unknown,
            },
            latency_ms: s.latency_ms.map(|l| (l * 10.0).round() / 10.0),
            last_check: s.last_check,
            last_ok: s.last_ok,
            last_error: s.last_error.clone(),
            since: s.since,
            requests: s.requests,
            failures: s.failures,
        }
    }
}

fn human_duration(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m {}s", secs / 60, secs % 60),
        _ => format!("{}h {}m", secs / 3600, secs % 3600 / 60),
    }
}

/// Destinations of one forward (or one SNI route) and the order to try them.
pub struct Balancer<T> {
    pub balance: Balance,
    pub items: Vec<(T, Arc<Member>)>,
    next: AtomicUsize,
}

impl<T> Balancer<T> {
    pub fn new(balance: Balance, items: Vec<(T, Arc<Member>)>) -> Self {
        Self {
            balance,
            items,
            next: AtomicUsize::new(0),
        }
    }

    /// Every destination, in the order to try them: healthy ones first, as
    /// the balance mode says, then the ones that are down (still worth a try
    /// when nothing else answers).
    pub fn order(&self) -> Vec<&(T, Arc<Member>)> {
        let n = self.items.len();
        if n <= 1 {
            return self.items.iter().collect();
        }
        let down: Vec<bool> = self.items.iter().map(|(_, m)| m.is_down()).collect();
        let (mut healthy, mut sick): (Vec<usize>, Vec<usize>) = (0..n).partition(|i| !down[*i]);
        match self.balance {
            Balance::Failover => {}
            Balance::RoundRobin => {
                // Turns are shared among the healthy ones only, so they stay even.
                let turn = self.next.fetch_add(1, Ordering::Relaxed);
                let group = if healthy.is_empty() {
                    &mut sick
                } else {
                    &mut healthy
                };
                let len = group.len();
                group.rotate_left(turn % len);
            }
            Balance::Fastest => {
                // Unmeasured destinations go after measured ones; ties keep list order.
                let latency: Vec<f64> = self
                    .items
                    .iter()
                    .map(|(_, m)| m.latency().unwrap_or(f64::INFINITY))
                    .collect();
                healthy.sort_by(|a, b| latency[*a].total_cmp(&latency[*b]));
                sick.sort_by(|a, b| latency[*a].total_cmp(&latency[*b]));
            }
        }
        healthy.extend(sick);
        let indexes = healthy;
        indexes.into_iter().map(|i| &self.items[i]).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(label: &str) -> Arc<Member> {
        Arc::new(Member::new("Test", label, Notifier::disabled()))
    }

    fn labels<T>(order: Vec<&(T, Arc<Member>)>) -> Vec<String> {
        order.into_iter().map(|(_, m)| m.label.clone()).collect()
    }

    #[test]
    fn goes_down_after_three_failures_and_up_after_two_successes() {
        let (notifier, mut alerts) = Notifier::for_tests();
        let m = Member::new("DNS forward :53", "udp://10.0.0.1:53", notifier);
        assert_eq!(m.health().state, State::Unknown);
        m.failure("timeout", Source::Check);
        m.failure("timeout", Source::Traffic);
        assert_eq!(m.health().state, State::Up, "two failures are not enough");
        m.failure("timeout", Source::Check);
        let h = m.health();
        assert_eq!(h.state, State::Down);
        assert_eq!(h.last_error.as_deref(), Some("timeout"));
        assert_eq!((h.requests, h.failures), (1, 1));
        let alert = alerts.try_recv().unwrap();
        assert!(
            alert.starts_with("🔴 DNS forward :53: udp://10.0.0.1:53 is down"),
            "{alert}"
        );

        m.success(Duration::from_millis(20), Source::Check);
        assert_eq!(m.health().state, State::Down, "one success is not enough");
        m.success(Duration::from_millis(30), Source::Check);
        let h = m.health();
        assert_eq!(h.state, State::Up);
        assert_eq!(h.last_error, None);
        assert!(h.latency_ms.unwrap() > 20.0 && h.latency_ms.unwrap() < 30.0);
        let alert = alerts.try_recv().unwrap();
        assert!(
            alert.starts_with("🟢 DNS forward :53: udp://10.0.0.1:53 is up again"),
            "{alert}"
        );
        assert!(alerts.try_recv().is_err(), "one alert per change");

        // A success in between resets the count.
        m.failure("x", Source::Check);
        m.failure("x", Source::Check);
        m.success(Duration::from_millis(5), Source::Traffic);
        m.failure("x", Source::Check);
        m.failure("x", Source::Check);
        assert_eq!(m.health().state, State::Up);
    }

    #[test]
    fn failover_keeps_list_order_and_skips_down() {
        let (a, b, c) = (member("a"), member("b"), member("c"));
        let bal = Balancer::new(
            Balance::Failover,
            vec![((), a.clone()), ((), b.clone()), ((), c.clone())],
        );
        assert_eq!(labels(bal.order()), ["a", "b", "c"]);
        for _ in 0..FAILS_TO_DOWN {
            a.failure("down", Source::Check);
        }
        assert_eq!(
            labels(bal.order()),
            ["b", "c", "a"],
            "down ones are tried last"
        );
    }

    #[test]
    fn fastest_prefers_low_latency_and_unmeasured_last() {
        let (a, b, c) = (member("a"), member("b"), member("c"));
        a.success(Duration::from_millis(80), Source::Check);
        c.success(Duration::from_millis(10), Source::Check);
        let bal = Balancer::new(
            Balance::Fastest,
            vec![((), a.clone()), ((), b.clone()), ((), c.clone())],
        );
        assert_eq!(labels(bal.order()), ["c", "a", "b"]);
        for _ in 0..FAILS_TO_DOWN {
            c.failure("down", Source::Check);
        }
        assert_eq!(labels(bal.order()), ["a", "b", "c"]);
    }

    #[test]
    fn round_robin_rotates_over_healthy_ones() {
        let (a, b, c) = (member("a"), member("b"), member("c"));
        let bal = Balancer::new(
            Balance::RoundRobin,
            vec![((), a.clone()), ((), b.clone()), ((), c.clone())],
        );
        let firsts: Vec<String> = (0..6).map(|_| labels(bal.order())[0].clone()).collect();
        assert_eq!(firsts, ["a", "b", "c", "a", "b", "c"]);
        for _ in 0..FAILS_TO_DOWN {
            b.failure("down", Source::Check);
        }
        let firsts: Vec<String> = (0..6).map(|_| labels(bal.order())[0].clone()).collect();
        assert_eq!(
            firsts,
            ["a", "c", "a", "c", "a", "c"],
            "even turns without b"
        );
    }

    #[test]
    fn balance_names() {
        for b in [Balance::Fastest, Balance::RoundRobin, Balance::Failover] {
            assert_eq!(Balance::parse(b.as_str()), Some(b));
        }
        assert_eq!(Balance::parse("random"), None);
        assert_eq!(human_duration(42), "42s");
        assert_eq!(human_duration(125), "2m 5s");
        assert_eq!(human_duration(3720), "1h 2m");
    }
}
