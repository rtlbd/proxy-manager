//! Opens the listening ports of streams and DNS forwards in the host firewall,
//! and closes them again when the forward is stopped or deleted.
//!
//! Only rules that carry the comment [`COMMENT`] are ever added or removed:
//! the firewall's own rules are read but never changed. A packet must get past
//! every input chain that the kernel runs, so each layer that would drop it is
//! handled on its own:
//!
//! * iptables (the nf_tables backend, and the legacy backend when it holds
//!   rules). With ufw, rules go at the end of `ufw-user-input`, after the
//!   user's own allow/deny rules. Otherwise they go into `INPUT` just before
//!   its first catch-all DROP/REJECT, or at the end when its policy is DROP.
//! * nftables chains on the input hook (families `ip` and `inet`), in the same
//!   place: before the first catch-all drop/reject, or at the end with a drop
//!   policy.
//!
//! A layer that lets everything in needs no rule. The rules live only in the
//! kernel: they are added again after a reboot or a `ufw reload` by the next
//! sync (at start and every [`RESYNC`]), and the ones left from an earlier run
//! are removed when their port is no longer listening.
//!
//! Listeners bind IPv4 (`0.0.0.0`), so iptables rules are IPv4 only; nftables
//! `inet` rules match both.

use super::{ListenKey, Proto};
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Notify;
use tokio::time::timeout;

/// Marks the rules this program owns.
pub const COMMENT: &str = "proxy-manager";
/// How often the rules are checked again (they vanish on `ufw reload`).
pub const RESYNC: Duration = Duration::from_secs(30);
/// Longest time one firewall command may take.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// Seconds iptables waits for the xtables lock held by another program.
const XTABLES_WAIT: &str = "5";
const UFW_CHAIN: &str = "ufw-user-input";

/// Set with `PROXY_MANAGER_FIREWALL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Open the forwards' ports (the default).
    Auto,
    /// Do not open ports; rules added earlier are removed.
    Off,
}

impl Mode {
    pub fn parse(value: Option<&str>) -> Result<Self, String> {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            None | Some("auto" | "on" | "true" | "yes" | "1" | "enabled") => Ok(Mode::Auto),
            Some("off" | "false" | "no" | "0" | "disabled") => Ok(Mode::Off),
            Some(other) => Err(other.to_string()),
        }
    }

    pub fn from_env() -> Self {
        let value = crate::config::env::var("FIREWALL", &[]);
        Mode::parse(value.as_deref()).unwrap_or_else(|bad| {
            tracing::warn!("⚠️ PROXY_MANAGER_FIREWALL={bad} is not auto or off; using auto");
            Mode::Auto
        })
    }
}

/// Outcome of the last sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Not checked yet.
    Pending,
    /// Rules are in place (or no firewall blocks the ports).
    Ok,
    /// The firewall could not be read, e.g. without the NET_ADMIN capability.
    Unavailable,
    /// The firewall was read but a change failed.
    Error,
    /// Turned off with `PROXY_MANAGER_FIREWALL=off`.
    Off,
}

/// A chain this program puts rules in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LayerStatus {
    /// `ufw`, `iptables` or `nftables`.
    pub kind: &'static str,
    /// Where the rules go, e.g. `iptables-nft ufw-user-input` or `nft inet filter input`.
    pub chain: String,
    /// Ports allowed there, e.g. `853/tcp`.
    pub ports: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FirewallStatus {
    pub mode: Mode,
    pub state: State,
    pub message: Option<String>,
    /// Empty with state `ok`: nothing blocks incoming connections.
    pub layers: Vec<LayerStatus>,
    /// Ports that should be open (the running listeners).
    pub ports: Vec<String>,
    /// Unix time of the last sync.
    pub checked_at: Option<u64>,
}

/// Keeps the firewall in step with the running listeners.
pub struct Firewall {
    mode: Mode,
    status: Mutex<FirewallStatus>,
    wake: Notify,
    /// One sync at a time.
    running: tokio::sync::Mutex<()>,
    /// The last error that was logged, so a lasting problem is logged once.
    logged: Mutex<Option<String>>,
}

impl Firewall {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            status: Mutex::new(FirewallStatus {
                mode,
                state: if mode == Mode::Off {
                    State::Off
                } else {
                    State::Pending
                },
                message: None,
                layers: Vec::new(),
                ports: Vec::new(),
                checked_at: None,
            }),
            wake: Notify::new(),
            running: tokio::sync::Mutex::new(()),
            logged: Mutex::new(None),
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn status(&self) -> FirewallStatus {
        self.status.lock().clone()
    }

    /// Asks the background loop to sync soon.
    pub fn request_sync(&self) {
        self.wake.notify_one();
    }

    /// Waits for a sync request or the next periodic check.
    pub async fn wait(&self) {
        tokio::select! {
            () = self.wake.notified() => {}
            () = tokio::time::sleep(RESYNC) => {}
        }
    }

    /// Makes the firewall allow exactly `ports` (with mode `off`: none, once).
    pub async fn sync(&self, ports: &[ListenKey]) {
        let _one = self.running.lock().await;
        let mut wanted: Vec<ListenKey> = if self.mode == Mode::Off {
            Vec::new()
        } else {
            ports.to_vec()
        };
        wanted.sort_by_key(|k| (k.port, k.proto.as_str()));
        wanted.dedup();
        let result = apply(&wanted).await;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .ok();
        let (state, message, layers) = match (self.mode, result) {
            (Mode::Off, Ok(_)) => (State::Off, None, Vec::new()),
            // Cleaning up is best effort: without access there is nothing to clean.
            (Mode::Off, Err(e)) => {
                tracing::debug!("Firewall cleanup skipped: {}", e.message);
                (State::Off, None, Vec::new())
            }
            (Mode::Auto, Ok(report)) => {
                let state = if report.errors.is_empty() {
                    State::Ok
                } else {
                    State::Error
                };
                let message = (!report.errors.is_empty()).then(|| report.errors.join("; "));
                (state, message, report.layers)
            }
            (Mode::Auto, Err(e)) => (e.state, Some(e.message), Vec::new()),
        };
        self.log(state, message.as_deref());
        let mut layers = layers;
        for layer in &mut layers {
            layer.ports.sort_by_key(|p| {
                let (port, proto) = p.split_once('/').unwrap_or((p, ""));
                (port.parse::<u16>().unwrap_or(0), proto.to_string())
            });
        }
        let pairs = |layers: &[LayerStatus]| -> HashSet<(String, String)> {
            layers
                .iter()
                .flat_map(|l| l.ports.iter().map(|p| (l.chain.clone(), p.clone())))
                .collect()
        };
        let mut status = self.status.lock();
        let (before, after) = (pairs(&status.layers), pairs(&layers));
        for (chain, port) in after.difference(&before) {
            tracing::info!("🔓 Firewall: allowed {} ({})", port, chain);
        }
        for (chain, port) in before.difference(&after) {
            tracing::info!("🔒 Firewall: removed {} ({})", port, chain);
        }
        *status = FirewallStatus {
            mode: self.mode,
            state,
            message,
            layers,
            ports: wanted.iter().map(ToString::to_string).collect(),
            checked_at: now,
        };
    }

    fn log(&self, state: State, message: Option<&str>) {
        let mut logged = self.logged.lock();
        match (state, message) {
            (State::Unavailable | State::Error, Some(m)) => {
                if logged.as_deref() != Some(m) {
                    tracing::warn!("⚠️ Firewall: {}", m);
                    *logged = Some(m.to_string());
                }
            }
            _ => {
                if logged.take().is_some() {
                    tracing::info!("✅ Firewall: working again");
                }
            }
        }
    }
}

/// A sync that could not read any firewall.
struct Failure {
    state: State,
    message: String,
}

#[derive(Default)]
struct Report {
    layers: Vec<LayerStatus>,
    errors: Vec<String>,
}

// ---------------------------------------------------------------------------
// Running commands

#[derive(Debug)]
struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
}

#[derive(Debug)]
enum RunError {
    /// The program is not installed.
    Missing,
    Failed(String),
}

async fn run(program: &str, args: &[&str], stdin: Option<&str>) -> Result<Output, RunError> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env("LC_ALL", "C")
        .stdin(if stdin.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            RunError::Missing
        } else {
            RunError::Failed(format!("{program}: {e}"))
        }
    })?;
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(input.as_bytes())
            .await
            .map_err(|e| RunError::Failed(format!("{program}: {e}")))?;
    }
    let out = timeout(COMMAND_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| RunError::Failed(format!("{program} did not answer in time")))?
        .map_err(|e| RunError::Failed(format!("{program}: {e}")))?;
    Ok(Output {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
    })
}

fn denied(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("permission denied") || s.contains("operation not permitted")
}

const NO_ACCESS: &str = "proxy-manager may not change the firewall (Operation not permitted). \
     Run it as root; with Docker, use network_mode: host and cap_add: [NET_ADMIN].";

// ---------------------------------------------------------------------------
// The sync

async fn apply(wanted: &[ListenKey]) -> Result<Report, Failure> {
    let mut report = Report::default();
    let mut readable = 0;
    let mut no_access = false;
    let mut missing = 0;

    // iptables, nf_tables backend.
    let nft_iptables = Iptables::nft();
    let mut iptables_nft_read = false;
    match nft_iptables.sync(wanted, &mut report).await {
        Ok(()) => {
            readable += 1;
            iptables_nft_read = true;
        }
        Err(LayerError::Missing) => missing += 1,
        Err(LayerError::Denied) => no_access = true,
        Err(LayerError::Skip) => {}
        Err(LayerError::Failed(e)) => report.errors.push(e),
    }

    // iptables, legacy backend: only when its filter table is in use, so that
    // listing it does not load the legacy modules.
    if legacy_filter_in_use() {
        match Iptables::legacy().sync(wanted, &mut report).await {
            Ok(()) => readable += 1,
            Err(LayerError::Missing) => report.errors.push(
                "the legacy iptables filter table is in use but iptables-legacy is not installed"
                    .into(),
            ),
            Err(LayerError::Denied) => no_access = true,
            Err(LayerError::Skip) => {}
            Err(LayerError::Failed(e)) => report.errors.push(e),
        }
    }

    // Native nftables chains.
    match sync_nft(wanted, iptables_nft_read, &mut report).await {
        Ok(()) => readable += 1,
        Err(LayerError::Missing) => missing += 1,
        Err(LayerError::Denied) => no_access = true,
        Err(LayerError::Skip) => {}
        Err(LayerError::Failed(e)) => report.errors.push(e),
    }

    if readable == 0 {
        let message = if no_access {
            NO_ACCESS.to_string()
        } else if missing == 2 && report.errors.is_empty() {
            "Neither nft nor iptables is installed, so the firewall cannot be read.".to_string()
        } else {
            report.errors.join("; ")
        };
        return Err(Failure {
            state: if report.errors.is_empty() || no_access {
                State::Unavailable
            } else {
                State::Error
            },
            message,
        });
    }
    if no_access {
        report.errors.push(NO_ACCESS.into());
    }
    Ok(report)
}

#[derive(Debug)]
enum LayerError {
    Missing,
    Denied,
    /// Not this layer's business (e.g. a table another tool owns).
    Skip,
    Failed(String),
}

fn legacy_filter_in_use() -> bool {
    std::fs::read_to_string("/proc/net/ip_tables_names")
        .map(|names| names.lines().any(|n| n.trim() == "filter"))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// iptables

/// One iptables backend, found as `iptables-nft` / `iptables-legacy` or
/// through the multi-call binary.
struct Iptables {
    label: &'static str,
    programs: [(&'static str, &'static [&'static str]); 2],
}

impl Iptables {
    fn nft() -> Self {
        Self {
            label: "iptables-nft",
            programs: [("iptables-nft", &[]), ("xtables-nft-multi", &["iptables"])],
        }
    }

    fn legacy() -> Self {
        Self {
            label: "iptables-legacy",
            programs: [
                ("iptables-legacy", &[]),
                ("xtables-legacy-multi", &["iptables"]),
            ],
        }
    }

    async fn run(&self, args: &[&str]) -> Result<Output, LayerError> {
        for (program, prefix) in &self.programs {
            let mut all: Vec<&str> = prefix.to_vec();
            all.extend_from_slice(args);
            match run(program, &all, None).await {
                Ok(out) => return Ok(out),
                Err(RunError::Missing) => continue,
                Err(RunError::Failed(e)) => return Err(LayerError::Failed(e)),
            }
        }
        Err(LayerError::Missing)
    }

    async fn read(&self) -> Result<IptState, LayerError> {
        let out = self
            .run(&["-w", XTABLES_WAIT, "-t", "filter", "-S"])
            .await?;
        if !out.ok {
            if denied(&out.stderr) {
                return Err(LayerError::Denied);
            }
            // A table made with nft that iptables cannot show is nftables' business.
            if out.stderr.contains("incompatible") {
                return Err(LayerError::Skip);
            }
            return Err(LayerError::Failed(format!(
                "{} -S failed: {}",
                self.label, out.stderr
            )));
        }
        Ok(parse_iptables(&out.stdout))
    }

    async fn change(&self, args: &[String]) -> Result<(), String> {
        let mut all: Vec<&str> = vec!["-w", XTABLES_WAIT, "-t", "filter"];
        all.extend(args.iter().map(String::as_str));
        match self.run(&all).await {
            Ok(out) if out.ok => Ok(()),
            Ok(out) => Err(format!("{} {}: {}", self.label, args.join(" "), out.stderr)),
            Err(e) => Err(format!("{} {}: {e:?}", self.label, args.join(" "))),
        }
    }

    async fn sync(&self, wanted: &[ListenKey], report: &mut Report) -> Result<(), LayerError> {
        let state = self.read().await?;
        let plan = plan_iptables(&state, wanted);
        let mut errors = Vec::new();
        for args in &plan.delete {
            if let Err(e) = self.change(args).await {
                errors.push(e);
            }
        }
        // Positions move when rules are deleted, so read again before adding.
        let plan = if plan.delete.is_empty() {
            plan
        } else {
            plan_iptables(&self.read().await?, wanted)
        };
        for args in &plan.add {
            if let Err(e) = self.change(args).await {
                errors.push(e);
            }
        }
        if let Some(target) = &plan.target {
            let state = self.read().await?;
            report.layers.push(LayerStatus {
                kind: if target.chain == UFW_CHAIN {
                    "ufw"
                } else {
                    "iptables"
                },
                chain: format!("{} {}", self.label, target.chain),
                ports: state
                    .ours
                    .iter()
                    .filter(|r| r.chain == target.chain)
                    .filter_map(|r| r.key.map(|k| k.to_string()))
                    .collect(),
            });
        }
        report.errors.extend(errors);
        Ok(())
    }
}

/// The filter table as `iptables -S` shows it.
#[derive(Debug, Default)]
struct IptState {
    chains: HashSet<String>,
    input_policy: String,
    /// The arguments of each `-A INPUT` rule, in order.
    input: Vec<Vec<String>>,
    /// The arguments of every rule, per chain.
    rules: HashMap<String, Vec<Vec<String>>>,
    ours: Vec<OwnRule>,
}

#[derive(Debug)]
struct OwnRule {
    chain: String,
    key: Option<ListenKey>,
    /// The rule as `-A <chain> ...`.
    words: Vec<String>,
    /// Position in its chain, from 0.
    index: usize,
    /// No rule of someone else's comes after it in its chain.
    trailing: bool,
}

fn parse_iptables(text: &str) -> IptState {
    let mut state = IptState::default();
    let mut counts: HashMap<String, usize> = HashMap::new();
    // The position of the last rule that is not ours, per chain.
    let mut last_foreign: HashMap<String, usize> = HashMap::new();
    for line in text.lines() {
        let words = split_words(line);
        match words.first().map(String::as_str) {
            Some("-P") if words.len() >= 3 => {
                state.chains.insert(words[1].clone());
                if words[1] == "INPUT" {
                    state.input_policy = words[2].clone();
                }
            }
            Some("-N") if words.len() >= 2 => {
                state.chains.insert(words[1].clone());
            }
            Some("-A") if words.len() >= 2 => {
                let chain = words[1].clone();
                let count = counts.entry(chain.clone()).or_default();
                let index = *count;
                *count += 1;
                if has_comment(&words[2..]) {
                    state.ours.push(OwnRule {
                        key: own_key(&words[2..]),
                        chain: chain.clone(),
                        words: words.clone(),
                        index,
                        trailing: true,
                    });
                } else {
                    last_foreign.insert(chain.clone(), index);
                }
                if chain == "INPUT" {
                    state.input.push(words[2..].to_vec());
                }
                state
                    .rules
                    .entry(chain.clone())
                    .or_default()
                    .push(words[2..].to_vec());
            }
            _ => {}
        }
    }
    for rule in &mut state.ours {
        rule.trailing = last_foreign
            .get(&rule.chain)
            .is_none_or(|last| *last < rule.index);
    }
    state
}

/// Splits an `iptables -S` line into words; double quotes group words.
fn split_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                in_word = true;
            }
            '\\' if quoted => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            c if c.is_whitespace() && !quoted => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            c => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(word);
    }
    words
}

fn has_comment(args: &[String]) -> bool {
    args.windows(2)
        .any(|w| w[0] == "--comment" && w[1] == COMMENT)
}

/// The port and protocol of one of our rules.
fn own_key(args: &[String]) -> Option<ListenKey> {
    let value = |flag: &str| {
        args.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].as_str())
    };
    let proto = Proto::parse(value("-p")?)?;
    let port = value("--dport")?.parse().ok()?;
    let accepts = value("-j") == Some("ACCEPT");
    accepts.then_some(ListenKey::new(port, proto))
}

/// Whether an INPUT rule drops or rejects everything that reaches it.
fn is_catch_all(args: &[String]) -> bool {
    matches!(
        without_comment(args).as_slice(),
        ["-j", "DROP"] | ["-j", "REJECT"] | ["-j", "REJECT", "--reject-with", _]
    )
}

/// The rule's arguments without its comment (which does not change what it matches).
fn without_comment(args: &[String]) -> Vec<&str> {
    let mut rest: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        // A comment does not narrow what the rule matches.
        if args[i] == "-m" && args.get(i + 1).map(String::as_str) == Some("comment") {
            i += 2;
            continue;
        }
        if args[i] == "--comment" {
            i += 2;
            continue;
        }
        rest.push(args[i].as_str());
        i += 1;
    }
    rest
}

/// How deep jumps into other chains are followed.
const MAX_JUMPS: usize = 5;

/// Whether everything that reaches this rule is dropped: a catch-all
/// DROP/REJECT, or an unconditional jump to a chain that has one (e.g.
/// `-A INPUT -j my-firewall`, where `my-firewall` ends with `-j DROP`).
fn blocks_all(state: &IptState, args: &[String], depth: usize) -> bool {
    if is_catch_all(args) {
        return true;
    }
    let Some(chain) = unconditional_jump(args) else {
        return false;
    };
    depth < MAX_JUMPS
        && state
            .rules
            .get(chain)
            .is_some_and(|rules| rules.iter().any(|r| blocks_all(state, r, depth + 1)))
}

/// The chain an unconditional `-j CHAIN` / `-g CHAIN` rule goes to.
fn unconditional_jump(args: &[String]) -> Option<&str> {
    let rest = without_comment(args);
    match rest.as_slice() {
        ["-j" | "-g", chain] if !BUILTIN_TARGETS.contains(chain) => Some(chain),
        _ => None,
    }
}

const BUILTIN_TARGETS: &[&str] = &[
    "ACCEPT", "DROP", "REJECT", "RETURN", "LOG", "QUEUE", "NFQUEUE",
];

#[derive(Debug, PartialEq, Eq)]
struct Target {
    chain: String,
    /// 1-based position for `-I`; `None` appends.
    position: Option<usize>,
}

/// Where new rules go, or `None` when nothing in this table blocks input.
fn iptables_target(state: &IptState) -> Option<Target> {
    if state.chains.contains(UFW_CHAIN) {
        return Some(Target {
            chain: UFW_CHAIN.into(),
            position: None,
        });
    }
    if let Some(i) = state.input.iter().position(|r| blocks_all(state, r, 0)) {
        return Some(Target {
            chain: "INPUT".into(),
            position: Some(i + 1),
        });
    }
    (state.input_policy == "DROP").then(|| Target {
        chain: "INPUT".into(),
        position: None,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct IptPlan {
    target: Option<Target>,
    delete: Vec<Vec<String>>,
    add: Vec<Vec<String>>,
}

fn rule_args(key: ListenKey) -> Vec<String> {
    [
        "-p",
        key.proto.as_str(),
        "--dport",
        &key.port.to_string(),
        "-m",
        "comment",
        "--comment",
        COMMENT,
        "-j",
        "ACCEPT",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

fn plan_iptables(state: &IptState, wanted: &[ListenKey]) -> IptPlan {
    let target = iptables_target(state);
    let mut kept = HashSet::new();
    let mut delete = Vec::new();
    for rule in &state.ours {
        // Appended rules stay after the user's own rules (so a deny added
        // later still wins); inserted ones stay before the catch-all.
        let in_place = |t: &Target| match t.position {
            Some(p) => rule.index + 1 < p,
            None => rule.trailing,
        };
        let keep = match (&target, rule.key) {
            (Some(t), Some(key)) => {
                t.chain == rule.chain && in_place(t) && wanted.contains(&key) && kept.insert(key)
            }
            _ => false,
        };
        if !keep {
            let mut args = rule.words.clone();
            args[0] = "-D".into();
            delete.push(args);
        }
    }
    let mut add = Vec::new();
    if let Some(t) = &target {
        for key in wanted {
            if kept.contains(key) {
                continue;
            }
            let mut args = match t.position {
                Some(p) => vec!["-I".to_string(), t.chain.clone(), p.to_string()],
                None => vec!["-A".to_string(), t.chain.clone()],
            };
            args.extend(rule_args(*key));
            add.push(args);
        }
    }
    IptPlan {
        target,
        delete,
        add,
    }
}

// ---------------------------------------------------------------------------
// nftables

#[derive(Debug, PartialEq, Eq)]
struct NftChain {
    family: String,
    table: String,
    name: String,
    policy_drop: bool,
    rules: Vec<NftRule>,
}

#[derive(Debug, PartialEq, Eq)]
struct NftRule {
    handle: u64,
    catch_all: bool,
    /// `Some` for our rules: the port they allow (if it can be read).
    ours: Option<Option<ListenKey>>,
}

/// The input-hook filter chains in `nft -j list ruleset`. With
/// `skip_iptables`, the `ip filter` table is left to iptables.
fn parse_nft(json: &Value, skip_iptables: bool) -> Vec<NftChain> {
    let items = json
        .get("nftables")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let text = |v: &Value, k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    // Every chain's rules, to follow jumps: (family, table, chain) -> rules.
    let mut all: NftRules = HashMap::new();
    for rule in items.iter().filter_map(|i| i.get("rule")) {
        let Some(handle) = rule.get("handle").and_then(Value::as_u64) else {
            continue;
        };
        let exprs = rule
            .get("expr")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        all.entry((
            text(rule, "family"),
            text(rule, "table"),
            text(rule, "chain"),
        ))
        .or_default()
        .push((handle, exprs, text(rule, "comment")));
    }
    let mut chains = Vec::new();
    for chain in items.iter().filter_map(|i| i.get("chain")) {
        let (family, table, name) = (
            text(chain, "family"),
            text(chain, "table"),
            text(chain, "name"),
        );
        if text(chain, "hook") != "input"
            || text(chain, "type") != "filter"
            || !matches!(family.as_str(), "ip" | "inet")
            || (skip_iptables && family == "ip" && table == "filter")
        {
            continue;
        }
        let rules = all
            .get(&(family.clone(), table.clone(), name.clone()))
            .map(|rules| {
                rules
                    .iter()
                    .map(|(handle, exprs, comment)| NftRule {
                        handle: *handle,
                        catch_all: nft_blocks_all(&all, &family, &table, exprs, 0),
                        ours: (comment == COMMENT).then(|| nft_own_key(exprs)),
                    })
                    .collect()
            })
            .unwrap_or_default();
        chains.push(NftChain {
            policy_drop: text(chain, "policy") == "drop",
            family,
            table,
            name,
            rules,
        });
    }
    chains
}

type NftRules = HashMap<(String, String, String), Vec<(u64, Vec<Value>, String)>>;

/// Whether everything that reaches this rule is dropped: a bare drop/reject,
/// or an unconditional jump/goto to a chain that has one (as firewalld does).
fn nft_blocks_all(
    all: &NftRules,
    family: &str,
    table: &str,
    exprs: &[Value],
    depth: usize,
) -> bool {
    if nft_catch_all(exprs) {
        return true;
    }
    let Some((last, before)) = exprs.split_last() else {
        return false;
    };
    let unconditional = before
        .iter()
        .all(|e| e.get("counter").is_some() || e.get("log").is_some());
    let target = ["jump", "goto"]
        .iter()
        .find_map(|k| last.get(*k)?.get("target")?.as_str());
    match target {
        Some(chain) if unconditional && depth < MAX_JUMPS => all
            .get(&(family.to_string(), table.to_string(), chain.to_string()))
            .is_some_and(|rules| {
                rules
                    .iter()
                    .any(|(_, e, _)| nft_blocks_all(all, family, table, e, depth + 1))
            }),
        _ => false,
    }
}

fn nft_catch_all(exprs: &[Value]) -> bool {
    let Some((last, before)) = exprs.split_last() else {
        return false;
    };
    let verdict = last.get("drop").is_some() || last.get("reject").is_some();
    verdict
        && before
            .iter()
            .all(|e| e.get("counter").is_some() || e.get("log").is_some())
}

fn nft_own_key(exprs: &[Value]) -> Option<ListenKey> {
    if !exprs.last().is_some_and(|e| e.get("accept").is_some()) {
        return None;
    }
    exprs.iter().find_map(|e| {
        let m = e.get("match")?;
        let payload = m.get("left")?.get("payload")?;
        if payload.get("field")?.as_str()? != "dport" || m.get("op")?.as_str()? != "==" {
            return None;
        }
        let proto = Proto::parse(payload.get("protocol")?.as_str()?)?;
        let port = u16::try_from(m.get("right")?.as_u64()?).ok()?;
        Some(ListenKey::new(port, proto))
    })
}

/// The commands that bring one chain in line, as `nft -j` JSON objects.
fn plan_nft(chain: &NftChain, wanted: &[ListenKey]) -> (Vec<Value>, Vec<ListenKey>) {
    let place = chain
        .rules
        .iter()
        .find(|r| r.catch_all)
        .map(|r| Some(r.handle))
        .or_else(|| chain.policy_drop.then_some(None));
    let catch_all = chain.rules.iter().position(|r| r.catch_all);
    let last_foreign = chain.rules.iter().rposition(|r| r.ours.is_none());
    let mut commands = Vec::new();
    let mut kept = Vec::new();
    for (i, rule) in chain.rules.iter().enumerate() {
        let Some(key) = rule.ours else { continue };
        // Before the catch-all, or after the user's own rules when appending.
        let in_place = match (place, catch_all) {
            (Some(Some(_)), Some(c)) => i < c,
            (Some(None), _) => last_foreign.is_none_or(|l| l < i),
            _ => false,
        };
        let keep = in_place && key.is_some_and(|k| wanted.contains(&k) && !kept.contains(&k));
        match key {
            Some(k) if keep => kept.push(k),
            _ => commands.push(json!({"delete": {"rule": {
                "family": chain.family, "table": chain.table,
                "chain": chain.name, "handle": rule.handle,
            }}})),
        }
    }
    if let Some(place) = place {
        let missing: Vec<ListenKey> = wanted
            .iter()
            .filter(|k| !kept.contains(k))
            .copied()
            .collect();
        for key in &missing {
            let mut rule = json!({
                "family": chain.family, "table": chain.table, "chain": chain.name,
                "expr": [
                    {"match": {"op": "==",
                        "left": {"payload": {"protocol": key.proto.as_str(), "field": "dport"}},
                        "right": key.port}},
                    {"accept": null},
                ],
                "comment": COMMENT,
            });
            // Insert before the catch-all rule, or append when the policy drops.
            match place {
                Some(handle) => {
                    rule["handle"] = json!(handle);
                    commands.push(json!({"insert": {"rule": rule}}));
                }
                None => commands.push(json!({"add": {"rule": rule}})),
            }
            kept.push(*key);
        }
    }
    (commands, if place.is_some() { kept } else { Vec::new() })
}

async fn sync_nft(
    wanted: &[ListenKey],
    skip_iptables: bool,
    report: &mut Report,
) -> Result<(), LayerError> {
    let list = || async {
        let out = run("nft", &["-j", "list", "ruleset"], None)
            .await
            .map_err(|e| match e {
                RunError::Missing => LayerError::Missing,
                RunError::Failed(e) => LayerError::Failed(e),
            })?;
        if !out.ok {
            return Err(if denied(&out.stderr) {
                LayerError::Denied
            } else {
                LayerError::Failed(format!("nft list ruleset failed: {}", out.stderr))
            });
        }
        serde_json::from_str::<Value>(&out.stdout)
            .map_err(|e| LayerError::Failed(format!("nft gave unreadable JSON: {e}")))
    };
    let chains = parse_nft(&list().await?, skip_iptables);
    let mut commands = Vec::new();
    for chain in &chains {
        commands.extend(plan_nft(chain, wanted).0);
    }
    if !commands.is_empty() {
        let batch = json!({ "nftables": commands }).to_string();
        match run("nft", &["-j", "-f", "-"], Some(&batch)).await {
            Ok(out) if out.ok => {}
            Ok(out) => report
                .errors
                .push(format!("nft could not update the rules: {}", out.stderr)),
            Err(e) => report
                .errors
                .push(format!("nft could not update the rules: {e:?}")),
        }
    }
    // Report what is in place now.
    let chains = parse_nft(&list().await?, skip_iptables);
    for chain in &chains {
        let blocks = chain.policy_drop || chain.rules.iter().any(|r| r.catch_all);
        if !blocks {
            continue;
        }
        report.layers.push(LayerStatus {
            kind: "nftables",
            chain: format!("nft {} {} {}", chain.family, chain.table, chain.name),
            ports: chain
                .rules
                .iter()
                .filter_map(|r| r.ours.flatten())
                .map(|k| k.to_string())
                .collect(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16, proto: Proto) -> ListenKey {
        ListenKey::new(port, proto)
    }

    fn strings(words: &[&str]) -> Vec<String> {
        words.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn mode_from_text() {
        assert_eq!(Mode::parse(None), Ok(Mode::Auto));
        assert_eq!(Mode::parse(Some(" AUTO ")), Ok(Mode::Auto));
        assert_eq!(Mode::parse(Some("on")), Ok(Mode::Auto));
        assert_eq!(Mode::parse(Some("off")), Ok(Mode::Off));
        assert_eq!(Mode::parse(Some("false")), Ok(Mode::Off));
        assert_eq!(Mode::parse(Some("ufw")), Err("ufw".into()));
    }

    #[test]
    fn splits_quoted_words() {
        assert_eq!(
            split_words(r#"-A INPUT -s 10.0.0.1/32 -m comment --comment "office vpn" -j ACCEPT"#),
            strings(&[
                "-A",
                "INPUT",
                "-s",
                "10.0.0.1/32",
                "-m",
                "comment",
                "--comment",
                "office vpn",
                "-j",
                "ACCEPT"
            ])
        );
        assert_eq!(
            split_words(r#"-A X --comment "a \"b\"" -j DROP"#),
            strings(&["-A", "X", "--comment", r#"a "b""#, "-j", "DROP"])
        );
        assert_eq!(split_words(r#"--comment """#), strings(&["--comment", ""]));
    }

    const UFW: &str = "\
-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-N ufw-before-input
-N ufw-user-input
-A INPUT -j ufw-before-input
-A INPUT -j ufw-reject-input
-A ufw-before-input -j ufw-user-input
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 80 -m comment --comment \"proxy-manager x\" -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 853 -m comment --comment proxy-manager -j ACCEPT
-A ufw-user-input -p udp -m udp --dport 5353 -m comment --comment proxy-manager -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 853 -m comment --comment proxy-manager -j ACCEPT
";

    #[test]
    fn ufw_rules_go_to_the_user_chain() {
        let state = parse_iptables(UFW);
        assert_eq!(state.input_policy, "DROP");
        assert_eq!(state.ours.len(), 3, "only rules with exactly our comment");
        let plan = plan_iptables(&state, &[key(853, Proto::Tcp), key(53, Proto::Udp)]);
        assert_eq!(
            plan.target,
            Some(Target {
                chain: "ufw-user-input".into(),
                position: None
            })
        );
        // 5353/udp is no longer wanted and the second 853/tcp is a duplicate.
        assert_eq!(
            plan.delete,
            vec![
                split_words(
                    "-D ufw-user-input -p udp -m udp --dport 5353 -m comment --comment proxy-manager -j ACCEPT"
                ),
                split_words(
                    "-D ufw-user-input -p tcp -m tcp --dport 853 -m comment --comment proxy-manager -j ACCEPT"
                ),
            ]
        );
        assert_eq!(
            plan.add,
            vec![split_words(
                "-A ufw-user-input -p udp --dport 53 -m comment --comment proxy-manager -j ACCEPT"
            )]
        );
    }

    #[test]
    fn plain_iptables_inserts_before_the_catch_all() {
        let state = parse_iptables(
            "-P INPUT ACCEPT\n\
             -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
             -A INPUT -p tcp -m tcp --dport 22 -j DROP\n\
             -A INPUT -i lo -j ACCEPT\n\
             -A INPUT -m comment --comment \"default deny\" -j REJECT --reject-with icmp-host-prohibited\n",
        );
        let plan = plan_iptables(&state, &[key(853, Proto::Tcp)]);
        assert_eq!(
            plan.target,
            Some(Target {
                chain: "INPUT".into(),
                position: Some(4)
            })
        );
        assert!(plan.delete.is_empty());
        assert_eq!(
            plan.add,
            vec![split_words(
                "-I INPUT 4 -p tcp --dport 853 -m comment --comment proxy-manager -j ACCEPT"
            )]
        );
    }

    #[test]
    fn drop_policy_appends_and_open_input_needs_nothing() {
        let state = parse_iptables("-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n");
        let plan = plan_iptables(&state, &[key(53, Proto::Udp)]);
        assert_eq!(
            plan.add,
            vec![split_words(
                "-A INPUT -p udp --dport 53 -m comment --comment proxy-manager -j ACCEPT"
            )]
        );

        // Nothing blocks: no rule is added and a leftover one is removed.
        let state = parse_iptables(
            "-P INPUT ACCEPT\n\
             -A INPUT -s 192.0.2.1/32 -j DROP\n\
             -A INPUT -p udp -m udp --dport 53 -m comment --comment proxy-manager -j ACCEPT\n",
        );
        let plan = plan_iptables(&state, &[key(53, Proto::Udp)]);
        assert_eq!(plan.target, None);
        assert!(plan.add.is_empty());
        assert_eq!(plan.delete.len(), 1);
    }

    #[test]
    fn own_rules_move_behind_a_later_user_rule() {
        // `ufw deny 853/tcp` added after ours: ours must move after it.
        let state = parse_iptables(
            "-N ufw-user-input\n\
             -A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT\n\
             -A ufw-user-input -p tcp -m tcp --dport 853 -m comment --comment proxy-manager -j ACCEPT\n\
             -A ufw-user-input -p udp -m udp --dport 53 -m comment --comment proxy-manager -j ACCEPT\n\
             -A ufw-user-input -p tcp -m tcp --dport 853 -j DROP\n",
        );
        let plan = plan_iptables(&state, &[key(853, Proto::Tcp), key(53, Proto::Udp)]);
        assert_eq!(plan.delete.len(), 2);
        assert_eq!(plan.add.len(), 2);
        assert!(plan.add.iter().all(|a| a[0] == "-A"));

        // Once they are last, nothing changes.
        let state = parse_iptables(
            "-N ufw-user-input\n\
             -A ufw-user-input -p tcp -m tcp --dport 853 -j DROP\n\
             -A ufw-user-input -p tcp -m tcp --dport 853 -m comment --comment proxy-manager -j ACCEPT\n",
        );
        let plan = plan_iptables(&state, &[key(853, Proto::Tcp)]);
        assert!(plan.delete.is_empty() && plan.add.is_empty());
    }

    #[test]
    fn own_rule_after_the_catch_all_is_moved_before_it() {
        let state = parse_iptables(
            "-P INPUT ACCEPT\n\
             -A INPUT -j DROP\n\
             -A INPUT -p tcp -m tcp --dport 853 -m comment --comment proxy-manager -j ACCEPT\n",
        );
        let plan = plan_iptables(&state, &[key(853, Proto::Tcp)]);
        assert_eq!(plan.delete.len(), 1);
        assert_eq!(
            plan.add,
            vec![split_words(
                "-I INPUT 1 -p tcp --dport 853 -m comment --comment proxy-manager -j ACCEPT"
            )]
        );
    }

    #[test]
    fn nft_own_rules_stay_in_place() {
        let own = |handle, port| NftRule {
            handle,
            catch_all: false,
            ours: Some(Some(key(port, Proto::Tcp))),
        };
        let other = |handle| NftRule {
            handle,
            catch_all: false,
            ours: None,
        };
        let catch_all = |handle| NftRule {
            handle,
            catch_all: true,
            ours: None,
        };
        let chain = |policy_drop, rules| NftChain {
            family: "inet".into(),
            table: "t".into(),
            name: "input".into(),
            policy_drop,
            rules,
        };
        // Append mode: a user rule after ours moves ours to the end.
        let (commands, _) = plan_nft(
            &chain(true, vec![own(4, 853), other(5)]),
            &[key(853, Proto::Tcp)],
        );
        assert_eq!(commands.len(), 2);
        assert!(commands[0].get("delete").is_some() && commands[1].get("add").is_some());
        let (commands, _) = plan_nft(
            &chain(true, vec![other(5), own(4, 853)]),
            &[key(853, Proto::Tcp)],
        );
        assert!(commands.is_empty());
        // Insert mode: ours after the catch-all is moved before it.
        let (commands, _) = plan_nft(
            &chain(false, vec![catch_all(3), own(4, 853)]),
            &[key(853, Proto::Tcp)],
        );
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[1]["insert"]["rule"]["handle"], json!(3));
        let (commands, _) = plan_nft(
            &chain(false, vec![own(4, 853), other(6), catch_all(3)]),
            &[key(853, Proto::Tcp)],
        );
        assert!(commands.is_empty());
    }

    #[test]
    fn jump_to_a_chain_that_drops_counts_as_catch_all() {
        let state = parse_iptables(
            "-P INPUT ACCEPT\n\
             -N my-fw\n\
             -N f2b-sshd\n\
             -A INPUT -i lo -j ACCEPT\n\
             -A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n\
             -A INPUT -m comment --comment main -j my-fw\n\
             -A f2b-sshd -s 192.0.2.7/32 -j REJECT --reject-with icmp-port-unreachable\n\
             -A f2b-sshd -j RETURN\n\
             -A my-fw -p tcp -m tcp --dport 22 -j ACCEPT\n\
             -A my-fw -j DROP\n",
        );
        // The conditional jump to fail2ban's chain is not a catch-all.
        assert_eq!(
            iptables_target(&state),
            Some(Target {
                chain: "INPUT".into(),
                position: Some(3)
            })
        );
        // A chain that only returns does not block.
        let state = parse_iptables(
            "-P INPUT ACCEPT\n-N f2b\n-A INPUT -j f2b\n-A f2b -s 192.0.2.7/32 -j DROP\n-A f2b -j RETURN\n",
        );
        assert_eq!(iptables_target(&state), None);
        // Loops do not hang.
        let state =
            parse_iptables("-P INPUT ACCEPT\n-N a\n-N b\n-A INPUT -j a\n-A a -j b\n-A b -j a\n");
        assert_eq!(iptables_target(&state), None);
    }

    #[test]
    fn nft_follows_jumps_like_firewalld() {
        let rule = |chain: &str, handle: u64, expr: Value| json!({"rule": {"family": "inet", "table": "firewalld", "chain": chain, "handle": handle, "expr": expr}});
        let ruleset = json!({"nftables": [
            {"chain": {"family": "inet", "table": "firewalld", "name": "filter_INPUT",
                "type": "filter", "hook": "input", "prio": 10, "policy": "accept"}},
            {"chain": {"family": "inet", "table": "firewalld", "name": "filter_INPUT_ZONES"}},
            {"chain": {"family": "inet", "table": "firewalld", "name": "filter_IN_public"}},
            rule("filter_INPUT", 10, json!([{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}])),
            rule("filter_INPUT", 11, json!([{"jump": {"target": "filter_INPUT_ZONES"}}])),
            rule("filter_INPUT", 12, json!([{"reject": {"type": "icmpx", "expr": "admin-prohibited"}}])),
            rule("filter_INPUT_ZONES", 20, json!([{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth1"}}, {"goto": {"target": "filter_IN_internal"}}])),
            rule("filter_INPUT_ZONES", 21, json!([{"goto": {"target": "filter_IN_public"}}])),
            rule("filter_IN_public", 30, json!([{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"accept": null}])),
            rule("filter_IN_public", 31, json!([{"reject": {"type": "icmpx", "expr": "admin-prohibited"}}])),
        ]});
        let chains = parse_nft(&ruleset, true);
        assert_eq!(chains.len(), 1);
        let flags: Vec<(u64, bool)> = chains[0]
            .rules
            .iter()
            .map(|r| (r.handle, r.catch_all))
            .collect();
        assert_eq!(flags, vec![(10, false), (11, true), (12, true)]);
        let (commands, _) = plan_nft(&chains[0], &[key(853, Proto::Tcp)]);
        assert_eq!(commands[0]["insert"]["rule"]["handle"], json!(11));
    }

    #[test]
    fn nothing_wanted_removes_every_own_rule() {
        let plan = plan_iptables(&parse_iptables(UFW), &[]);
        assert_eq!(plan.delete.len(), 3);
        assert!(plan.add.is_empty());
    }

    #[test]
    fn catch_all_rules() {
        let yes = |s: &str| is_catch_all(&split_words(s));
        assert!(yes("-j DROP"));
        assert!(yes("-j REJECT --reject-with icmp-port-unreachable"));
        assert!(yes("-m comment --comment \"deny all\" -j DROP"));
        assert!(!yes("-p tcp -j DROP"));
        assert!(!yes("-s 10.0.0.0/8 -j REJECT"));
        assert!(!yes("-j ufw-reject-input"));
        assert!(!yes("-j ACCEPT"));
    }

    fn ruleset() -> Value {
        json!({"nftables": [
            {"metainfo": {"version": "1.0.9"}},
            {"table": {"family": "inet", "name": "filter", "handle": 1}},
            {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1,
                "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
            {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 2,
                "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"accept": null}]}},
            {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 6,
                "comment": "proxy-manager",
                "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 5353}}, {"accept": null}]}},
            {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 5,
                "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"reject": {"type": "icmpx", "expr": "port-unreachable"}}]}},
            // iptables-nft's table, and chains that are not input filters.
            {"chain": {"family": "ip", "table": "filter", "name": "INPUT", "handle": 1,
                "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
            {"chain": {"family": "inet", "table": "filter", "name": "forward", "handle": 3,
                "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
            {"chain": {"family": "ip6", "table": "x", "name": "input", "handle": 3,
                "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
            {"chain": {"family": "inet", "table": "plain", "name": "helper", "handle": 3}},
        ]})
    }

    #[test]
    fn nft_finds_input_chains() {
        let chains = parse_nft(&ruleset(), true);
        assert_eq!(chains.len(), 1);
        let chain = &chains[0];
        assert_eq!(
            (
                chain.family.as_str(),
                chain.table.as_str(),
                chain.name.as_str()
            ),
            ("inet", "filter", "input")
        );
        assert_eq!(
            chain.rules,
            vec![
                NftRule {
                    handle: 2,
                    catch_all: false,
                    ours: None
                },
                NftRule {
                    handle: 6,
                    catch_all: false,
                    ours: Some(Some(key(5353, Proto::Udp)))
                },
                NftRule {
                    handle: 5,
                    catch_all: true,
                    ours: None
                },
            ]
        );
        // Without iptables, its table is handled here too.
        assert_eq!(parse_nft(&ruleset(), false).len(), 2);
    }

    #[test]
    fn nft_plan_inserts_before_catch_all_and_removes_stale() {
        let chains = parse_nft(&ruleset(), true);
        let (commands, kept) = plan_nft(&chains[0], &[key(853, Proto::Tcp)]);
        assert_eq!(kept, vec![key(853, Proto::Tcp)]);
        assert_eq!(
            commands,
            vec![
                json!({"delete": {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 6}}}),
                json!({"insert": {"rule": {"family": "inet", "table": "filter", "chain": "input",
                    "handle": 5, "comment": "proxy-manager",
                    "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 853}}, {"accept": null}]}}}),
            ]
        );
        // Already there: nothing to do.
        let (commands, _) = plan_nft(&chains[0], &[key(5353, Proto::Udp)]);
        assert!(commands.is_empty());
    }

    #[test]
    fn nft_plan_with_drop_policy_or_open_chain() {
        let chain = NftChain {
            family: "ip".into(),
            table: "fw".into(),
            name: "in".into(),
            policy_drop: true,
            rules: vec![],
        };
        let (commands, _) = plan_nft(&chain, &[key(53, Proto::Udp)]);
        assert_eq!(commands.len(), 1);
        assert!(commands[0].get("add").is_some());

        let open = NftChain {
            policy_drop: false,
            rules: vec![NftRule {
                handle: 9,
                catch_all: false,
                ours: Some(Some(key(53, Proto::Udp))),
            }],
            ..chain
        };
        let (commands, kept) = plan_nft(&open, &[key(53, Proto::Udp)]);
        assert!(kept.is_empty());
        assert_eq!(
            commands,
            vec![
                json!({"delete": {"rule": {"family": "ip", "table": "fw", "chain": "in", "handle": 9}}})
            ]
        );
    }

    #[test]
    fn nft_catch_all_needs_a_bare_verdict() {
        assert!(nft_catch_all(&[json!({"drop": null})]));
        assert!(nft_catch_all(&[
            json!({"log": {}}),
            json!({"counter": {}}),
            json!({"reject": null})
        ]));
        assert!(!nft_catch_all(&[
            json!({"match": {}}),
            json!({"drop": null})
        ]));
        assert!(!nft_catch_all(&[json!({"accept": null})]));
        assert!(!nft_catch_all(&[]));
    }
}
