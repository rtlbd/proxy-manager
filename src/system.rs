//! Read-only information about the machine and this process, for the System page.
//!
//! A background task refreshes a snapshot every few seconds (CPU usage and
//! network rates are measured between two refreshes), so API requests only
//! read the latest snapshot.

use arc_swap::ArcSwapOption;
use serde::Serialize;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{
    CpuRefreshKind, Disks, MemoryRefreshKind, Networks, Pid, ProcessRefreshKind, ProcessesToUpdate,
    RefreshKind, System,
};

const REFRESH_EVERY: Duration = Duration::from_secs(3);

#[derive(Serialize, Clone, Debug)]
pub struct OsInfo {
    pub name: String,
    pub version: String,
    pub kernel: String,
    pub hostname: String,
    pub arch: String,
    pub uptime_secs: u64,
    pub boot_time: u64,
    /// "docker", "podman", "kubernetes", "container" or None
    pub container: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct CpuInfo {
    pub brand: String,
    pub logical_cores: usize,
    pub physical_cores: Option<usize>,
    pub frequency_mhz: u64,
    pub usage_percent: f32,
    pub per_core_percent: Vec<f32>,
    /// 1, 5 and 15 minute load averages
    pub load_average: [f64; 3],
}

#[derive(Serialize, Clone, Debug)]
pub struct MemoryInfo {
    pub total: u64,
    pub used: u64,
    pub available: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    /// Memory limit of the container, when it is lower than the machine's memory.
    pub limit: Option<u64>,
    /// Memory used inside that limit.
    pub limit_used: Option<u64>,
}

#[derive(Serialize, Clone, Debug)]
pub struct DiskInfo {
    pub mount_point: String,
    pub file_system: String,
    pub total: u64,
    pub available: u64,
    pub read_only: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct NetworkInfo {
    pub name: String,
    pub mac: String,
    pub addresses: Vec<String>,
    pub received_total: u64,
    pub transmitted_total: u64,
    /// Bytes per second over the last refresh interval
    pub received_rate: u64,
    pub transmitted_rate: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub version: String,
    pub started_at: u64,
    pub uptime_secs: u64,
    pub memory: u64,
    pub virtual_memory: u64,
    /// Percent of one core (can be above 100 on several cores)
    pub cpu_percent: f32,
    pub threads: Option<usize>,
    pub open_files: Option<usize>,
    pub open_files_limit: Option<usize>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Snapshot {
    pub collected_at: u64,
    pub os: OsInfo,
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub disks: Vec<DiskInfo>,
    pub networks: Vec<NetworkInfo>,
    pub process: Option<ProcessInfo>,
}

/// Holds the latest snapshot.
#[derive(Default)]
pub struct SystemMonitor {
    latest: ArcSwapOption<Snapshot>,
}

impl SystemMonitor {
    /// Starts the background refresh and returns the monitor.
    pub fn start() -> Arc<Self> {
        let monitor = Arc::new(Self::default());
        let target = monitor.clone();
        tokio::spawn(async move {
            let Some(mut collector) = tokio::task::spawn_blocking(Collector::new)
                .await
                .ok()
                .flatten()
            else {
                tracing::warn!("System information is not available on this platform");
                return;
            };
            loop {
                tokio::time::sleep(REFRESH_EVERY).await;
                let Ok((back, snapshot)) = tokio::task::spawn_blocking(move || {
                    let snapshot = collector.collect();
                    (collector, snapshot)
                })
                .await
                else {
                    tracing::error!("System information collector stopped");
                    return;
                };
                collector = back;
                target.latest.store(Some(Arc::new(snapshot)));
            }
        });
        monitor
    }

    pub fn latest(&self) -> Option<Arc<Snapshot>> {
        self.latest.load_full()
    }
}

struct Collector {
    system: System,
    disks: Disks,
    networks: Networks,
    pid: Option<Pid>,
    last_refresh: Instant,
}

impl Collector {
    fn new() -> Option<Self> {
        let system = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::everything())
                .with_memory(MemoryRefreshKind::everything()),
        )
        .ok()?;
        Some(Self {
            system,
            disks: Disks::new_with_refreshed_list().ok()?,
            networks: Networks::new_with_refreshed_list().ok()?,
            pid: sysinfo::get_current_pid().ok(),
            last_refresh: Instant::now(),
        })
    }

    fn collect(&mut self) -> Snapshot {
        self.system.refresh_cpu_all();
        self.system.refresh_memory();
        if let Some(pid) = self.pid {
            self.system.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                true,
                ProcessRefreshKind::nothing()
                    .with_cpu()
                    .with_memory()
                    .with_tasks(),
            );
        }
        self.disks.refresh(true);
        self.networks.refresh(true);
        let elapsed = self.last_refresh.elapsed().as_secs_f64().max(0.001);
        self.last_refresh = Instant::now();

        let cpus = self.system.cpus();
        let load = System::load_average().ok();
        let total_memory = self.system.total_memory();
        let cgroup = self
            .system
            .cgroup_limits()
            .filter(|l| l.total_memory > 0 && l.total_memory < total_memory);

        Snapshot {
            collected_at: unix_now(),
            os: OsInfo {
                name: System::long_os_version()
                    .or_else(|_| System::name())
                    .unwrap_or_default(),
                version: System::os_version().unwrap_or_default(),
                kernel: System::kernel_version().unwrap_or_default(),
                hostname: System::host_name().unwrap_or_default(),
                arch: System::cpu_arch(),
                uptime_secs: System::uptime().unwrap_or(0),
                boot_time: System::boot_time().unwrap_or(0),
                container: detect_container(),
            },
            cpu: CpuInfo {
                brand: cpus
                    .first()
                    .map(|c| c.brand().trim().to_string())
                    .unwrap_or_default(),
                logical_cores: cpus.len(),
                physical_cores: System::physical_core_count().ok(),
                frequency_mhz: cpus.first().map(|c| c.frequency()).unwrap_or(0),
                usage_percent: self.system.global_cpu_usage(),
                per_core_percent: cpus.iter().map(|c| c.usage()).collect(),
                load_average: load.map(|l| [l.one, l.five, l.fifteen]).unwrap_or_default(),
            },
            memory: MemoryInfo {
                total: total_memory,
                used: self.system.used_memory(),
                available: self.system.available_memory(),
                swap_total: self.system.total_swap(),
                swap_used: self.system.used_swap(),
                limit: cgroup.as_ref().map(|l| l.total_memory),
                limit_used: cgroup
                    .as_ref()
                    .map(|l| l.total_memory.saturating_sub(l.free_memory)),
            },
            disks: self.disk_info(),
            networks: self.network_info(elapsed),
            process: self.process_info(),
        }
    }

    fn disk_info(&self) -> Vec<DiskInfo> {
        let mut seen = std::collections::HashSet::new();
        self.disks
            .iter()
            // Docker bind-mounts single files (/etc/hosts...); only show directories.
            .filter(|d| d.total_space() > 0 && d.mount_point().is_dir())
            .filter(|d| seen.insert(d.mount_point().to_path_buf()))
            .take(20)
            .map(|d| DiskInfo {
                mount_point: d.mount_point().display().to_string(),
                file_system: d.file_system().to_string_lossy().into_owned(),
                total: d.total_space(),
                available: d.available_space(),
                read_only: d.is_read_only(),
            })
            .collect()
    }

    fn network_info(&self, elapsed_secs: f64) -> Vec<NetworkInfo> {
        let mut list: Vec<NetworkInfo> = self
            .networks
            .iter()
            .map(|(name, data)| (name.to_string_lossy().into_owned(), data))
            .filter(|(name, _)| name != "lo" && !name.starts_with("veth"))
            .map(|(name, data)| NetworkInfo {
                name,
                mac: data.mac_address().to_string(),
                addresses: data.ip_networks().iter().map(|n| n.to_string()).collect(),
                received_total: data.total_received(),
                transmitted_total: data.total_transmitted(),
                received_rate: (data.received() as f64 / elapsed_secs) as u64,
                transmitted_rate: (data.transmitted() as f64 / elapsed_secs) as u64,
            })
            .filter(|n| !n.addresses.is_empty() || n.received_total > 0)
            .collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list.truncate(20);
        list
    }

    fn process_info(&self) -> Option<ProcessInfo> {
        let pid = self.pid?;
        let p = self.system.process(pid)?;
        Some(ProcessInfo {
            pid: pid.as_u32(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            started_at: p.start_time(),
            uptime_secs: p.run_time(),
            memory: p.memory(),
            virtual_memory: p.virtual_memory(),
            cpu_percent: p.cpu_usage(),
            threads: p.tasks().map(|t| t.len()),
            open_files: p.open_files(),
            open_files_limit: p.open_files_limit(),
        })
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn detect_container() -> Option<String> {
    if Path::new("/.dockerenv").exists() {
        return Some("docker".into());
    }
    if Path::new("/run/.containerenv").exists() {
        return Some("podman".into());
    }
    if std::env::var_os("KUBERNETES_SERVICE_HOST").is_some() {
        return Some("kubernetes".into());
    }
    let cgroup = std::fs::read_to_string("/proc/1/cgroup").unwrap_or_default();
    if cgroup.contains("kubepods") {
        Some("kubernetes".into())
    } else if cgroup.contains("docker") {
        Some("docker".into())
    } else if cgroup.contains("containerd") || cgroup.contains("lxc") {
        Some("container".into())
    } else {
        None
    }
}

/// Total size of the files in a directory tree (symlinks are not followed).
pub fn dir_size(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(t) if t.is_dir() => dir_size(&entry.path()),
            Ok(t) if t.is_file() => entry.metadata().map(|m| m.len()).unwrap_or(0),
            _ => 0,
        })
        .sum()
}

/// `admin@example.com` -> `ad***@example.com`
pub fn mask_email(email: &str) -> String {
    match email.split_once('@') {
        Some((user, domain)) => {
            let shown: String = user.chars().take(2).collect();
            format!("{shown}***@{domain}")
        }
        None => "***".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_email() {
        assert_eq!(mask_email("admin@example.com"), "ad***@example.com");
        assert_eq!(mask_email("a@b.c"), "a***@b.c");
        assert_eq!(mask_email("nope"), "***");
    }

    #[test]
    fn collects_a_snapshot() {
        let mut c = Collector::new().expect("collector");
        std::thread::sleep(Duration::from_millis(300));
        let s = c.collect();
        assert!(s.cpu.logical_cores > 0);
        assert_eq!(s.cpu.per_core_percent.len(), s.cpu.logical_cores);
        assert!(s.memory.total > 0 && s.memory.used <= s.memory.total);
        let p = s.process.as_ref().expect("own process");
        assert_eq!(p.version, env!("CARGO_PKG_VERSION"));
        assert!(p.memory > 0);
        // Serializes for the API.
        serde_json::to_string(&s).unwrap();
    }

    #[test]
    fn measures_directory_size() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), [0u8; 100]).unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/b"), [0u8; 50]).unwrap();
        assert_eq!(dir_size(dir.path()), 150);
        assert_eq!(dir_size(&dir.path().join("missing")), 0);
    }
}
