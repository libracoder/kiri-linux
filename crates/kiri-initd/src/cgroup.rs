//! Cgroup v2 limits for OCI containers. Each container gets `/sys/fs/cgroup/kiri/<name>`, its
//! `memory.max`, `cpu.max` and `pids.max` are set from the workload spec, and its init PID is moved
//! in before any container process runs. Non-Linux builds get no-op stubs so the tests run on macOS.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::{Path, PathBuf};

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const KIRI_SLICE: &str = "kiri";

/// Length of one CPU bandwidth period in microseconds (100 ms, the kernel default).
const CPU_PERIOD_US: u64 = 100_000;
/// Largest accepted CPU percentage: 10000 is 100 cores.
const MAX_CPU_PERCENT: u32 = 10_000;
/// Longest cgroup directory name we create.
const MAX_NAME_LEN: usize = 64;

/// Resource limits applied to a container's cgroup. `None` leaves the controller unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContainerLimits {
    pub memory_mib: Option<u64>,
    /// Percent of one core: 100 is one full core.
    pub cpu_percent: Option<u32>,
    pub pids_max: Option<u32>,
}

impl ContainerLimits {
    pub fn is_empty(&self) -> bool {
        self.memory_mib.is_none() && self.cpu_percent.is_none() && self.pids_max.is_none()
    }
}

/// Maps a container name onto a cgroup directory name that cannot escape `kiri/`.
/// ASCII letters, digits, `-` and `_` are kept; every other character (including `.` and `/`)
/// becomes `_`. The result is capped at 64 characters, and an empty name becomes `container`.
pub fn sanitize_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(MAX_NAME_LEN)
        .collect();
    if out.is_empty() {
        out.push_str("container");
    }
    out
}

/// Value written to `cpu.max`: quota = cpu_percent * 1000 per 100 ms period, so 100 is one full core.
pub fn cpu_max_value(cpu_percent: u32) -> Result<String, String> {
    if cpu_percent == 0 || cpu_percent > MAX_CPU_PERCENT {
        return Err(format!("cpu_percent must be between 1 and {MAX_CPU_PERCENT}, got {cpu_percent}"));
    }
    let quota = u64::from(cpu_percent) * 1000;
    Ok(format!("{quota} {CPU_PERIOD_US}"))
}

/// Value written to `memory.max`, in bytes.
pub fn memory_max_value(memory_mib: u64) -> Result<String, String> {
    if memory_mib == 0 {
        return Err("memory_mib must be >= 1".to_string());
    }
    memory_mib
        .checked_mul(1024 * 1024)
        .map(|bytes| bytes.to_string())
        .ok_or_else(|| format!("memory_mib {memory_mib} is too large"))
}

/// Value written to `pids.max`.
pub fn pids_max_value(pids_max: u32) -> Result<String, String> {
    if pids_max == 0 {
        return Err("pids_max must be >= 1".to_string());
    }
    Ok(pids_max.to_string())
}

/// Directory for one container: `<CGROUP_ROOT>/kiri/<sanitized name>`.
pub fn container_dir(name: &str) -> PathBuf {
    Path::new(CGROUP_ROOT).join(KIRI_SLICE).join(sanitize_name(name))
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};

    /// Writes one control file. A missing file means the controller is not enabled for this
    /// cgroup; that is reported and skipped rather than treated as fatal.
    fn write_control(path: &Path, value: &str) -> Result<bool, String> {
        let mut file = match OpenOptions::new().write(true).truncate(true).open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("open {}: {e}", path.display())),
        };
        file.write_all(value.as_bytes()).map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(true)
    }

    fn apply_limit(dir: &Path, file: &str, value: &str) -> Result<(), String> {
        let path = dir.join(file);
        if !write_control(&path, value)? {
            eprintln!("cgroup: {} missing, limit not applied", path.display());
        }
        Ok(())
    }

    /// Enables the cpu, memory and pids controllers for children of `dir`. All three are
    /// written at once first; if any is absent the kernel rejects the whole write, so each one
    /// is then enabled on its own.
    pub fn enable_subtree_controllers(dir: &Path) {
        let file = dir.join("cgroup.subtree_control");
        if fs::write(&file, "+cpu +memory +pids\n").is_ok() {
            return;
        }
        for ctl in ["cpu", "memory", "pids"] {
            if let Err(e) = fs::write(&file, format!("+{ctl}\n")) {
                eprintln!("cgroup: enable +{ctl} in {} failed: {e}", file.display());
            }
        }
    }

    /// Creates the container cgroup, applies the limits, then moves `pid` into it.
    /// Limits are written before the PID moves, so the process never runs unlimited.
    pub fn setup_container_cgroup(name: &str, pid: i32, limits: &ContainerLimits) -> Result<PathBuf, String> {
        // Compute every value first so an invalid limit creates nothing.
        let memory = limits.memory_mib.map(memory_max_value).transpose()?;
        let cpu = limits.cpu_percent.map(cpu_max_value).transpose()?;
        let pids = limits.pids_max.map(pids_max_value).transpose()?;

        let slice = Path::new(CGROUP_ROOT).join(KIRI_SLICE);
        fs::create_dir_all(&slice).map_err(|e| format!("create {}: {e}", slice.display()))?;
        enable_subtree_controllers(&slice);

        let dir = container_dir(name);
        fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        if let Some(v) = &memory {
            apply_limit(&dir, "memory.max", v)?;
        }
        if let Some(v) = &cpu {
            apply_limit(&dir, "cpu.max", v)?;
        }
        if let Some(v) = &pids {
            apply_limit(&dir, "pids.max", v)?;
        }

        if !write_control(&dir.join("cgroup.procs"), &pid.to_string())? {
            return Err(format!("{} has no cgroup.procs", dir.display()));
        }
        Ok(dir)
    }

    /// Removes the container cgroup. The kernel only allows this once every process has left,
    /// so a container that is still shutting down keeps its directory until a later call.
    pub fn cleanup_container_cgroup(name: &str) {
        let _ = fs::remove_dir(container_dir(name));
    }

    /// True while any process is left in the container cgroup.
    pub fn has_processes(name: &str) -> bool {
        event_count(&container_dir(name).join("cgroup.events"), "populated") > 0
    }

    /// True if the kernel OOM killer ended a process of this container.
    pub fn was_oom_killed(name: &str) -> bool {
        event_count(&container_dir(name).join("memory.events"), "oom_kill") > 0
    }

    fn event_count(path: &Path, key: &str) -> u64 {
        fs::read_to_string(path).map_or(0, |raw| super::parse_event_count(&raw, key))
    }

    /// Sends SIGKILL to every process of the container, one by one on kernels before 5.14.
    pub fn kill_all(name: &str) {
        let dir = container_dir(name);
        if write_control(&dir.join("cgroup.kill"), "1") == Ok(true) {
            return;
        }
        let procs = fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default();
        for pid in procs.lines().filter_map(|l| l.trim().parse::<i32>().ok()).filter(|p| *p > 1) {
            // SAFETY: kill(2) takes integers; the PID was just listed in our own cgroup.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

/// Reads one `key value` line of a cgroup events file.
fn parse_event_count(raw: &str, key: &str) -> u64 {
    raw.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.trim().parse().ok())
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
pub use imp::{cleanup_container_cgroup, enable_subtree_controllers, has_processes, kill_all, setup_container_cgroup, was_oom_killed};

#[cfg(not(target_os = "linux"))]
pub fn enable_subtree_controllers(_dir: &Path) {}

#[cfg(not(target_os = "linux"))]
pub fn setup_container_cgroup(_name: &str, _pid: i32, _limits: &ContainerLimits) -> Result<PathBuf, String> {
    Ok(PathBuf::new())
}

#[cfg(not(target_os = "linux"))]
pub fn cleanup_container_cgroup(_name: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_quota_maps_percent_to_period_quota() {
        assert_eq!(cpu_max_value(100).unwrap(), "100000 100000");
        assert_eq!(cpu_max_value(50).unwrap(), "50000 100000");
        assert_eq!(cpu_max_value(1).unwrap(), "1000 100000");
        assert_eq!(cpu_max_value(10_000).unwrap(), "10000000 100000");
    }

    #[test]
    fn cpu_quota_rejects_out_of_range_percent() {
        assert!(cpu_max_value(0).is_err());
        assert!(cpu_max_value(10_001).is_err());
    }

    #[test]
    fn memory_and_pids_values() {
        assert_eq!(memory_max_value(1).unwrap(), "1048576");
        assert_eq!(memory_max_value(256).unwrap(), "268435456");
        assert!(memory_max_value(0).is_err());
        assert!(memory_max_value(u64::MAX).is_err());
        assert_eq!(pids_max_value(64).unwrap(), "64");
        assert!(pids_max_value(0).is_err());
    }

    #[test]
    fn sanitize_keeps_safe_characters_and_blocks_traversal() {
        assert_eq!(sanitize_name("web-01_api"), "web-01_api");
        assert_eq!(sanitize_name("../../etc"), "______etc");
        assert_eq!(sanitize_name("a/b c"), "a_b_c");
        assert_eq!(sanitize_name(".."), "__");
        assert_eq!(sanitize_name(""), "container");
    }

    #[test]
    fn event_counts_match_whole_keys() {
        let raw = "low 0\noom 7\noom_kill 2\noom_group_kill 5\n";
        assert_eq!(parse_event_count(raw, "oom_kill"), 2);
        assert_eq!(parse_event_count(raw, "oom"), 7);
        assert_eq!(parse_event_count(raw, "populated"), 0);
    }

    #[test]
    fn sanitize_caps_length() {
        let long = "x".repeat(200);
        assert_eq!(sanitize_name(&long).len(), MAX_NAME_LEN);
    }

    #[test]
    fn container_dir_stays_under_kiri_slice() {
        let dir = container_dir("../../root");
        assert_eq!(dir.parent().unwrap(), Path::new(CGROUP_ROOT).join(KIRI_SLICE));
    }

    #[test]
    fn container_limits_emptiness() {
        assert!(ContainerLimits::default().is_empty());
        let limits = ContainerLimits { memory_mib: Some(64), ..Default::default() };
        assert!(!limits.is_empty());
    }
}
