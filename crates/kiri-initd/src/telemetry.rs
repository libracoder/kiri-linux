//! Pure-Rust Linux host telemetry collector reading `/proc` and `/sys` directly (no external tools).

use crate::hw;
use kiri_node_proto::{HostTelemetry, InterfaceTelemetry, NodeStatus};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

pub fn collect(state_disk_mounted: bool) -> HostTelemetry {
    let kernel_version = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| std::env::consts::OS.to_string());

    let uptime_secs = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| parse_uptime(&s))
        .unwrap_or(0);

    let load_avg = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| parse_loadavg(&s))
        .unwrap_or([0.0, 0.0, 0.0]);

    let (mem_total_kib, mem_available_kib) = fs::read_to_string("/proc/meminfo")
        .ok()
        .map(|s| parse_meminfo(&s))
        .unwrap_or((0, 0));

    let cpu_cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let interfaces = collect_interfaces(Path::new("/sys/class/net"));
    let state_encrypted = state_disk_mounted
        && fs::read_to_string("/proc/mounts").is_ok_and(|m| {
            m.lines().any(|line| {
                let mut cols = line.split_whitespace();
                let src = cols.next().unwrap_or_default();
                let tgt = cols.next().unwrap_or_default();
                tgt == "/var/lib/kiri"
                    && (src == crate::luks::STATE_MAPPER_PATH || src.starts_with("/dev/mapper/") || src.starts_with("/dev/dm-"))
            })
        });
    let tpm2_present = crate::luks::tpm2_present();

    HostTelemetry {
        kernel_version,
        arch: std::env::consts::ARCH.to_string(),
        uptime_secs,
        load_avg,
        cpu_cores,
        mem_total_kib,
        mem_available_kib,
        state_disk_mounted,
        state_encrypted,
        tpm2_present,
        interfaces,
    }
}

pub fn parse_uptime(raw: &str) -> Option<u64> {
    let first = raw.split_whitespace().next()?;
    let secs: f64 = first.parse().ok()?;
    Some(secs.max(0.0) as u64)
}

pub fn parse_loadavg(raw: &str) -> Option<[f32; 3]> {
    let mut parts = raw.split_whitespace();
    let l1: f32 = parts.next()?.parse().ok()?;
    let l5: f32 = parts.next()?.parse().ok()?;
    let l15: f32 = parts.next()?.parse().ok()?;
    Some([l1, l5, l15])
}

pub fn parse_meminfo(raw: &str) -> (u64, u64) {
    let mut total = 0u64;
    let mut avail = 0u64;
    let mut free = 0u64;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else { continue };
        match key {
            "MemTotal:" => total = val,
            "MemAvailable:" => avail = val,
            "MemFree:" => free = val,
            _ => {}
        }
    }
    if avail == 0 {
        avail = free;
    }
    (total, avail)
}

fn collect_interfaces(sys_net: &Path) -> Vec<InterfaceTelemetry> {
    let Ok(entries) = fs::read_dir(sys_net) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let operstate = fs::read_to_string(dir.join("operstate"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into());
        let mac = fs::read_to_string(dir.join("address"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        out.push(InterfaceTelemetry { name, operstate, mac });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// TCP handshake time, excluding DNS. connect_timeout uses a nonblocking connect
/// with a bounded wait. A refused connection or timeout has no RTT sample.
pub fn measure_rtt_ms(target: SocketAddr, timeout: Duration) -> Option<f64> {
    let start = Instant::now();
    let _stream = TcpStream::connect_timeout(&target, timeout).ok()?;
    Some(start.elapsed().as_secs_f64() * 1000.0)
}

#[derive(Debug, serde::Serialize)]
pub struct RttProbe {
    pub name: String,
    pub to: SocketAddr,
    pub ms: Option<f64>,
}

fn probe_targets(targets: &[(&str, SocketAddr)]) -> Vec<RttProbe> {
    std::thread::scope(|scope| {
        let jobs: Vec<_> = targets
            .iter()
            .take(5)
            .map(|&(name, to)| {
                let job = std::thread::Builder::new().spawn_scoped(scope, move || {
                    measure_rtt_ms(to, Duration::from_millis(500))
                });
                (name, to, job)
            })
            .collect();
        jobs.into_iter()
            .map(|(name, to, job)| RttProbe {
                name: name.into(),
                to,
                ms: job.ok().and_then(|j| j.join().ok()).flatten(),
            })
            .collect()
    })
}

/// JSON body for POST /api/v1/machines/{id}/telemetry.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostCockpitTelemetry {
    pub cpu_pct: f64,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_used_gb: f64,
    pub disk_total_gb: f64,
    pub disk_used_pct: Option<f64>,
    pub kernel_version: String,
    pub slot_active: kiri_node_proto::Slot,
    pub tpm_status: &'static str,
    pub environment: String,
    pub nics: Vec<hw::CockpitNic>,
    pub drives: Vec<hw::CockpitDrive>,
    pub cpu_temp_c: Option<f64>,
    pub power_watts: Option<f64>,
    pub rtt_probes: Vec<RttProbe>,
}

/// Call outside the engine lock with the sync snapshot and resolved peer addresses.
pub fn collect_cockpit_telemetry(
    status: &NodeStatus,
    targets: &[(&str, SocketAddr)],
) -> HostCockpitTelemetry {
    collect_cockpit_at(Path::new("/"), status, targets)
}

fn collect_cockpit_at(
    root: &Path,
    status: &NodeStatus,
    targets: &[(&str, SocketAddr)],
) -> HostCockpitTelemetry {
    let host = &status.telemetry;
    let (drives, usage) = hw::cockpit_drives(root);
    let (cpu_temp_c, power_watts) = hw::cockpit_thermals(root);
    HostCockpitTelemetry {
        // Use the same one-minute load per core as Fleet's existing CPU meter.
        cpu_pct: (f64::from(host.load_avg[0]) * 100.0 / host.cpu_cores.max(1) as f64)
            .clamp(0.0, 100.0),
        mem_used_mb: host.mem_total_kib.saturating_sub(host.mem_available_kib) / 1024,
        mem_total_mb: host.mem_total_kib / 1024,
        disk_used_gb: usage.used_gb,
        disk_total_gb: usage.total_gb,
        disk_used_pct: usage.percent(),
        kernel_version: host.kernel_version.clone(),
        slot_active: status.active_slot,
        tpm_status: if host.tpm2_present {
            "present"
        } else {
            "unknown"
        },
        environment: hw::detect_node_environment(root).to_string(),
        nics: hw::cockpit_nics(root),
        drives,
        cpu_temp_c,
        power_watts,
        rtt_probes: probe_targets(targets),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_uptime_loadavg_and_meminfo() {
        assert_eq!(parse_uptime("1234.56 4800.12\n"), Some(1234));
        assert_eq!(parse_loadavg("0.15 0.30 0.45 1/82 123\n"), Some([0.15, 0.30, 0.45]));
        let mem = "MemTotal:         512000 kB\nMemFree:          400000 kB\nMemAvailable:     450000 kB\n";
        assert_eq!(parse_meminfo(mem), (512000, 450000));
    }
}

#[cfg(test)]
mod cockpit_tests {
    use super::*;

    #[test]
    fn loopback_rtt_is_bounded_and_preserves_target_names() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(measure_rtt_ms(addr, Duration::from_secs(1)).unwrap() >= 0.0);
        assert!(measure_rtt_ms(addr, Duration::ZERO).is_none());
        let targets = ["ctrl", "peer-1", "peer-2", "etcd", "gw", "extra"].map(|name| (name, addr));
        let probes = probe_targets(&targets);
        assert_eq!(probes.len(), 5);
        assert_eq!(probes[4].name, "gw");
        assert!(probes.iter().all(|probe| probe.ms.is_some()));
        drop(listener);
        assert!(measure_rtt_ms(addr, Duration::from_millis(100)).is_none());
    }

    #[test]
    fn cockpit_serializes_the_sync_snapshot_and_optional_readings() {
        let status = NodeStatus {
            hostname: "test".into(),
            image: String::new(),
            active_slot: kiri_node_proto::Slot::B,
            boot_state: kiri_node_proto::BootState::Committed,
            config_revision: 1,
            ssh_enabled: false,
            break_glass_available: false,
            workloads: vec![],
            telemetry: HostTelemetry {
                kernel_version: "6.12".into(),
                load_avg: [2.0, 0.0, 0.0],
                cpu_cores: 4,
                mem_total_kib: 4096,
                mem_available_kib: 1024,
                ..Default::default()
            },
        };
        let payload = collect_cockpit_at(Path::new("/nonexistent/kiri-sensors"), &status, &[]);
        let json = serde_json::to_value(payload).unwrap();
        assert_eq!(json["slotActive"], "B");
        assert_eq!(json["cpuPct"], 50.0);
        assert_eq!(json["memUsedMb"], 3);
        assert_eq!(json["kernelVersion"], "6.12");
        assert!(matches!(
            json["environment"].as_str(),
            Some("bare-metal" | "docker")
        ));
        for key in ["diskUsedPct", "cpuTempC", "powerWatts"] {
            assert_eq!(json.get(key), Some(&serde_json::Value::Null));
        }
        for key in ["nics", "drives", "rttProbes"] {
            assert_eq!(json[key], serde_json::json!([]));
        }

        let docker_root =
            std::env::temp_dir().join(format!("kiri-telem-docker-{}", std::process::id()));
        let _ = fs::remove_dir_all(&docker_root);
        fs::create_dir_all(&docker_root).unwrap();
        fs::write(docker_root.join(".dockerenv"), "").unwrap();
        let docker_payload = collect_cockpit_at(&docker_root, &status, &[]);
        let docker_json = serde_json::to_value(docker_payload).unwrap();
        assert_eq!(docker_json["environment"], "docker");
        fs::remove_dir_all(&docker_root).unwrap();
    }
}
