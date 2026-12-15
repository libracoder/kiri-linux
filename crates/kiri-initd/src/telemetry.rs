//! Pure-Rust Linux host telemetry collector reading `/proc` and `/sys` directly (no external tools).

use kiri_node_proto::{HostTelemetry, InterfaceTelemetry};
use std::fs;
use std::path::Path;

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
