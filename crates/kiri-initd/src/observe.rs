//! Kiri Observe telemetry collector inside `kiri-initd`.
//!
//! Combines two zero-sidecar Linux observability layers:
//! - Zero-instrumentation L4 network flow mapping via `cgroup_skb` eBPF maps merged with
//!   `/proc/net/tcp`, `/proc/net/udp`, and `/proc/<pid>` socket-inode + cgroup attribution.
//! - Direct PCIe / sysfs / hwmon / DRM hardware GPU telemetry with optional `nvidia-smi` enrichment.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::ebpf::{CgroupFlowCollector, FLOW_DIR_INGRESS, FlowKey, FlowValue};
use kiri_node_config::ObserveConfig;
use kiri_node_proto::NodeStatus;
use kiri_node_proto::observe::{
    FlowDirection, FlowVerdict, GpuTelemetrySample, HostMetricSample, NetworkFlow, ObserveSnapshot,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FLOWS_PER_SNAPSHOT: usize = 256;

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------
// /proc/net and cgroup pure parsers
// ---------------------------------------------------------------------------------------------

/// One parsed row from `/proc/net/tcp` or `/proc/net/udp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcNetEntry {
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub state: u8,
    pub inode: u64,
    pub proto: &'static str,
}

fn parse_proc_net_addr(token: &str) -> Option<(Ipv4Addr, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    if ip_hex.len() != 8 || port_hex.len() != 4 {
        return None;
    }
    let ip_raw = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // Linux /proc/net/{tcp,udp} formats the 32-bit IPv4 address in host byte order (little-endian
    // on x86_64 and aarch64), so `to_le_bytes()` yields the network octets `[a, b, c, d]`.
    Some((Ipv4Addr::from(ip_raw.to_le_bytes()), port))
}

/// Parses Linux `/proc/net/tcp` or `/proc/net/udp` table contents into structured socket entries.
pub fn parse_proc_net_table(raw: &str, proto: &'static str) -> Vec<ProcNetEntry> {
    let mut entries = Vec::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_proc_net_addr(cols[1]) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_proc_net_addr(cols[2]) else {
            continue;
        };
        let Ok(state) = u8::from_str_radix(cols[3], 16) else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        entries.push(ProcNetEntry {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state,
            inode,
            proto,
        });
    }
    entries
}

fn is_hex_id(s: &str) -> bool {
    (12..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn format_container_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(".scope");
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed[..12].to_string())
    } else {
        Some(trimmed.to_string())
    }
}

/// Extracts a container identifier from `/proc/<pid>/cgroup` contents, or `None` for host processes.
///
/// Recognizes Kiri native cgroups (`/kiri/<name>`, `/kiri-cri/<id>`), containerd/CRI scopes
/// (`cri-containerd-<id>.scope`), Docker (`/docker/<id>`, `docker-<id>.scope`), Podman
/// (`libpod-<id>.scope`), and Kubernetes pod leaf cgroups (`/kubepods.../<64-hex>`).
pub fn extract_container_id_from_cgroup(cgroup_text: &str) -> Option<String> {
    for line in cgroup_text.lines() {
        let mut parts = line.splitn(3, ':');
        let _hier = parts.next()?;
        let _ctrls = parts.next()?;
        let path = parts.next()?.trim();
        if path.is_empty() || path == "/" {
            continue;
        }

        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        for (idx, seg) in segments.iter().enumerate() {
            // Scoped runtimes: cri-containerd-<id>.scope, docker-<id>.scope, libpod-<id>.scope, kiri-<id>.scope.
            for prefix in ["cri-containerd-", "docker-", "libpod-", "kiri-cri-", "kiri-"] {
                if let Some(rest) = seg.strip_prefix(prefix)
                    && let Some(id) = format_container_id(rest)
                {
                    return Some(id);
                }
            }

            // Hierarchical runtimes: /kiri/<name>, /kiri/containers/<name>, /kiri-cri/<id>,
            // /docker/<id>, /containerd/<id>.
            if matches!(*seg, "kiri" | "kiri-cri" | "docker" | "containerd")
                && let Some(next) = segments.get(idx + 1)
            {
                if *next == "containers" {
                    if let Some(name) = segments.get(idx + 2)
                        && let Some(id) = format_container_id(name)
                    {
                        return Some(id);
                    }
                } else if let Some(id) = format_container_id(next) {
                    return Some(id);
                }
            }
        }

        // Kubernetes kubepods hierarchy where the leaf segment is a bare container hex ID.
        if segments.iter().any(|s| s.starts_with("kubepods"))
            && let Some(last) = segments.last()
        {
            let clean = last.trim_end_matches(".scope");
            if is_hex_id(clean) {
                return format_container_id(clean);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Live /proc process scanning and runtime security evaluation
// ---------------------------------------------------------------------------------------------

/// Process snapshot collected from `/proc/<pid>` (or constructed directly in unit tests).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObservedProcess {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub tracer_pid: u32,
    pub cap_eff: u64,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
    pub container_id: Option<String>,
    pub open_files: Vec<String>,
    pub socket_inodes: Vec<u64>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ProcStatusFields {
    ppid: u32,
    uid: u32,
    tracer_pid: u32,
    cap_eff: u64,
}

fn parse_proc_status(raw: &str) -> ProcStatusFields {
    let mut fields = ProcStatusFields::default();
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            fields.ppid = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            // Fields: real effective saved fs. Prefer effective UID (column 1), falling back to real (0).
            let mut cols = rest.split_whitespace();
            let real = cols.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
            let eff = cols.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(real);
            fields.uid = eff;
        } else if let Some(rest) = line.strip_prefix("TracerPid:") {
            fields.tracer_pid = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("CapEff:") {
            fields.cap_eff = u64::from_str_radix(rest.trim(), 16).unwrap_or(0);
        }
    }
    fields
}

#[cfg(target_os = "linux")]
fn scan_proc_processes(proc_root: &Path) -> Vec<ObservedProcess> {
    let Ok(entries) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut procs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let dir = entry.path();
        let status_raw = match fs::read_to_string(dir.join("status")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let status = parse_proc_status(&status_raw);
        let comm = fs::read_to_string(dir.join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let exe = fs::read_link(dir.join("exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let cmdline = fs::read(dir.join("cmdline"))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|seg| !seg.is_empty())
                    .map(|seg| String::from_utf8_lossy(seg).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let container_id = fs::read_to_string(dir.join("cgroup"))
            .ok()
            .and_then(|raw| extract_container_id_from_cgroup(&raw));

        let mut open_files = Vec::new();
        let mut socket_inodes = Vec::new();
        if let Ok(fd_entries) = fs::read_dir(dir.join("fd")) {
            for fd in fd_entries.flatten() {
                if let Ok(target) = fs::read_link(fd.path()) {
                    let t = target.to_string_lossy();
                    if let Some(rest) = t.strip_prefix("socket:[")
                        && let Some(inode_str) = rest.strip_suffix(']')
                        && let Ok(inode) = inode_str.parse::<u64>()
                    {
                        socket_inodes.push(inode);
                    } else if t.starts_with('/') {
                        open_files.push(t.into_owned());
                    }
                }
            }
        }

        procs.push(ObservedProcess {
            pid,
            ppid: status.ppid,
            uid: status.uid,
            tracer_pid: status.tracer_pid,
            cap_eff: status.cap_eff,
            comm,
            exe,
            cmdline,
            container_id,
            open_files,
            socket_inodes,
        });
    }
    procs
}

#[cfg(not(target_os = "linux"))]
fn scan_proc_processes(_proc_root: &Path) -> Vec<ObservedProcess> {
    Vec::new()
}

/// Attribution summary used to join socket inodes and `/proc/net` rows with eBPF flows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcRef {
    pid: u32,
    comm: String,
    container_id: Option<String>,
}

/// Merges eBPF flow map entries with `/proc/net` tables and process socket-inode attribution.
pub fn merge_ebpf_and_proc_flows(
    ebpf_entries: &[(FlowKey, FlowValue)],
    proc_net_entries: &[ProcNetEntry],
    procs: &[ObservedProcess],
    now: u64,
) -> Vec<NetworkFlow> {
    // Map socket inode -> owning process.
    let mut inode_to_proc: HashMap<u64, ProcRef> = HashMap::new();
    for p in procs {
        for &inode in &p.socket_inodes {
            inode_to_proc.entry(inode).or_insert_with(|| ProcRef {
                pid: p.pid,
                comm: p.comm.clone(),
                container_id: p.container_id.clone(),
            });
        }
    }

    // Build lookup indexes from /proc/net rows to owning process.
    type FiveTuple = (&'static str, Ipv4Addr, u16, Ipv4Addr, u16);
    let mut exact_index: HashMap<FiveTuple, ProcRef> = HashMap::new();
    let mut local_port_index: HashMap<(&'static str, u16), ProcRef> = HashMap::new();
    for entry in proc_net_entries {
        if let Some(pref) = inode_to_proc.get(&entry.inode) {
            exact_index.insert(
                (entry.proto, entry.local_ip, entry.local_port, entry.remote_ip, entry.remote_port),
                pref.clone(),
            );
            local_port_index.entry((entry.proto, entry.local_port)).or_insert_with(|| pref.clone());
        }
    }

    let mut out = Vec::new();
    let mut seen_keys: HashSet<(String, String, u16, String, u16, &'static str)> = HashSet::new();

    // 1. Live eBPF flow counters with process/container attribution.
    for (key, val) in ebpf_entries {
        let src_ip = key.src_ipv4();
        let dst_ip = key.dst_ipv4();
        let src_port = key.src_port_host();
        let dst_port = key.dst_port_host();
        let proto: &'static str = match key.proto {
            6 => "tcp",
            17 => "udp",
            1 => "icmp",
            _ => "other",
        };
        let direction = if key.direction == FLOW_DIR_INGRESS {
            FlowDirection::Ingress
        } else {
            FlowDirection::Egress
        };

        let owner = match direction {
            FlowDirection::Egress => exact_index
                .get(&(proto, src_ip, src_port, dst_ip, dst_port))
                .or_else(|| local_port_index.get(&(proto, src_port))),
            FlowDirection::Ingress => exact_index
                .get(&(proto, dst_ip, dst_port, src_ip, src_port))
                .or_else(|| local_port_index.get(&(proto, dst_port))),
        };

        let src_s = src_ip.to_string();
        let dst_s = dst_ip.to_string();
        seen_keys.insert((proto.to_string(), src_s.clone(), src_port, dst_s.clone(), dst_port, direction.as_str()));

        out.push(NetworkFlow {
            src_ip: src_s,
            src_port,
            dst_ip: dst_s,
            dst_port,
            proto: proto.to_string(),
            direction,
            packets: val.packets,
            bytes: val.bytes,
            dropped_packets: val.dropped,
            pid: owner.map_or(0, |o| o.pid),
            process_name: owner.map(|o| o.comm.clone()).unwrap_or_default(),
            container_id: owner.and_then(|o| o.container_id.clone()),
            verdict: if val.dropped > 0 { FlowVerdict::Drop } else { FlowVerdict::Allow },
            last_seen_epoch_secs: now,
        });
    }

    // 2. Fallback / supplement with connected /proc/net sockets not yet present in eBPF map.
    for entry in proc_net_entries {
        // Skip unconnected listening/unbound entries without a remote peer.
        if entry.remote_port == 0 || entry.remote_ip.is_unspecified() {
            continue;
        }
        // For TCP, keep active states (ESTABLISHED=0x01, SYN_SENT=0x02, SYN_RECV=0x03).
        if entry.proto == "tcp" && !matches!(entry.state, 0x01..=0x03) {
            continue;
        }
        let direction = if entry.local_port < 32768 && entry.remote_port >= 32768 {
            FlowDirection::Ingress
        } else {
            FlowDirection::Egress
        };
        let (src_ip, src_port, dst_ip, dst_port) = match direction {
            FlowDirection::Egress => (entry.local_ip, entry.local_port, entry.remote_ip, entry.remote_port),
            FlowDirection::Ingress => (entry.remote_ip, entry.remote_port, entry.local_ip, entry.local_port),
        };
        let src_s = src_ip.to_string();
        let dst_s = dst_ip.to_string();
        if !seen_keys.insert((entry.proto.to_string(), src_s.clone(), src_port, dst_s.clone(), dst_port, direction.as_str())) {
            continue;
        }
        let owner = inode_to_proc.get(&entry.inode);
        out.push(NetworkFlow {
            src_ip: src_s,
            src_port,
            dst_ip: dst_s,
            dst_port,
            proto: entry.proto.to_string(),
            direction,
            packets: 0,
            bytes: 0,
            dropped_packets: 0,
            pid: owner.map_or(0, |o| o.pid),
            process_name: owner.map(|o| o.comm.clone()).unwrap_or_default(),
            container_id: owner.and_then(|o| o.container_id.clone()),
            verdict: FlowVerdict::Allow,
            last_seen_epoch_secs: now,
        });
    }

    out.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.packets.cmp(&a.packets))
            .then_with(|| a.dst_port.cmp(&b.dst_port))
            .then_with(|| a.src_ip.cmp(&b.src_ip))
    });
    out.truncate(MAX_FLOWS_PER_SNAPSHOT);
    out
}

// ---------------------------------------------------------------------------------------------
// Real Linux Hardware GPU Telemetry (sysfs PCIe + hwmon + DRM + optional nvidia-smi)
// ---------------------------------------------------------------------------------------------

fn parse_hex_u32(raw: &str) -> Option<u32> {
    let s = raw.trim();
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    u32::from_str_radix(hex, 16).ok()
}

fn read_u64_file(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

fn gpu_vendor_name(vendor_id: u32) -> String {
    match vendor_id {
        0x10de => "NVIDIA".to_string(),
        0x1002 => "AMD".to_string(),
        0x8086 => "Intel".to_string(),
        other => format!("0x{other:04x}"),
    }
}

fn gpu_model_name(vendor_id: u32, device_id: u32) -> String {
    match (vendor_id, device_id) {
        (0x10de, 0x2330) => "NVIDIA H100 SXM5 80GB".to_string(),
        (0x10de, 0x2331) => "NVIDIA H100 PCIe 80GB".to_string(),
        (0x10de, 0x2335) => "NVIDIA H200 SXM 141GB".to_string(),
        (0x10de, 0x2324) => "NVIDIA H800 PCIe 80GB".to_string(),
        (0x10de, 0x26b5) => "NVIDIA L40".to_string(),
        (0x10de, 0x26b9) => "NVIDIA L40S".to_string(),
        (0x10de, 0x27b8) => "NVIDIA L4".to_string(),
        (0x10de, 0x20b0) => "NVIDIA A100 SXM4 40GB".to_string(),
        (0x10de, 0x20b2) => "NVIDIA A100 SXM4 80GB".to_string(),
        (0x10de, 0x20b5) => "NVIDIA A100 PCIe 80GB".to_string(),
        (0x10de, 0x20f1) => "NVIDIA A100 PCIe 40GB".to_string(),
        (0x10de, 0x2236) => "NVIDIA A10".to_string(),
        (0x10de, 0x1eb8) => "NVIDIA T4".to_string(),
        (0x10de, 0x2684) => "NVIDIA GeForce RTX 4090".to_string(),
        (0x10de, 0x2704) => "NVIDIA GeForce RTX 4080".to_string(),
        (0x10de, 0x2b85) => "NVIDIA GeForce RTX 5090".to_string(),
        (0x10de, 0x2901) => "NVIDIA B200".to_string(),
        (0x10de, id) => format!("NVIDIA GPU (0x{id:04x})"),
        (0x1002, 0x74a1) => "AMD Instinct MI300X".to_string(),
        (0x1002, 0x74a0) => "AMD Instinct MI300A".to_string(),
        (0x1002, 0x74a9) => "AMD Instinct MI325X".to_string(),
        (0x1002, 0x740f) => "AMD Instinct MI210".to_string(),
        (0x1002, 0x7408) => "AMD Instinct MI250X".to_string(),
        (0x1002, 0x744c) => "AMD Radeon RX 7900 XTX".to_string(),
        (0x1002, id) => format!("AMD GPU (0x{id:04x})"),
        (0x8086, 0x0bd5) => "Intel Data Center GPU Max 1550".to_string(),
        (0x8086, 0x56a0) => "Intel Arc A770".to_string(),
        (0x8086, 0x56c0) => "Intel Data Center GPU Flex 170".to_string(),
        (0x8086, id) => format!("Intel GPU (0x{id:04x})"),
        (v, id) => format!("GPU 0x{v:04x}:0x{id:04x}"),
    }
}

fn read_hwmon_metrics(dev_dir: &Path) -> (Option<f32>, Option<f32>, Option<f32>, Option<u8>) {
    let hwmon_root = dev_dir.join("hwmon");
    let Ok(entries) = fs::read_dir(&hwmon_root) else {
        return (None, None, None, None);
    };
    let mut dirs: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("hwmon"))
        })
        .collect();
    dirs.sort();

    let mut temp_c = None;
    let mut power_w = None;
    let mut power_cap_w = None;
    let mut fan_pct = None;

    for dir in dirs {
        if temp_c.is_none()
            && let Some(mdeg) = read_u64_file(&dir.join("temp1_input"))
        {
            temp_c = Some(mdeg as f32 / 1000.0);
        }
        if power_w.is_none()
            && let Some(uw) = read_u64_file(&dir.join("power1_average"))
                .or_else(|| read_u64_file(&dir.join("power1_input")))
        {
            power_w = Some(uw as f32 / 1_000_000.0);
        }
        if power_cap_w.is_none()
            && let Some(uw) = read_u64_file(&dir.join("power1_cap"))
        {
            power_cap_w = Some(uw as f32 / 1_000_000.0);
        }
        if fan_pct.is_none()
            && let Some(pwm) = read_u64_file(&dir.join("pwm1"))
        {
            let pct = ((pwm.min(255) * 100 + 127) / 255) as u8;
            fan_pct = Some(pct);
        }
    }
    (temp_c, power_w, power_cap_w, fan_pct)
}

fn read_drm_metrics(dev_dir: &Path) -> (Option<u64>, Option<u64>, Option<u8>) {
    let mut candidate_dirs = vec![dev_dir.to_path_buf()];
    if let Ok(entries) = fs::read_dir(dev_dir.join("drm")) {
        let mut cards: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("card"))
            })
            .collect();
        cards.sort();
        for card in cards {
            candidate_dirs.push(card.join("device"));
            candidate_dirs.push(card);
        }
    }

    let mut vram_used = None;
    let mut vram_total = None;
    let mut busy_pct = None;

    for dir in candidate_dirs {
        if vram_used.is_none()
            && let Some(bytes) = read_u64_file(&dir.join("mem_info_vram_used"))
        {
            vram_used = Some(bytes / (1024 * 1024));
        }
        if vram_total.is_none()
            && let Some(bytes) = read_u64_file(&dir.join("mem_info_vram_total"))
        {
            vram_total = Some(bytes / (1024 * 1024));
        }
        if busy_pct.is_none()
            && let Some(pct) = read_u64_file(&dir.join("gpu_busy_percent"))
        {
            busy_pct = Some(pct.min(100) as u8);
        }
    }
    (vram_used, vram_total, busy_pct)
}

/// Discovers GPU and accelerator PCI devices under `sys_pci` (`/sys/bus/pci/devices`) and reads
/// bound kernel driver, hwmon thermal/power/fan sensors, and DRM VRAM/utilization metrics.
pub fn collect_gpu_telemetry_from_sysfs(sys_pci: &Path) -> Vec<GpuTelemetrySample> {
    let Ok(entries) = fs::read_dir(sys_pci) else {
        return Vec::new();
    };
    let mut samples = Vec::new();
    for entry in entries.flatten() {
        let dev_dir = entry.path();
        if !dev_dir.is_dir() {
            continue;
        }
        let Some(class_raw) = fs::read_to_string(dev_dir.join("class"))
            .ok()
            .and_then(|s| parse_hex_u32(&s))
        else {
            continue;
        };
        let base_subclass = if class_raw > 0xffff {
            (class_raw >> 8) & 0xffff
        } else {
            class_raw
        };
        // 0x0300 = VGA controller, 0x0302 = 3D controller (datacenter GPUs), 0x1200 = Processing accelerator.
        if !matches!(base_subclass, 0x0300 | 0x0302 | 0x1200) {
            continue;
        }

        let vendor_id = fs::read_to_string(dev_dir.join("vendor"))
            .ok()
            .and_then(|s| parse_hex_u32(&s))
            .unwrap_or(0);
        let device_id = fs::read_to_string(dev_dir.join("device"))
            .ok()
            .and_then(|s| parse_hex_u32(&s))
            .unwrap_or(0);
        let bdf = entry.file_name().to_string_lossy().into_owned();
        let driver = fs::read_link(dev_dir.join("driver"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "unbound".to_string());

        let (temp_celsius, power_watts, power_limit_watts, fan_pct) = read_hwmon_metrics(&dev_dir);
        let (vram_used_mib, vram_total_mib, utilization_pct) = read_drm_metrics(&dev_dir);

        samples.push(GpuTelemetrySample {
            bdf,
            vendor: gpu_vendor_name(vendor_id),
            model: gpu_model_name(vendor_id, device_id),
            driver,
            temp_celsius,
            power_watts,
            power_limit_watts,
            vram_used_mib,
            vram_total_mib,
            utilization_pct,
            fan_pct,
        });
    }
    samples.sort_by(|a, b| a.bdf.cmp(&b.bdf));
    samples
}

fn normalize_bdf(bdf: &str) -> String {
    let lower = bdf.trim().to_ascii_lowercase();
    // nvidia-smi prints an 8-hex-digit PCI domain (e.g. "00000000:82:00.0") whereas sysfs uses 4 ("0000:82:00.0").
    if let Some((dom, rest)) = lower.split_once(':')
        && dom.len() == 8
        && dom.starts_with("0000")
    {
        return format!("{}:{rest}", &dom[4..]);
    }
    lower
}

fn parse_opt_f32(s: &str) -> Option<f32> {
    let t = s.trim();
    if t.is_empty() || t.starts_with('[') || t.eq_ignore_ascii_case("N/A") {
        return None;
    }
    t.parse::<f32>().ok()
}

fn parse_opt_u64(s: &str) -> Option<u64> {
    parse_opt_f32(s).map(|v| v.max(0.0).round() as u64)
}

fn parse_opt_u8(s: &str) -> Option<u8> {
    parse_opt_f32(s).map(|v| v.clamp(0.0, 100.0).round() as u8)
}

/// Enriches sysfs NVIDIA GPU samples with CSV output from `nvidia-smi --query-gpu=...`.
pub fn apply_nvidia_smi_csv(samples: &mut [GpuTelemetrySample], csv: &str) {
    for line in csv.lines() {
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if cols.len() < 9 {
            continue;
        }
        let smi_bdf = normalize_bdf(cols[0]);
        let Some(sample) = samples.iter_mut().find(|s| normalize_bdf(&s.bdf) == smi_bdf) else {
            continue;
        };
        if !cols[1].is_empty() {
            sample.model = cols[1].to_string();
        }
        if let Some(t) = parse_opt_f32(cols[2]) {
            sample.temp_celsius = Some(t);
        }
        if let Some(p) = parse_opt_f32(cols[3]) {
            sample.power_watts = Some(p);
        }
        if let Some(lim) = parse_opt_f32(cols[4]) {
            sample.power_limit_watts = Some(lim);
        }
        if let Some(used) = parse_opt_u64(cols[5]) {
            sample.vram_used_mib = Some(used);
        }
        if let Some(total) = parse_opt_u64(cols[6]) {
            sample.vram_total_mib = Some(total);
        }
        if let Some(util) = parse_opt_u8(cols[7]) {
            sample.utilization_pct = Some(util);
        }
        if let Some(fan) = parse_opt_u8(cols[8]) {
            sample.fan_pct = Some(fan);
        }
    }
}

#[cfg(target_os = "linux")]
fn query_nvidia_smi_bounded() -> Option<String> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut child = Command::new("nvidia-smi")
        .args([
            "--query-gpu=pci.bus_id,name,temperature.gpu,power.draw,power.limit,memory.used,memory.total,utilization.gpu,fan.speed",
            "--format=csv,noheader,nounits",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => return None,
        }
    }
    let out = child.wait_with_output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------------------------
// Top-level ObserveCollector
// ---------------------------------------------------------------------------------------------

/// Stateful observability collector owned by `kiri-initd`'s Fleet agent.
#[derive(Debug)]
pub struct ObserveCollector {
    config: ObserveConfig,
    flow_collector: Option<CgroupFlowCollector>,
    ebpf_attempted: bool,
}

impl ObserveCollector {
    /// Creates a new collector configured with `config`.
    pub fn new(config: ObserveConfig) -> Self {
        Self {
            config,
            flow_collector: None,
            ebpf_attempted: false,
        }
    }

    pub fn config(&self) -> &ObserveConfig {
        &self.config
    }

    pub fn ebpf_active(&self) -> bool {
        self.flow_collector.is_some()
    }

    /// Applies updated declarative `[observe]` settings, attaching or detaching eBPF as needed.
    pub fn update_config(&mut self, config: ObserveConfig) {
        if self.config == config {
            return;
        }
        if !config.enabled || !config.ebpf_flows {
            self.flow_collector = None;
            self.ebpf_attempted = false;
        } else if !self.config.ebpf_flows && config.ebpf_flows {
            self.ebpf_attempted = false;
        }
        self.config = config;
    }

    fn ensure_ebpf_attached(&mut self) {
        if !self.config.ebpf_flows || self.flow_collector.is_some() || self.ebpf_attempted {
            return;
        }
        self.ebpf_attempted = true;
        match CgroupFlowCollector::attach_root() {
            Ok(collector) => {
                eprintln!("observe: attached eBPF cgroup_skb flow collector to /sys/fs/cgroup");
                self.flow_collector = Some(collector);
            }
            Err(err) => {
                eprintln!("observe: eBPF flow collector unavailable ({err}); using /proc/net fallback");
            }
        }
    }

    /// Collects one complete [`ObserveSnapshot`] covering host metrics, network flows, and GPU
    /// telemetry.
    pub fn collect(
        &mut self,
        _hostname: &str,
        _machine_id: &str,
        status: &NodeStatus,
        wg_rx: u64,
        wg_tx: u64,
        running_containers: usize,
    ) -> ObserveSnapshot {
        let now = now_epoch_secs();
        self.ensure_ebpf_attached();

        let procs = if self.config.ebpf_flows {
            scan_proc_processes(Path::new("/proc"))
        } else {
            Vec::new()
        };

        let network_flows = if self.config.ebpf_flows {
            let ebpf_entries = self
                .flow_collector
                .as_ref()
                .map(CgroupFlowCollector::snapshot_flows)
                .unwrap_or_default();
            let mut proc_net = Vec::new();
            if let Ok(raw) = fs::read_to_string("/proc/net/tcp") {
                proc_net.extend(parse_proc_net_table(&raw, "tcp"));
            }
            if let Ok(raw) = fs::read_to_string("/proc/net/udp") {
                proc_net.extend(parse_proc_net_table(&raw, "udp"));
            }
            merge_ebpf_and_proc_flows(&ebpf_entries, &proc_net, &procs, now)
        } else {
            Vec::new()
        };

        let gpu_metrics = if self.config.gpu_telemetry {
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            let mut gpus = collect_gpu_telemetry_from_sysfs(Path::new("/sys/bus/pci/devices"));
            #[cfg(target_os = "linux")]
            if gpus.iter().any(|g| g.driver == "nvidia")
                && let Some(csv) = query_nvidia_smi_bounded()
            {
                apply_nvidia_smi_csv(&mut gpus, &csv);
            }
            gpus
        } else {
            Vec::new()
        };

        let flow_rx: u64 = network_flows
            .iter()
            .filter(|f| f.direction == FlowDirection::Ingress)
            .map(|f| f.bytes)
            .sum();
        let flow_tx: u64 = network_flows
            .iter()
            .filter(|f| f.direction == FlowDirection::Egress)
            .map(|f| f.bytes)
            .sum();
        let dropped_packets: u64 = network_flows.iter().map(|f| f.dropped_packets).sum();

        let host_metrics = HostMetricSample {
            epoch_secs: now,
            load_1m: status.telemetry.load_avg[0],
            load_5m: status.telemetry.load_avg[1],
            load_15m: status.telemetry.load_avg[2],
            mem_total_kib: status.telemetry.mem_total_kib,
            mem_used_kib: status
                .telemetry
                .mem_total_kib
                .saturating_sub(status.telemetry.mem_available_kib),
            mem_available_kib: status.telemetry.mem_available_kib,
            rx_bytes: if wg_rx > 0 { wg_rx } else { flow_rx },
            tx_bytes: if wg_tx > 0 { wg_tx } else { flow_tx },
            active_flows: network_flows.len(),
            dropped_packets,
            running_containers,
            uptime_secs: status.telemetry.uptime_secs,
        };

        let ebpf_active = self.ebpf_active();
        let collector_mode = if !self.config.ebpf_flows {
            "disabled".to_string()
        } else if ebpf_active {
            "ebpf-cgroup-skb+proc-net".to_string()
        } else {
            "proc-net".to_string()
        };

        ObserveSnapshot {
            collected_epoch_secs: now,
            ebpf_active,
            collector_mode,
            security_mode: "disabled".to_string(),
            host_metrics,
            network_flows,
            gpu_metrics,
            security_alerts: Vec::new(),
            sec_enforced_blocks: 0,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Unit tests (portable: run cleanly on both macOS and Linux)
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::FLOW_DIR_EGRESS;
    use kiri_node_proto::{BootState, HostTelemetry, Slot};

    #[test]
    fn parses_proc_net_tcp_and_udp_tables() {
        let tcp_fixture = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1D13 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10001 1 00000000 100 0 0 10 0
   1: 0A002A0A:C822 14002A0A:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 20499 1 00000000 20 4 30 10 -1
";
        let tcp = parse_proc_net_table(tcp_fixture, "tcp");
        assert_eq!(tcp.len(), 2);
        assert_eq!(tcp[0].local_ip, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(tcp[0].local_port, 7443);
        assert_eq!(tcp[0].state, 0x0A);
        assert_eq!(tcp[0].inode, 10001);

        assert_eq!(tcp[1].local_ip, Ipv4Addr::new(10, 42, 0, 10));
        assert_eq!(tcp[1].local_port, 51234);
        assert_eq!(tcp[1].remote_ip, Ipv4Addr::new(10, 42, 0, 20));
        assert_eq!(tcp[1].remote_port, 443);
        assert_eq!(tcp[1].state, 0x01);
        assert_eq!(tcp[1].inode, 20499);

        let udp_fixture = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 0A002A0A:AFC8 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 30555 2 00000000 0
";
        let udp = parse_proc_net_table(udp_fixture, "udp");
        assert_eq!(udp.len(), 1);
        assert_eq!(udp[0].local_ip, Ipv4Addr::new(10, 42, 0, 10));
        assert_eq!(udp[0].local_port, 45000);
        assert_eq!(udp[0].remote_ip, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(udp[0].remote_port, 53);
        assert_eq!(udp[0].proto, "udp");
        assert_eq!(udp[0].inode, 30555);
    }

    #[test]
    fn extracts_container_id_from_cgroup_v1_and_v2_fixtures() {
        assert_eq!(
            extract_container_id_from_cgroup("0::/kiri/web-api\n").as_deref(),
            Some("web-api")
        );
        assert_eq!(
            extract_container_id_from_cgroup(
                "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod123.slice/cri-containerd-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n"
            )
            .as_deref(),
            Some("0123456789ab")
        );
        assert_eq!(
            extract_container_id_from_cgroup(
                "12:pids:/docker/abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890\n"
            )
            .as_deref(),
            Some("abcdef123456")
        );
        assert_eq!(
            extract_container_id_from_cgroup("0::/system.slice/libpod-deadbeef1234567890deadbeef123456.scope\n")
                .as_deref(),
            Some("deadbeef1234")
        );
        assert_eq!(
            extract_container_id_from_cgroup("0::/kubepods/besteffort/pod999/fedcba9876543210fedcba9876543210\n")
                .as_deref(),
            Some("fedcba987654")
        );
        // Host processes must return None.
        assert_eq!(extract_container_id_from_cgroup("0::/\n"), None);
        assert_eq!(extract_container_id_from_cgroup("0::/init.scope\n"), None);
        assert_eq!(extract_container_id_from_cgroup("0::/system.slice/k3s.service\n"), None);
    }

    #[test]
    fn merges_ebpf_flows_with_proc_net_and_process_attribution() {
        let key = FlowKey {
            src_ip: u32::from_ne_bytes([10, 42, 0, 10]),
            dst_ip: u32::from_ne_bytes([10, 42, 0, 20]),
            src_port: 51234u16.to_be(),
            dst_port: 443u16.to_be(),
            proto: 6,
            direction: FLOW_DIR_EGRESS,
            _pad: 0,
        };
        let val = FlowValue {
            packets: 42,
            bytes: 16384,
            dropped: 0,
        };
        let proc_net = vec![
            ProcNetEntry {
                local_ip: Ipv4Addr::new(10, 42, 0, 10),
                local_port: 51234,
                remote_ip: Ipv4Addr::new(10, 42, 0, 20),
                remote_port: 443,
                state: 0x01,
                inode: 20499,
                proto: "tcp",
            },
            ProcNetEntry {
                local_ip: Ipv4Addr::new(10, 42, 0, 10),
                local_port: 52000,
                remote_ip: Ipv4Addr::new(1, 1, 1, 1),
                remote_port: 53,
                state: 0x01,
                inode: 20500,
                proto: "udp",
            },
        ];
        let procs = vec![ObservedProcess {
            pid: 420,
            comm: "curl".into(),
            container_id: Some("web-api".into()),
            socket_inodes: vec![20499, 20500],
            ..Default::default()
        }];

        let flows = merge_ebpf_and_proc_flows(&[(key, val)], &proc_net, &procs, 1700000000);
        assert_eq!(flows.len(), 2);
        // Sorted by bytes descending: eBPF flow comes first with attributed pid + container_id.
        assert_eq!(flows[0].src_ip, "10.42.0.10");
        assert_eq!(flows[0].dst_ip, "10.42.0.20");
        assert_eq!(flows[0].dst_port, 443);
        assert_eq!(flows[0].packets, 42);
        assert_eq!(flows[0].bytes, 16384);
        assert_eq!(flows[0].pid, 420);
        assert_eq!(flows[0].process_name, "curl");
        assert_eq!(flows[0].container_id.as_deref(), Some("web-api"));
        // Supplemental /proc/net UDP flow also attributed.
        assert_eq!(flows[1].proto, "udp");
        assert_eq!(flows[1].dst_port, 53);
        assert_eq!(flows[1].pid, 420);
    }

    #[test]
    fn collects_nvidia_and_amd_gpu_telemetry_from_fake_sysfs_tree() {
        let root = std::env::temp_dir().join(format!("kiri-observe-gpu-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        // Non-GPU PCI device (Ethernet NIC, class 0x020000): must be ignored.
        let nic = root.join("0000:00:03.0");
        fs::create_dir_all(&nic).unwrap();
        fs::write(nic.join("class"), "0x020000\n").unwrap();
        fs::write(nic.join("vendor"), "0x8086\n").unwrap();
        fs::write(nic.join("device"), "0x100e\n").unwrap();

        // NVIDIA H100 SXM5 (class 0x030200, vendor 0x10de, device 0x2330).
        let nv = root.join("0000:82:00.0");
        let nv_hwmon = nv.join("hwmon/hwmon0");
        fs::create_dir_all(&nv_hwmon).unwrap();
        fs::write(nv.join("class"), "0x030200\n").unwrap();
        fs::write(nv.join("vendor"), "0x10de\n").unwrap();
        fs::write(nv.join("device"), "0x2330\n").unwrap();
        fs::write(nv_hwmon.join("temp1_input"), "62500\n").unwrap();
        fs::write(nv_hwmon.join("power1_average"), "412500000\n").unwrap();
        fs::write(nv_hwmon.join("power1_cap"), "700000000\n").unwrap();
        fs::write(nv_hwmon.join("pwm1"), "128\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/sys/bus/pci/drivers/nvidia", nv.join("driver")).unwrap();

        // AMD Instinct MI300X (class 0x120000, vendor 0x1002, device 0x74a1) with DRM VRAM metrics.
        let amd = root.join("0000:c1:00.0");
        let amd_hwmon = amd.join("hwmon/hwmon1");
        fs::create_dir_all(&amd_hwmon).unwrap();
        fs::write(amd.join("class"), "0x120000\n").unwrap();
        fs::write(amd.join("vendor"), "0x1002\n").unwrap();
        fs::write(amd.join("device"), "0x74a1\n").unwrap();
        fs::write(amd_hwmon.join("temp1_input"), "54000\n").unwrap();
        fs::write(amd_hwmon.join("power1_input"), "350000000\n").unwrap();
        fs::write(amd.join("mem_info_vram_used"), format!("{}\n", 64u64 * 1024 * 1024 * 1024)).unwrap();
        fs::write(amd.join("mem_info_vram_total"), format!("{}\n", 192u64 * 1024 * 1024 * 1024)).unwrap();
        fs::write(amd.join("gpu_busy_percent"), "87\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/sys/bus/pci/drivers/amdgpu", amd.join("driver")).unwrap();

        let mut gpus = collect_gpu_telemetry_from_sysfs(&root);
        assert_eq!(gpus.len(), 2);

        assert_eq!(gpus[0].bdf, "0000:82:00.0");
        assert_eq!(gpus[0].vendor, "NVIDIA");
        assert_eq!(gpus[0].model, "NVIDIA H100 SXM5 80GB");
        #[cfg(unix)]
        assert_eq!(gpus[0].driver, "nvidia");
        assert_eq!(gpus[0].temp_celsius, Some(62.5));
        assert_eq!(gpus[0].power_watts, Some(412.5));
        assert_eq!(gpus[0].power_limit_watts, Some(700.0));
        assert_eq!(gpus[0].fan_pct, Some(50));

        assert_eq!(gpus[1].bdf, "0000:c1:00.0");
        assert_eq!(gpus[1].vendor, "AMD");
        assert_eq!(gpus[1].model, "AMD Instinct MI300X");
        #[cfg(unix)]
        assert_eq!(gpus[1].driver, "amdgpu");
        assert_eq!(gpus[1].temp_celsius, Some(54.0));
        assert_eq!(gpus[1].power_watts, Some(350.0));
        assert_eq!(gpus[1].vram_used_mib, Some(65536));
        assert_eq!(gpus[1].vram_total_mib, Some(196608));
        assert_eq!(gpus[1].utilization_pct, Some(87));

        // Verify nvidia-smi CSV enrichment normalizes 8-hex PCI domain and updates fields.
        let smi_csv = "00000000:82:00.0, NVIDIA H100 80GB HBM3, 68, 525.4, 700.0, 40960, 81559, 94, [N/A]\n";
        apply_nvidia_smi_csv(&mut gpus, smi_csv);
        assert_eq!(gpus[0].model, "NVIDIA H100 80GB HBM3");
        assert_eq!(gpus[0].temp_celsius, Some(68.0));
        assert_eq!(gpus[0].power_watts, Some(525.4));
        assert_eq!(gpus[0].vram_used_mib, Some(40960));
        assert_eq!(gpus[0].vram_total_mib, Some(81559));
        assert_eq!(gpus[0].utilization_pct, Some(94));
        assert_eq!(gpus[0].fan_pct, Some(50)); // [N/A] preserves existing hwmon fan reading.

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn collector_produces_snapshot_and_updates_config_cleanly() {
        let mut collector = ObserveCollector::new(ObserveConfig::default());
        let status = NodeStatus {
            hostname: "edge-1".into(),
            image: "Kiri Linux 0.2.0".into(),
            active_slot: Slot::A,
            boot_state: BootState::Committed,
            config_revision: 1,
            ssh_enabled: false,
            break_glass_available: false,
            telemetry: HostTelemetry {
                load_avg: [0.5, 0.25, 0.1],
                mem_total_kib: 1_000_000,
                mem_available_kib: 600_000,
                uptime_secs: 3600,
                ..Default::default()
            },
            workloads: Vec::new(),
        };
        let snap = collector.collect("edge-1", "km-1234", &status, 4096, 8192, 3);
        assert_eq!(snap.security_mode, "disabled");
        assert_eq!(snap.host_metrics.mem_used_kib, 400_000);
        assert_eq!(snap.host_metrics.rx_bytes, 4096);
        assert_eq!(snap.host_metrics.tx_bytes, 8192);
        assert_eq!(snap.host_metrics.running_containers, 3);
        assert_eq!(snap.host_metrics.uptime_secs, 3600);

        let disabled = ObserveConfig {
            ebpf_flows: false,
            ..Default::default()
        };
        collector.update_config(disabled);
        let snap2 = collector.collect("edge-1", "km-1234", &status, 0, 0, 0);
        assert_eq!(snap2.collector_mode, "disabled");
        assert_eq!(snap2.security_mode, "disabled");
        assert!(!snap2.ebpf_active);
    }

    #[test]
    fn parses_proc_status_fields() {
        let raw = "Name:\tapp\nPPid:\t120\nUid:\t1000\t0\t0\t0\nTracerPid:\t4321\nCapEff:\t0000000000280000\n";
        let fields = parse_proc_status(raw);
        assert_eq!(fields.ppid, 120);
        assert_eq!(fields.uid, 0);
        assert_eq!(fields.tracer_pid, 4321);
        assert_eq!(fields.cap_eff, (1u64 << 21) | (1u64 << 19));
    }
}
