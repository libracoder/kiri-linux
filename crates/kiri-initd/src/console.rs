//! Live ANSI console HUD rendered to `/dev/tty0` (the ThinkPad/monitor display) by PID 1.
//!
//! Displays the Visor Bot emblem, live IPv4 address, mTLS control endpoint, active A/B root slot,
//! host telemetry, and running workloads with live eBPF traffic counters.

use crate::fleet::FleetHudState;
#[cfg(any(target_os = "linux", test))]
use kiri_node_proto::BootState;
use kiri_node_proto::NodeStatus;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(any(target_os = "linux", test))]
use std::net::Ipv4Addr;

#[cfg(target_os = "linux")]
const TTY_PATH: &str = "/dev/tty0";

/// Formats the full-screen ANSI HUD string for `status`. Pure function so it is unit-tested on all hosts.
#[cfg(test)]
pub fn render_hud(status: &NodeStatus, primary_ip: Option<Ipv4Addr>) -> String {
    render_hud_with_fleet(status, primary_ip, None)
}

#[cfg(any(target_os = "linux", test))]
pub fn render_hud_with_fleet(status: &NodeStatus, primary_ip: Option<Ipv4Addr>, fleet: Option<&FleetHudState>) -> String {
    let mut out = String::with_capacity(2048);
    // Clear screen, move cursor home, hide cursor.
    out.push_str("\x1b[2J\x1b[H\x1b[?25l");

    let yellow = "\x1b[1;33m";
    let blue = "\x1b[1;34m";
    let green = "\x1b[1;32m";
    let cyan = "\x1b[1;36m";
    let dim = "\x1b[90m";
    let bold = "\x1b[1;37m";
    let reset = "\x1b[0m";

    let slot_badge = match &status.boot_state {
        BootState::Committed => format!("{green}SLOT {:?} - COMMITTED (RO){reset}", status.active_slot),
        BootState::Trial { staged_image, .. } => {
            format!("{blue}SLOT {:?} - TRIAL ({staged_image}){reset}", status.active_slot)
        }
    };

    // Visor Bot (Emblem G) ASCII header: icon stays Kiri Yellow, chrome is Kiri Blue.
    out.push_str(&format!("\n  {yellow}  /================\\ {reset}   {bold}KIRI LINUX{reset}  {dim}(PID 1 = kiri-initd){reset}\n"));
    out.push_str(&format!("  {yellow} |   [  o    o  ]   |{reset}   {slot_badge}\n"));
    out.push_str(&format!(
        "  {yellow}  \\================/ {reset}   {dim}Host:{reset} {bold}{}{reset}  {dim}Kernel:{reset} {} ({})\n",
        status.hostname, status.telemetry.kernel_version, status.telemetry.arch
    ));
    out.push_str(&format!("  {yellow}     ============    {reset}   {dim}Zero systemd  |  Zero SSH  |  mTLS RBAC Enforced{reset}\n\n"));

    out.push_str(&format!("  {blue}+--------------------------------------------------------------------------+{reset}\n"));

    let ip_str = primary_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "offline (no link)".to_string());
    let mem_total_mib = status.telemetry.mem_total_kib / 1024;
    let mem_used_mib = status.telemetry.mem_total_kib.saturating_sub(status.telemetry.mem_available_kib) / 1024;
    let disk_state = if status.telemetry.state_disk_mounted {
        format!("{green}mounted (/var/lib/kiri){reset}")
    } else {
        format!("{blue}ephemeral (RAM live mode){reset}")
    };

    out.push_str(&format!("  {blue}|{reset} {bold}SYSTEM & NETWORK{reset}\n"));
    out.push_str(&format!("  {blue}|{reset}   OS Release   : {} (rev {})\n", status.image, status.config_revision));
    out.push_str(&format!("  {blue}|{reset}   IPv4 Address : {cyan}{ip_str}{reset}\n"));
    out.push_str(&format!("  {blue}|{reset}   Control API  : {blue}mtls://{ip_str}:7443{reset}\n"));
    out.push_str(&format!("  {blue}|{reset}   State Disk   : {disk_state}\n"));
    out.push_str(&format!(
        "  {blue}|{reset}   Resources    : {} vCPU  |  {} / {} MiB RAM  |  uptime {}s\n",
        status.telemetry.cpu_cores, mem_used_mib, mem_total_mib, status.telemetry.uptime_secs
    ));

    if let Some(fl) = fleet {
        out.push_str(&format!("  {blue}+--------------------------------------------------------------------------+{reset}\n"));
        out.push_str(&format!("  {blue}|{reset} {bold}KIRI FLEET{reset}\n"));
        out.push_str(&format!("  {blue}|{reset}   Controller   : {} ({})\n", fl.controller, fl.machine_id));
        if fl.revoked {
            out.push_str(&format!("  {blue}|{reset}   Status       : \x1b[1;31mREVOKED\x1b[0m\n"));
        } else if !fl.approved {
            out.push_str(&format!(
                "  {blue}|{reset}   Status       : {blue}connected, waiting for approval{reset}\n"
            ));
            out.push_str(&format!(
                "  {blue}|{reset}   Pairing Code : {bold}{blue}{}{reset}  {dim}(approve in Fleet Console or kirictl){reset}\n",
                fl.pairing_code
            ));
        } else {
            let mesh = fl.mesh_ip.as_deref().unwrap_or("pending");
            let cl = fl.cluster.as_deref().unwrap_or("free (not in a cluster)");
            out.push_str(&format!(
                "  {blue}|{reset}   Status       : {green}approved{reset}  |  cluster: {bold}{cl}{reset}\n"
            ));
            out.push_str(&format!(
                "  {blue}|{reset}   Kiri Mesh    : {cyan}{mesh}{reset}  ({} WireGuard peer(s))\n",
                fl.peer_count
            ));
        }
    }

    if !status.workloads.is_empty() {
        out.push_str(&format!("  {blue}+--------------------------------------------------------------------------+{reset}\n"));
        out.push_str(&format!("  {blue}|{reset} {bold}WORKLOADS & eBPF TELEMETRY{reset}\n"));
        for w in &status.workloads {
            let state_col = if w.state == "running" { green } else { blue };
            out.push_str(&format!(
                "  {blue}|{reset}   {bold}{:<12}{reset} [{:<9}] {state_col}{:<10}{reset} {}\n",
                w.name, w.kind, w.state, w.detail
            ));
        }
    }

    out.push_str(&format!("  {blue}+--------------------------------------------------------------------------+{reset}\n"));
    out.push_str(&format!(
        "  {dim}Connect:{reset} {cyan}kirictl status --addr {ip_str}:7443 --pki-dir dist/pki{reset}\n"
    ));
    out.push_str(&format!(
        "  {dim}Hotkeys:{reset} {blue}F2{reset} Configure Static IP / Network   {dim}|{reset}   \x1b[1;31mF12\x1b[0m Reboot / Shutdown\n"
    ));
    if !status.telemetry.state_disk_mounted {
        out.push_str(&format!(
            "  {dim}Install:{reset} {blue}Select 'Install Kiri Linux to Disk' in GRUB (kiri.install=1){reset}\n"
        ));
    }
    out
}

/// Returns true for local overlay, container bridge, or link-local subnets that should never
/// be selected as a node's primary underlay / WireGuard endpoint IPv4 address.
#[cfg(any(target_os = "linux", test))]
fn is_overlay_or_virtual_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 100.64.0.0/10 (Kiri Fleet WireGuard 100.88.0.0/16 & CGNAT overlay)
    (o[0] == 100 && (64..=127).contains(&o[1]))
        // 10.42.0.0/15 (k3s Flannel cni0 / flannel.1 pod & service CIDRs)
        || (o[0] == 10 && (o[1] == 42 || o[1] == 43))
        // 10.88.0.0/16 (standalone Kiri CRI bridge kiri0) and 10.100.0.0/16 (legacy mesh)
        || (o[0] == 10 && (o[1] == 88 || o[1] == 100))
        // 172.17.0.0/16 (Docker bridge) and 169.254.0.0/16 (link-local)
        || (o[0] == 172 && o[1] == 17)
        || (o[0] == 169 && o[1] == 254)
}

/// Returns true for RFC 1918 private LAN addresses.
#[cfg(any(target_os = "linux", test))]
fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// Reads all unique non-loopback local IPv4 addresses from `/proc/net/fib_trie`.
#[cfg(any(target_os = "linux", test))]
pub fn parse_all_local_ipv4s_from_fib_trie(fib_trie: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut prev_ip: Option<Ipv4Addr> = None;
    for line in fib_trie.lines() {
        let trimmed = line.trim();
        if let Some(ip_part) = trimmed.strip_prefix("|-- ").or_else(|| trimmed.strip_prefix("+-- ")) {
            let candidate = ip_part.split('/').next().unwrap_or(ip_part).trim();
            if let Ok(ip) = candidate.parse::<Ipv4Addr>() {
                prev_ip = Some(ip);
            }
        } else if trimmed.contains("/32 host LOCAL")
            && let Some(ip) = prev_ip
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

/// Selects the node's primary underlay IPv4 address from `/proc/net/fib_trie`, skipping overlay
/// and container bridge subnets (`wg0`, `cni0`, `flannel.1`, `kiri0`) so heartbeats and WireGuard
/// endpoints never get poisoned by virtual interface IPs.
#[cfg(any(target_os = "linux", test))]
pub fn parse_primary_ipv4_from_fib_trie(fib_trie: &str) -> Option<Ipv4Addr> {
    let all = parse_all_local_ipv4s_from_fib_trie(fib_trie);
    // 1. Prefer globally routable public IPv4 (cloud/bare-metal underlay).
    if let Some(&ip) = all
        .iter()
        .find(|&&ip| !is_overlay_or_virtual_ipv4(ip) && !is_rfc1918_ipv4(ip))
    {
        return Some(ip);
    }
    // 2. Otherwise prefer non-overlay RFC 1918 LAN IPv4 (homelab / QEMU / VPC).
    if let Some(&ip) = all.iter().find(|&&ip| !is_overlay_or_virtual_ipv4(ip)) {
        return Some(ip);
    }
    // 3. Final fallback if only virtual/overlay addresses exist.
    all.into_iter().next()
}

/// Detects all non-loopback local IPv4 addresses on Linux.
#[cfg(target_os = "linux")]
pub fn detect_all_local_ipv4s() -> Vec<Ipv4Addr> {
    std::fs::read_to_string("/proc/net/fib_trie")
        .ok()
        .map(|s| parse_all_local_ipv4s_from_fib_trie(&s))
        .unwrap_or_default()
}

/// Detects the primary underlay IPv4 address on Linux (never `wg0`, `cni0`, `flannel.1`, or `kiri0`).
#[cfg(target_os = "linux")]
pub fn detect_primary_ipv4() -> Option<Ipv4Addr> {
    std::fs::read_to_string("/proc/net/fib_trie")
        .ok()
        .and_then(|s| parse_primary_ipv4_from_fib_trie(&s))
}

/// Renders the live node HUD directly to `/dev/fb0` (smooth TrueType graphical DCUI) when
/// available, falling back to `/dev/tty0` ANSI text on serial/headless consoles.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn draw_tty0(status: &NodeStatus, fleet: Option<&FleetHudState>) {
    draw_tty0_with_modal(status, fleet, &crate::installer_gui::DcuiModal::None);
}

#[cfg(target_os = "linux")]
pub fn draw_tty0_with_modal(
    status: &NodeStatus,
    fleet: Option<&FleetHudState>,
    modal: &crate::installer_gui::DcuiModal,
) {
    if std::process::id() != 1 {
        return;
    }
    let ip = detect_primary_ipv4();
    if crate::installer_gui::try_draw_fb0_hud_with_modal(status, ip, fleet, modal) {
        return;
    }
    let hud = render_hud_with_fleet(status, ip, fleet);
    if let Ok(mut tty) = OpenOptions::new().write(true).open(TTY_PATH) {
        let _ = tty.write_all(hud.as_bytes());
        let _ = tty.flush();
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn draw_tty0(_status: &NodeStatus, _fleet: Option<&FleetHudState>) {}

#[cfg(not(target_os = "linux"))]
pub fn draw_tty0_with_modal(
    _status: &NodeStatus,
    _fleet: Option<&FleetHudState>,
    _modal: &crate::installer_gui::DcuiModal,
) {}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_node_proto::{HostTelemetry, Slot, WorkloadStatus};

    #[test]
    fn renders_visor_bot_hud_with_ip_and_workloads() {
        let status = NodeStatus {
            hostname: "kiri-thinkpad-01".into(),
            image: "ghcr.io/kiri/linux:0.1.0".into(),
            active_slot: Slot::A,
            boot_state: BootState::Committed,
            config_revision: 1,
            ssh_enabled: false,
            break_glass_available: true,
            telemetry: HostTelemetry {
                kernel_version: "6.12.120-0-lts".into(),
                arch: "x86_64".into(),
                uptime_secs: 42,
                load_avg: [0.1, 0.1, 0.0],
                cpu_cores: 2,
                mem_total_kib: 1024 * 1024,
                mem_available_kib: 768 * 1024,
                state_disk_mounted: true,
                interfaces: vec![],
            },
            workloads: vec![WorkloadStatus {
                name: "hello-web".into(),
                kind: "container".into(),
                state: "running".into(),
                detail: "pid=677 · ebpf(rx=14p/724B tx=10p/1068B drop=0) · busybox:latest".into(),
            }],
        };
        let hud = render_hud(&status, Some(Ipv4Addr::new(192, 168, 1, 42)));
        assert!(hud.contains("KIRI LINUX"));
        assert!(hud.contains("[  o    o  ]"));
        assert!(hud.contains("mtls://192.168.1.42:7443"));
        assert!(hud.contains("SLOT A - COMMITTED"));
        assert!(hud.contains("hello-web"));
        assert!(hud.contains("ebpf(rx=14p/724B"));
    }

    #[test]
    fn parses_non_loopback_host_local_ipv4_from_fib_trie() {
        let sample = "\
Main:
  +-- 10.0.2.0/24 2 0 2
     |-- 10.0.2.15
        /32 host LOCAL
  +-- 127.0.0.0/8 2 0 2
     |-- 127.0.0.1
        /32 host LOCAL
";
        assert_eq!(parse_primary_ipv4_from_fib_trie(sample), Some(Ipv4Addr::new(10, 0, 2, 15)));
    }

    #[test]
    fn primary_ipv4_skips_flannel_and_wireguard_overlays_for_cloud_public_ip() {
        // fib_trie is numerically ordered, so 10.42.0.1 (cni0) and 100.88.0.12 (wg0)
        // appear BEFORE a Hetzner public IP like 188.245.84.59.
        let sample = "\
Main:
  +-- 10.42.0.0/24 2 0 2
     |-- 10.42.0.1
        /32 host LOCAL
  +-- 10.88.0.0/16 2 0 2
     |-- 10.88.0.1
        /32 host LOCAL
  +-- 100.88.0.0/16 2 0 2
     |-- 100.88.0.12
        /32 host LOCAL
  +-- 127.0.0.0/8 2 0 2
     |-- 127.0.0.1
        /32 host LOCAL
  +-- 188.245.84.59/32 2 0 2
     |-- 188.245.84.59
        /32 host LOCAL
";
        assert_eq!(
            parse_primary_ipv4_from_fib_trie(sample),
            Some(Ipv4Addr::new(188, 245, 84, 59))
        );
        assert_eq!(
            parse_all_local_ipv4s_from_fib_trie(sample),
            vec![
                Ipv4Addr::new(10, 42, 0, 1),
                Ipv4Addr::new(10, 88, 0, 1),
                Ipv4Addr::new(100, 88, 0, 12),
                Ipv4Addr::new(188, 245, 84, 59),
            ]
        );
    }
}
