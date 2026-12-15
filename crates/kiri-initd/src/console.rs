//! Live pure-text ANSI DCUI (ESXi-style console HUD) rendered to `/dev/tty0` by PID 1.
//!
//! Displays the Visor Bot emblem, live IPv4 address, mTLS control endpoint, active A/B root slot,
//! host telemetry, running workloads with live eBPF traffic counters, and interactive `F2`
//! (Configure Static IP / Network) and `F12` (Reboot / Shutdown) pure-text recovery screens.

use crate::fleet::FleetHudState;
#[cfg(any(target_os = "linux", test))]
use kiri_node_proto::BootState;
use kiri_node_proto::NodeStatus;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::net::Ipv4Addr;

#[cfg(target_os = "linux")]
const TTY_PATH: &str = "/dev/tty0";

/// Interactive modal overlays on the post-boot Kiri Linux pure-text DCUI (`F2` / `F12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DcuiModal {
    None,
    /// `F2`: Configure Static IP / Network (with 90s rollback watchdog).
    NetworkConfig {
        interface: String,
        dhcp: bool,
        cidr: String,
        gateway: String,
        focus: usize,
        saved_msg: Option<String>,
    },
    /// `F12`: Reboot / Shutdown confirmation dialog.
    PowerConfirm { selected: u8 },
}

/// Action emitted by the post-boot DCUI when the operator presses Enter inside `F2` or `F12`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DcuiAction {
    None,
    ApplyNetwork {
        interface: String,
        dhcp: bool,
        cidr: String,
        gateway: String,
    },
    Reboot,
    Shutdown,
}

/// Keyboard events handled by the post-boot DCUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DcuiKey {
    F2,
    F12,
    Up,
    Down,
    Tab,
    Enter,
    Esc,
    Backspace,
    Char(char),
}

impl DcuiModal {
    pub fn handle_key(&mut self, key: DcuiKey, current_ip: Option<Ipv4Addr>) -> DcuiAction {
        match self {
            DcuiModal::None => match key {
                DcuiKey::F2 => {
                    let cidr = current_ip
                        .map(|ip| format!("{ip}/24"))
                        .unwrap_or_else(|| "10.120.4.21/16".into());
                    *self = DcuiModal::NetworkConfig {
                        interface: "eth0".into(),
                        dhcp: false,
                        cidr,
                        gateway: "10.120.0.1".into(),
                        focus: 1,
                        saved_msg: None,
                    };
                }
                DcuiKey::F12 => {
                    *self = DcuiModal::PowerConfirm { selected: 0 };
                }
                _ => {}
            },
            DcuiModal::NetworkConfig {
                interface,
                dhcp,
                cidr,
                gateway,
                focus,
                saved_msg,
            } => match key {
                DcuiKey::Esc => *self = DcuiModal::None,
                DcuiKey::Tab | DcuiKey::Down => {
                    let n = if *dhcp { 2 } else { 4 };
                    *focus = (*focus + 1) % n;
                }
                DcuiKey::Up => {
                    let n = if *dhcp { 2 } else { 4 };
                    *focus = (*focus + n - 1) % n;
                }
                DcuiKey::Char(' ') if *focus == 0 => {
                    *dhcp = !*dhcp;
                    *saved_msg = None;
                }
                DcuiKey::Backspace => {
                    let tgt = match *focus {
                        1 => interface,
                        2 => cidr,
                        3 => gateway,
                        _ => return DcuiAction::None,
                    };
                    tgt.pop();
                }
                DcuiKey::Char(c) if !c.is_control() => {
                    let tgt = match *focus {
                        1 => interface,
                        2 => cidr,
                        3 => gateway,
                        _ => return DcuiAction::None,
                    };
                    if tgt.len() < 48 {
                        tgt.push(c);
                    }
                }
                DcuiKey::Enter => {
                    let act = DcuiAction::ApplyNetwork {
                        interface: interface.clone(),
                        dhcp: *dhcp,
                        cidr: cidr.clone(),
                        gateway: gateway.clone(),
                    };
                    *saved_msg = Some("Applied with 90s automatic rollback watchdog.".into());
                    return act;
                }
                _ => {}
            },
            DcuiModal::PowerConfirm { selected } => match key {
                DcuiKey::Esc => *self = DcuiModal::None,
                DcuiKey::Up => *selected = (*selected + 2) % 3,
                DcuiKey::Down | DcuiKey::Tab => *selected = (*selected + 1) % 3,
                DcuiKey::Enter => match *selected {
                    0 => return DcuiAction::Reboot,
                    1 => return DcuiAction::Shutdown,
                    _ => *self = DcuiModal::None,
                },
                _ => {}
            },
        }
        DcuiAction::None
    }
}

/// Parses raw terminal escape sequences from `/dev/tty0`, xterm, or VT100 into `DcuiKey`.
/// Supports Linux virtual console `F2` (`\x1b[[B`), xterm `F2` (`\x1bOQ`), rxvt `F2` (`\x1b[12~`),
/// and `F12` (`\x1b[24~`).
#[cfg(any(target_os = "linux", test))]
pub fn parse_dcui_escape(buf: &[u8]) -> Option<DcuiKey> {
    match buf {
        [b'\r', ..] | [b'\n', ..] => Some(DcuiKey::Enter),
        [b'\t', ..] => Some(DcuiKey::Tab),
        [0x7f, ..] | [0x08, ..] => Some(DcuiKey::Backspace),
        [0x1b] => Some(DcuiKey::Esc),
        [0x1b, b'[', b'A', ..] => Some(DcuiKey::Up),
        [0x1b, b'[', b'B', ..] => Some(DcuiKey::Down),
        // F2 on Linux /dev/tty0 (`\x1b[[B`), xterm/VT100 (`\x1bOQ`), rxvt (`\x1b[12~`)
        [0x1b, b'[', b'[', b'B', ..]
        | [0x1b, b'O', b'Q', ..]
        | [0x1b, b'[', b'1', b'2', b'~', ..] => Some(DcuiKey::F2),
        // F12 on Linux /dev/tty0 & xterm (`\x1b[24~`)
        [0x1b, b'[', b'2', b'4', b'~', ..] => Some(DcuiKey::F12),
        [c] if c.is_ascii_graphic() || *c == b' ' => Some(DcuiKey::Char(*c as char)),
        _ => None,
    }
}

/// Formats the full-screen ANSI HUD string for `status`. Pure function so it is unit-tested on all hosts.
#[cfg(test)]
pub fn render_hud(status: &NodeStatus, primary_ip: Option<Ipv4Addr>) -> String {
    render_hud_with_modal(status, primary_ip, None, &DcuiModal::None)
}

#[cfg(any(target_os = "linux", test))]
pub fn render_hud_with_modal(
    status: &NodeStatus,
    primary_ip: Option<Ipv4Addr>,
    fleet: Option<&FleetHudState>,
    modal: &DcuiModal,
) -> String {
    let mut out = String::with_capacity(2560);
    // Clear screen, move cursor home, hide cursor.
    out.push_str("\x1b[2J\x1b[H\x1b[?25l");

    let yellow = "\x1b[1;33m";
    let blue = "\x1b[1;34m";
    let blue_bg = "\x1b[44;97;1m";
    let red = "\x1b[1;31m";
    let red_bg = "\x1b[41;97;1m";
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

    // Visor Bot ASCII header: icon stays Kiri Yellow, chrome is Kiri Blue.
    out.push_str(&format!("\n  {yellow}  /================\\ {reset}   {bold}KIRI LINUX{reset}  {dim}(PID 1 = kiri-initd){reset}\n"));
    out.push_str(&format!("  {yellow} |   [  o    o  ]   |{reset}   {slot_badge}\n"));
    out.push_str(&format!(
        "  {yellow}  \\================/ {reset}   {dim}Host:{reset} {bold}{}{reset}  {dim}Kernel:{reset} {} ({})\n",
        status.hostname, status.telemetry.kernel_version, status.telemetry.arch
    ));
    out.push_str(&format!("  {yellow}     ============    {reset}   {dim}Zero systemd  |  Zero SSH  |  mTLS RBAC Enforced{reset}\n\n"));

    match modal {
        DcuiModal::NetworkConfig {
            interface,
            dhcp,
            cidr,
            gateway,
            focus,
            saved_msg,
        } => {
            out.push_str(&format!("  {blue}+--------------------------------------------------------------------------+{reset}\n"));
            out.push_str(&format!("  {blue}|{reset} {blue_bg} F2 {reset} {bold}CONFIGURE NETWORK & STATIC IP{reset}                  {dim}Esc: Cancel{reset}\n"));
            out.push_str(&format!("  {blue}+--------------------------------------------------------------------------+{reset}\n"));
            let mode_str = if *dhcp {
                "[ DHCP (Automatic) ]   (Space to switch to Static IPv4)"
            } else {
                "[ Static IPv4 / CIDR ]  (Space to switch to DHCP)"
            };
            let mut rows: Vec<(usize, &str, String)> = vec![
                (0, "Addressing Mode ", mode_str.to_string()),
                (1, "Interface       ", interface.clone()),
            ];
            if !*dhcp {
                rows.push((2, "Static IPv4 CIDR", cidr.clone()));
                rows.push((3, "Default Gateway ", gateway.clone()));
            }
            out.push_str(&format!("  {blue}|{reset}\n"));
            for (idx, lbl, val) in rows {
                let active = *focus == idx;
                let ptr = if active { format!("{blue}>{reset}") } else { " ".to_string() };
                let val_fmt = if active {
                    format!("{blue_bg} {val}_ {reset}")
                } else {
                    format!("{bold}{val}{reset}")
                };
                out.push_str(&format!("  {blue}|{reset}  {ptr} {dim}{lbl}:{reset} {val_fmt}\n"));
            }
            out.push_str(&format!("  {blue}|{reset}\n"));
            if let Some(msg) = saved_msg {
                out.push_str(&format!("  {blue}|{reset}  {green}[OK] {msg}{reset}\n"));
            } else {
                out.push_str(&format!(
                    "  {blue}|{reset}  {dim}90-second automatic rollback watchdog reverts unreachable changes.{reset}\n"
                ));
            }
            out.push_str(&format!("  {blue}+--------------------------------------------------------------------------+{reset}\n"));
            out.push_str(&format!(
                "  {blue_bg} Enter {reset} Apply Now   {dim}|{reset}   {bold}Tab / Up / Down{reset} Move   {dim}|{reset}   {bold}Space{reset} Toggle DHCP   {dim}|{reset}   {bold}Esc{reset} Cancel\n"
            ));
            return out;
        }
        DcuiModal::PowerConfirm { selected } => {
            out.push_str(&format!("  {red}+--------------------------------------------------------------------------+{reset}\n"));
            out.push_str(&format!("  {red}|{reset} {red_bg} F12 {reset} {bold}REBOOT OR SHUT DOWN SERVER{reset}                     {dim}Esc: Cancel{reset}\n"));
            out.push_str(&format!("  {red}+--------------------------------------------------------------------------+{reset}\n"));
            out.push_str(&format!("  {red}|{reset}  {dim}Select power action with Up/Down and press Enter:{reset}\n"));
            out.push_str(&format!("  {red}|{reset}\n"));
            let opts = [
                (0u8, "Reboot Server   ", "Flush KIRI_STATE and restart cleanly into Slot A"),
                (1u8, "Shut Down Server", "Gracefully stop workloads and power off hardware"),
                (2u8, "Cancel          ", "Return to live Kiri Linux status screen"),
            ];
            for (idx, title, desc) in opts {
                let sel = *selected == idx;
                if sel {
                    let badge = if idx < 2 { red_bg } else { blue_bg };
                    out.push_str(&format!("  {red}|{reset}  {badge} > {title} {reset}  {bold}{desc}{reset}\n"));
                } else {
                    out.push_str(&format!("  {red}|{reset}    {bold}{title}{reset}    {dim}{desc}{reset}\n"));
                }
            }
            out.push_str(&format!("  {red}|{reset}\n"));
            out.push_str(&format!("  {red}+--------------------------------------------------------------------------+{reset}\n"));
            out.push_str(&format!(
                "  {bold}Up / Down{reset} Choose   {dim}|{reset}   {bold}Enter{reset} Confirm   {dim}|{reset}   {bold}Esc{reset} Cancel\n"
            ));
            return out;
        }
        DcuiModal::None => {}
    }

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
            out.push_str(&format!("  {blue}|{reset}   Status       : {red}REVOKED{reset}\n"));
        } else if !fl.approved {
            out.push_str(&format!(
                "  {blue}|{reset}   Status       : {blue}connected, waiting for approval{reset}\n"
            ));
            out.push_str(&format!(
                "  {blue}|{reset}   Pairing Code : {blue_bg} {} {reset}  {dim}(approve in Fleet Console or kirictl){reset}\n",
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
        "  {blue_bg} F2 {reset} Configure Static IP / Network   {dim}|{reset}   {red_bg} F12 {reset} Reboot / Shutdown\n"
    ));
    if !status.telemetry.state_disk_mounted {
        out.push_str(&format!(
            "  {dim}Install:{reset} {blue}Select 'Install Kiri Linux to Disk' in GRUB (kiri.install=1){reset}\n"
        ));
    }
    out
}

/// Spawns a non-blocking `/dev/tty0` keyboard watcher for ESXi-style `F2` (Network) and
/// `F12` (Reboot/Shutdown) pure-text DCUI overlays on Linux PID 1.
#[cfg(target_os = "linux")]
pub fn spawn_dcui_input_loop(
    modal: std::sync::Arc<std::sync::Mutex<DcuiModal>>,
    on_action: impl Fn(DcuiAction) + Send + 'static,
    on_redraw: impl Fn(&DcuiModal) + Send + 'static,
) {
    use std::io::Read;
    use std::os::fd::AsRawFd;

    std::thread::spawn(move || {
        let Ok(mut kbd) = OpenOptions::new()
            .read(true)
            .open("/dev/tty0")
            .or_else(|_| OpenOptions::new().read(true).open("/dev/console"))
        else {
            return;
        };
        // SAFETY: configure tty0 in non-canonical, no-echo, non-blocking raw mode.
        unsafe {
            let mut tio: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(kbd.as_raw_fd(), &mut tio) == 0 {
                tio.c_lflag &= !(libc::ICANON | libc::ECHO);
                libc::tcsetattr(kbd.as_raw_fd(), libc::TCSANOW, &tio);
            }
            let flags = libc::fcntl(kbd.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(kbd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }

        let mut buf = [0u8; 8];
        loop {
            match kbd.read(&mut buf) {
                Ok(n) if n > 0 => {
                    if let Some(key) = parse_dcui_escape(&buf[..n]) {
                        let ip = detect_primary_ipv4();
                        let (action, snapshot) = {
                            let mut guard = modal.lock().unwrap();
                            let act = guard.handle_key(key, ip);
                            (act, guard.clone())
                        };
                        on_redraw(&snapshot);
                        if action != DcuiAction::None {
                            on_action(action);
                        }
                    }
                }
                _ => std::thread::sleep(std::time::Duration::from_millis(40)),
            }
        }
    });
}

/// Returns true for local overlay, container bridge, or link-local subnets that should never
/// be selected as a node's primary underlay / WireGuard endpoint IPv4 address.
#[cfg(any(target_os = "linux", test))]
fn is_overlay_or_virtual_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 10 && (o[1] == 42 || o[1] == 43))
        || (o[0] == 10 && (o[1] == 88 || o[1] == 100))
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
/// and container bridge subnets (`wg0`, `cni0`, `flannel.1`, `kiri0`).
#[cfg(any(target_os = "linux", test))]
pub fn parse_primary_ipv4_from_fib_trie(fib_trie: &str) -> Option<Ipv4Addr> {
    let all = parse_all_local_ipv4s_from_fib_trie(fib_trie);
    if let Some(&ip) = all
        .iter()
        .find(|&&ip| !is_overlay_or_virtual_ipv4(ip) && !is_rfc1918_ipv4(ip))
    {
        return Some(ip);
    }
    if let Some(&ip) = all.iter().find(|&&ip| !is_overlay_or_virtual_ipv4(ip)) {
        return Some(ip);
    }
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

/// Redirects PID 1 `stderr` into `/run/kiri/initd.log` once the pure-text DCUI owns `/dev/tty0`,
/// preventing background `fleet:` / supervisor `eprintln!` messages from scrolling underneath the HUD.
#[cfg(target_os = "linux")]
fn quiet_tty0_stderr() {
    use std::os::fd::AsRawFd;
    use std::sync::Once;

    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = std::fs::create_dir_all("/run/kiri");
        if let Ok(log) = OpenOptions::new()
            .create(true)
            .append(true)
            .open("/run/kiri/initd.log")
        {
            // SAFETY: dup2 onto STDERR_FILENO (2) with a valid open file descriptor.
            unsafe {
                libc::dup2(log.as_raw_fd(), 2);
            }
        }
    });
}

/// Renders the live pure-text ANSI DCUI HUD directly to `/dev/tty0`.
#[cfg(target_os = "linux")]
pub fn draw_tty0_with_modal(status: &NodeStatus, fleet: Option<&FleetHudState>, modal: &DcuiModal) {
    if std::process::id() != 1 {
        return;
    }
    let ip = detect_primary_ipv4();
    let hud = render_hud_with_modal(status, ip, fleet, modal);
    if let Ok(mut tty) = OpenOptions::new().write(true).open(TTY_PATH) {
        quiet_tty0_stderr();
        let _ = tty.write_all(hud.as_bytes());
        let _ = tty.flush();
    }
}

#[cfg(not(target_os = "linux"))]
pub fn draw_tty0_with_modal(_status: &NodeStatus, _fleet: Option<&FleetHudState>, _modal: &DcuiModal) {}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_node_proto::{HostTelemetry, Slot, WorkloadStatus};

    fn sample_status() -> NodeStatus {
        NodeStatus {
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
                state_encrypted: false,
                tpm2_present: false,
                interfaces: vec![],
            },
            workloads: vec![WorkloadStatus {
                name: "hello-web".into(),
                kind: "container".into(),
                state: "running".into(),
                detail: "pid=677 · ebpf(rx=14p/724B tx=10p/1068B drop=0) · busybox:latest".into(),
            }],
        }
    }

    #[test]
    fn renders_visor_bot_hud_with_ip_and_workloads() {
        let status = sample_status();
        let hud = render_hud(&status, Some(Ipv4Addr::new(192, 168, 1, 42)));
        assert!(hud.contains("KIRI LINUX"));
        assert!(hud.contains("[  o    o  ]"));
        assert!(hud.contains("mtls://192.168.1.42:7443"));
        assert!(hud.contains("SLOT A - COMMITTED"));
        assert!(hud.contains("hello-web"));
        assert!(hud.contains("Configure Static IP / Network"));
        assert!(hud.contains("Reboot / Shutdown"));
    }

    #[test]
    fn dcui_f2_network_and_f12_power_pure_text_screens_work() {
        assert_eq!(parse_dcui_escape(b"\x1b[[B"), Some(DcuiKey::F2));
        assert_eq!(parse_dcui_escape(b"\x1bOQ"), Some(DcuiKey::F2));
        assert_eq!(parse_dcui_escape(b"\x1b[12~"), Some(DcuiKey::F2));
        assert_eq!(parse_dcui_escape(b"\x1b[24~"), Some(DcuiKey::F12));

        let ip = Some(Ipv4Addr::new(10, 120, 4, 21));
        let status = sample_status();
        let mut modal = DcuiModal::None;
        modal.handle_key(DcuiKey::F2, ip);
        let f2_txt = render_hud_with_modal(&status, ip, None, &modal);
        assert!(f2_txt.contains("CONFIGURE NETWORK & STATIC IP"));
        assert!(f2_txt.contains("10.120.4.21/24"));

        let act = modal.handle_key(DcuiKey::Enter, ip);
        assert_eq!(
            act,
            DcuiAction::ApplyNetwork {
                interface: "eth0".into(),
                dhcp: false,
                cidr: "10.120.4.21/24".into(),
                gateway: "10.120.0.1".into(),
            }
        );

        modal.handle_key(DcuiKey::Esc, ip);
        modal.handle_key(DcuiKey::F12, ip);
        let f12_txt = render_hud_with_modal(&status, ip, None, &modal);
        assert!(f12_txt.contains("REBOOT OR SHUT DOWN SERVER"));
        assert!(f12_txt.contains("Reboot Server"));
        modal.handle_key(DcuiKey::Down, ip);
        assert_eq!(modal.handle_key(DcuiKey::Enter, ip), DcuiAction::Shutdown);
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
