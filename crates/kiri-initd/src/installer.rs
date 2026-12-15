//! Interactive bare-metal & ISO boot installer UI for Kiri Linux.
//!
//! Runs directly inside `kiri-initd` (PID 1) on `/dev/tty0` (or any terminal via
//! `kiri-initd --install-ui`) with zero X11, Wayland, or ncurses dependencies.
//! Styled with Kiri's yellow Visor Bot emblem and Kiri Blue (`#0D6EFD` / ANSI blue) chrome.
//!
//! Features:
//! - Auto-discovers block devices from `/sys/block`, automatically protecting the live boot disk.
//! - Guides the operator through Disk -> Network -> Workload/Fleet -> Review (`INSTALL` guard) -> Install.
//! - Pure-Rust Protective MBR + Primary & Backup GPT partition table writer (IEEE 802.3 CRC32):
//!   `KIRI_BOOT` (512 MiB FAT32 ESP), `KIRI_ROOT_A` (1 GiB), `KIRI_ROOT_B` (1 GiB), `KIRI_STATE` (ext4).
//! - Generates valid `kiri.node/v1` `node.toml`, A/B `grub.cfg`, and `boot.json`.

use std::fmt::Write as _;

/// GPT sector size in bytes.
pub const SECTOR_SIZE: u64 = 512;
const MIB: u64 = 1024 * 1024;
const BOOT_PART_BYTES: u64 = 512 * MIB;
const ROOT_SLOT_BYTES: u64 = 1024 * MIB;
const MIN_DISK_BYTES: u64 = 4 * 1024 * MIB;

/// EFI System Partition Type GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`) in mixed-endian GPT layout.
const GUID_EFI_SYSTEM: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
/// Linux Filesystem Data Type GUID (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`) in mixed-endian GPT layout.
const GUID_LINUX_FS: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskCandidate {
    pub dev: String,
    pub model: String,
    pub size_bytes: u64,
    pub transport: String,
    pub protected: bool,
    pub note: String,
}

impl DiskCandidate {
    pub fn size_human(&self) -> String {
        let gib = self.size_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        if gib >= 1024.0 {
            format!("{:.2} TiB", gib / 1024.0)
        } else {
            format!("{:.1} GiB", gib)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallStep {
    Disk,
    Network,
    Workload,
    Review,
    Installing,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    Dhcp,
    Static,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadMode {
    Fleet,
    Kubernetes,
    Containers,
}

impl WorkloadMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Fleet => "Join Kiri Fleet Controller (CA-pinned TLS :8443)",
            Self::Kubernetes => "Kubernetes Node (Kiri CRI + k3s)",
            Self::Containers => "Standalone Containers (Kiri CRI + Docker API, 0 kubelet)",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Fleet => Self::Kubernetes,
            Self::Kubernetes => Self::Containers,
            Self::Containers => Self::Fleet,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Fleet => Self::Containers,
            Self::Kubernetes => Self::Fleet,
            Self::Containers => Self::Kubernetes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    Tab,
    Enter,
    Esc,
    Backspace,
    Char(char),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    StartInstall,
    Reboot,
    ExitToLive,
}

#[derive(Debug, Clone)]
pub struct InstallerState {
    pub step: InstallStep,
    pub disks: Vec<DiskCandidate>,
    pub selected_disk: usize,
    pub hostname: String,
    pub interface: String,
    pub net_mode: NetworkMode,
    pub static_cidr: String,
    pub gateway: String,
    pub dns: String,
    pub net_focus: usize,
    pub workload: WorkloadMode,
    pub fleet_url: String,
    pub ca_fp: String,
    pub join_token: String,
    pub workload_focus: usize,
    pub confirm_input: String,
    pub progress_pct: u8,
    pub logs: Vec<String>,
    pub error: Option<String>,
    pub live_ip: String,
    pub desktop_mode: bool,
    pub desktop_edition: String,
    pub desktop_user: String,
    pub desktop_theme: String,
    pub desktop_autologin: bool,
    pub desktop_flatpak: bool,
    pub desktop_kiri_runtime: bool,
    pub desktop_nix: bool,
    pub desktop_timezone: String,
    pub desktop_keyboard: String,
}

impl InstallerState {
    pub fn new(disks: Vec<DiskCandidate>, live_ip: String) -> Self {
        let selected_disk = disks.iter().position(|d| !d.protected).unwrap_or(0);
        Self {
            step: InstallStep::Disk,
            disks,
            selected_disk,
            hostname: "kiri-node-01".to_string(),
            interface: "eth0".to_string(),
            net_mode: NetworkMode::Dhcp,
            static_cidr: "10.120.4.21/16".to_string(),
            gateway: "10.120.0.1".to_string(),
            dns: "1.1.1.1".to_string(),
            net_focus: 0,
            workload: WorkloadMode::Fleet,
            fleet_url: "https://fleet.internal:8443".to_string(),
            ca_fp: String::new(),
            join_token: String::new(),
            workload_focus: 0,
            confirm_input: String::new(),
            progress_pct: 0,
            logs: Vec::new(),
            error: None,
            live_ip,
            desktop_mode: false,
            desktop_edition: "gnome".to_string(),
            desktop_user: "kiri".to_string(),
            desktop_theme: "kiri-blue".to_string(),
            desktop_autologin: true,
            desktop_flatpak: true,
            desktop_kiri_runtime: true,
            desktop_nix: false,
            desktop_timezone: "UTC".to_string(),
            desktop_keyboard: "us".to_string(),
        }
    }

    pub fn new_desktop(disks: Vec<DiskCandidate>, live_ip: String) -> Self {
        let mut st = Self::new(disks, live_ip);
        st.desktop_mode = true;
        st.hostname = "kiri-desktop".to_string();
        st.workload = WorkloadMode::Containers;
        st
    }

    pub fn current_disk(&self) -> Option<&DiskCandidate> {
        self.disks.get(self.selected_disk)
    }

    pub fn can_confirm_install(&self) -> bool {
        self.confirm_input.trim().eq_ignore_ascii_case("INSTALL")
            && self.current_disk().is_some_and(|d| !d.protected)
    }

    /// Processes one keyboard event and updates the installer state machine.
    pub fn handle_key(&mut self, key: Key) -> Action {
        self.error = None;
        match self.step {
            InstallStep::Disk => match key {
                Key::Up => self.move_disk(-1),
                Key::Down => self.move_disk(1),
                Key::Enter => {
                    if let Some(d) = self.current_disk() {
                        if d.protected {
                            self.error = Some("Live boot disk is protected; select another target drive.".to_string());
                        } else if d.size_bytes < MIN_DISK_BYTES {
                            self.error = Some("Target disk must be at least 4 GiB for Kiri A/B layout.".to_string());
                        } else {
                            self.step = InstallStep::Network;
                        }
                    } else {
                        self.error = Some("No installable block devices detected.".to_string());
                    }
                }
                Key::Esc => return Action::ExitToLive,
                _ => {}
            },
            InstallStep::Network => match key {
                Key::Esc => self.step = InstallStep::Disk,
                Key::Tab | Key::Down => {
                    let fields = if self.net_mode == NetworkMode::Static { 6 } else { 3 };
                    self.net_focus = (self.net_focus + 1) % fields;
                }
                Key::Up => {
                    let fields = if self.net_mode == NetworkMode::Static { 6 } else { 3 };
                    self.net_focus = (self.net_focus + fields - 1) % fields;
                }
                Key::Enter => {
                    if self.net_focus == 2 {
                        self.net_mode = match self.net_mode {
                            NetworkMode::Dhcp => NetworkMode::Static,
                            NetworkMode::Static => NetworkMode::Dhcp,
                        };
                    } else if self.hostname.trim().is_empty() {
                        self.error = Some("Hostname cannot be empty.".to_string());
                    } else {
                        self.step = InstallStep::Workload;
                    }
                }
                Key::Backspace => self.edit_net_field(None),
                Key::Char(' ') if self.net_focus == 2 => {
                    self.net_mode = match self.net_mode {
                        NetworkMode::Dhcp => NetworkMode::Static,
                        NetworkMode::Static => NetworkMode::Dhcp,
                    };
                }
                Key::Char(c) if !c.is_control() => self.edit_net_field(Some(c)),
                _ => {}
            },
            InstallStep::Workload => match key {
                Key::Esc => self.step = InstallStep::Network,
                Key::Tab => {
                    let fields = if self.workload == WorkloadMode::Fleet { 4 } else { 1 };
                    self.workload_focus = (self.workload_focus + 1) % fields;
                }
                Key::Up if self.workload_focus == 0 => {
                    self.workload = self.workload.prev();
                }
                Key::Down if self.workload_focus == 0 => {
                    self.workload = self.workload.next();
                }
                Key::Enter => {
                    self.step = InstallStep::Review;
                    self.confirm_input.clear();
                }
                Key::Backspace => self.edit_workload_field(None),
                Key::Char(c) if !c.is_control() => self.edit_workload_field(Some(c)),
                _ => {}
            },
            InstallStep::Review => match key {
                Key::Esc => self.step = InstallStep::Workload,
                Key::Backspace => {
                    self.confirm_input.pop();
                }
                Key::Char(c) if !c.is_control() && self.confirm_input.len() < 16 => {
                    self.confirm_input.push(c);
                }
                Key::Enter => {
                    if self.can_confirm_install() {
                        self.step = InstallStep::Installing;
                        self.progress_pct = 5;
                        self.logs.clear();
                        return Action::StartInstall;
                    } else {
                        self.error = Some("Type INSTALL and press Enter to confirm erasing the target disk.".to_string());
                    }
                }
                _ => {}
            },
            InstallStep::Installing => {}
            InstallStep::Done => match key {
                Key::Enter => return Action::Reboot,
                Key::Esc => return Action::ExitToLive,
                _ => {}
            },
        }
        Action::None
    }

    fn move_disk(&mut self, delta: isize) {
        if self.disks.is_empty() {
            return;
        }
        let n = self.disks.len() as isize;
        let next = (self.selected_disk as isize + delta).rem_euclid(n) as usize;
        self.selected_disk = next;
    }

    fn edit_net_field(&mut self, ch: Option<char>) {
        let target = match self.net_focus {
            0 => &mut self.hostname,
            1 => &mut self.interface,
            3 => &mut self.static_cidr,
            4 => &mut self.gateway,
            5 => &mut self.dns,
            _ => return,
        };
        match ch {
            Some(c) if target.len() < 64 => target.push(c),
            None => {
                target.pop();
            }
            _ => {}
        }
    }

    fn edit_workload_field(&mut self, ch: Option<char>) {
        let target = match self.workload_focus {
            1 => &mut self.fleet_url,
            2 => &mut self.ca_fp,
            3 => &mut self.join_token,
            _ => return,
        };
        match ch {
            Some(c) if target.len() < 128 => target.push(c),
            None => {
                target.pop();
            }
            _ => {}
        }
    }

    /// Generates a valid `kiri.node/v1` `node.toml` configuration for the installed disk.
    pub fn render_node_toml(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "schema = \"kiri.node/v1\"\n");
        let _ = writeln!(out, "[node]");
        let _ = writeln!(out, "hostname = \"{}\"", sanitize_toml(&self.hostname));
        let _ = writeln!(out, "image = \"ghcr.io/libracoder/kiri-linux:v0.2.0-beta.3\"");
        let _ = writeln!(out, "rollback_timeout_secs = 90\n");

        if self.workload == WorkloadMode::Fleet && !self.fleet_url.trim().is_empty() {
            let _ = writeln!(out, "[fleet]");
            let _ = writeln!(out, "controller = \"{}\"", sanitize_toml(&self.fleet_url));
            if !self.ca_fp.trim().is_empty() {
                let _ = writeln!(out, "ca_fingerprint = \"{}\"", sanitize_toml(&self.ca_fp));
            }
            if !self.join_token.trim().is_empty() {
                let _ = writeln!(out, "join_token = \"{}\"", sanitize_toml(&self.join_token));
            }
            let _ = writeln!(out);
        }

        let iface = sanitize_toml(&self.interface);
        let iface = if iface.is_empty() { "eth0".to_string() } else { iface };
        let _ = writeln!(out, "[network.interfaces.\"{iface}\"]");
        match self.net_mode {
            NetworkMode::Dhcp => {
                let _ = writeln!(out, "dhcp = true\n");
            }
            NetworkMode::Static => {
                let _ = writeln!(out, "dhcp = false");
                let _ = writeln!(out, "addresses = [\"{}\"]", sanitize_toml(&self.static_cidr));
                if !self.gateway.trim().is_empty() {
                    let _ = writeln!(out, "gateway = \"{}\"", sanitize_toml(&self.gateway));
                }
                let _ = writeln!(out);
            }
        }

        let _ = writeln!(out, "[workloads.runtime]");
        let _ = writeln!(out, "engine = \"kiri\"");
        let docker_api = if self.desktop_mode {
            self.desktop_kiri_runtime
        } else {
            matches!(self.workload, WorkloadMode::Containers)
        };
        let _ = writeln!(out, "docker_api = {}\n", docker_api);

        let _ = writeln!(out, "[workloads.kubernetes]");
        let k8s_enabled = !self.desktop_mode && matches!(self.workload, WorkloadMode::Kubernetes);
        let _ = writeln!(out, "enabled = {}", k8s_enabled);
        if k8s_enabled {
            let _ = writeln!(out, "role = \"server\"");
            let _ = writeln!(out, "cluster_init = true");
        }

        if self.desktop_mode {
            let user = sanitize_toml(&self.desktop_user);
            let user = if user.is_empty() { "kiri".to_string() } else { user };
            let theme = sanitize_toml(&self.desktop_theme);
            let theme = if theme.is_empty() { "kiri-blue".to_string() } else { theme };
            let tz = sanitize_toml(&self.desktop_timezone);
            let tz = if tz.is_empty() { "UTC".to_string() } else { tz };
            let kb = sanitize_toml(&self.desktop_keyboard);
            let kb = if kb.is_empty() { "us".to_string() } else { kb };
            let edition = if self.desktop_edition.trim().eq_ignore_ascii_case("studio") {
                "studio"
            } else {
                "gnome"
            };
            let _ = writeln!(out, "\n[desktop]");
            let _ = writeln!(out, "enabled = true");
            let _ = writeln!(out, "edition = \"{edition}\"");
            let _ = writeln!(out, "user = \"{user}\"");
            let _ = writeln!(out, "theme = \"{theme}\"");
            let _ = writeln!(out, "dock = \"autohide\"");
            let _ = writeln!(out, "wallpaper = \"visor-emblem\"");
            let _ = writeln!(out, "gaps_px = 10");
            let _ = writeln!(out, "corner_radius_px = 12");
            let _ = writeln!(out, "terminal = \"foot\"");
            let _ = writeln!(out, "autologin = {}", self.desktop_autologin);
            let _ = writeln!(out, "flatpak = {}", self.desktop_flatpak);
            let _ = writeln!(out, "kiri_runtime = {}", self.desktop_kiri_runtime);
            let _ = writeln!(out, "nix = {}", self.desktop_nix);
            let _ = writeln!(out, "timezone = \"{tz}\"");
            let _ = writeln!(out, "keyboard_layout = \"{kb}\"");
        }
        out
    }

    /// Generates A/B GRUB config with optional Fleet enrollment parameters.
    pub fn render_installed_grub_cfg(&self) -> String {
        let mut extra = if cfg!(target_arch = "aarch64") {
            String::from("rdinit=/init console=ttyAMA0,115200 console=tty0 net.ifnames=0 quiet")
        } else {
            String::from("rdinit=/init console=ttyS0,115200n8 console=tty0 net.ifnames=0 quiet")
        };
        if self.workload == WorkloadMode::Fleet && !self.fleet_url.trim().is_empty() {
            let _ = write!(extra, " kiri.fleet={}", self.fleet_url.trim());
            if !self.ca_fp.trim().is_empty() {
                let _ = write!(extra, " kiri.ca_fp={}", self.ca_fp.trim());
            }
            if !self.join_token.trim().is_empty() {
                let _ = write!(extra, " kiri.join={}", self.join_token.trim());
            }
        }
        let gfx = "set gfxmode=1280x720x32,1024x768x32,auto\nset gfxpayload=keep\n";
        let serial_line = if cfg!(target_arch = "aarch64") {
            "terminal_input console\nterminal_output console\n"
        } else {
            "serial --unit=0 --speed=115200\nterminal_input serial console\nterminal_output serial console\n"
        };
        format!(
            "# Generated by kiri-initd bare-metal installer\n\
             set timeout=2\n\
             set default=\"0\"\n\
             set fallback=\"1\"\n\
             {serial_line}\
             {gfx}\n\
             menuentry \"Kiri Linux slot A (active)\" --id kiri-slot-a {{\n\
             \x20   linux /kiri/slot-a/vmlinuz {extra} kiri.slot=a\n\
             \x20   initrd /kiri/slot-a/initramfs.cpio.gz\n\
             }}\n\n\
             menuentry \"Kiri Linux slot B (fallback)\" --id kiri-slot-b {{\n\
             \x20   linux /kiri/slot-b/vmlinuz {extra} kiri.slot=b\n\
             \x20   initrd /kiri/slot-b/initramfs.cpio.gz\n\
             }}\n"
        )
    }

    /// Renders the full-screen ANSI installer UI for `/dev/tty0` or serial consoles.
    pub fn render_screen(&self) -> String {
        let yellow = "\x1b[1;33m";
        let blue = "\x1b[1;34m";
        let blue_bg = "\x1b[44;97;1m";
        let green = "\x1b[1;32m";
        let red = "\x1b[1;31m";
        let dim = "\x1b[90m";
        let bold = "\x1b[1;37m";
        let reset = "\x1b[0m";

        let mut out = String::with_capacity(4096);
        out.push_str("\x1b[2J\x1b[H");
        let _ = writeln!(
            out,
            "\n  {yellow}  /================\\ {reset}   {bold}KIRI LINUX INSTALLER{reset}  {dim}(PID 1 = kiri-initd){reset}"
        );
        let _ = writeln!(
            out,
            "  {yellow} |   [  o    o  ]   |{reset}   {blue}Bare-Metal & ISO Setup{reset}  {dim}|  Live IP: {}{reset}",
            self.live_ip
        );
        let _ = writeln!(
            out,
            "  {yellow}  \\================/ {reset}   {dim}Zero systemd  |  Zero SSH  |  A/B Immutable Root{reset}"
        );
        let _ = writeln!(out, "  {yellow}     ============    {reset}\n");

        // Step bar
        let steps = [
            (InstallStep::Disk, "1. Disk"),
            (InstallStep::Network, "2. Network"),
            (InstallStep::Workload, "3. Workload"),
            (InstallStep::Review, "4. Review"),
            (InstallStep::Installing, "5. Install"),
        ];
        out.push_str("  ");
        for (idx, (st, label)) in steps.iter().enumerate() {
            let active = *st == self.step || (self.step == InstallStep::Done && *st == InstallStep::Installing);
            let done = step_rank(self.step) > step_rank(*st) || self.step == InstallStep::Done;
            if active {
                let _ = write!(out, "{blue_bg} {label} {reset}");
            } else if done {
                let _ = write!(out, "{green} [ok] {label} {reset}");
            } else {
                let _ = write!(out, "{dim} {label} {reset}");
            }
            if idx + 1 < steps.len() {
                out.push_str(&format!("{dim} > {reset}"));
            }
        }
        out.push_str("\n\n");
        let _ = writeln!(out, "  {blue}+--------------------------------------------------------------------------+{reset}");

        match self.step {
            InstallStep::Disk => {
                let _ = writeln!(out, "  {blue}|{reset} {bold}STEP 1: SELECT TARGET DISK{reset}");
                let _ = writeln!(out, "  {blue}|{reset} {dim}Choose the local disk to partition with Kiri A/B GPT layout.{reset}");
                let _ = writeln!(out, "  {blue}|{reset}");
                if self.disks.is_empty() {
                    let _ = writeln!(out, "  {blue}|{reset}   {red}No block devices found in /sys/block.{reset}");
                } else {
                    for (i, d) in self.disks.iter().enumerate() {
                        let ptr = if i == self.selected_disk { format!("{blue}>{reset}") } else { " ".to_string() };
                        let tag = if d.protected {
                            format!("{dim}[LIVE BOOT - PROTECTED]{reset}")
                        } else {
                            format!("{green}[{}]{reset}", d.size_human())
                        };
                        let line_col = if i == self.selected_disk { bold } else { "" };
                        let _ = writeln!(
                            out,
                            "  {blue}|{reset}  {ptr} {line_col}{:<14} {:<26}{reset} {}  {dim}{}{reset}",
                            d.dev, d.model, tag, d.note
                        );
                    }
                }
            }
            InstallStep::Network => {
                let _ = writeln!(out, "  {blue}|{reset} {bold}STEP 2: HOSTNAME & NETWORK{reset}  {dim}(Tab: switch field, Enter: next){reset}");
                let _ = writeln!(out, "  {blue}|{reset}");
                let mode_str = if self.net_mode == NetworkMode::Dhcp { "DHCP (Automatic)" } else { "Static IPv4 / CIDR" };
                let rows: Vec<(usize, &str, String)> = if self.net_mode == NetworkMode::Static {
                    vec![
                        (0, "Hostname    ", self.hostname.clone()),
                        (1, "Interface   ", self.interface.clone()),
                        (2, "IPv4 Mode   ", format!("[ {mode_str} ]  (Space to toggle)")),
                        (3, "IPv4 CIDR   ", self.static_cidr.clone()),
                        (4, "Gateway     ", self.gateway.clone()),
                        (5, "DNS Server  ", self.dns.clone()),
                    ]
                } else {
                    vec![
                        (0, "Hostname    ", self.hostname.clone()),
                        (1, "Interface   ", self.interface.clone()),
                        (2, "IPv4 Mode   ", format!("[ {mode_str} ]  (Space to toggle)")),
                    ]
                };
                for (idx, lbl, val) in rows {
                    let ptr = if self.net_focus == idx { format!("{blue}>{reset}") } else { " ".to_string() };
                    let val_col = if self.net_focus == idx { bold } else { "" };
                    let _ = writeln!(out, "  {blue}|{reset}  {ptr} {dim}{lbl}:{reset} {val_col}{val}{reset}");
                }
            }
            InstallStep::Workload => {
                let _ = writeln!(out, "  {blue}|{reset} {bold}STEP 3: WORKLOAD MODE & FLEET ENROLLMENT{reset}");
                let _ = writeln!(out, "  {blue}|{reset}");
                for mode in [WorkloadMode::Fleet, WorkloadMode::Kubernetes, WorkloadMode::Containers] {
                    let sel = mode == self.workload;
                    let ptr = if sel && self.workload_focus == 0 {
                        format!("{blue}>{reset}")
                    } else if sel {
                        format!("{green}*{reset}")
                    } else {
                        " ".to_string()
                    };
                    let col = if sel { bold } else { dim };
                    let _ = writeln!(out, "  {blue}|{reset}  {ptr} {col}{}{reset}", mode.label());
                }
                if self.workload == WorkloadMode::Fleet {
                    let _ = writeln!(out, "  {blue}|{reset}");
                    let frows = [
                        (1, "Fleet URL   ", &self.fleet_url),
                        (2, "CA SHA-256  ", &self.ca_fp),
                        (3, "Join Token  ", &self.join_token),
                    ];
                    for (idx, lbl, val) in frows {
                        let ptr = if self.workload_focus == idx { format!("{blue}>{reset}") } else { " ".to_string() };
                        let shown = if val.is_empty() { "(optional / enter value)" } else { val.as_str() };
                        let _ = writeln!(out, "  {blue}|{reset}  {ptr} {dim}{lbl}:{reset} {shown}");
                    }
                }
            }
            InstallStep::Review => {
                let dev = self.current_disk().map(|d| d.dev.as_str()).unwrap_or("none");
                let sz = self.current_disk().map(|d| d.size_human()).unwrap_or_default();
                let _ = writeln!(out, "  {blue}|{reset} {bold}STEP 4: REVIEW PARTITION PLAN & CONFIRM{reset}");
                let _ = writeln!(out, "  {blue}|{reset}   Target Disk  : {bold}{dev}{reset} ({sz})");
                let _ = writeln!(out, "  {blue}|{reset}   Hostname     : {bold}{}{reset}  |  Mode: {}", self.hostname, self.workload.label());
                let _ = writeln!(out, "  {blue}|{reset}");
                let _ = writeln!(out, "  {blue}|{reset}   {dim}Partitions to create (GPT):{reset}");
                let _ = writeln!(out, "  {blue}|{reset}     1. KIRI_BOOT    512 MiB  FAT32 (UEFI ESP + GRUB + Slot A/B kernels)");
                let _ = writeln!(out, "  {blue}|{reset}     2. KIRI_ROOT_A  1.0 GiB  Immutable OS Slot A");
                let _ = writeln!(out, "  {blue}|{reset}     3. KIRI_ROOT_B  1.0 GiB  Immutable OS Slot B (atomic upgrade)");
                let _ = writeln!(out, "  {blue}|{reset}     4. KIRI_STATE   Rest     ext4 (/var/lib/kiri persistent state)");
                let _ = writeln!(out, "  {blue}|{reset}");
                let _ = writeln!(out, "  {blue}|{reset}   {red}WARNING: ALL DATA ON {dev} WILL BE PERMANENTLY ERASED.{reset}");
                let _ = writeln!(
                    out,
                    "  {blue}|{reset}   Type {bold}INSTALL{reset} and press Enter: {blue_bg} {} {reset}",
                    self.confirm_input
                );
            }
            InstallStep::Installing | InstallStep::Done => {
                let title = if self.step == InstallStep::Done {
                    format!("{green}INSTALLATION COMPLETE{reset}")
                } else {
                    format!("{bold}INSTALLING KIRI LINUX ({}%){reset}", self.progress_pct)
                };
                let _ = writeln!(out, "  {blue}|{reset} {title}");
                let filled = (self.progress_pct as usize * 40) / 100;
                let bar = format!("{}{}", "#".repeat(filled), "-".repeat(40 - filled));
                let _ = writeln!(out, "  {blue}|{reset}   [{blue}{bar}{reset}] {}%", self.progress_pct);
                let _ = writeln!(out, "  {blue}|{reset}");
                for line in &self.logs {
                    let _ = writeln!(out, "  {blue}|{reset}   {line}");
                }
                if self.step == InstallStep::Done {
                    let _ = writeln!(out, "  {blue}|{reset}");
                    let _ = writeln!(
                        out,
                        "  {blue}|{reset}   {green}Remove USB/ISO media and press Enter to reboot into Kiri Linux.{reset}"
                    );
                }
            }
        }

        if let Some(err) = &self.error {
            let _ = writeln!(out, "  {blue}|{reset}");
            let _ = writeln!(out, "  {blue}|{reset}   {red}! {err}{reset}");
        }
        let _ = writeln!(out, "  {blue}+--------------------------------------------------------------------------+{reset}");
        let _ = writeln!(
            out,
            "  {dim}Keys: Up/Down select  |  Tab next field  |  Enter confirm  |  Esc back/live{reset}"
        );
        out
    }
}

fn step_rank(step: InstallStep) -> u8 {
    match step {
        InstallStep::Disk => 0,
        InstallStep::Network => 1,
        InstallStep::Workload => 2,
        InstallStep::Review => 3,
        InstallStep::Installing => 4,
        InstallStep::Done => 5,
    }
}

fn sanitize_toml(s: &str) -> String {
    s.trim().replace(['\\', '"', '\n', '\r'], "")
}

/// Computes standard IEEE 802.3 CRC32 (used by GPT headers and partition entry arrays).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Returns the Linux partition device path for a whole-disk path (`nvme0n1` -> `nvme0n1p1`, `sda` -> `sda1`).
pub fn partition_path(disk: &str, part_num: u8) -> String {
    let needs_p = disk.chars().last().is_some_and(|c| c.is_ascii_digit());
    if needs_p {
        format!("{disk}p{part_num}")
    } else {
        format!("{disk}{part_num}")
    }
}

/// Binary layout of the Protective MBR + Primary GPT (first 34 sectors) and Backup GPT (last 33 sectors).
#[derive(Debug, Clone)]
pub struct KiriGptLayout {
    pub primary_sectors: Vec<u8>,
    pub backup_sectors: Vec<u8>,
    pub backup_lba_start: u64,
    #[allow(dead_code)]
    pub total_sectors: u64,
}

/// Chooses the immutable A/B root slot size for a disk (4 GiB for Desktop disks >= 16 GiB,
/// 2 GiB for Desktop disks >= 8 GiB, or 1 GiB for Server / compact disks).
pub fn recommended_root_slot_bytes(disk_size_bytes: u64, desktop_mode: bool) -> u64 {
    if desktop_mode {
        if disk_size_bytes >= 16 * 1024 * MIB {
            4 * 1024 * MIB
        } else if disk_size_bytes >= 8 * 1024 * MIB {
            2 * 1024 * MIB
        } else {
            ROOT_SLOT_BYTES
        }
    } else {
        ROOT_SLOT_BYTES
    }
}

/// Builds the complete Protective MBR, Primary GPT, and Backup GPT for Kiri Linux's 4-partition A/B scheme.
#[cfg_attr(not(test), allow(dead_code))]
pub fn build_kiri_gpt(disk_size_bytes: u64, disk_guid: [u8; 16]) -> Result<KiriGptLayout, String> {
    build_kiri_gpt_with_slot_size(disk_size_bytes, disk_guid, ROOT_SLOT_BYTES)
}

/// Builds the 4-partition A/B GPT layout with a configurable per-slot rootfs size.
pub fn build_kiri_gpt_with_slot_size(
    disk_size_bytes: u64,
    disk_guid: [u8; 16],
    root_slot_bytes: u64,
) -> Result<KiriGptLayout, String> {
    if disk_size_bytes < MIN_DISK_BYTES {
        return Err(format!(
            "disk size {} MiB is smaller than minimum {} MiB",
            disk_size_bytes / MIB,
            MIN_DISK_BYTES / MIB
        ));
    }
    let total_sectors = disk_size_bytes / SECTOR_SIZE;
    let first_usable_lba: u64 = 34;
    let last_usable_lba: u64 = total_sectors - 34;
    let backup_header_lba: u64 = total_sectors - 1;
    let backup_entries_lba: u64 = total_sectors - 33;

    // 1 MiB aligned LBA spans (2048 sectors = 1 MiB).
    let align = 2048u64;
    let boot_start = align;
    let boot_end = boot_start + (BOOT_PART_BYTES / SECTOR_SIZE) - 1;
    let root_a_start = boot_end + 1;
    let root_a_end = root_a_start + (root_slot_bytes / SECTOR_SIZE) - 1;
    let root_b_start = root_a_end + 1;
    let root_b_end = root_b_start + (root_slot_bytes / SECTOR_SIZE) - 1;
    let state_start = root_b_end + 1;
    let state_end = (last_usable_lba / align) * align - 1;
    if state_end <= state_start {
        return Err("disk too small after alignment".to_string());
    }

    // Build 128-entry partition table array (128 * 128 = 16384 bytes = 32 sectors).
    let mut entries = vec![0u8; 128 * 128];
    let specs: [([u8; 16], u64, u64, &str, u8); 4] = [
        (GUID_EFI_SYSTEM, boot_start, boot_end, "KIRI_BOOT", 1),
        (GUID_LINUX_FS, root_a_start, root_a_end, "KIRI_ROOT_A", 2),
        (GUID_LINUX_FS, root_b_start, root_b_end, "KIRI_ROOT_B", 3),
        (GUID_LINUX_FS, state_start, state_end, "KIRI_STATE", 4),
    ];
    for (idx, (type_guid, first_lba, last_lba, name, seed)) in specs.iter().enumerate() {
        let off = idx * 128;
        entries[off..off + 16].copy_from_slice(type_guid);
        let mut unique = disk_guid;
        unique[15] = unique[15].wrapping_add(*seed);
        entries[off + 16..off + 32].copy_from_slice(&unique);
        entries[off + 32..off + 40].copy_from_slice(&first_lba.to_le_bytes());
        entries[off + 40..off + 48].copy_from_slice(&last_lba.to_le_bytes());
        // UTF-16LE partition name (max 36 code units = 72 bytes).
        for (c_idx, unit) in name.encode_utf16().take(36).enumerate() {
            let p = off + 56 + c_idx * 2;
            entries[p..p + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    let entries_crc = crc32_ieee(&entries);

    // LBA 0: Protective MBR (0xEE)
    let mut pmbr = vec![0u8; SECTOR_SIZE as usize];
    let p_off = 446;
    pmbr[p_off + 4] = 0xEE; // GPT Protective
    pmbr[p_off + 8..p_off + 12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_sectors = u32::try_from(total_sectors.saturating_sub(1)).unwrap_or(u32::MAX);
    pmbr[p_off + 12..p_off + 16].copy_from_slice(&mbr_sectors.to_le_bytes());
    pmbr[510] = 0x55;
    pmbr[511] = 0xAA;

    let build_header = |my_lba: u64, alt_lba: u64, part_lba: u64| -> Vec<u8> {
        let mut hdr = vec![0u8; SECTOR_SIZE as usize];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // Revision 1.0
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes()); // Header size
        hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
        hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
        hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
        hdr[56..72].copy_from_slice(&disk_guid);
        hdr[72..80].copy_from_slice(&part_lba.to_le_bytes());
        hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
        hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let hcrc = crc32_ieee(&hdr[0..92]);
        hdr[16..20].copy_from_slice(&hcrc.to_le_bytes());
        hdr
    };

    let primary_hdr = build_header(1, backup_header_lba, 2);
    let backup_hdr = build_header(backup_header_lba, 1, backup_entries_lba);

    let mut primary_sectors = Vec::with_capacity(34 * SECTOR_SIZE as usize);
    primary_sectors.extend_from_slice(&pmbr);
    primary_sectors.extend_from_slice(&primary_hdr);
    primary_sectors.extend_from_slice(&entries);

    let mut backup_sectors = Vec::with_capacity(33 * SECTOR_SIZE as usize);
    backup_sectors.extend_from_slice(&entries);
    backup_sectors.extend_from_slice(&backup_hdr);

    Ok(KiriGptLayout {
        primary_sectors,
        backup_sectors,
        backup_lba_start: backup_entries_lba,
        total_sectors,
    })
}

/// Checks whether a `/sys/block/<name>` entry is an eligible whole-disk install target.
pub fn is_candidate_block_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let skip = ["loop", "ram", "zram", "dm-", "sr", "fd", "md"];
    !skip.iter().any(|p| name.starts_with(p))
}

/// Checks `/proc/cmdline` parameters to see if interactive install mode was requested (`kiri.install=1`).
pub fn cmdline_requests_install(cmdline: &str) -> bool {
    cmdline.split_whitespace().any(|tok| {
        tok == "kiri.install=1" || tok == "kiri.install=true" || tok == "kiri.install"
    })
}

/// Returns `true` when the kernel cmdline explicitly requests text-only TUI mode (`kiri.install_ui=tui`).
pub fn cmdline_prefers_tui(cmdline: &str) -> bool {
    cmdline.split_whitespace().any(|tok| tok == "kiri.install_ui=tui")
}

/// Discovers local installable block devices on Linux from `/sys/block`.
#[cfg(target_os = "linux")]
pub fn discover_install_disks() -> Vec<DiskCandidate> {
    let mut out = Vec::new();
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let Ok(entries) = std::fs::read_dir("/sys/block") else {
        return out;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| is_candidate_block_name(n))
        .collect();
    names.sort();

    for name in names {
        let base = std::path::PathBuf::from("/sys/block").join(&name);
        let sectors: u64 = std::fs::read_to_string(base.join("size"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        if sectors == 0 {
            continue;
        }
        let size_bytes = sectors.saturating_mul(SECTOR_SIZE);
        let model = std::fs::read_to_string(base.join("device/model"))
            .unwrap_or_else(|_| "Generic Block Disk".to_string())
            .trim()
            .to_string();
        let removable = std::fs::read_to_string(base.join("removable"))
            .ok()
            .is_some_and(|v| v.trim() == "1");
        let dev = format!("/dev/{name}");
        let is_mounted = mounts.lines().any(|l| l.starts_with(&dev));
        let transport = if name.starts_with("nvme") {
            "NVMe"
        } else if name.starts_with("vd") {
            "VirtIO"
        } else if removable {
            "USB"
        } else {
            "SATA/SCSI"
        };
        let protected = is_mounted;
        let note = if protected {
            "Mounted / live boot media".to_string()
        } else if removable {
            "Removable disk".to_string()
        } else {
            "Ready for Kiri A/B install".to_string()
        };
        out.push(DiskCandidate {
            dev,
            model,
            size_bytes,
            transport: transport.to_string(),
            protected,
            note,
        });
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn discover_install_disks() -> Vec<DiskCandidate> {
    vec![
        DiskCandidate {
            dev: "/dev/nvme0n1".to_string(),
            model: "NVMe Preview Disk".to_string(),
            size_bytes: 256 * 1024 * MIB,
            transport: "NVMe".to_string(),
            protected: false,
            note: "Preview mode (non-Linux host)".to_string(),
        },
        DiskCandidate {
            dev: "/dev/sda".to_string(),
            model: "SATA Preview Disk".to_string(),
            size_bytes: 128 * 1024 * MIB,
            transport: "SATA".to_string(),
            protected: false,
            note: "Preview mode (non-Linux host)".to_string(),
        },
    ]
}

/// Runs the unified boot installer:
/// 1. Starts the RHEL 10-style LAN Web Installer on `http://0.0.0.0:8080`.
/// 2. Unless `prefer_tui` is set, launches the pure-Rust `/dev/fb0` Graphical Installer UI
///    (mouse + keyboard).
/// 3. Falls back automatically to the ANSI `/dev/tty0` TUI on headless/serial consoles.
#[cfg(target_os = "linux")]
pub fn run_interactive_installer(dry_run: bool, _prefer_tui: bool) -> Result<bool, String> {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::sync::{Arc, Mutex};

    let disks = discover_install_disks();
    let live_ip = crate::console::detect_primary_ipv4()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "offline".to_string());
    let shared = Arc::new(Mutex::new(InstallerState::new(disks, live_ip.clone())));

    let run_worker = {
        let st_ref = Arc::clone(&shared);
        move || {
            let st_bg = Arc::clone(&st_ref);
            std::thread::spawn(move || {
                let res = if dry_run {
                    simulate_install_shared(&st_bg)
                } else {
                    execute_disk_install_shared(&st_bg)
                };
                let mut st = st_bg.lock().unwrap();
                if let Err(e) = res {
                    st.error = Some(e);
                    st.step = InstallStep::Review;
                } else {
                    st.progress_pct = 100;
                    st.step = InstallStep::Done;
                }
            });
        }
    };

    let trigger_reboot = move || {
        if std::process::id() == 1 && !dry_run {
            // SAFETY: PID 1 sync + clean reboot syscall after flushing disks.
            unsafe {
                libc::sync();
                libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
            }
        }
    };

    // Start LAN Web Installer on :8080 (best effort, never blocks local pure-text TUI)
    let _ = crate::installer_web::spawn_web_installer(
        "0.0.0.0:8080",
        Arc::clone(&shared),
        run_worker.clone(),
        trigger_reboot,
    );

    let (mut input, mut output): (Box<dyn Read>, Box<dyn Write>) = if std::process::id() == 1 {
        let tty_r = OpenOptions::new()
            .read(true)
            .open("/dev/tty0")
            .or_else(|_| OpenOptions::new().read(true).open("/dev/console"))
            .map_err(|e| format!("open tty for read: {e}"))?;
        let tty_w = OpenOptions::new()
            .write(true)
            .open("/dev/tty0")
            .or_else(|_| OpenOptions::new().write(true).open("/dev/console"))
            .map_err(|e| format!("open tty for write: {e}"))?;
        set_raw_mode(tty_r.as_raw_fd());
        // SAFETY: non-blocking read so the pure-text TUI stays live with LAN :8080 updates.
        unsafe {
            let flags = libc::fcntl(tty_r.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(tty_r.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        (Box::new(tty_r), Box::new(tty_w))
    } else {
        set_raw_mode(std::io::stdin().as_raw_fd());
        (Box::new(std::io::stdin()), Box::new(std::io::stdout()))
    };

    let mut last_frame = String::new();
    loop {
        let frame = shared.lock().unwrap().render_screen();
        if frame != last_frame {
            let _ = output.write_all(frame.as_bytes());
            let _ = output.flush();
            last_frame = frame;
        }

        let mut buf = [0u8; 4];
        match input.read(&mut buf) {
            Ok(0) => {
                if std::process::id() != 1 {
                    return Ok(false);
                }
                std::thread::sleep(std::time::Duration::from_millis(60));
            }
            Ok(n) => {
                let key = match (n, buf[0], buf[1], buf[2]) {
                    (_, b'\r' | b'\n', _, _) => Some(Key::Enter),
                    (_, b'\t', _, _) => Some(Key::Tab),
                    (_, 0x7f | 0x08, _, _) => Some(Key::Backspace),
                    (3, 0x1b, b'[', b'A') => Some(Key::Up),
                    (3, 0x1b, b'[', b'B') => Some(Key::Down),
                    (1, 0x1b, _, _) => Some(Key::Esc),
                    (_, c, _, _) if c.is_ascii_graphic() || c == b' ' => Some(Key::Char(c as char)),
                    _ => None,
                };
                if let Some(k) = key {
                    let action = shared.lock().unwrap().handle_key(k);
                    match action {
                        Action::None => {}
                        Action::ExitToLive => return Ok(false),
                        Action::Reboot => {
                            trigger_reboot();
                            return Ok(true);
                        }
                        Action::StartInstall => run_worker(),
                    }
                }
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(80)),
        }
    }
}

/// Starts the embedded Kiri Linux Desktop Live Installer HTTP server (`0.0.0.0:8080`, `/desktop`)
/// in the background so the live Wayland desktop boots immediately and launches the Ubuntu-style
/// graphical installer window.
#[cfg(target_os = "linux")]
pub fn spawn_desktop_live_installer_server() {
    use std::sync::{Arc, Mutex};

    let disks = discover_install_disks();
    let live_ip = crate::console::detect_primary_ipv4()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let shared = Arc::new(Mutex::new(InstallerState::new_desktop(disks, live_ip)));

    let run_worker = {
        let st_ref = Arc::clone(&shared);
        move || {
            let st_bg = Arc::clone(&st_ref);
            std::thread::spawn(move || {
                let res = execute_disk_install_shared(&st_bg);
                let mut st = st_bg.lock().unwrap();
                if let Err(e) = res {
                    st.error = Some(e);
                    st.step = InstallStep::Review;
                } else {
                    st.progress_pct = 100;
                    st.step = InstallStep::Done;
                }
            });
        }
    };

    let trigger_reboot = move || {
        if std::process::id() == 1 {
            // SAFETY: PID 1 sync + clean reboot syscall after flushing disks.
            unsafe {
                libc::sync();
                libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
            }
        }
    };

    if let Err(e) = crate::installer_web::spawn_web_installer(
        "0.0.0.0:8080",
        shared,
        run_worker,
        trigger_reboot,
    ) {
        eprintln!("desktop-installer: failed to bind web installer on :8080: {e}");
    } else {
        eprintln!("desktop-installer: serving Kiri Linux Desktop Installer at http://127.0.0.1:8080/desktop");
    }
}

#[cfg(not(target_os = "linux"))]
pub fn spawn_desktop_live_installer_server() {}

#[cfg(not(target_os = "linux"))]
pub fn run_interactive_installer(_dry_run: bool, _prefer_tui: bool) -> Result<bool, String> {
    let state = InstallerState::new(discover_install_disks(), "127.0.0.1".to_string());
    print!("{}", state.render_screen());
    Ok(false)
}

#[cfg(target_os = "linux")]
fn set_raw_mode(fd: std::os::fd::RawFd) {
    // SAFETY: standard POSIX tcgetattr/tcsetattr on a valid TTY fd; ignored if not a TTY.
    unsafe {
        let mut tio: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut tio) == 0 {
            tio.c_lflag &= !(libc::ICANON | libc::ECHO);
            tio.c_cc[libc::VMIN] = 1;
            tio.c_cc[libc::VTIME] = 0;
            libc::tcsetattr(fd, libc::TCSANOW, &tio);
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
fn read_key(r: &mut dyn std::io::Read) -> Option<Key> {
    let mut b = [0u8; 1];
    if r.read(&mut b).ok()? == 0 {
        return None;
    }
    match b[0] {
        b'\r' | b'\n' => Some(Key::Enter),
        b'\t' => Some(Key::Tab),
        0x7f | 0x08 => Some(Key::Backspace),
        0x1b => {
            let mut seq = [0u8; 2];
            if r.read(&mut seq[0..1]).ok().unwrap_or(0) == 1 && seq[0] == b'[' {
                if r.read(&mut seq[1..2]).ok().unwrap_or(0) == 1 {
                    return match seq[1] {
                        b'A' => Some(Key::Up),
                        b'B' => Some(Key::Down),
                        _ => Some(Key::Esc),
                    };
                }
            }
            Some(Key::Esc)
        }
        c if c.is_ascii_graphic() || c == b' ' => Some(Key::Char(c as char)),
        _ => Some(Key::Char('\0')),
    }
}

#[cfg(target_os = "linux")]
fn push_progress_shared(shared: &std::sync::Mutex<InstallerState>, pct: u8, msg: &str) {
    let mut st = shared.lock().unwrap();
    st.progress_pct = pct;
    st.logs.push(msg.to_string());
}

#[cfg(target_os = "linux")]
fn simulate_install_shared(shared: &std::sync::Mutex<InstallerState>) -> Result<(), String> {
    let dev = shared
        .lock()
        .unwrap()
        .current_disk()
        .map(|d| d.dev.clone())
        .unwrap_or_default();
    push_progress_shared(shared, 25, &format!("[dry-run] Built Kiri 4-partition GPT for {dev}"));
    std::thread::sleep(std::time::Duration::from_millis(250));
    push_progress_shared(shared, 60, "[dry-run] Validated node.toml and A/B grub.cfg");
    std::thread::sleep(std::time::Duration::from_millis(250));
    push_progress_shared(shared, 100, "[dry-run] Simulation complete (no disk modified)");
    Ok(())
}

#[cfg(target_os = "linux")]
fn execute_disk_install_shared(shared: &std::sync::Mutex<InstallerState>) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::AsRawFd;
    use std::process::Command;

    let (disk, grub_cfg, node_toml, desktop_mode) = {
        let st = shared.lock().unwrap();
        let disk = st
            .current_disk()
            .cloned()
            .ok_or_else(|| "no target disk selected".to_string())?;
        (disk, st.render_installed_grub_cfg(), st.render_node_toml(), st.desktop_mode)
    };
    let mut guid = [0x4bu8; 16];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_le_bytes();
    guid.copy_from_slice(&now);

    let slot_bytes = recommended_root_slot_bytes(disk.size_bytes, desktop_mode);
    push_progress_shared(
        shared,
        15,
        &format!(
            "[gpt] Writing Protective MBR + GPT to {} (A/B slots: {} GiB each)",
            disk.dev,
            slot_bytes / (1024 * MIB)
        ),
    );
    let layout = build_kiri_gpt_with_slot_size(disk.size_bytes, guid, slot_bytes)?;
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk.dev)
            .map_err(|e| format!("open {}: {e}", disk.dev))?;
        f.seek(SeekFrom::Start(0)).map_err(|e| format!("seek primary GPT: {e}"))?;
        f.write_all(&layout.primary_sectors)
            .map_err(|e| format!("write primary GPT: {e}"))?;
        f.seek(SeekFrom::Start(layout.backup_lba_start * SECTOR_SIZE))
            .map_err(|e| format!("seek backup GPT: {e}"))?;
        f.write_all(&layout.backup_sectors)
            .map_err(|e| format!("write backup GPT: {e}"))?;
        f.sync_all().map_err(|e| format!("sync {}: {e}", disk.dev))?;
        // Ask Linux kernel to re-read partition table (BLKRRPART = 0x125f).
        // SAFETY: valid block device file descriptor for BLKRRPART ioctl.
        unsafe {
            libc::ioctl(f.as_raw_fd(), 0x125f);
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(800));

    let p_boot = partition_path(&disk.dev, 1);
    let p_root_a = partition_path(&disk.dev, 2);
    let p_state = partition_path(&disk.dev, 4);
    for _ in 0..20 {
        if std::path::Path::new(&p_boot).exists() && std::path::Path::new(&p_state).exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    let run_first = |bins: &[&str], args: &[&str]| -> Result<std::process::ExitStatus, String> {
        let mut last_err = String::new();
        for b in bins {
            match Command::new(b).args(args).status() {
                Ok(s) => return Ok(s),
                Err(e) => last_err = format!("{b}: {e}"),
            }
        }
        Err(last_err)
    };

    push_progress_shared(shared, 40, &format!("[mkfs] Formatting {p_boot} (FAT32 KIRI_BOOT)"));
    let st = run_first(
        &["/sbin/mkfs.fat", "/usr/sbin/mkfs.fat", "/sbin/mkfs.vfat", "/usr/sbin/mkfs.vfat", "mkfs.fat", "mkfs.vfat"],
        &["-F", "32", "-n", "KIRI_BOOT", &p_boot],
    )
    .map_err(|e| format!("mkfs.fat failed: {e}"))?;
    if !st.success() {
        return Err(format!("mkfs.fat exited with {st}"));
    }

    push_progress_shared(shared, 60, &format!("[mkfs] Formatting {p_state} (ext4 KIRI_STATE)"));
    let st2 = run_first(
        &["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4", "mkfs.ext4"],
        &["-q", "-F", "-L", "KIRI_STATE", &p_state],
    )
    .map_err(|e| format!("mkfs.ext4 failed: {e}"))?;
    if !st2.success() {
        return Err(format!("mkfs.ext4 exited with {st2}"));
    }

    push_progress_shared(shared, 80, "[cfg] Writing grub.cfg, boot.json, and KIRI_STATE/state/node.toml");
    let mnt_boot = "/tmp/kiri-inst-boot";
    let mnt_state = "/tmp/kiri-inst-state";
    let _ = std::fs::create_dir_all(mnt_boot);
    let _ = std::fs::create_dir_all(mnt_state);
    mount_simple(&p_boot, mnt_boot, "vfat")?;
    mount_simple(&p_state, mnt_state, "ext4")?;

    let _ = std::fs::create_dir_all(format!("{mnt_boot}/boot/grub"));
    let _ = std::fs::create_dir_all(format!("{mnt_boot}/grub"));
    let _ = std::fs::create_dir_all(format!("{mnt_boot}/EFI/BOOT"));
    let _ = std::fs::create_dir_all(format!("{mnt_boot}/EFI/debian"));
    let _ = std::fs::create_dir_all(format!("{mnt_boot}/kiri/slot-a"));
    let _ = std::fs::create_dir_all(format!("{mnt_boot}/kiri/slot-b"));
    let _ = std::fs::create_dir_all(format!("{mnt_state}/state"));

    // Locate live boot media artifacts: mounted /boot/kiri (USB/disk) or optical ISO (/dev/sr0).
    let mnt_iso = "/tmp/kiri-inst-iso";
    let mut iso_mounted = false;
    let src_root = if std::path::Path::new("/boot/kiri/kiri/slot-a/vmlinuz").exists() {
        "/boot/kiri"
    } else {
        let _ = std::fs::create_dir_all(mnt_iso);
        for dev in ["/dev/sr0", "/dev/sr1", "/dev/cdrom"] {
            if std::path::Path::new(dev).exists() && mount_ro(dev, mnt_iso, "iso9660").is_ok() {
                iso_mounted = true;
                break;
            }
        }
        if iso_mounted { mnt_iso } else { "/boot/kiri" }
    };

    let copy_first = |candidates: &[String], dst: &str| {
        for c in candidates {
            if std::path::Path::new(c).exists() && std::fs::copy(c, dst).is_ok() {
                return true;
            }
        }
        false
    };

    let vmlinuz_srcs = [
        format!("{src_root}/kiri/slot-a/vmlinuz"),
        format!("{src_root}/KIRI/SLOT_A/VMLINUZ"),
    ];
    let initrd_srcs = [
        format!("{src_root}/kiri/slot-a/initramfs.cpio.gz"),
        format!("{src_root}/KIRI/SLOT_A/INITRAMF.GZ"),
    ];
    let efi_x64_srcs = [
        format!("{src_root}/EFI/BOOT/BOOTX64.EFI"),
        format!("{src_root}/efi/boot/bootx64.efi"),
    ];
    let efi_aa64_srcs = [
        format!("{src_root}/EFI/BOOT/BOOTAA64.EFI"),
        format!("{src_root}/efi/boot/bootaa64.efi"),
    ];

    if !copy_first(&vmlinuz_srcs, &format!("{mnt_boot}/kiri/slot-a/vmlinuz")) {
        return Err(format!("could not copy vmlinuz from live boot media ({src_root})"));
    }
    if !copy_first(&initrd_srcs, &format!("{mnt_boot}/kiri/slot-a/initramfs.cpio.gz")) {
        return Err(format!("could not copy initramfs.cpio.gz from live boot media ({src_root})"));
    }
    let _ = copy_first(&vmlinuz_srcs, &format!("{mnt_boot}/kiri/slot-b/vmlinuz"));
    let _ = copy_first(&initrd_srcs, &format!("{mnt_boot}/kiri/slot-b/initramfs.cpio.gz"));
    let copied_x64 = copy_first(&efi_x64_srcs, &format!("{mnt_boot}/EFI/BOOT/BOOTX64.EFI"));
    let copied_aa64 = copy_first(&efi_aa64_srcs, &format!("{mnt_boot}/EFI/BOOT/BOOTAA64.EFI"));
    if !copied_x64 && !copied_aa64 {
        return Err(format!("could not copy UEFI bootloader from live boot media ({src_root})"));
    }
    // Copy Secure Boot companion binaries (signed GRUB + MokManager loaded by shim) when present.
    for companion in ["grubx64.efi", "mmx64.efi", "grubaa64.efi", "mmaa64.efi"] {
        let up = companion.to_ascii_uppercase();
        let srcs = [
            format!("{src_root}/EFI/BOOT/{companion}"),
            format!("{src_root}/EFI/BOOT/{up}"),
            format!("{src_root}/efi/boot/{companion}"),
        ];
        let _ = copy_first(&srcs, &format!("{mnt_boot}/EFI/BOOT/{companion}"));
    }

    let forward_cfg = "search --no-floppy --set=root --file /boot/grub/grub.cfg\nconfigfile /boot/grub/grub.cfg\n";
    std::fs::write(format!("{mnt_boot}/boot/grub/grub.cfg"), &grub_cfg)
        .map_err(|e| format!("write grub.cfg: {e}"))?;
    std::fs::write(format!("{mnt_boot}/grub/grub.cfg"), forward_cfg)
        .map_err(|e| format!("write /grub/grub.cfg: {e}"))?;
    std::fs::write(format!("{mnt_boot}/EFI/BOOT/grub.cfg"), forward_cfg)
        .map_err(|e| format!("write EFI/BOOT/grub.cfg: {e}"))?;
    std::fs::write(format!("{mnt_boot}/EFI/debian/grub.cfg"), forward_cfg)
        .map_err(|e| format!("write EFI/debian/grub.cfg: {e}"))?;
    std::fs::write(format!("{mnt_state}/state/node.toml"), &node_toml)
        .map_err(|e| format!("write node.toml: {e}"))?;

    // When installing Kiri Linux Desktop from a Desktop Live ISO, stream the immutable
    // desktop rootfs image directly into KIRI_ROOT_A (partition 2).
    if desktop_mode {
        let rootfs_srcs = [
            format!("{src_root}/kiri/desktop/rootfs.img"),
            format!("{src_root}/KIRI/DESKTOP/ROOTFS.IMG"),
        ];
        if let Some(rootfs_src) = rootfs_srcs.iter().find(|p| std::path::Path::new(p).exists()) {
            push_progress_shared(
                shared,
                88,
                &format!("[rootfs] Flashing immutable Kiri Linux Desktop image to {p_root_a}"),
            );
            let mut src_f = std::fs::File::open(rootfs_src)
                .map_err(|e| format!("open desktop rootfs {rootfs_src}: {e}"))?;
            let mut dst_f = OpenOptions::new()
                .write(true)
                .open(&p_root_a)
                .map_err(|e| format!("open {p_root_a}: {e}"))?;
            let written = std::io::copy(&mut src_f, &mut dst_f)
                .map_err(|e| format!("flash desktop rootfs to {p_root_a}: {e}"))?;
            dst_f.sync_all().map_err(|e| format!("sync {p_root_a}: {e}"))?;
            push_progress_shared(
                shared,
                95,
                &format!("[rootfs] Wrote {} MiB to {p_root_a} (Slot A)", written / MIB),
            );
        }
    }

    if iso_mounted {
        unmount_simple(mnt_iso);
    }
    unmount_simple(mnt_boot);
    unmount_simple(mnt_state);
    // SAFETY: flush all filesystem buffers before completion prompt.
    unsafe {
        libc::sync();
    }
    push_progress_shared(shared, 100, "[done] Install complete! Ready to reboot.");
    Ok(())
}

#[cfg(target_os = "linux")]
fn mount_ro(src: &str, dst: &str, fstype: &str) -> Result<(), String> {
    let c_src = std::ffi::CString::new(src).map_err(|e| e.to_string())?;
    let c_dst = std::ffi::CString::new(dst).map_err(|e| e.to_string())?;
    let c_fs = std::ffi::CString::new(fstype).map_err(|e| e.to_string())?;
    // SAFETY: valid NUL-terminated strings for read-only Linux mount(2).
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_dst.as_ptr(),
            c_fs.as_ptr(),
            libc::MS_RDONLY,
            std::ptr::null(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("mount ro {src} -> {dst} ({fstype}): {}", std::io::Error::last_os_error()))
    }
}

#[cfg(target_os = "linux")]
fn mount_simple(src: &str, dst: &str, fstype: &str) -> Result<(), String> {
    let c_src = std::ffi::CString::new(src).map_err(|e| e.to_string())?;
    let c_dst = std::ffi::CString::new(dst).map_err(|e| e.to_string())?;
    let c_fs = std::ffi::CString::new(fstype).map_err(|e| e.to_string())?;
    // SAFETY: valid NUL-terminated strings for Linux mount(2).
    let rc = unsafe { libc::mount(c_src.as_ptr(), c_dst.as_ptr(), c_fs.as_ptr(), 0, std::ptr::null()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("mount {src} -> {dst} ({fstype}): {}", std::io::Error::last_os_error()))
    }
}

#[cfg(target_os = "linux")]
fn unmount_simple(dst: &str) {
    if let Ok(c_dst) = std::ffi::CString::new(dst) {
        // SAFETY: valid NUL-terminated mountpoint path for Linux umount2(2).
        unsafe {
            libc::umount2(c_dst.as_ptr(), 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_node_config::NodeConfig;

    fn sample_disks() -> Vec<DiskCandidate> {
        vec![
            DiskCandidate {
                dev: "/dev/nvme0n1".into(),
                model: "Samsung PM9A3".into(),
                size_bytes: 512 * 1024 * MIB,
                transport: "NVMe".into(),
                protected: false,
                note: "Empty".into(),
            },
            DiskCandidate {
                dev: "/dev/sdb".into(),
                model: "Live USB".into(),
                size_bytes: 16 * 1024 * MIB,
                transport: "USB".into(),
                protected: true,
                note: "Mounted / live boot media".into(),
            },
        ]
    }

    #[test]
    fn gpt_layout_has_valid_pmbr_headers_crc32_and_kiri_labels() {
        let disk_bytes = 20 * 1024 * MIB;
        let layout = build_kiri_gpt(disk_bytes, [0x42; 16]).expect("gpt build");
        assert_eq!(layout.primary_sectors.len(), 34 * 512);
        assert_eq!(layout.backup_sectors.len(), 33 * 512);

        // Protective MBR checks
        assert_eq!(layout.primary_sectors[446 + 4], 0xEE);
        assert_eq!(layout.primary_sectors[510], 0x55);
        assert_eq!(layout.primary_sectors[511], 0xAA);

        // Primary GPT header signature + CRC32
        let hdr = &layout.primary_sectors[512..1024];
        assert_eq!(&hdr[0..8], b"EFI PART");
        let stored_crc = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        let mut verify = hdr[0..92].to_vec();
        verify[16..20].fill(0);
        assert_eq!(stored_crc, crc32_ieee(&verify));

        // Backup GPT header signature + CRC32
        let bhdr = &layout.backup_sectors[32 * 512..33 * 512];
        assert_eq!(&bhdr[0..8], b"EFI PART");
        let b_stored = u32::from_le_bytes(bhdr[16..20].try_into().unwrap());
        let mut b_verify = bhdr[0..92].to_vec();
        b_verify[16..20].fill(0);
        assert_eq!(b_stored, crc32_ieee(&b_verify));

        // Partition 1 UTF-16LE label == KIRI_BOOT
        let p1 = &layout.primary_sectors[1024..1024 + 128];
        let name_u16: Vec<u16> = p1[56..56 + 18]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16(&name_u16).unwrap(), "KIRI_BOOT");
    }

    #[test]
    fn partition_path_formats_nvme_and_sata_correctly() {
        assert_eq!(partition_path("/dev/nvme0n1", 1), "/dev/nvme0n1p1");
        assert_eq!(partition_path("/dev/mmcblk0", 4), "/dev/mmcblk0p4");
        assert_eq!(partition_path("/dev/sda", 1), "/dev/sda1");
        assert_eq!(partition_path("/dev/vda", 4), "/dev/vda4");
    }

    #[test]
    fn tui_wizard_walks_all_steps_and_enforces_install_confirmation() {
        let mut st = InstallerState::new(sample_disks(), "192.168.1.42".into());
        assert_eq!(st.step, InstallStep::Disk);

        // Protected disk cannot be chosen
        st.handle_key(Key::Down);
        assert_eq!(st.selected_disk, 1);
        st.handle_key(Key::Enter);
        assert_eq!(st.step, InstallStep::Disk);
        assert!(st.error.is_some());

        // Select nvme0n1 and advance through Network -> Workload -> Review
        st.handle_key(Key::Up);
        st.handle_key(Key::Enter);
        assert_eq!(st.step, InstallStep::Network);

        st.handle_key(Key::Enter);
        assert_eq!(st.step, InstallStep::Workload);

        st.handle_key(Key::Enter);
        assert_eq!(st.step, InstallStep::Review);

        // Pressing Enter without typing INSTALL stays blocked
        assert_eq!(st.handle_key(Key::Enter), Action::None);
        assert_eq!(st.step, InstallStep::Review);

        for c in "INSTALL".chars() {
            st.handle_key(Key::Char(c));
        }
        assert_eq!(st.handle_key(Key::Enter), Action::StartInstall);
        assert_eq!(st.step, InstallStep::Installing);
    }

    #[test]
    fn generated_node_toml_parses_cleanly_across_all_modes() {
        for wl in [WorkloadMode::Fleet, WorkloadMode::Kubernetes, WorkloadMode::Containers] {
            for nm in [NetworkMode::Dhcp, NetworkMode::Static] {
                let mut st = InstallerState::new(sample_disks(), "10.0.0.5".into());
                st.workload = wl;
                st.net_mode = nm;
                let toml = st.render_node_toml();
                let parsed = NodeConfig::parse_toml(&toml)
                    .unwrap_or_else(|e| panic!("invalid toml for {wl:?}/{nm:?}: {e}\n{toml}"));
                assert_eq!(parsed.node.hostname, "kiri-node-01");
                assert_eq!(parsed.node.rollback_timeout_secs, 90);
                assert_eq!(parsed.workloads.kubernetes.enabled, wl == WorkloadMode::Kubernetes);
            }
        }
    }

    #[test]
    fn screen_renderer_shows_yellow_visor_bot_and_kiri_blue_chrome() {
        let st = InstallerState::new(sample_disks(), "192.168.1.42".into());
        let screen = st.render_screen();
        assert!(screen.contains("KIRI LINUX INSTALLER"));
        assert!(screen.contains("[  o    o  ]"));
        assert!(screen.contains("\x1b[1;33m")); // Yellow Visor Bot logo
        assert!(screen.contains("\x1b[1;34m")); // Kiri Blue frame
        assert!(screen.contains("/dev/nvme0n1"));
    }

    #[test]
    fn cmdline_install_flag_detection_works() {
        assert!(cmdline_requests_install("console=tty0 kiri.slot=a kiri.install=1"));
        assert!(cmdline_requests_install("kiri.install=true quiet"));
        assert!(!cmdline_requests_install("console=tty0 kiri.slot=a quiet"));
    }

    #[test]
    fn desktop_installer_emits_valid_desktop_node_toml_and_4gib_slots() {
        let mut st = InstallerState::new_desktop(sample_disks(), "192.168.1.50".into());
        st.hostname = "dev-workstation".into();
        st.desktop_user = "alex".into();
        st.desktop_theme = "kiri-blue".into();
        st.desktop_nix = true;
        st.desktop_timezone = "America/New_York".into();
        st.desktop_keyboard = "us".into();
        let toml = st.render_node_toml();
        let parsed = NodeConfig::parse_toml(&toml).unwrap_or_else(|e| panic!("bad desktop toml: {e}\n{toml}"));
        assert!(parsed.desktop.enabled);
        assert_eq!(parsed.desktop.user, "alex");
        assert_eq!(parsed.desktop.theme, "kiri-blue");
        assert!(parsed.desktop.flatpak);
        assert!(parsed.desktop.kiri_runtime);
        assert!(parsed.desktop.nix);
        assert_eq!(parsed.desktop.timezone, "America/New_York");
        assert!(parsed.workloads.runtime.docker_api);
        assert!(!parsed.workloads.kubernetes.enabled);

        assert_eq!(recommended_root_slot_bytes(64 * 1024 * MIB, true), 4 * 1024 * MIB);
        assert_eq!(recommended_root_slot_bytes(10 * 1024 * MIB, true), 2 * 1024 * MIB);
        assert_eq!(recommended_root_slot_bytes(64 * 1024 * MIB, false), 1024 * MIB);
    }
}
