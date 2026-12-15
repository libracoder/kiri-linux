//! Shell state: the JSON document `kiri-theme` writes, plus the live telemetry overlay.
//!
//! Every field is `#[serde(default)]`, so a partial or older file still loads and
//! anything missing falls back to the built-in `obsidian-amber` theme.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::time::SystemTime;

use serde::Deserialize;
use tiny_skia::Color;

/// Path of the theme document, relative to `$HOME`.
pub const STATE_RELATIVE_PATH: &str = ".config/kiri/shell-state.json";
/// Live telemetry written by the node agent. Optional.
pub const TELEMETRY_PATH: &str = "/run/kiri/telemetry.json";

/// Colours, as `#RRGGBB` (or `RRGGBB`, or `#RGB`) strings.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default)]
pub struct Palette {
    pub bg: String,
    pub surface: String,
    pub surface_elevated: String,
    pub border: String,
    pub text: String,
    pub muted: String,
    pub accent: String,
    pub accent_soft: String,
    pub success: String,
    pub danger: String,
}

impl Default for Palette {
    fn default() -> Self {
        Self {
            bg: "0B0F14".into(),
            surface: "141A22".into(),
            surface_elevated: "1C2430".into(),
            border: "2A3441".into(),
            text: "E8ECF1".into(),
            muted: "8A94A3".into(),
            accent: "E8C04A".into(),
            accent_soft: "3A3118".into(),
            success: "3FB950".into(),
            danger: "F85149".into(),
        }
    }
}

/// Geometry and visibility switches.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default)]
pub struct Layout {
    /// `"hidden"` or `"autohide"` (the dock is drawn only for `"autohide"`).
    pub dock: String,
    pub gaps_px: u32,
    pub corner_radius_px: u32,
    pub bar_height_px: u32,
    pub show_control_center: bool,
    pub show_toast: bool,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            dock: "autohide".into(),
            gaps_px: 8,
            corner_radius_px: 14,
            bar_height_px: 42,
            show_control_center: true,
            show_toast: true,
        }
    }
}

/// Desktop wallpaper. An empty or unreadable `path` draws the procedural background.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default)]
pub struct Wallpaper {
    /// `"procedural"` (default), `"image"` or `"solid"`.
    pub style: String,
    pub path: String,
}

impl Default for Wallpaper {
    fn default() -> Self {
        Self {
            style: "procedural".into(),
            path: String::new(),
        }
    }
}

/// The whole shell state. Built-in default is the `obsidian-amber` theme.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default)]
pub struct ShellState {
    pub theme_name: String,
    pub display_name: String,
    pub dark: bool,
    pub palette: Palette,
    pub layout: Layout,
    pub wallpaper: Wallpaper,
    pub workspaces: Vec<String>,
    pub active_workspace: usize,
    pub hostname: String,
    pub os_version: String,
    pub active_slot: String,
    pub boot_state: String,
    pub ebpf_drops: u64,
    pub ebpf_containers: usize,
    pub wifi_ssid: String,
    pub wireguard_status: String,
    pub mtls_ok: bool,
    pub brightness_pct: u8,
    pub audio_pct: u8,
    pub toast_title: String,
    pub toast_body: String,
}

impl Default for ShellState {
    fn default() -> Self {
        Self {
            theme_name: "obsidian-amber".into(),
            display_name: "Obsidian Amber".into(),
            dark: true,
            palette: Palette::default(),
            layout: Layout::default(),
            wallpaper: Wallpaper::default(),
            workspaces: vec!["1: Code".into(), "2: Web".into(), "3: Fleet".into()],
            active_workspace: 0,
            hostname: "kiri-linux".into(),
            os_version: "0.2.0-erofs".into(),
            active_slot: "A".into(),
            boot_state: "healthy".into(),
            ebpf_drops: 0,
            ebpf_containers: 0,
            wifi_ssid: String::new(),
            wireguard_status: "Off".into(),
            mtls_ok: true,
            brightness_pct: 74,
            audio_pct: 58,
            toast_title: "Slot A is active".into(),
            toast_body: "Kiri Linux booted from the verified A/B image. \
                          Run kiri-theme to restyle the desktop."
                .into(),
        }
    }
}

/// Live values from `/run/kiri/telemetry.json`. Any key that is absent is left alone.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Telemetry {
    pub hostname: Option<String>,
    pub os_version: Option<String>,
    pub active_slot: Option<String>,
    pub boot_state: Option<String>,
    pub ebpf_drops: Option<u64>,
    pub ebpf_containers: Option<usize>,
    pub wifi_ssid: Option<String>,
    pub mtls_ok: Option<bool>,
}

impl ShellState {
    /// Overlay live telemetry onto the theme state.
    pub fn apply_telemetry(&mut self, t: &Telemetry) {
        if let Some(v) = &t.hostname {
            self.hostname.clone_from(v);
        }
        if let Some(v) = &t.os_version {
            self.os_version.clone_from(v);
        }
        if let Some(v) = &t.active_slot {
            self.active_slot.clone_from(v);
        }
        if let Some(v) = &t.boot_state {
            self.boot_state.clone_from(v);
        }
        if let Some(v) = t.ebpf_drops {
            self.ebpf_drops = v;
        }
        if let Some(v) = t.ebpf_containers {
            self.ebpf_containers = v;
        }
        if let Some(v) = &t.wifi_ssid {
            self.wifi_ssid.clone_from(v);
        }
        if let Some(v) = t.mtls_ok {
            self.mtls_ok = v;
        }
    }
}

/// `$HOME/.config/kiri/shell-state.json`, or a path relative to `/` if `HOME` is unset.
pub fn default_state_path() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));
    home.join(STATE_RELATIVE_PATH)
}

/// Parse one state file. A missing file is the default theme; a broken file prints a
/// warning and also falls back to the default, so the desktop always comes up.
pub fn load_file(path: &Path) -> ShellState {
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<ShellState>(&text) {
            Ok(state) => state,
            Err(err) => {
                eprintln!("kiri-shell: ignoring {}: {err}", path.display());
                ShellState::default()
            }
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => ShellState::default(),
        Err(err) => {
            eprintln!("kiri-shell: cannot read {}: {err}", path.display());
            ShellState::default()
        }
    }
}

/// Parse a telemetry file, or `None` when it is absent or unreadable.
pub fn load_telemetry(path: &Path) -> Option<Telemetry> {
    let text = fs::read_to_string(path).ok()?;
    match serde_json::from_str::<Telemetry>(&text) {
        Ok(t) => Some(t),
        Err(err) => {
            eprintln!("kiri-shell: ignoring {}: {err}", path.display());
            None
        }
    }
}

/// Full load: the theme document, then the telemetry overlay when it exists.
pub fn load_state(state_path: &Path, telemetry_path: &Path) -> ShellState {
    let mut state = load_file(state_path);
    if let Some(t) = load_telemetry(telemetry_path) {
        state.apply_telemetry(&t);
    }
    state
}

/// Modification time, used to notice that `kiri-theme` or the telemetry writer changed a file.
#[cfg(target_os = "linux")]
pub fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Parse `#RRGGBB`, `RRGGBB` or `#RGB` into a colour with the given alpha.
/// Unparseable input renders as magenta so a broken theme is obvious on screen.
pub fn parse_hex_color(hex: &str, alpha: u8) -> Color {
    let digits = hex.trim().trim_start_matches('#');
    let expanded: String = match digits.len() {
        3 => digits.chars().flat_map(|c| [c, c]).collect(),
        6 => digits.to_string(),
        _ => String::new(),
    };
    let value = if expanded.len() == 6 && expanded.chars().all(|c| c.is_ascii_hexdigit()) {
        u32::from_str_radix(&expanded, 16).ok()
    } else {
        None
    };
    match value {
        Some(v) => Color::from_rgba8((v >> 16) as u8, (v >> 8) as u8, v as u8, alpha),
        None => Color::from_rgba8(0xFF, 0x00, 0xFF, alpha),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_gives_obsidian_amber() {
        let state = load_file(Path::new("/definitely/not/here/shell-state.json"));
        assert_eq!(state, ShellState::default());
        assert_eq!(state.theme_name, "obsidian-amber");
        assert_eq!(state.layout.dock, "autohide");
    }

    #[test]
    fn partial_json_keeps_defaults_for_missing_fields() {
        let state: ShellState =
            serde_json::from_str(r#"{"theme_name":"ember","palette":{"accent":"FF8800"}}"#)
                .expect("partial state must parse");
        assert_eq!(state.theme_name, "ember");
        assert_eq!(state.palette.accent, "FF8800");
        assert_eq!(state.palette.bg, "0B0F14");
        assert_eq!(state.brightness_pct, 74);
        assert!(state.layout.show_toast);
    }

    #[test]
    fn telemetry_overrides_only_present_keys() {
        let mut state = ShellState::default();
        let t: Telemetry = serde_json::from_str(r#"{"ebpf_drops": 7, "mtls_ok": false}"#).unwrap();
        state.apply_telemetry(&t);
        assert_eq!(state.ebpf_drops, 7);
        assert!(!state.mtls_ok);
        assert_eq!(state.hostname, "kiri-linux");
        assert_eq!(state.active_slot, "A");
    }

    #[test]
    fn hex_colors_parse() {
        let c = parse_hex_color("#E8C04A", 255);
        assert_eq!((c.red() * 255.0).round() as u8, 0xE8);
        assert_eq!((c.green() * 255.0).round() as u8, 0xC0);
        assert_eq!((c.blue() * 255.0).round() as u8, 0x4A);
        assert_eq!((c.alpha() * 255.0).round() as u8, 255);

        let short = parse_hex_color("f80", 128);
        assert_eq!((short.red() * 255.0).round() as u8, 0xFF);
        assert_eq!((short.green() * 255.0).round() as u8, 0x88);
        assert_eq!((short.alpha() * 255.0).round() as u8, 128);

        let bad = parse_hex_color("nope", 255);
        assert_eq!((bad.red() * 255.0).round() as u8, 0xFF);
        assert_eq!((bad.green() * 255.0).round() as u8, 0x00);
    }
}
