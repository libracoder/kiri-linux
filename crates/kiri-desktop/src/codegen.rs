//! Config compiler: turns the desktop user config and one theme into every file the desktop reads
//! (wallpaper, shell state, Niri, foot, Ghostty, GTK). All files are written atomically
//! (temporary file, fsync, rename), and nothing is written unless every file was generated.

use crate::theme::{Palette, Theme};
use crate::wallpaper::render_wallpaper_png;
use crate::DesktopError;
use kiri_node_config::{DesktopConfig, DockMode, WallpaperStyle, MAX_DESKTOP_CORNER_RADIUS_PX, MAX_DESKTOP_GAPS_PX};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Height of the top bar in the shell layout.
pub const BAR_HEIGHT_PX: u32 = 42;
/// Font used by the terminals and the desktop shell.
pub const FONT_FAMILY: &str = "JetBrains Mono";
/// Smallest and largest accepted wallpaper dimensions, in pixels.
pub const MIN_WALLPAPER_PX: u32 = 16;
pub const MAX_WALLPAPER_PX: u32 = 8192;
/// Workspace count is fixed by the Mod+1..3 keybinds, so at most 9 workspaces are accepted.
const MAX_WORKSPACES: usize = 9;

/// User-editable desktop settings, loaded from `~/.config/kiri/desktop.toml`. Missing keys take the
/// defaults from the node config's `[desktop]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DesktopUserConfig {
    pub theme: String,
    pub dock: DockMode,
    pub wallpaper: WallpaperStyle,
    pub gaps_px: u16,
    pub corner_radius_px: u16,
    pub terminal: String,
    pub show_control_center: bool,
    pub show_toast: bool,
    pub workspaces: Vec<String>,
}

impl Default for DesktopUserConfig {
    fn default() -> Self {
        Self::from(&DesktopConfig::default())
    }
}

impl From<&DesktopConfig> for DesktopUserConfig {
    fn from(desktop: &DesktopConfig) -> Self {
        Self {
            theme: desktop.theme.clone(),
            dock: desktop.dock,
            wallpaper: desktop.wallpaper,
            gaps_px: desktop.gaps_px,
            corner_radius_px: desktop.corner_radius_px,
            terminal: desktop.terminal.clone(),
            show_control_center: true,
            show_toast: true,
            workspaces: vec!["1: Code".into(), "2: Web".into(), "3: Fleet".into()],
        }
    }
}

impl DesktopUserConfig {
    pub fn validate(&self) -> Result<(), DesktopError> {
        let mut errors = Vec::new();
        if self.theme.trim().is_empty() {
            errors.push("theme must not be empty".to_string());
        }
        if self.terminal.trim().is_empty() {
            errors.push("terminal must not be empty".to_string());
        }
        if self.gaps_px > MAX_DESKTOP_GAPS_PX {
            errors.push(format!("gaps_px must be <= {MAX_DESKTOP_GAPS_PX}"));
        }
        if self.corner_radius_px > MAX_DESKTOP_CORNER_RADIUS_PX {
            errors.push(format!("corner_radius_px must be <= {MAX_DESKTOP_CORNER_RADIUS_PX}"));
        }
        if self.workspaces.is_empty() || self.workspaces.len() > MAX_WORKSPACES {
            errors.push(format!("workspaces must list between 1 and {MAX_WORKSPACES} names"));
        }
        if self.workspaces.iter().any(|name| name.trim().is_empty()) {
            errors.push("workspace names must not be empty".to_string());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(DesktopError::InvalidConfig(errors.join("; ")))
        }
    }
}

/// Runtime facts the shell shows. `kiri-theme` fills in placeholders when a value is not known yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellHostMeta {
    pub hostname: String,
    pub os_version: String,
    pub active_slot: String,
    pub boot_state: String,
    pub ebpf_drops: u64,
    pub ebpf_containers: u32,
    pub wifi_ssid: Option<String>,
    pub wireguard_status: String,
    pub mtls_ok: bool,
    pub brightness_pct: u8,
    pub audio_pct: u8,
    /// Zero-based index into the workspace list.
    pub active_workspace: usize,
    pub toast_title: String,
    pub toast_body: String,
}

impl Default for ShellHostMeta {
    fn default() -> Self {
        Self {
            hostname: "kiri-thinkpad-01".into(),
            os_version: "Kiri Linux 0.2.0".into(),
            active_slot: "A".into(),
            boot_state: "RO".into(),
            ebpf_drops: 0,
            ebpf_containers: 0,
            wifi_ssid: None,
            wireguard_status: "Off".into(),
            mtls_ok: true,
            brightness_pct: 74,
            audio_pct: 58,
            active_workspace: 0,
            toast_title: "Kiri Desktop Ready".into(),
            toast_body: "Slot A active (RO). Super+Return for terminal, kiri-theme list for 10 themes.".into(),
        }
    }
}

/// Files written by [`apply_desktop_config`], in write order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub written: Vec<PathBuf>,
}

pub fn user_config_path(home: &Path) -> PathBuf {
    home.join(".config").join("kiri").join("desktop.toml")
}

pub fn custom_themes_dir(home: &Path) -> PathBuf {
    home.join(".config").join("kiri").join("themes")
}

pub fn wallpaper_path(home: &Path) -> PathBuf {
    home.join(".local").join("share").join("kiri").join("wallpaper.png")
}

/// Loads `desktop.toml`. A missing file means the defaults.
pub fn load_user_config(home: &Path) -> Result<DesktopUserConfig, DesktopError> {
    let path = user_config_path(home);
    let cfg = match fs::read_to_string(&path) {
        Ok(raw) => toml::from_str::<DesktopUserConfig>(&raw).map_err(|source| DesktopError::TomlParse {
            path: path.clone(),
            source,
        })?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => DesktopUserConfig::default(),
        Err(source) => return Err(DesktopError::Io { path, source }),
    };
    cfg.validate()?;
    Ok(cfg)
}

/// Generates every desktop file for `cfg` and `theme` under `home` and writes them atomically.
pub fn apply_desktop_config(
    home: &Path,
    cfg: &DesktopUserConfig,
    theme: &Theme,
    width: u32,
    height: u32,
    meta: &ShellHostMeta,
) -> Result<ApplyReport, DesktopError> {
    cfg.validate()?;
    theme.validate()?;
    if !(MIN_WALLPAPER_PX..=MAX_WALLPAPER_PX).contains(&width) || !(MIN_WALLPAPER_PX..=MAX_WALLPAPER_PX).contains(&height) {
        return Err(DesktopError::InvalidConfig(format!(
            "wallpaper size {width}x{height} must be between {MIN_WALLPAPER_PX} and {MAX_WALLPAPER_PX} pixels per side"
        )));
    }
    if meta.active_workspace >= cfg.workspaces.len() {
        return Err(DesktopError::InvalidConfig(format!(
            "active workspace {} is out of range for {} workspace(s)",
            meta.active_workspace,
            cfg.workspaces.len()
        )));
    }

    let wallpaper = wallpaper_path(home);
    let state_path = home.join(".config").join("kiri").join("shell-state.json");
    let foot_path = home.join(".config").join("foot").join("foot.ini");
    let ghostty_path = home.join(".config").join("ghostty").join("config");
    let gtk3_path = home.join(".config").join("gtk-3.0").join("settings.ini");
    let gtk4_path = home.join(".config").join("gtk-4.0").join("settings.ini");
    let niri_path = home.join(".config").join("niri").join("config.kdl");
    let sway_path = home.join(".config").join("sway").join("config");
    let fuzzel_path = home.join(".config").join("fuzzel").join("fuzzel.ini");

    let user_toml = format!(
        "# Managed by kiri-theme. Edit this file, then run `kiri-theme apply`.\n{}",
        toml::to_string_pretty(cfg)?
    );
    let state = shell_state_json(cfg, theme, &wallpaper, meta)?;

    let files: Vec<(PathBuf, Vec<u8>)> = vec![
        (wallpaper.clone(), render_wallpaper_png(theme, cfg.wallpaper, width, height)),
        (user_config_path(home), user_toml.into_bytes()),
        (state_path, state),
        (niri_path, niri_config(cfg, theme).into_bytes()),
        (sway_path, sway_config(cfg, theme).into_bytes()),
        (fuzzel_path, fuzzel_config(cfg, theme).into_bytes()),
        (foot_path, foot_config(theme).into_bytes()),
        (ghostty_path, ghostty_config(theme).into_bytes()),
        (gtk3_path, gtk_settings(theme).into_bytes()),
        (gtk4_path, gtk_settings(theme).into_bytes()),
    ];

    let mut written = Vec::with_capacity(files.len());
    for (path, bytes) in files {
        write_atomic(&path, &bytes)?;
        written.push(path);
    }
    Ok(ApplyReport { written })
}

#[derive(Serialize)]
struct ShellState<'a> {
    theme_name: &'a str,
    display_name: &'a str,
    dark: bool,
    palette: &'a Palette,
    layout: Layout,
    wallpaper: WallpaperState,
    workspaces: &'a [String],
    active_workspace: usize,
    hostname: &'a str,
    os_version: &'a str,
    active_slot: &'a str,
    boot_state: &'a str,
    ebpf_drops: u64,
    ebpf_containers: u32,
    wifi_ssid: &'a str,
    wireguard_status: &'a str,
    mtls_ok: bool,
    brightness_pct: u8,
    audio_pct: u8,
    toast_title: &'a str,
    toast_body: &'a str,
}

#[derive(Serialize)]
struct Layout {
    dock: &'static str,
    gaps_px: u16,
    corner_radius_px: u16,
    bar_height_px: u32,
    show_control_center: bool,
    show_toast: bool,
}

#[derive(Serialize)]
struct WallpaperState {
    style: &'static str,
    path: String,
}

fn shell_state_json(cfg: &DesktopUserConfig, theme: &Theme, wallpaper: &Path, meta: &ShellHostMeta) -> Result<Vec<u8>, DesktopError> {
    let state = ShellState {
        theme_name: &theme.name,
        display_name: &theme.display_name,
        dark: theme.dark,
        palette: &theme.palette,
        layout: Layout {
            dock: cfg.dock.as_str(),
            gaps_px: cfg.gaps_px,
            corner_radius_px: cfg.corner_radius_px,
            bar_height_px: BAR_HEIGHT_PX,
            show_control_center: cfg.show_control_center,
            show_toast: cfg.show_toast,
        },
        wallpaper: WallpaperState {
            style: cfg.wallpaper.as_str(),
            path: wallpaper.display().to_string(),
        },
        workspaces: &cfg.workspaces,
        active_workspace: meta.active_workspace,
        hostname: &meta.hostname,
        os_version: &meta.os_version,
        active_slot: &meta.active_slot,
        boot_state: &meta.boot_state,
        ebpf_drops: meta.ebpf_drops,
        ebpf_containers: meta.ebpf_containers,
        wifi_ssid: meta.wifi_ssid.as_deref().unwrap_or(""),
        wireguard_status: &meta.wireguard_status,
        mtls_ok: meta.mtls_ok,
        brightness_pct: meta.brightness_pct,
        audio_pct: meta.audio_pct,
        toast_title: &meta.toast_title,
        toast_body: &meta.toast_body,
    };
    let mut out = serde_json::to_vec_pretty(&state)?;
    out.push(b'\n');
    Ok(out)
}

/// The 16 ANSI colors, mapped from the 10-color palette: black=surface, red=danger, green=success,
/// yellow=accent, blue=accent, magenta=muted, cyan=success, white=text. Bright variants reuse the
/// same colors, except black (muted) and white (text).
fn ansi_colors(p: &Palette) -> [&str; 16] {
    let regular = [
        p.surface.as_str(),
        p.danger.as_str(),
        p.success.as_str(),
        p.accent.as_str(),
        p.accent.as_str(),
        p.muted.as_str(),
        p.success.as_str(),
        p.text.as_str(),
    ];
    let bright = [
        p.muted.as_str(),
        p.danger.as_str(),
        p.success.as_str(),
        p.accent.as_str(),
        p.accent.as_str(),
        p.muted.as_str(),
        p.success.as_str(),
        p.text.as_str(),
    ];
    let mut out = [""; 16];
    out[..8].copy_from_slice(&regular);
    out[8..].copy_from_slice(&bright);
    out
}

fn niri_config(cfg: &DesktopUserConfig, theme: &Theme) -> String {
    let p = &theme.palette;
    let terminal = kdl_string(&cfg.terminal);
    let gaps = cfg.gaps_px;
    let radius = cfg.corner_radius_px;
    let accent = kdl_string(&p.accent);
    let border = kdl_string(&p.border);
    format!(
        "// Generated by kiri-theme for theme {name}. Edit ~/.config/kiri/desktop.toml and run `kiri-theme apply`.\n\
spawn-at-startup \"kiri-shell\"\n\
prefer-no-csd\n\
\n\
input {{\n\
    keyboard {{\n\
        xkb {{\n\
            layout \"us\"\n\
        }}\n\
    }}\n\
    touchpad {{\n\
        tap\n\
        natural-scroll\n\
        dwt\n\
    }}\n\
    trackpoint {{\n\
    }}\n\
}}\n\
\n\
layout {{\n\
    gaps {gaps};\n\
    focus-ring {{ width 2; active-color {accent}; inactive-color {border}; }}\n\
    border {{ off; }}\n\
    default-column-width {{ proportion 0.5; }}\n\
}}\n\
\n\
window-rule {{\n\
    geometry-corner-radius {radius};\n\
    clip-to-geometry true\n\
}}\n\
\n\
hotkey-overlay {{ skip-at-startup; }}\n\
\n\
binds {{\n\
    Mod+Return {{ spawn {terminal}; }}\n\
    Mod+T {{ spawn {terminal}; }}\n\
    Mod+Space {{ spawn \"fuzzel\"; }}\n\
    Mod+B {{ spawn \"kiri-browser\"; }}\n\
    Mod+F {{ spawn \"thunar\"; }}\n\
    Mod+W {{ spawn {terminal} \"-e\" \"iwctl\"; }}\n\
    Mod+Shift+T {{ spawn \"kiri-theme\" \"next-theme\"; }}\n\
    XF86MonBrightnessUp allow-when-locked=true {{ spawn \"kiri-theme\" \"brightness\" \"+10%\"; }}\n\
    XF86MonBrightnessDown allow-when-locked=true {{ spawn \"kiri-theme\" \"brightness\" \"-10%\"; }}\n\
    XF86AudioRaiseVolume allow-when-locked=true {{ spawn \"wpctl\" \"set-volume\" \"@DEFAULT_AUDIO_SINK@\" \"5%+\"; }}\n\
    XF86AudioLowerVolume allow-when-locked=true {{ spawn \"wpctl\" \"set-volume\" \"@DEFAULT_AUDIO_SINK@\" \"5%-\"; }}\n\
    XF86AudioMute allow-when-locked=true {{ spawn \"wpctl\" \"set-mute\" \"@DEFAULT_AUDIO_SINK@\" \"toggle\"; }}\n\
    Mod+Q {{ close-window; }}\n\
    Mod+Left {{ focus-column-left; }}\n\
    Mod+Right {{ focus-column-right; }}\n\
    Mod+H {{ focus-column-left; }}\n\
    Mod+L {{ focus-column-right; }}\n\
    Mod+1 {{ focus-workspace 1; }}\n\
    Mod+2 {{ focus-workspace 2; }}\n\
    Mod+3 {{ focus-workspace 3; }}\n\
    Mod+Shift+E {{ quit; }}\n\
}}\n",
        name = theme.name
    )
}

/// Generates a matching Sway Wayland config (used cleanly in VMs / Apple Silicon HVF).
fn sway_config(cfg: &DesktopUserConfig, theme: &Theme) -> String {
    let p = &theme.palette;
    let gaps = cfg.gaps_px;
    let terminal = &cfg.terminal;
    format!(
        "# Generated by kiri-theme for theme {name}. Edit ~/.config/kiri/desktop.toml and run `kiri-theme apply`.\n\
set $mod Mod4\n\
\n\
font pango:{FONT_FAMILY} 10\n\
default_border pixel 2\n\
default_floating_border pixel 2\n\
gaps inner {gaps}\n\
gaps outer {gaps}\n\
\n\
# Theme window borders\n\
client.focused          {accent} {surface} {text} {accent} {accent}\n\
client.focused_inactive {border} {surface} {muted} {border} {border}\n\
client.unfocused        {border} {bg} {muted} {border} {border}\n\
client.urgent           {danger} {surface} {text} {danger} {danger}\n\
\n\
input type:keyboard {{\n\
    xkb_layout us\n\
}}\n\
input type:touchpad {{\n\
    tap enabled\n\
    natural_scroll enabled\n\
    dwt enabled\n\
}}\n\
\n\
# Start Kiri Shell (wallpaper, top pill bar, Control Center, toast, dock)\n\
exec kiri-shell\n\
\n\
# Core shortcuts (same as Niri)\n\
bindsym $mod+Return exec {terminal}\n\
bindsym $mod+t exec {terminal}\n\
bindsym $mod+space exec fuzzel\n\
bindsym $mod+b exec kiri-browser\n\
bindsym $mod+f exec thunar\n\
bindsym $mod+w exec {terminal} -e iwctl\n\
bindsym $mod+Shift+t exec kiri-theme next-theme --width 1280 --height 800\n\
bindsym $mod+q kill\n\
bindsym $mod+Left focus left\n\
bindsym $mod+Right focus right\n\
bindsym $mod+Up focus up\n\
bindsym $mod+Down focus down\n\
bindsym $mod+h focus left\n\
bindsym $mod+l focus right\n\
bindsym $mod+1 workspace number 1\n\
bindsym $mod+2 workspace number 2\n\
bindsym $mod+3 workspace number 3\n\
bindsym $mod+Shift+e exit\n\
\n\
# Brightness and audio keys\n\
bindsym XF86MonBrightnessUp exec kiri-theme brightness +10%\n\
bindsym XF86MonBrightnessDown exec kiri-theme brightness -10%\n\
bindsym XF86AudioRaiseVolume exec wpctl set-volume @DEFAULT_AUDIO_SINK@ 5%+\n\
bindsym XF86AudioLowerVolume exec wpctl set-volume @DEFAULT_AUDIO_SINK@ 5%-\n\
bindsym XF86AudioMute exec wpctl set-mute @DEFAULT_AUDIO_SINK@ toggle\n\
\n\
# Mouse drag floating windows\n\
floating_modifier $mod normal\n",
        name = theme.name,
        accent = p.accent,
        surface = p.surface,
        bg = p.bg,
        border = p.border,
        text = p.text,
        muted = p.muted,
        danger = p.danger,
    )
}

/// Generates a matching Fuzzel Wayland app launcher config (`Super + Space`).
fn fuzzel_config(cfg: &DesktopUserConfig, theme: &Theme) -> String {
    let p = &theme.palette;
    let rgba = |hex: &str, alpha: &str| format!("{}{alpha}", hex.trim_start_matches('#'));
    format!(
        "# Generated by kiri-theme for theme {name}.\n\
[main]\n\
font={FONT_FAMILY}:size=11\n\
prompt=\"kiri > \"\n\
width=44\n\
horizontal-pad=20\n\
vertical-pad=16\n\
inner-pad=8\n\
lines=8\n\
\n\
[border]\n\
width=2\n\
radius={radius}\n\
\n\
[colors]\n\
background={bg}\n\
text={text}\n\
match={accent}\n\
selection={sel}\n\
selection-text={text}\n\
selection-match={accent}\n\
border={border}\n",
        name = theme.name,
        radius = cfg.corner_radius_px,
        bg = rgba(&p.surface, "f2"),
        text = rgba(&p.text, "ff"),
        accent = rgba(&p.accent, "ff"),
        sel = rgba(&p.accent_soft, "ff"),
        border = rgba(&p.accent, "cc"),
    )
}

/// Quotes a string for KDL, escaping backslashes, quotes and control characters.
fn kdl_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn foot_config(theme: &Theme) -> String {
    let p = &theme.palette;
    let bare = |hex: &str| hex.trim_start_matches('#').to_string();
    let ansi = ansi_colors(p);
    let mut out = format!(
        "# Generated by kiri-theme for theme {}. Do not edit; run `kiri-theme apply`.\n[main]\nfont={FONT_FAMILY}:size=11\npad=14x10\n\n[colors]\n",
        theme.name
    );
    out.push_str(&format!("background={}\n", bare(&p.bg)));
    out.push_str(&format!("foreground={}\n", bare(&p.text)));
    out.push_str(&format!("selection-foreground={}\n", bare(&p.text)));
    out.push_str(&format!("selection-background={}\n", bare(&p.surface_elevated)));
    out.push_str(&format!("cursor={} {}\n", bare(&p.bg), bare(&p.accent)));
    for (i, color) in ansi[..8].iter().enumerate() {
        out.push_str(&format!("regular{i}={}\n", bare(color)));
    }
    for (i, color) in ansi[8..].iter().enumerate() {
        out.push_str(&format!("bright{i}={}\n", bare(color)));
    }
    out
}

fn ghostty_config(theme: &Theme) -> String {
    let p = &theme.palette;
    let ansi = ansi_colors(p);
    let mut out = format!(
        "# Generated by kiri-theme for theme {}. Do not edit; run `kiri-theme apply`.\nfont-family = {FONT_FAMILY}\nfont-size = 11\nbackground = {}\nforeground = {}\ncursor-color = {}\ncursor-text = {}\nselection-background = {}\nselection-foreground = {}\n",
        theme.name, p.bg, p.text, p.accent, p.bg, p.surface_elevated, p.text
    );
    for (i, color) in ansi.iter().enumerate() {
        out.push_str(&format!("palette = {i}={color}\n"));
    }
    out
}

fn gtk_settings(theme: &Theme) -> String {
    let prefer_dark = u8::from(theme.dark);
    format!(
        "# Generated by kiri-theme for theme {}. Do not edit; run `kiri-theme apply`.\n[Settings]\ngtk-application-prefer-dark-theme={prefer_dark}\n",
        theme.name
    )
}

/// Writes `bytes` to a temporary sibling, fsyncs it, then renames it over `path`.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), DesktopError> {
    let io_err = |path: &Path| {
        let path = path.to_path_buf();
        move |source| DesktopError::Io { path, source }
    };
    let parent = path
        .parent()
        .ok_or_else(|| DesktopError::Usage(format!("{} has no parent directory", path.display())))?;
    fs::create_dir_all(parent).map_err(io_err(parent))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| DesktopError::Usage(format!("{} has no file name", path.display())))?;
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);

    let mut file = File::create(&tmp).map_err(io_err(&tmp))?;
    file.write_all(bytes).map_err(io_err(&tmp))?;
    file.sync_all().map_err(io_err(&tmp))?;
    drop(file);
    fs::rename(&tmp, path).map_err(io_err(path))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::builtin_themes;
    use serde_json::Value;

    fn theme(name: &str) -> Theme {
        builtin_themes().into_iter().find(|t| t.name == name).unwrap()
    }

    fn temp_home(tag: &str) -> PathBuf {
        let home = std::env::temp_dir().join(format!("kiri-codegen-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        home
    }

    fn apply_default(home: &Path) -> ApplyReport {
        let cfg = DesktopUserConfig::default();
        apply_desktop_config(home, &cfg, &theme("obsidian-amber"), 160, 90, &ShellHostMeta::default()).unwrap()
    }

    #[test]
    fn user_config_defaults_come_from_desktop_section() {
        let desktop = DesktopConfig {
            theme: "tokyo-night".into(),
            dock: DockMode::Autohide,
            gaps_px: 4,
            ..DesktopConfig::default()
        };
        let cfg = DesktopUserConfig::from(&desktop);
        assert_eq!(cfg.theme, "tokyo-night");
        assert_eq!(cfg.dock, DockMode::Autohide);
        assert_eq!(cfg.gaps_px, 4);
        assert_eq!(cfg.corner_radius_px, 12);
        assert!(cfg.show_control_center);
        assert!(cfg.show_toast);
        assert_eq!(DesktopUserConfig::default(), DesktopUserConfig::from(&DesktopConfig::default()));
    }

    #[test]
    fn partial_user_toml_keeps_defaults_and_rejects_unknown_keys() {
        let home = temp_home("partial");
        fs::create_dir_all(home.join(".config/kiri")).unwrap();
        fs::write(user_config_path(&home), "gaps_px = 2\nwallpaper = \"minimal-grid\"\n").unwrap();
        let cfg = load_user_config(&home).unwrap();
        assert_eq!(cfg.gaps_px, 2);
        assert_eq!(cfg.wallpaper, WallpaperStyle::MinimalGrid);
        assert_eq!(cfg.theme, "obsidian-amber");

        fs::write(user_config_path(&home), "gapz = 2\n").unwrap();
        assert!(load_user_config(&home).is_err());
        fs::write(user_config_path(&home), "gaps_px = 99\n").unwrap();
        assert!(load_user_config(&home).unwrap_err().to_string().contains("gaps_px"));
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn missing_user_config_means_defaults() {
        let home = temp_home("missing");
        assert_eq!(load_user_config(&home).unwrap(), DesktopUserConfig::default());
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn apply_writes_every_file_and_leaves_no_temp_files() {
        let home = temp_home("apply");
        let report = apply_default(&home);
        assert_eq!(report.written.len(), 10);
        for path in &report.written {
            assert!(path.is_file(), "{}", path.display());
            assert!(!path.with_file_name(format!("{}.tmp", path.file_name().unwrap().to_string_lossy())).exists());
        }
        let wallpaper = fs::read(wallpaper_path(&home)).unwrap();
        assert_eq!(&wallpaper[..8], &[0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n']);
        let user = fs::read_to_string(user_config_path(&home)).unwrap();
        assert!(user.starts_with("# Managed by kiri-theme"));
        assert!(user.contains("theme = \"obsidian-amber\""));
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn shell_state_matches_the_exact_schema() {
        let home = temp_home("state");
        apply_default(&home);
        let state: Value = serde_json::from_str(&fs::read_to_string(home.join(".config/kiri/shell-state.json")).unwrap()).unwrap();
        let mut keys: Vec<&str> = state.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut expected = vec![
            "theme_name", "display_name", "dark", "palette", "layout", "wallpaper", "workspaces", "active_workspace",
            "hostname", "os_version", "active_slot", "boot_state", "ebpf_drops", "ebpf_containers", "wifi_ssid",
            "wireguard_status", "mtls_ok", "brightness_pct", "audio_pct", "toast_title", "toast_body",
        ];
        expected.sort_unstable();
        assert_eq!(keys, expected);

        assert_eq!(state["theme_name"], "obsidian-amber");
        assert_eq!(state["display_name"], "Obsidian Amber");
        assert_eq!(state["dark"], true);
        let palette = state["palette"].as_object().unwrap();
        assert_eq!(palette.len(), 10);
        assert_eq!(palette["accent"], "#f5b841");
        assert_eq!(palette["danger"], "#f43f5e");

        let layout = state["layout"].as_object().unwrap();
        let mut layout_keys: Vec<&str> = layout.keys().map(String::as_str).collect();
        layout_keys.sort_unstable();
        assert_eq!(layout_keys, vec!["bar_height_px", "corner_radius_px", "dock", "gaps_px", "show_control_center", "show_toast"]);
        assert_eq!(layout["dock"], "hidden");
        assert_eq!(layout["gaps_px"], 10);
        assert_eq!(layout["corner_radius_px"], 12);
        assert_eq!(layout["bar_height_px"], BAR_HEIGHT_PX);

        assert_eq!(state["wallpaper"]["style"], "visor-emblem");
        assert!(state["wallpaper"]["path"].as_str().unwrap().ends_with(".local/share/kiri/wallpaper.png"));
        assert_eq!(state["workspaces"], serde_json::json!(["1: Code", "2: Web", "3: Fleet"]));
        assert_eq!(state["active_workspace"], 0);
        assert_eq!(state["wifi_ssid"], "");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn niri_config_has_the_required_structure() {
        let home = temp_home("niri");
        apply_default(&home);
        let kdl = fs::read_to_string(home.join(".config/niri/config.kdl")).unwrap();
        for needle in [
            "spawn-at-startup \"kiri-shell\"",
            "prefer-no-csd",
            "gaps 10;",
            "focus-ring { width 2; active-color \"#f5b841\"; inactive-color \"#263042\"; }",
            "border { off; }",
            "default-column-width { proportion 0.5; }",
            "geometry-corner-radius 12;",
            "clip-to-geometry true",
            "hotkey-overlay { skip-at-startup; }",
            "Mod+Return { spawn \"foot\"; }",
            "Mod+Q { close-window; }",
            "Mod+Left { focus-column-left; }",
            "Mod+Right { focus-column-right; }",
            "Mod+H { focus-column-left; }",
            "Mod+L { focus-column-right; }",
            "Mod+1 { focus-workspace 1; }",
            "Mod+3 { focus-workspace 3; }",
            "Mod+Shift+E { quit; }",
        ] {
            assert!(kdl.contains(needle), "missing `{needle}` in:\n{kdl}");
        }
        assert_eq!(kdl.matches('{').count(), kdl.matches('}').count());
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn kdl_strings_escape_quotes_and_backslashes() {
        assert_eq!(kdl_string("foot"), "\"foot\"");
        assert_eq!(kdl_string("sh -c \"a\\b\""), "\"sh -c \\\"a\\\\b\\\"\"");
        assert_eq!(kdl_string("a\nb"), "\"a\\nb\"");
    }

    #[test]
    fn terminal_is_escaped_in_the_keybind() {
        let cfg = DesktopUserConfig {
            terminal: "weird \"term\"".into(),
            ..DesktopUserConfig::default()
        };
        let kdl = niri_config(&cfg, &theme("kyoto-light"));
        assert!(kdl.contains("Mod+Return { spawn \"weird \\\"term\\\"\"; }"), "{kdl}");
    }

    #[test]
    fn terminal_and_gtk_files_match_the_palette() {
        let home = temp_home("terms");
        apply_default(&home);
        let foot = fs::read_to_string(home.join(".config/foot/foot.ini")).unwrap();
        assert!(foot.contains("font=JetBrains Mono:size=11"));
        assert!(foot.contains("background=0b0e14"));
        assert!(foot.contains("foreground=f1f5f9"));
        assert!(foot.contains("cursor=0b0e14 f5b841"));
        assert!(foot.contains("regular1=f43f5e"));
        assert!(foot.contains("regular2=34d399"));
        assert!(foot.contains("bright7=f1f5f9"));

        let ghostty = fs::read_to_string(home.join(".config/ghostty/config")).unwrap();
        assert!(ghostty.contains("font-family = JetBrains Mono"));
        assert!(ghostty.contains("background = #0b0e14"));
        assert!(ghostty.contains("cursor-color = #f5b841"));
        assert!(ghostty.contains("palette = 1=#f43f5e"));

        for gtk in ["gtk-3.0", "gtk-4.0"] {
            let ini = fs::read_to_string(home.join(".config").join(gtk).join("settings.ini")).unwrap();
            assert!(ini.contains("[Settings]"));
            assert!(ini.contains("gtk-application-prefer-dark-theme=1"));
        }
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn light_theme_sets_dark_preference_off() {
        let home = temp_home("light");
        let cfg = DesktopUserConfig::default();
        apply_desktop_config(&home, &cfg, &theme("kyoto-light"), 64, 48, &ShellHostMeta::default()).unwrap();
        let ini = fs::read_to_string(home.join(".config/gtk-4.0/settings.ini")).unwrap();
        assert!(ini.contains("gtk-application-prefer-dark-theme=0"));
        let state: Value = serde_json::from_str(&fs::read_to_string(home.join(".config/kiri/shell-state.json")).unwrap()).unwrap();
        assert_eq!(state["dark"], false);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn rejects_bad_inputs_before_writing_anything() {
        let home = temp_home("reject");
        let cfg = DesktopUserConfig::default();
        let t = theme("obsidian-amber");
        let meta = ShellHostMeta::default();
        assert!(apply_desktop_config(&home, &cfg, &t, 8, 90, &meta).is_err());
        assert!(apply_desktop_config(&home, &cfg, &t, 160, 9000, &meta).is_err());
        let mut bad = cfg.clone();
        bad.gaps_px = 65;
        assert!(apply_desktop_config(&home, &bad, &t, 160, 90, &meta).unwrap_err().to_string().contains("gaps_px"));
        let mut far = meta.clone();
        far.active_workspace = 3;
        assert!(apply_desktop_config(&home, &cfg, &t, 160, 90, &far).unwrap_err().to_string().contains("out of range"));
        assert!(!home.join(".config").exists(), "nothing may be written on validation failure");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn reapplying_overwrites_previous_output() {
        let home = temp_home("reapply");
        apply_default(&home);
        let cfg = DesktopUserConfig {
            gaps_px: 0,
            wallpaper: WallpaperStyle::MinimalGrid,
            ..DesktopUserConfig::default()
        };
        apply_desktop_config(&home, &cfg, &theme("rose-pine"), 160, 90, &ShellHostMeta::default()).unwrap();
        let kdl = fs::read_to_string(home.join(".config/niri/config.kdl")).unwrap();
        assert!(kdl.contains("gaps 0;"));
        let state: Value = serde_json::from_str(&fs::read_to_string(home.join(".config/kiri/shell-state.json")).unwrap()).unwrap();
        assert_eq!(state["wallpaper"]["style"], "minimal-grid");
        assert_eq!(state["theme_name"], "rose-pine");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn ansi_palette_has_sixteen_valid_colors() {
        let t = theme("tokyo-night");
        let ansi = ansi_colors(&t.palette);
        assert_eq!(ansi.len(), 16);
        for color in ansi {
            assert!(crate::theme::parse_hex_rgb(color).is_some(), "{color}");
        }
    }
}
