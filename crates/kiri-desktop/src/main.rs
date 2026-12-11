//! `kiri-theme`: list themes, render the desktop files, and change one setting at a time.
//! Argument parsing is hand-written so the tool has no dependencies beyond the workspace.

use kiri_desktop::codegen::{
    ShellHostMeta, MAX_WALLPAPER_PX, MIN_WALLPAPER_PX, apply_desktop_config, custom_themes_dir, load_user_config,
};
use kiri_desktop::theme::load_custom_themes;
use kiri_desktop::{DesktopError, DesktopUserConfig, Theme, builtin_themes, find_theme, render_wallpaper_png};
use kiri_node_config::{DesktopConfig, DockMode, WallpaperStyle};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
usage:
  kiri-theme list [--home DIR]
  kiri-theme show [--home DIR]
  kiri-theme apply [--home DIR] [--width W] [--height H]
  kiri-theme set-theme <name> [--home DIR] [--width W] [--height H]
  kiri-theme next-theme [--home DIR] [--width W] [--height H]
  kiri-theme brightness <+10%|-10%|N%>
  kiri-theme set-dock <hidden|autohide> [--home DIR] [--width W] [--height H]
  kiri-theme set-wallpaper <visor-emblem|visor-circuit|amber-horizon|minimal-grid> [--home DIR] [--width W] [--height H]
  kiri-theme set-gaps <px> [--home DIR] [--width W] [--height H]
  kiri-theme set-radius <px> [--home DIR] [--width W] [--height H]
  kiri-theme render-wallpaper <out.png> [--theme NAME] [--style STYLE] [--width W] [--height H] [--home DIR]

DIR defaults to $HOME. Width and height default to 1920x1080.";

const APPLY_OPTIONS: &[&str] = &["home", "width", "height"];
const RENDER_OPTIONS: &[&str] = &["home", "theme", "style", "width", "height"];
const DEFAULT_WIDTH: u32 = 1920;
const DEFAULT_HEIGHT: u32 = 1080;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(DesktopError::Usage(message)) => {
            eprintln!("kiri-theme: {message}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(err) => {
            eprintln!("kiri-theme: {err}");
            ExitCode::FAILURE
        }
    }
}

fn usage(message: impl Into<String>) -> DesktopError {
    DesktopError::Usage(message.into())
}

fn run(args: &[String]) -> Result<(), DesktopError> {
    let Some((command, rest)) = args.split_first() else {
        return Err(usage("missing command"));
    };
    match command.as_str() {
        "list" => cmd_list(rest),
        "show" => cmd_show(rest),
        "apply" => cmd_apply(rest),
        "set-theme" => cmd_set(rest, |cfg, value| {
            cfg.theme = value.to_string();
            Ok(())
        }),
        "next-theme" => cmd_next_theme(rest),
        "brightness" => cmd_brightness(rest),
        "set-dock" => cmd_set(rest, |cfg, value| {
            cfg.dock = DockMode::parse(value).ok_or_else(|| usage(format!("unknown dock '{value}' (hidden or autohide)")))?;
            Ok(())
        }),
        "set-wallpaper" => cmd_set(rest, |cfg, value| {
            cfg.wallpaper = WallpaperStyle::parse(value).ok_or_else(|| {
                usage(format!("unknown wallpaper style '{value}' (visor-emblem, visor-circuit, amber-horizon or minimal-grid)"))
            })?;
            Ok(())
        }),
        "set-gaps" => cmd_set(rest, |cfg, value| {
            cfg.gaps_px = parse_number(value, "gaps")?;
            Ok(())
        }),
        "set-radius" => cmd_set(rest, |cfg, value| {
            cfg.corner_radius_px = parse_number(value, "radius")?;
            Ok(())
        }),
        "render-wallpaper" => cmd_render(rest),
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(usage(format!("unknown command '{other}'"))),
    }
}

/// Parsed command line: positional arguments plus `--name value` or `--name=value` options.
#[derive(Debug, Default)]
struct Opts {
    positional: Vec<String>,
    flags: BTreeMap<String, String>,
}

fn parse_opts(args: &[String], allowed: &[&str]) -> Result<Opts, DesktopError> {
    let mut opts = Opts::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some(rest) = arg.strip_prefix("--") else {
            opts.positional.push(arg.clone());
            continue;
        };
        let (name, value) = match rest.split_once('=') {
            Some((name, value)) => (name.to_string(), value.to_string()),
            None => {
                let value = iter.next().ok_or_else(|| usage(format!("--{rest} needs a value")))?;
                (rest.to_string(), value.clone())
            }
        };
        if !allowed.contains(&name.as_str()) {
            return Err(usage(format!("unknown option --{name}")));
        }
        opts.flags.insert(name, value);
    }
    Ok(opts)
}

impl Opts {
    fn no_positionals(&self) -> Result<(), DesktopError> {
        match self.positional.first() {
            Some(extra) => Err(usage(format!("unexpected argument '{extra}'"))),
            None => Ok(()),
        }
    }

    fn one_positional(&self, what: &str) -> Result<&str, DesktopError> {
        match self.positional.as_slice() {
            [value] => Ok(value.as_str()),
            [] => Err(usage(format!("missing {what}"))),
            [_, extra, ..] => Err(usage(format!("unexpected argument '{extra}'"))),
        }
    }

    fn home(&self) -> Result<PathBuf, DesktopError> {
        match self.flags.get("home") {
            Some(dir) => Ok(PathBuf::from(dir)),
            None => std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| usage("HOME is not set; pass --home DIR")),
        }
    }

    fn size(&self) -> Result<(u32, u32), DesktopError> {
        let width = match self.flags.get("width") {
            Some(raw) => parse_number(raw, "width")?,
            None => DEFAULT_WIDTH,
        };
        let height = match self.flags.get("height") {
            Some(raw) => parse_number(raw, "height")?,
            None => DEFAULT_HEIGHT,
        };
        Ok((width, height))
    }
}

fn parse_number<T: std::str::FromStr>(raw: &str, what: &str) -> Result<T, DesktopError> {
    raw.parse().map_err(|_| usage(format!("{what} must be a non-negative whole number, got '{raw}'")))
}

fn cmd_list(args: &[String]) -> Result<(), DesktopError> {
    let opts = parse_opts(args, &["home"])?;
    opts.no_positionals()?;
    let home = opts.home()?;
    let current = load_user_config(&home).ok().map(|cfg| cfg.theme);

    let print_theme = |theme: &Theme| {
        let mode = if theme.dark { "dark" } else { "light" };
        let marker = if current.as_deref() == Some(theme.name.as_str()) { "  (current)" } else { "" };
        println!("{:<18} {:<20} {mode}{marker}", theme.name, theme.display_name);
    };

    println!("built-in:");
    for theme in builtin_themes() {
        print_theme(&theme);
    }
    let custom_dir = custom_themes_dir(&home);
    let custom = match load_custom_themes(&custom_dir) {
        Ok(themes) => themes,
        Err(err) => {
            eprintln!("kiri-theme: warning: custom themes not listed: {err}");
            Vec::new()
        }
    };
    if !custom.is_empty() {
        println!("custom ({}):", custom_dir.display());
        for theme in &custom {
            print_theme(theme);
        }
    }
    Ok(())
}

fn cmd_show(args: &[String]) -> Result<(), DesktopError> {
    let opts = parse_opts(args, &["home"])?;
    opts.no_positionals()?;
    let home = opts.home()?;
    let cfg = load_user_config(&home)?;
    let theme = find_theme(&cfg.theme, &custom_themes_dir(&home))?;
    let mode = if theme.dark { "dark" } else { "light" };
    println!("theme:      {} ({}, {mode})", theme.name, theme.display_name);
    println!("dock:       {}", cfg.dock.as_str());
    println!("wallpaper:  {}", cfg.wallpaper.as_str());
    println!("gaps:       {} px", cfg.gaps_px);
    println!("radius:     {} px", cfg.corner_radius_px);
    println!("terminal:   {}", cfg.terminal);
    println!("workspaces: {}", cfg.workspaces.join(", "));
    println!("palette:");
    for (field, value) in theme.palette.entries() {
        println!("  {field:<17} {value}");
    }
    Ok(())
}

fn cmd_apply(args: &[String]) -> Result<(), DesktopError> {
    let opts = parse_opts(args, APPLY_OPTIONS)?;
    opts.no_positionals()?;
    let home = opts.home()?;
    let cfg = load_user_config(&home)?;
    let (width, height) = opts.size()?;
    apply_at(&home, &cfg, width, height)
}

/// Changes one setting in `desktop.toml`, then applies it. Nothing is written if the change is invalid.
fn cmd_set(args: &[String], change: impl FnOnce(&mut DesktopUserConfig, &str) -> Result<(), DesktopError>) -> Result<(), DesktopError> {
    let opts = parse_opts(args, APPLY_OPTIONS)?;
    let value = opts.one_positional("value")?.to_string();
    let home = opts.home()?;
    let mut cfg = load_user_config(&home)?;
    change(&mut cfg, &value)?;
    let (width, height) = opts.size()?;
    apply_at(&home, &cfg, width, height)
}

/// Cycles to the next built-in theme (and custom themes) in order and applies it live.
fn cmd_next_theme(args: &[String]) -> Result<(), DesktopError> {
    let opts = parse_opts(args, APPLY_OPTIONS)?;
    opts.no_positionals()?;
    let home = opts.home()?;
    let mut cfg = load_user_config(&home)?;
    let mut names: Vec<String> = builtin_themes().into_iter().map(|t| t.name).collect();
    if let Ok(custom) = load_custom_themes(&custom_themes_dir(&home)) {
        for t in custom {
            if !names.contains(&t.name) {
                names.push(t.name);
            }
        }
    }
    let next_idx = names.iter().position(|n| n == &cfg.theme).map_or(0, |i| (i + 1) % names.len());
    cfg.theme = names[next_idx].clone();
    let (width, height) = opts.size()?;
    apply_at(&home, &cfg, width, height)
}

/// Adjusts Linux backlight brightness under `/sys/class/backlight/*` (`+10%`, `-10%`, or `70%`).
fn cmd_brightness(args: &[String]) -> Result<(), DesktopError> {
    let opts = parse_opts(args, &[])?;
    let spec = opts.one_positional("brightness delta or percent (e.g. +10%, -10%, 75%)")?;
    let trimmed = spec.trim().trim_end_matches('%');
    let (delta, pct_val): (i32, i32) = if let Some(rest) = trimmed.strip_prefix('+') {
        (1, rest.parse().map_err(|_| usage(format!("invalid brightness '{spec}'")))?)
    } else if let Some(rest) = trimmed.strip_prefix('-') {
        (-1, rest.parse().map_err(|_| usage(format!("invalid brightness '{spec}'")))?)
    } else {
        (0, trimmed.parse().map_err(|_| usage(format!("invalid brightness '{spec}'")))?)
    };
    let backlight_root = Path::new("/sys/class/backlight");
    let entries = std::fs::read_dir(backlight_root).map_err(|source| DesktopError::Io {
        path: backlight_root.to_path_buf(),
        source,
    })?;
    let mut updated = 0usize;
    for entry in entries.flatten() {
        let dir = entry.path();
        let max_b: u64 = match std::fs::read_to_string(dir.join("max_brightness")).ok().and_then(|s| s.trim().parse().ok()) {
            Some(v) if v > 0 => v,
            _ => continue,
        };
        let cur_b: u64 = std::fs::read_to_string(dir.join("brightness"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(max_b / 2);
        let cur_pct = ((cur_b * 100) / max_b) as i32;
        let target_pct = if delta == 0 { pct_val } else { cur_pct + delta * pct_val }.clamp(5, 100) as u64;
        let new_val = ((max_b * target_pct) / 100).max(1).min(max_b);
        let b_path = dir.join("brightness");
        std::fs::write(&b_path, format!("{new_val}\n")).map_err(|source| DesktopError::Io { path: b_path, source })?;
        println!("brightness: {} -> {target_pct}% ({new_val}/{max_b})", dir.display());
        updated += 1;
    }
    if updated == 0 {
        return Err(DesktopError::InvalidConfig("no /sys/class/backlight device found".into()));
    }
    Ok(())
}

fn apply_at(home: &Path, cfg: &DesktopUserConfig, width: u32, height: u32) -> Result<(), DesktopError> {
    let theme = find_theme(&cfg.theme, &custom_themes_dir(home))?;
    let meta = host_meta();
    let report = apply_desktop_config(home, cfg, &theme, width, height, &meta)?;
    println!("applied theme {} to {} ({} files)", theme.name, home.display(), report.written.len());
    for path in &report.written {
        println!("  {}", path.display());
    }
    Ok(())
}

fn cmd_render(args: &[String]) -> Result<(), DesktopError> {
    let opts = parse_opts(args, RENDER_OPTIONS)?;
    let out = PathBuf::from(opts.one_positional("output path")?);
    let defaults = DesktopConfig::default();
    let theme_name = opts.flags.get("theme").cloned().unwrap_or(defaults.theme);
    let style = match opts.flags.get("style") {
        Some(raw) => WallpaperStyle::parse(raw).ok_or_else(|| usage(format!("unknown wallpaper style '{raw}'")))?,
        None => defaults.wallpaper,
    };
    let (width, height) = opts.size()?;
    for (what, value) in [("width", width), ("height", height)] {
        if !(MIN_WALLPAPER_PX..=MAX_WALLPAPER_PX).contains(&value) {
            return Err(usage(format!("{what} must be between {MIN_WALLPAPER_PX} and {MAX_WALLPAPER_PX}, got {value}")));
        }
    }
    let theme = find_theme(&theme_name, &custom_themes_dir(&opts.home()?))?;
    let png = render_wallpaper_png(&theme, style, width, height);
    std::fs::write(&out, png).map_err(|source| DesktopError::Io { path: out.clone(), source })?;
    println!("wrote {}x{} {} wallpaper ({}) to {}", width, height, style.as_str(), theme.name, out.display());
    Ok(())
}

/// Hostname and OS name from this machine. Runtime fields keep their placeholder defaults until
/// the shell reports real values.
fn host_meta() -> ShellHostMeta {
    let mut meta = ShellHostMeta::default();
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let name = raw.trim();
        if !name.is_empty() {
            meta.hostname = name.to_string();
        }
    }
    if let Ok(raw) = std::fs::read_to_string("/etc/os-release") {
        for line in raw.lines() {
            if let Some(value) = line.strip_prefix("PRETTY_NAME=") {
                meta.os_version = value.trim_matches('"').to_string();
            }
        }
    }
    meta
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_positionals_and_both_option_forms() {
        let opts = parse_opts(&args(&["tokyo-night", "--home", "/tmp/h", "--width=640"]), APPLY_OPTIONS).unwrap();
        assert_eq!(opts.positional, vec!["tokyo-night"]);
        assert_eq!(opts.flags["home"], "/tmp/h");
        assert_eq!(opts.flags["width"], "640");
        assert_eq!(opts.size().unwrap(), (640, DEFAULT_HEIGHT));
    }

    #[test]
    fn rejects_unknown_options_missing_values_and_extra_positionals() {
        assert!(parse_opts(&args(&["--bogus", "1"]), APPLY_OPTIONS).is_err());
        assert!(parse_opts(&args(&["--home"]), APPLY_OPTIONS).is_err());
        let opts = parse_opts(&args(&["a", "b"]), APPLY_OPTIONS).unwrap();
        assert!(opts.one_positional("value").is_err());
        assert!(opts.no_positionals().is_err());
        assert!(parse_opts(&args(&[]), APPLY_OPTIONS).unwrap().one_positional("value").is_err());
    }

    #[test]
    fn rejects_bad_numbers_and_styles() {
        assert!(parse_number::<u16>("-3", "gaps").is_err());
        assert!(parse_number::<u16>("ten", "gaps").is_err());
        assert_eq!(parse_number::<u16>("12", "gaps").unwrap(), 12);
        assert!(run(&args(&["set-wallpaper", "neon", "--home", "/tmp/none"])).is_err());
        assert!(run(&args(&["set-dock", "floating", "--home", "/tmp/none"])).is_err());
    }

    #[test]
    fn unknown_and_missing_commands_are_usage_errors() {
        assert!(matches!(run(&[]), Err(DesktopError::Usage(_))));
        assert!(matches!(run(&args(&["explode"])), Err(DesktopError::Usage(_))));
    }

    #[test]
    fn set_commands_apply_and_persist_the_change() {
        let home = std::env::temp_dir().join(format!("kiri-theme-cli-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let home_str = home.display().to_string();
        run(&args(&["set-theme", "kyoto-light", "--home", &home_str, "--width", "64", "--height", "48"])).unwrap();
        run(&args(&["set-dock", "autohide", "--home", &home_str, "--width", "64", "--height", "48"])).unwrap();
        run(&args(&["set-gaps", "4", "--home", &home_str, "--width", "64", "--height", "48"])).unwrap();
        run(&args(&["set-radius", "8", "--home", &home_str, "--width", "64", "--height", "48"])).unwrap();
        run(&args(&["set-wallpaper", "minimal-grid", "--home", &home_str, "--width", "64", "--height", "48"])).unwrap();

        let cfg = load_user_config(&home).unwrap();
        assert_eq!(cfg.theme, "kyoto-light");
        assert_eq!(cfg.dock, DockMode::Autohide);
        assert_eq!(cfg.gaps_px, 4);
        assert_eq!(cfg.corner_radius_px, 8);
        assert_eq!(cfg.wallpaper, WallpaperStyle::MinimalGrid);
        assert!(home.join(".config/niri/config.kdl").is_file());

        assert!(run(&args(&["set-theme", "no-such-theme", "--home", &home_str, "--width", "64", "--height", "48"])).is_err());
        assert_eq!(load_user_config(&home).unwrap().theme, "kyoto-light", "failed change must not persist");
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn render_wallpaper_writes_a_png_file() {
        let out = std::env::temp_dir().join(format!("kiri-theme-render-{}.png", std::process::id()));
        let out_str = out.display().to_string();
        run(&args(&["render-wallpaper", &out_str, "--style", "amber-horizon", "--width", "48", "--height", "32"])).unwrap();
        let bytes = std::fs::read(&out).unwrap();
        assert_eq!(&bytes[..8], &[0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n']);
        std::fs::remove_file(&out).unwrap();
        assert!(run(&args(&["render-wallpaper", &out_str, "--width", "4"])).is_err());
    }
}
