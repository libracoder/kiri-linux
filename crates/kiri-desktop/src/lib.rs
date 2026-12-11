//! Kiri Desktop theme engine: one palette per theme drives the procedural wallpaper and every
//! generated config file (Niri, foot, Ghostty, GTK, and the shell state JSON).

pub mod codegen;
pub mod theme;
pub mod wallpaper;

use std::path::PathBuf;

pub use codegen::{ApplyReport, DesktopUserConfig, ShellHostMeta, apply_desktop_config, load_user_config};
pub use theme::{Palette, Theme, builtin_themes, find_theme, load_custom_theme, load_custom_themes, parse_hex_rgb};
pub use wallpaper::render_wallpaper_png;

#[derive(Debug, thiserror::Error)]
pub enum DesktopError {
    #[error("invalid color for {field}: '{value}' (expected #rrggbb)")]
    InvalidColor { field: String, value: String },
    #[error("invalid theme: {0}")]
    InvalidTheme(String),
    #[error("unknown theme '{name}' (built-in: {builtin}; custom themes are read from {custom_dir})")]
    UnknownTheme {
        name: String,
        builtin: String,
        custom_dir: String,
    },
    #[error("invalid desktop config: {0}")]
    InvalidConfig(String),
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot parse TOML at {path}: {source}")]
    TomlParse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("cannot serialize TOML: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
    #[error("cannot serialize JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Usage(String),
}
