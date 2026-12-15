//! Theme model: ten curated built-in palettes plus custom `.toml` themes from
//! `~/.config/kiri/themes/`. Every color is a `#rrggbb` string and is validated on load.

use crate::DesktopError;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Ten semantic colors. All values are `#rrggbb` hex strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl Palette {
    /// Field name and value for every color, in declaration order.
    pub fn entries(&self) -> [(&'static str, &str); 10] {
        [
            ("bg", self.bg.as_str()),
            ("surface", self.surface.as_str()),
            ("surface_elevated", self.surface_elevated.as_str()),
            ("border", self.border.as_str()),
            ("text", self.text.as_str()),
            ("muted", self.muted.as_str()),
            ("accent", self.accent.as_str()),
            ("accent_soft", self.accent_soft.as_str()),
            ("success", self.success.as_str()),
            ("danger", self.danger.as_str()),
        ]
    }
}

/// A named theme. Custom themes use the same layout: top-level `name`, `display_name`, `dark`,
/// and a `[palette]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Theme {
    pub name: String,
    pub display_name: String,
    pub dark: bool,
    pub palette: Palette,
}

impl Theme {
    /// Checks the theme name, display name and every palette color.
    pub fn validate(&self) -> Result<(), DesktopError> {
        if self.name.is_empty() || !self.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(DesktopError::InvalidTheme(format!(
                "name '{}' must be non-empty and contain only ASCII letters, digits, '-' or '_'",
                self.name
            )));
        }
        if self.display_name.trim().is_empty() {
            return Err(DesktopError::InvalidTheme(format!("theme '{}' has an empty display_name", self.name)));
        }
        for (field, value) in self.palette.entries() {
            if parse_hex_rgb(value).is_none() {
                return Err(DesktopError::InvalidColor {
                    field: format!("theme '{}' palette.{field}", self.name),
                    value: value.to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Parses `#rrggbb` (case-insensitive) into RGB bytes.
pub fn parse_hex_rgb(hex: &str) -> Option<[u8; 3]> {
    let digits = hex.strip_prefix('#')?;
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(&digits[i..i + 2], 16).ok();
    Some([byte(0)?, byte(2)?, byte(4)?])
}

fn builtin(name: &str, display_name: &str, dark: bool, colors: [&str; 10]) -> Theme {
    let [bg, surface, surface_elevated, border, text, muted, accent, accent_soft, success, danger] = colors;
    Theme {
        name: name.to_string(),
        display_name: display_name.to_string(),
        dark,
        palette: Palette {
            bg: bg.to_string(),
            surface: surface.to_string(),
            surface_elevated: surface_elevated.to_string(),
            border: border.to_string(),
            text: text.to_string(),
            muted: muted.to_string(),
            accent: accent.to_string(),
            accent_soft: accent_soft.to_string(),
            success: success.to_string(),
            danger: danger.to_string(),
        },
    }
}

/// The eleven curated built-in themes, in display order. `kiri-blue` is the Kiri Desktop default.
pub fn builtin_themes() -> Vec<Theme> {
    vec![
        builtin(
            "kiri-blue",
            "Kiri Blue",
            true,
            ["#0f1419", "#171d24", "#1e252d", "#2a313a", "#f2f0eb", "#98a1ac", "#0d6efd", "#122645", "#3fb68b", "#f87171"],
        ),
        builtin(
            "obsidian-amber",
            "Obsidian Amber",
            true,
            ["#0b0e14", "#121722", "#18202f", "#263042", "#f1f5f9", "#8b98b0", "#f5b841", "#2d2415", "#34d399", "#f43f5e"],
        ),
        builtin(
            "thinkpad-red",
            "ThinkPad Red",
            true,
            ["#0d0d0f", "#151519", "#1f1f26", "#2c2c35", "#f4f4f5", "#8e8e9c", "#e11d48", "#2f141c", "#22c55e", "#fb7185"],
        ),
        builtin(
            "kyoto-light",
            "Kyoto Light",
            false,
            ["#f6f4ee", "#ebe7dc", "#ffffff", "#d6cfc0", "#18181b", "#646056", "#d97706", "#f5e6cc", "#15803d", "#dc2626"],
        ),
        builtin(
            "tokyo-night",
            "Tokyo Night",
            true,
            ["#131624", "#1a1f33", "#222842", "#313a5e", "#c0caf5", "#7884b0", "#7aa2f7", "#1e2a4a", "#9ece6a", "#f7768e"],
        ),
        builtin(
            "nord-frost",
            "Nord Frost",
            true,
            ["#1e2430", "#252c3b", "#2e3748", "#3f4b61", "#eceff4", "#93a1b8", "#88c0d0", "#243844", "#a3be8c", "#bf616a"],
        ),
        builtin(
            "catppuccin-mocha",
            "Catppuccin Mocha",
            true,
            ["#181825", "#1e1e2e", "#27273a", "#3b3b54", "#cdd6f4", "#9399b2", "#cba6f7", "#2d2440", "#a6e3a1", "#f38ba8"],
        ),
        builtin(
            "gruvbox-dark",
            "Gruvbox Dark",
            true,
            ["#1d2021", "#282828", "#32302f", "#504945", "#ebdbb2", "#a89984", "#fabd2f", "#3c321c", "#b8bb26", "#fb4934"],
        ),
        builtin(
            "everforest-moss",
            "Everforest Moss",
            true,
            ["#1e2326", "#272e33", "#2e383c", "#414b50", "#d3c6aa", "#859289", "#a7c080", "#2c372a", "#83c092", "#e67e80"],
        ),
        builtin(
            "rose-pine",
            "Rose Pine",
            true,
            ["#191724", "#1f1d2e", "#26233a", "#403d52", "#e0def4", "#908caa", "#ebbcba", "#332530", "#9ccfd8", "#eb6f92"],
        ),
        builtin(
            "monochrome-eink",
            "Monochrome Ink",
            true,
            ["#0a0a0a", "#141414", "#1f1f1f", "#333333", "#fafafa", "#8a8a8a", "#ffffff", "#262626", "#d4d4d4", "#a3a3a3"],
        ),
    ]
}

/// Loads and validates one custom theme file.
pub fn load_custom_theme(path: &Path) -> Result<Theme, DesktopError> {
    let raw = std::fs::read_to_string(path).map_err(|source| DesktopError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let theme: Theme = toml::from_str(&raw).map_err(|source| DesktopError::TomlParse {
        path: path.to_path_buf(),
        source,
    })?;
    theme.validate().map_err(|err| DesktopError::InvalidTheme(format!("{}: {err}", path.display())))?;
    Ok(theme)
}

/// Loads every `*.toml` theme in `dir`, sorted by file name. A missing directory means no custom themes.
pub fn load_custom_themes(dir: &Path) -> Result<Vec<Theme>, DesktopError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(DesktopError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| DesktopError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "toml") {
            paths.push(path);
        }
    }
    paths.sort();
    paths.iter().map(|path| load_custom_theme(path)).collect()
}

/// Finds a theme by name. Built-in themes win over custom themes with the same name.
pub fn find_theme(name: &str, custom_dir: &Path) -> Result<Theme, DesktopError> {
    let builtins = builtin_themes();
    if let Some(theme) = builtins.iter().find(|t| t.name == name) {
        return Ok(theme.clone());
    }
    if let Some(theme) = load_custom_themes(custom_dir)?.into_iter().find(|t| t.name == name) {
        return Ok(theme);
    }
    Err(DesktopError::UnknownTheme {
        name: name.to_string(),
        builtin: builtins.iter().map(|t| t.name.as_str()).collect::<Vec<_>>().join(", "),
        custom_dir: custom_dir.display().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kiri-theme-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const CUSTOM: &str = r##"
name = "lab-green"
display_name = "Lab Green"
dark = true

[palette]
bg = "#001100"
surface = "#002200"
surface_elevated = "#003300"
border = "#004400"
text = "#ddffdd"
muted = "#77aa77"
accent = "#33ff66"
accent_soft = "#003a14"
success = "#66ff99"
danger = "#ff5566"
"##;

    #[test]
    fn parses_hex_colors_strictly() {
        assert_eq!(parse_hex_rgb("#0b0e14"), Some([0x0b, 0x0e, 0x14]));
        assert_eq!(parse_hex_rgb("#F5B841"), Some([0xf5, 0xb8, 0x41]));
        assert_eq!(parse_hex_rgb("0b0e14"), None);
        assert_eq!(parse_hex_rgb("#0b0e1"), None);
        assert_eq!(parse_hex_rgb("#0b0e1g"), None);
        assert_eq!(parse_hex_rgb("#0b0e144"), None);
        assert_eq!(parse_hex_rgb("#é00000"), None);
        assert_eq!(parse_hex_rgb(""), None);
    }

    #[test]
    fn ships_eleven_valid_builtin_themes_with_unique_names() {
        let themes = builtin_themes();
        assert_eq!(themes.len(), 11);
        let mut names: Vec<&str> = themes.iter().map(|t| t.name.as_str()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 11);
        for theme in &themes {
            theme.validate().unwrap_or_else(|e| panic!("{}: {e}", theme.name));
        }
        let kiri_blue = find_theme("kiri-blue", Path::new("/nonexistent")).unwrap();
        assert_eq!(kiri_blue.display_name, "Kiri Blue");
        assert_eq!(kiri_blue.palette.accent, "#0d6efd");
        let kyoto = themes.iter().find(|t| t.name == "kyoto-light").unwrap();
        assert!(!kyoto.dark);
        assert_eq!(kyoto.palette.bg, "#f6f4ee");
        let obsidian = find_theme("obsidian-amber", Path::new("/nonexistent")).unwrap();
        assert_eq!(obsidian.display_name, "Obsidian Amber");
        assert_eq!(obsidian.palette.accent, "#f5b841");
        assert_eq!(obsidian.palette.danger, "#f43f5e");
    }

    #[test]
    fn loads_custom_theme_and_finds_it_by_name() {
        let dir = temp_dir("load");
        std::fs::write(dir.join("lab-green.toml"), CUSTOM).unwrap();
        std::fs::write(dir.join("notes.txt"), "ignored").unwrap();
        let themes = load_custom_themes(&dir).unwrap();
        assert_eq!(themes.len(), 1);
        assert_eq!(themes[0].name, "lab-green");
        assert_eq!(themes[0].palette.accent, "#33ff66");
        let found = find_theme("lab-green", &dir).unwrap();
        assert_eq!(found, themes[0]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_custom_dir_means_no_custom_themes() {
        let dir = std::env::temp_dir().join("kiri-theme-test-definitely-missing-dir");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load_custom_themes(&dir).unwrap().is_empty());
        let err = find_theme("nope", &dir).unwrap_err().to_string();
        assert!(err.contains("unknown theme 'nope'"), "{err}");
        assert!(err.contains("obsidian-amber"), "{err}");
    }

    #[test]
    fn rejects_invalid_custom_colors_with_field_name() {
        let dir = temp_dir("bad-color");
        let bad = CUSTOM.replace("accent = \"#33ff66\"", "accent = \"green\"");
        std::fs::write(dir.join("bad.toml"), bad).unwrap();
        let err = load_custom_themes(&dir).unwrap_err().to_string();
        assert!(err.contains("palette.accent"), "{err}");
        assert!(err.contains("green"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_unsafe_theme_names_and_missing_palette_fields() {
        let mut theme = builtin_themes().remove(0);
        theme.name = "../evil".into();
        assert!(theme.validate().unwrap_err().to_string().contains("name"));
        theme.name = "ok".into();
        theme.display_name = " ".into();
        assert!(theme.validate().unwrap_err().to_string().contains("display_name"));

        let dir = temp_dir("missing");
        let missing = CUSTOM.replace("danger = \"#ff5566\"\n", "");
        std::fs::write(dir.join("missing.toml"), missing).unwrap();
        let err = load_custom_theme(&dir.join("missing.toml")).unwrap_err().to_string();
        assert!(err.contains("danger"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
