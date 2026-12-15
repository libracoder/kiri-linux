//! Drawing for the Kiri shell. Everything here is pure computation over `tiny-skia`
//! pixmaps, so it builds and tests the same on macOS and Linux.
//!
//! Text uses a system TTF through `fontdue` when one exists, and otherwise a built-in
//! 5x7 bitmap font (scaled to the requested size) so the shell always draws legibly.

use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::OnceLock;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use fontdue::FontSettings;
use tiny_skia::{
    Color, FillRule, FilterQuality, GradientStop, Paint, PathBuilder, Pixmap, PixmapPaint, Point,
    RadialGradient, Rect, Shader, SpreadMode, Stroke, Transform,
};

use crate::state::{ShellState, parse_hex_color};

/// Height of the top bar layer-shell surface (exclusive zone is the same value).
pub const TOP_BAR_HEIGHT: u32 = 54;
/// Size of the Control Center card.
pub const CONTROL_CENTER_SIZE: (u32, u32) = (368, 276);
/// Size of the toast card.
pub const TOAST_SIZE: (u32, u32) = (420, 86);
/// Size of the autohide dock pill.
pub const DOCK_SIZE: (u32, u32) = (290, 54);

/// Fonts tried in order. The first one that parses wins.
const FONT_CANDIDATES: [&str; 6] = [
    "/usr/share/fonts/TTF/JetBrainsMono-Regular.ttf",
    "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
    "/usr/share/fonts/inter/Inter-Regular.otf",
    "/usr/share/fonts/inter/InterVariable.ttf",
    "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
    "/System/Library/Fonts/SFNSMono.ttf",
];

/// Official Kiri Visor Bot emblem yellow (brand mark stays yellow across themes).
const KIRI_MARK_YELLOW: &str = "#e0b420";

/// Dock apps, left to right.
const DOCK_APPS: [&str; 5] = ["Terminal", "Files", "Web", "Deck", "Settings"];

/// tan(10 degrees): the Visor Bot head is skewed by -10 degrees.
const SKEW_T: f32 = 0.176_326_98;

// ---------------------------------------------------------------------------
// Theme and small helpers
// ---------------------------------------------------------------------------

/// Palette resolved to colours once per frame.
struct Theme {
    bg: Color,
    surface: Color,
    elevated: Color,
    border: Color,
    text: Color,
    muted: Color,
    accent: Color,
    accent_soft: Color,
    success: Color,
    danger: Color,
    radius: f32,
}

impl Theme {
    fn from(state: &ShellState) -> Self {
        let p = &state.palette;
        Self {
            bg: hex(&p.bg),
            surface: hex(&p.surface),
            elevated: hex(&p.surface_elevated),
            border: hex(&p.border),
            text: hex(&p.text),
            muted: hex(&p.muted),
            accent: hex(&p.accent),
            accent_soft: hex(&p.accent_soft),
            success: hex(&p.success),
            danger: hex(&p.danger),
            radius: state.layout.corner_radius_px as f32,
        }
    }
}

fn hex(value: &str) -> Color {
    parse_hex_color(value, 255)
}

fn with_alpha(mut color: Color, alpha: f32) -> Color {
    color.set_alpha(alpha.clamp(0.0, 1.0));
    color
}

fn paint_for(color: Color) -> Paint<'static> {
    let mut paint = Paint::default();
    paint.set_color(color);
    paint
}

/// A pixmap of the requested size. Zero sizes become 1x1 so drawing never panics.
fn new_pixmap(width: u32, height: u32) -> Pixmap {
    let (w, h) = (width.clamp(1, 16_384), height.clamp(1, 16_384));
    Pixmap::new(w, h).unwrap_or_else(|| Pixmap::new(1, 1).expect("1x1 pixmap"))
}

/// Rounded rectangle path with circular corners (cubic approximation).
fn rrect(x: f32, y: f32, w: f32, h: f32, r: f32) -> Option<tiny_skia::Path> {
    let r = r.clamp(0.0, (w.min(h) / 2.0).max(0.0));
    let k = 0.552_284_8 * r;
    let mut pb = PathBuilder::new();
    pb.move_to(x + r, y);
    pb.line_to(x + w - r, y);
    pb.cubic_to(x + w - r + k, y, x + w, y + r - k, x + w, y + r);
    pb.line_to(x + w, y + h - r);
    pb.cubic_to(x + w, y + h - r + k, x + w - r + k, y + h, x + w - r, y + h);
    pb.line_to(x + r, y + h);
    pb.cubic_to(x + r - k, y + h, x, y + h - r + k, x, y + h - r);
    pb.line_to(x, y + r);
    pb.cubic_to(x, y + r - k, x + r - k, y, x + r, y);
    pb.close();
    pb.finish()
}

fn fill_rrect(pm: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, r: f32, color: Color) {
    if let Some(path) = rrect(x, y, w, h, r) {
        pm.fill_path(
            &path,
            &paint_for(color),
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn stroke_rrect(pm: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, r: f32, width: f32, color: Color) {
    if let Some(path) = rrect(x, y, w, h, r) {
        let stroke = Stroke {
            width,
            ..Stroke::default()
        };
        pm.stroke_path(
            &path,
            &paint_for(color),
            &stroke,
            Transform::identity(),
            None,
        );
    }
}

fn fill_circle(pm: &mut Pixmap, cx: f32, cy: f32, r: f32, color: Color) {
    if let Some(path) = PathBuilder::from_circle(cx, cy, r) {
        pm.fill_path(
            &path,
            &paint_for(color),
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }
}

/// A card: filled rounded rectangle with a 1 px inset border drawn in `border`.
#[allow(clippy::too_many_arguments)]
fn card(pm: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, r: f32, fill: Color, border: Color) {
    fill_rrect(pm, x, y, w, h, r, border);
    fill_rrect(
        pm,
        x + 1.0,
        y + 1.0,
        w - 2.0,
        h - 2.0,
        (r - 1.0).max(0.0),
        fill,
    );
}

/// Radial shader from `stops`, centred on (cx, cy).
fn radial_shader(
    cx: f32,
    cy: f32,
    radius: f32,
    stops: Vec<GradientStop>,
) -> Option<Shader<'static>> {
    let centre = Point::from_xy(cx, cy);
    RadialGradient::new(
        centre,
        centre,
        radius.max(1.0),
        stops,
        SpreadMode::Pad,
        Transform::identity(),
    )
}

/// Radial glow over the whole pixmap.
fn radial_wash(pm: &mut Pixmap, cx: f32, cy: f32, radius: f32, stops: Vec<GradientStop>) {
    let Some(shader) = radial_shader(cx, cy, radius, stops) else {
        return;
    };
    let paint = Paint {
        shader,
        anti_alias: true,
        ..Paint::default()
    };
    if let Some(rect) = Rect::from_xywh(0.0, 0.0, pm.width() as f32, pm.height() as f32) {
        pm.fill_rect(rect, &paint, Transform::identity(), None);
    }
}

/// Soft accent glow inside a small circle (used for the eyes).
fn glow_circle(pm: &mut Pixmap, cx: f32, cy: f32, radius: f32, color: Color) {
    let stops = vec![
        GradientStop::new(0.0, with_alpha(color, 0.55)),
        GradientStop::new(1.0, with_alpha(color, 0.0)),
    ];
    let Some(shader) = radial_shader(cx, cy, radius, stops) else {
        return;
    };
    let paint = Paint {
        shader,
        anti_alias: true,
        ..Paint::default()
    };
    if let Some(path) = PathBuilder::from_circle(cx, cy, radius) {
        pm.fill_path(
            &path,
            &paint,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }
}

/// Copy `src` over `dst` at (x, y) with source-over blending.
fn blit(dst: &mut Pixmap, src: &Pixmap, x: i32, y: i32) {
    dst.draw_pixmap(
        x,
        y,
        src.as_ref(),
        &PixmapPaint::default(),
        Transform::identity(),
        None,
    );
}

// ---------------------------------------------------------------------------
// Text: fontdue when a TTF is installed, otherwise the built-in 5x7 bitmap font
// ---------------------------------------------------------------------------

static FONT: OnceLock<Option<fontdue::Font>> = OnceLock::new();

fn font() -> Option<&'static fontdue::Font> {
    FONT.get_or_init(load_font).as_ref()
}

fn load_font() -> Option<fontdue::Font> {
    FONT_CANDIDATES.iter().find_map(|path| {
        let bytes = fs::read(path).ok()?;
        fontdue::Font::from_bytes(bytes, FontSettings::default()).ok()
    })
}

/// Advance of one bitmap glyph cell (5 columns plus a 1-column gap) at `px` pixels.
fn bitmap_advance(px: f32) -> f32 {
    px * 0.6
}

fn text_width(text: &str, px: f32, tracking: f32) -> f32 {
    let count = text.chars().count();
    if count == 0 {
        return 0.0;
    }
    let advances: f32 = match font() {
        Some(f) => text.chars().map(|c| f.metrics(c, px).advance_width).sum(),
        None => count as f32 * bitmap_advance(px),
    };
    advances + tracking * (count as f32 - 1.0)
}

/// Draw `text` with its baseline at `baseline`. Returns nothing; use `text_width` to measure.
fn draw_text(
    pm: &mut Pixmap,
    text: &str,
    x: f32,
    baseline: f32,
    px: f32,
    color: Color,
    tracking: f32,
) {
    match font() {
        Some(f) => {
            let mut pen = x;
            for c in text.chars() {
                let (m, coverage) = f.rasterize(c, px);
                let gx = (pen + m.xmin as f32).round() as i32;
                let top = (baseline - m.ymin as f32 - m.height as f32).round() as i32;
                blit_coverage(pm, gx, top, m.width, &coverage, color);
                pen += m.advance_width + tracking;
            }
        }
        None => {
            let s = px / 10.0;
            let top = baseline - 7.0 * s;
            let mut pen = x;
            for c in text.chars() {
                for (row, bits) in bitmap_glyph(c).iter().enumerate() {
                    for (col, bit) in bits.bytes().enumerate() {
                        if bit == b'1' {
                            fill_cell(pm, pen + col as f32 * s, top + row as f32 * s, s, color);
                        }
                    }
                }
                pen += bitmap_advance(px) + tracking;
            }
        }
    }
}

/// One bitmap cell, snapped to whole pixels so the glyph edges stay crisp.
fn fill_cell(pm: &mut Pixmap, x: f32, y: f32, size: f32, color: Color) {
    let x0 = x.round();
    let y0 = y.round();
    let w = (x + size).round() - x0;
    let h = (y + size).round() - y0;
    if w <= 0.0 || h <= 0.0 {
        return;
    }
    let mut paint = paint_for(color);
    paint.anti_alias = false;
    if let Some(rect) = Rect::from_xywh(x0, y0, w, h) {
        pm.fill_rect(rect, &paint, Transform::identity(), None);
    }
}

/// Source-over blend of one glyph's coverage bitmap.
fn blit_coverage(pm: &mut Pixmap, x0: i32, y0: i32, w: usize, coverage: &[u8], color: Color) {
    if w == 0 {
        return;
    }
    let pw = pm.width() as i32;
    let ph = pm.height() as i32;
    let rows = coverage.len() / w;
    let data = pm.data_mut();
    for row in 0..rows {
        let y = y0 + row as i32;
        if y < 0 || y >= ph {
            continue;
        }
        for col in 0..w {
            let x = x0 + col as i32;
            let cov = coverage[row * w + col];
            if x < 0 || x >= pw || cov == 0 {
                continue;
            }
            let offset = ((y * pw + x) * 4) as usize;
            blend_pixel(&mut data[offset..offset + 4], color, cov as f32 / 255.0);
        }
    }
}

/// Source-over blend of `color` (scaled by `coverage`) into one premultiplied RGBA pixel.
fn blend_pixel(px: &mut [u8], color: Color, coverage: f32) {
    let a = (coverage * color.alpha()).clamp(0.0, 1.0);
    let inv = 1.0 - a;
    let src = [color.red() * a, color.green() * a, color.blue() * a, a];
    for (dst, s) in px.iter_mut().zip(src) {
        let d = *dst as f32 / 255.0;
        *dst = ((s + d * inv) * 255.0).round().clamp(0.0, 255.0) as u8;
    }
}

/// Shorten `text` with "..." so it fits in `max_w`.
fn ellipsize(text: &str, px: f32, max_w: f32) -> String {
    if text_width(text, px, 0.0) <= max_w {
        return text.to_string();
    }
    let mut s = text.to_string();
    while !s.is_empty() && text_width(&format!("{s}..."), px, 0.0) > max_w {
        s.pop();
    }
    format!("{s}...")
}

/// Greedy word wrap into at most `max_lines` lines, ellipsizing the last one if needed.
fn wrap_text(text: &str, px: f32, max_w: f32, max_lines: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let candidate = if current.is_empty() {
            word.to_string()
        } else {
            format!("{current} {word}")
        };
        if current.is_empty() || text_width(&candidate, px, 0.0) <= max_w {
            current = candidate;
        } else {
            lines.push(std::mem::take(&mut current));
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.len() > max_lines {
        lines.truncate(max_lines);
        if let Some(last) = lines.last_mut() {
            *last = ellipsize(&format!("{last} ..."), px, max_w);
        }
    }
    lines
}

/// Built-in 5x7 glyphs. Each row is five characters, '1' = ink.
const GLYPHS: &[(char, [&str; 7])] = &[
    (
        ' ',
        [
            "00000", "00000", "00000", "00000", "00000", "00000", "00000",
        ],
    ),
    (
        '!',
        [
            "00100", "00100", "00100", "00100", "00100", "00000", "00100",
        ],
    ),
    (
        '"',
        [
            "01010", "01010", "01010", "00000", "00000", "00000", "00000",
        ],
    ),
    (
        '#',
        [
            "01010", "11111", "01010", "01010", "01010", "11111", "01010",
        ],
    ),
    (
        '%',
        [
            "11001", "11010", "00010", "00100", "01000", "01011", "10011",
        ],
    ),
    (
        '&',
        [
            "01100", "10010", "10100", "01000", "10101", "10010", "01101",
        ],
    ),
    (
        '\'',
        [
            "00100", "00100", "01000", "00000", "00000", "00000", "00000",
        ],
    ),
    (
        '(',
        [
            "00010", "00100", "01000", "01000", "01000", "00100", "00010",
        ],
    ),
    (
        ')',
        [
            "01000", "00100", "00010", "00010", "00010", "00100", "01000",
        ],
    ),
    (
        '*',
        [
            "00000", "00100", "10101", "01110", "10101", "00100", "00000",
        ],
    ),
    (
        '+',
        [
            "00000", "00100", "00100", "11111", "00100", "00100", "00000",
        ],
    ),
    (
        ',',
        [
            "00000", "00000", "00000", "00000", "00100", "00100", "01000",
        ],
    ),
    (
        '-',
        [
            "00000", "00000", "00000", "11111", "00000", "00000", "00000",
        ],
    ),
    (
        '.',
        [
            "00000", "00000", "00000", "00000", "00000", "01100", "01100",
        ],
    ),
    (
        '/',
        [
            "00001", "00010", "00010", "00100", "01000", "01000", "10000",
        ],
    ),
    (
        '0',
        [
            "01110", "10001", "10011", "10101", "11001", "10001", "01110",
        ],
    ),
    (
        '1',
        [
            "00100", "01100", "00100", "00100", "00100", "00100", "01110",
        ],
    ),
    (
        '2',
        [
            "01110", "10001", "00001", "00010", "00100", "01000", "11111",
        ],
    ),
    (
        '3',
        [
            "11111", "00010", "00100", "00010", "00001", "10001", "01110",
        ],
    ),
    (
        '4',
        [
            "00010", "00110", "01010", "10010", "11111", "00010", "00010",
        ],
    ),
    (
        '5',
        [
            "11111", "10000", "11110", "00001", "00001", "10001", "01110",
        ],
    ),
    (
        '6',
        [
            "00110", "01000", "10000", "11110", "10001", "10001", "01110",
        ],
    ),
    (
        '7',
        [
            "11111", "00001", "00010", "00100", "01000", "01000", "01000",
        ],
    ),
    (
        '8',
        [
            "01110", "10001", "10001", "01110", "10001", "10001", "01110",
        ],
    ),
    (
        '9',
        [
            "01110", "10001", "10001", "01111", "00001", "00010", "01100",
        ],
    ),
    (
        ':',
        [
            "00000", "01100", "01100", "00000", "01100", "01100", "00000",
        ],
    ),
    (
        ';',
        [
            "00000", "01100", "01100", "00000", "01100", "00100", "01000",
        ],
    ),
    (
        '<',
        [
            "00010", "00100", "01000", "10000", "01000", "00100", "00010",
        ],
    ),
    (
        '=',
        [
            "00000", "00000", "11111", "00000", "11111", "00000", "00000",
        ],
    ),
    (
        '>',
        [
            "01000", "00100", "00010", "00001", "00010", "00100", "01000",
        ],
    ),
    (
        '?',
        [
            "01110", "10001", "00001", "00010", "00100", "00000", "00100",
        ],
    ),
    (
        '@',
        [
            "01110", "10001", "10111", "10101", "10110", "10000", "01110",
        ],
    ),
    (
        'A',
        [
            "01110", "10001", "10001", "11111", "10001", "10001", "10001",
        ],
    ),
    (
        'B',
        [
            "11110", "10001", "10001", "11110", "10001", "10001", "11110",
        ],
    ),
    (
        'C',
        [
            "01110", "10001", "10000", "10000", "10000", "10001", "01110",
        ],
    ),
    (
        'D',
        [
            "11100", "10010", "10001", "10001", "10001", "10010", "11100",
        ],
    ),
    (
        'E',
        [
            "11111", "10000", "10000", "11110", "10000", "10000", "11111",
        ],
    ),
    (
        'F',
        [
            "11111", "10000", "10000", "11110", "10000", "10000", "10000",
        ],
    ),
    (
        'G',
        [
            "01110", "10001", "10000", "10111", "10001", "10001", "01111",
        ],
    ),
    (
        'H',
        [
            "10001", "10001", "10001", "11111", "10001", "10001", "10001",
        ],
    ),
    (
        'I',
        [
            "01110", "00100", "00100", "00100", "00100", "00100", "01110",
        ],
    ),
    (
        'J',
        [
            "00111", "00010", "00010", "00010", "00010", "10010", "01100",
        ],
    ),
    (
        'K',
        [
            "10001", "10010", "10100", "11000", "10100", "10010", "10001",
        ],
    ),
    (
        'L',
        [
            "10000", "10000", "10000", "10000", "10000", "10000", "11111",
        ],
    ),
    (
        'M',
        [
            "10001", "11011", "10101", "10101", "10001", "10001", "10001",
        ],
    ),
    (
        'N',
        [
            "10001", "10001", "11001", "10101", "10011", "10001", "10001",
        ],
    ),
    (
        'O',
        [
            "01110", "10001", "10001", "10001", "10001", "10001", "01110",
        ],
    ),
    (
        'P',
        [
            "11110", "10001", "10001", "11110", "10000", "10000", "10000",
        ],
    ),
    (
        'Q',
        [
            "01110", "10001", "10001", "10001", "10101", "10010", "01101",
        ],
    ),
    (
        'R',
        [
            "11110", "10001", "10001", "11110", "10100", "10010", "10001",
        ],
    ),
    (
        'S',
        [
            "01111", "10000", "10000", "01110", "00001", "00001", "11110",
        ],
    ),
    (
        'T',
        [
            "11111", "00100", "00100", "00100", "00100", "00100", "00100",
        ],
    ),
    (
        'U',
        [
            "10001", "10001", "10001", "10001", "10001", "10001", "01110",
        ],
    ),
    (
        'V',
        [
            "10001", "10001", "10001", "10001", "10001", "01010", "00100",
        ],
    ),
    (
        'W',
        [
            "10001", "10001", "10001", "10101", "10101", "10101", "01010",
        ],
    ),
    (
        'X',
        [
            "10001", "10001", "01010", "00100", "01010", "10001", "10001",
        ],
    ),
    (
        'Y',
        [
            "10001", "10001", "01010", "00100", "00100", "00100", "00100",
        ],
    ),
    (
        'Z',
        [
            "11111", "00001", "00010", "00100", "01000", "10000", "11111",
        ],
    ),
    (
        '[',
        [
            "01110", "01000", "01000", "01000", "01000", "01000", "01110",
        ],
    ),
    (
        '\\',
        [
            "10000", "01000", "01000", "00100", "00010", "00010", "00001",
        ],
    ),
    (
        ']',
        [
            "01110", "00010", "00010", "00010", "00010", "00010", "01110",
        ],
    ),
    (
        '^',
        [
            "00100", "01010", "10001", "00000", "00000", "00000", "00000",
        ],
    ),
    (
        '_',
        [
            "00000", "00000", "00000", "00000", "00000", "00000", "11111",
        ],
    ),
    (
        'a',
        [
            "00000", "00000", "01110", "00001", "01111", "10001", "01111",
        ],
    ),
    (
        'b',
        [
            "10000", "10000", "10110", "11001", "10001", "10001", "11110",
        ],
    ),
    (
        'c',
        [
            "00000", "00000", "01110", "10000", "10000", "10001", "01110",
        ],
    ),
    (
        'd',
        [
            "00001", "00001", "01101", "10011", "10001", "10001", "01111",
        ],
    ),
    (
        'e',
        [
            "00000", "00000", "01110", "10001", "11111", "10000", "01110",
        ],
    ),
    (
        'f',
        [
            "00110", "01001", "01000", "11100", "01000", "01000", "01000",
        ],
    ),
    (
        'g',
        [
            "00000", "01111", "10001", "10001", "01111", "00001", "01110",
        ],
    ),
    (
        'h',
        [
            "10000", "10000", "10110", "11001", "10001", "10001", "10001",
        ],
    ),
    (
        'i',
        [
            "00100", "00000", "01100", "00100", "00100", "00100", "01110",
        ],
    ),
    (
        'j',
        [
            "00010", "00000", "00110", "00010", "00010", "10010", "01100",
        ],
    ),
    (
        'k',
        [
            "10000", "10000", "10010", "10100", "11000", "10100", "10010",
        ],
    ),
    (
        'l',
        [
            "01100", "00100", "00100", "00100", "00100", "00100", "01110",
        ],
    ),
    (
        'm',
        [
            "00000", "00000", "11010", "10101", "10101", "10001", "10001",
        ],
    ),
    (
        'n',
        [
            "00000", "00000", "10110", "11001", "10001", "10001", "10001",
        ],
    ),
    (
        'o',
        [
            "00000", "00000", "01110", "10001", "10001", "10001", "01110",
        ],
    ),
    (
        'p',
        [
            "00000", "00000", "11110", "10001", "11110", "10000", "10000",
        ],
    ),
    (
        'q',
        [
            "00000", "00000", "01101", "10011", "01111", "00001", "00001",
        ],
    ),
    (
        'r',
        [
            "00000", "00000", "10110", "11001", "10000", "10000", "10000",
        ],
    ),
    (
        's',
        [
            "00000", "00000", "01111", "10000", "01110", "00001", "11110",
        ],
    ),
    (
        't',
        [
            "01000", "01000", "11100", "01000", "01000", "01001", "00110",
        ],
    ),
    (
        'u',
        [
            "00000", "00000", "10001", "10001", "10001", "10011", "01101",
        ],
    ),
    (
        'v',
        [
            "00000", "00000", "10001", "10001", "10001", "01010", "00100",
        ],
    ),
    (
        'w',
        [
            "00000", "00000", "10001", "10001", "10101", "10101", "01010",
        ],
    ),
    (
        'x',
        [
            "00000", "00000", "10001", "01010", "00100", "01010", "10001",
        ],
    ),
    (
        'y',
        [
            "00000", "00000", "10001", "10001", "01111", "00001", "01110",
        ],
    ),
    (
        'z',
        [
            "00000", "00000", "11111", "00010", "00100", "01000", "11111",
        ],
    ),
    (
        '{',
        [
            "00010", "00100", "00100", "01000", "00100", "00100", "00010",
        ],
    ),
    (
        '|',
        [
            "00100", "00100", "00100", "00100", "00100", "00100", "00100",
        ],
    ),
    (
        '}',
        [
            "01000", "00100", "00100", "00010", "00100", "00100", "01000",
        ],
    ),
    (
        '~',
        [
            "00000", "00000", "01000", "10101", "00010", "00000", "00000",
        ],
    ),
    (
        '\u{b7}',
        [
            "00000", "00000", "00000", "00100", "00000", "00000", "00000",
        ],
    ),
];

/// Unknown characters draw as an empty box.
const UNKNOWN_GLYPH: [&str; 7] = [
    "11111", "10001", "10001", "10001", "10001", "10001", "11111",
];

fn bitmap_glyph(c: char) -> &'static [&'static str; 7] {
    GLYPHS
        .iter()
        .find(|(glyph, _)| *glyph == c)
        .map(|(_, rows)| rows)
        .unwrap_or(&UNKNOWN_GLYPH)
}

/// Pill with optional fill and 1 px border, centred label. Returns the pill width.
#[allow(clippy::too_many_arguments)]
fn draw_pill(
    pm: &mut Pixmap,
    x: f32,
    y: f32,
    h: f32,
    label: &str,
    px: f32,
    fill: Option<Color>,
    border: Option<Color>,
    text: Color,
    pad_x: f32,
) -> f32 {
    let w = pill_width(label, px, pad_x);
    let r = 6.0_f32.min(h / 2.0);
    if let Some(f) = fill {
        fill_rrect(pm, x, y, w, h, r, f);
    }
    if let Some(b) = border {
        stroke_rrect(pm, x + 0.5, y + 0.5, w - 1.0, h - 1.0, r, 1.0, b);
    }
    let baseline = y + h / 2.0 + px * 0.36;
    draw_text(pm, label, x + pad_x, baseline, px, text, 0.0);
    w
}

fn pill_width(label: &str, px: f32, pad_x: f32) -> f32 {
    text_width(label, px, 0.0) + pad_x * 2.0
}

// ---------------------------------------------------------------------------
// Visor Bot emblem
// ---------------------------------------------------------------------------

/// Map a Visor Bot logo point (64-unit box, before the head skew) to pixels.
/// The logo's skew and translate are applied first, then the box is centred on (cx, cy).
fn emblem_point(x: f32, y: f32, k: f32, cx: f32, cy: f32) -> (f32, f32) {
    (k * (x - SKEW_T * y - 24.0) + cx, k * (y - 26.0) + cy)
}

/// Draw the Visor Bot head: skewed rounded head, dark visor, two glowing pill eyes, chin bar.
/// `scale` is the side length in pixels of the 64-unit logo box.
pub fn render_visor_bot_emblem(
    pixmap: &mut Pixmap,
    cx: f32,
    cy: f32,
    scale: f32,
    accent_color: Color,
    visor_bg: Color,
) {
    let k = scale / 64.0;
    let ts = Transform::from_row(k, 0.0, -SKEW_T * k, k, cx - 24.0 * k, cy - 26.0 * k);
    let accent = paint_for(accent_color);
    let visor = paint_for(visor_bg);

    if let Some(head) = rrect(6.0, 4.0, 44.0, 36.0, 10.0) {
        pixmap.fill_path(&head, &accent, FillRule::Winding, ts, None);
    }
    if let Some(cutout) = rrect(17.0, 16.0, 26.0, 12.0, 6.0) {
        pixmap.fill_path(&cutout, &visor, FillRule::Winding, ts, None);
    }
    for eye_x in [24.0_f32, 36.0] {
        let (gx, gy) = emblem_point(eye_x, 22.0, k, cx, cy);
        glow_circle(pixmap, gx, gy, 7.0 * k, accent_color);
        if let Some(eye) = rrect(eye_x - 2.8, 22.0 - 2.2, 5.6, 4.4, 2.2) {
            pixmap.fill_path(&eye, &accent, FillRule::Winding, ts, None);
        }
    }
    let chin = paint_for(with_alpha(accent_color, 0.55));
    if let Some(bar) = rrect(14.0, 44.0, 28.0, 4.0, 2.0) {
        pixmap.fill_path(&bar, &chin, FillRule::Winding, ts, None);
    }
}

// ---------------------------------------------------------------------------
// Background
// ---------------------------------------------------------------------------

/// Desktop background: the wallpaper PNG when one loads, otherwise a procedural
/// radial glow with the centred emblem and the tracked "KIRI LINUX" wordmark.
pub fn render_background(width: u32, height: u32, state: &ShellState) -> Pixmap {
    let theme = Theme::from(state);
    let mut pm = new_pixmap(width, height);
    let wants_image = state.wallpaper.style != "solid" && !state.wallpaper.path.is_empty();
    let image = if wants_image {
        load_wallpaper(
            Path::new(&state.wallpaper.path),
            pm.width(),
            pm.height(),
            theme.bg,
        )
    } else {
        None
    };
    match image {
        Some(img) => pm = img,
        None => draw_procedural_background(&mut pm, state, &theme),
    }
    pm
}

fn load_wallpaper(path: &Path, width: u32, height: u32, shade: Color) -> Option<Pixmap> {
    let src = Pixmap::load_png(path).ok()?;
    let (sw, sh) = (src.width() as f32, src.height() as f32);
    let (w, h) = (width as f32, height as f32);
    let scale = (w / sw).max(h / sh);
    let tx = (w - sw * scale) / 2.0;
    let ty = (h - sh * scale) / 2.0;
    let mut out = new_pixmap(width, height);
    let paint = PixmapPaint {
        quality: FilterQuality::Bilinear,
        ..PixmapPaint::default()
    };
    out.draw_pixmap(
        0,
        0,
        src.as_ref(),
        &paint,
        Transform::from_row(scale, 0.0, 0.0, scale, tx, ty),
        None,
    );
    if let Some(rect) = Rect::from_xywh(0.0, 0.0, w, h) {
        out.fill_rect(
            rect,
            &paint_for(with_alpha(shade, 0.25)),
            Transform::identity(),
            None,
        );
    }
    Some(out)
}

fn draw_procedural_background(pm: &mut Pixmap, state: &ShellState, theme: &Theme) {
    let (w, h) = (pm.width() as f32, pm.height() as f32);
    pm.fill(theme.bg);

    if state.wallpaper.style == "solid" {
        return;
    }

    let far = w.max(h);
    // Warm glow behind the emblem.
    radial_wash(
        pm,
        w * 0.5,
        h * 0.46,
        far * 0.55,
        vec![
            GradientStop::new(0.0, with_alpha(theme.accent, 0.20)),
            GradientStop::new(1.0, with_alpha(theme.accent, 0.0)),
        ],
    );
    // Faint secondary glow in the top-right.
    radial_wash(
        pm,
        w * 0.86,
        h * 0.08,
        far * 0.45,
        vec![
            GradientStop::new(0.0, with_alpha(theme.accent_soft, 0.9)),
            GradientStop::new(1.0, with_alpha(theme.accent_soft, 0.0)),
        ],
    );
    // Vignette towards the corners.
    radial_wash(
        pm,
        w * 0.5,
        h * 0.5,
        far * 0.75,
        vec![
            GradientStop::new(0.0, with_alpha(theme.bg, 0.0)),
            GradientStop::new(0.65, with_alpha(theme.bg, 0.0)),
            GradientStop::new(1.0, with_alpha(theme.bg, 0.6)),
        ],
    );

    let scale = (w.min(h) * 0.26).clamp(120.0, 360.0);
    let emblem_y = h * 0.46;
    render_visor_bot_emblem(pm, w * 0.5, emblem_y, scale, theme.accent, theme.bg);

    let wordmark = "KIRI LINUX";
    let px = (scale * 0.2).clamp(16.0, 40.0);
    let tracking = px * 0.32;
    let tw = text_width(wordmark, px, tracking);
    let base = emblem_y + scale / 2.0 + px * 1.9;
    draw_text(
        pm,
        wordmark,
        w * 0.5 - tw / 2.0,
        base,
        px,
        theme.text,
        tracking,
    );

    let sub = state.display_name.to_uppercase();
    let sub_px = (px * 0.42).max(10.0);
    let sub_tracking = sub_px * 0.3;
    let sw = text_width(&sub, sub_px, sub_tracking);
    draw_text(
        pm,
        &sub,
        w * 0.5 - sw / 2.0,
        base + px * 1.3,
        sub_px,
        theme.muted,
        sub_tracking,
    );
}

// ---------------------------------------------------------------------------
// Top bar
// ---------------------------------------------------------------------------

/// Floating rounded top bar: emblem and workspaces on the left, slot, eBPF and clock on the right.
pub fn render_top_bar(width: u32, height: u32, state: &ShellState, clock_str: &str) -> Pixmap {
    let t = Theme::from(state);
    let mut pm = new_pixmap(width, height);
    let (w, h) = (pm.width() as f32, pm.height() as f32);

    let bar_h = (state.layout.bar_height_px as f32).min(h - 12.0).max(24.0);
    let top = 8.0_f32.min((h - bar_h).max(0.0));
    let x0 = 12.0;
    let pill_w = w - 24.0;
    let gap = state.layout.gaps_px.max(4) as f32;
    let radius = t.radius.min(bar_h / 2.0);
    card(&mut pm, x0, top, pill_w, bar_h, radius, t.surface, t.border);

    let cy = top + bar_h / 2.0;
    render_visor_bot_emblem(&mut pm, x0 + 22.0, cy, 28.0, hex(KIRI_MARK_YELLOW), t.surface);

    // Workspace pills (subtle rounded rectangles matching the Obsidian Control Center design).
    let pill_h = 26.0;
    let pill_y = cy - pill_h / 2.0;
    let mut x = x0 + 48.0;
    for (index, name) in state.workspaces.iter().enumerate() {
        let active = index == state.active_workspace;
        let label = ellipsize(name, 13.0, 160.0);
        let (fill, border, text) = if active {
            (Some(t.accent_soft), Some(with_alpha(t.accent, 0.85)), t.accent)
        } else {
            (Some(t.elevated), None, with_alpha(t.text, 0.78))
        };
        let width = draw_pill(
            &mut pm, x, pill_y, pill_h, &label, 13.0, fill, border, text, 11.0,
        );
        x += width + 8.0;
    }

    // Right cluster: translucent green SLOT pill, elevated eBPF pill, elevated clock pill.
    let slot_label = format!("SLOT {} \u{b7} RO", state.active_slot.to_uppercase());
    let ebpf_label = format!("eBPF {} drops", state.ebpf_drops);
    let items = [
        (
            slot_label,
            Some(with_alpha(t.success, 0.14)),
            Some(with_alpha(t.success, 0.35)),
            t.success,
        ),
        (ebpf_label, Some(t.elevated), None, t.text),
        (clock_str.to_string(), Some(t.elevated), None, t.text),
    ];
    let total: f32 = items
        .iter()
        .map(|(label, ..)| pill_width(label, 13.0, 11.0))
        .sum::<f32>()
        + gap * (items.len() as f32 - 1.0);
    let mut rx = x0 + pill_w - 10.0 - total;
    for (label, fill, border, text) in &items {
        let width = draw_pill(
            &mut pm, rx, pill_y, pill_h, label, 13.0, *fill, *border, *text, 11.0,
        );
        rx += width + gap;
    }
    pm
}

// ---------------------------------------------------------------------------
// Control Center, toast, dock
// ---------------------------------------------------------------------------

/// Control Center card: header, four status tiles, two sliders and the footer.
pub fn render_control_center(width: u32, height: u32, state: &ShellState) -> Pixmap {
    let t = Theme::from(state);
    let mut pm = new_pixmap(width, height);
    let (w, h) = (pm.width() as f32, pm.height() as f32);
    card(&mut pm, 0.0, 0.0, w, h, t.radius, t.surface, t.border);

    let pad = 16.0;
    let inner_w = w - pad * 2.0;

    // Header: hostname on the left, mTLS state on the right.
    draw_text(
        &mut pm,
        &ellipsize(&state.hostname, 15.0, inner_w * 0.6),
        pad,
        30.0,
        15.0,
        t.text,
        0.0,
    );
    let (mtls_label, mtls_color) = if state.mtls_ok {
        ("mTLS OK", t.success)
    } else {
        ("mTLS DOWN", t.danger)
    };
    let mw = text_width(mtls_label, 12.0, 0.0);
    let mx = w - pad - mw;
    draw_text(&mut pm, mtls_label, mx, 30.0, 12.0, mtls_color, 0.0);
    fill_circle(&mut pm, mx - 9.0, 26.0, 3.5, mtls_color);

    // Quick tiles, 2x2.
    let tile_w = (inner_w - 10.0) / 2.0;
    let tile_h = 58.0;
    let rows = [48.0_f32, 116.0];
    let wifi_on = !state.wifi_ssid.is_empty();
    let wg_on = matches!(
        state.wireguard_status.to_ascii_lowercase().as_str(),
        "up" | "connected" | "on" | "active"
    );
    let wifi_sub = if wifi_on {
        state.wifi_ssid.clone()
    } else {
        "Not connected".into()
    };
    let wg_sub = if state.wireguard_status.is_empty() {
        "Off".to_string()
    } else {
        state.wireguard_status.clone()
    };
    let tiles: [(&str, String, bool); 4] = [
        ("Wi-Fi (iwd)", wifi_sub, wifi_on),
        ("WireGuard", wg_sub, wg_on),
        (
            "eBPF Shield",
            format!("{} containers", state.ebpf_containers),
            true,
        ),
        ("Break-Glass", "Disabled".into(), false),
    ];
    for (index, (title, sub, active)) in tiles.iter().enumerate() {
        let x = pad + (index % 2) as f32 * (tile_w + 10.0);
        let y = rows[index / 2];
        if *active {
            card(&mut pm, x, y, tile_w, tile_h, 9.0, t.accent_soft, with_alpha(t.accent, 0.8));
        } else {
            card(&mut pm, x, y, tile_w, tile_h, 9.0, t.elevated, t.border);
        }
        draw_text(&mut pm, title, x + 12.0, y + 24.0, 13.0, t.text, 0.0);
        draw_text(
            &mut pm,
            &ellipsize(sub, 12.0, tile_w - 24.0),
            x + 12.0,
            y + 44.0,
            12.0,
            t.muted,
            0.0,
        );
    }

    // Inline single-row sliders: label left, horizontal bar middle, percent right.
    let sliders = [
        ("Bright", state.brightness_pct, 198.0_f32),
        ("Audio", state.audio_pct, 224.0),
    ];
    let track_x = pad + 64.0;
    let track_w = (inner_w - 110.0).max(40.0);
    for (label, pct, baseline_y) in sliders {
        let pct = pct.min(100);
        draw_text(&mut pm, label, pad, baseline_y, 12.0, t.muted, 0.0);
        let value = format!("{pct}%");
        let vw = text_width(&value, 12.0, 0.0);
        draw_text(&mut pm, &value, w - pad - vw, baseline_y, 12.0, t.text, 0.0);
        let track_y = baseline_y - 7.0;
        fill_rrect(&mut pm, track_x, track_y, track_w, 6.0, 3.0, t.border);
        let fill_w = track_w * f32::from(pct) / 100.0;
        if fill_w > 0.0 {
            fill_rrect(&mut pm, track_x, track_y, fill_w.max(6.0), 6.0, 3.0, t.accent);
        }
    }

    // Divider and footer.
    fill_rrect(&mut pm, pad, 244.0, inner_w, 1.0, 0.0, t.border);
    let action = "Next Theme";
    let aw = text_width(action, 12.0, 0.0);
    let footer_left = ellipsize(
        &format!("Slot {}: {}", state.active_slot, state.os_version),
        12.0,
        (inner_w - aw - 14.0).max(40.0),
    );
    draw_text(&mut pm, &footer_left, pad, 264.0, 12.0, t.muted, 0.0);
    draw_text(&mut pm, action, w - pad - aw, 264.0, 12.0, t.accent, 0.0);
    pm
}

/// Toast card: emblem badge, bold title, and up to two lines of muted body text.
pub fn render_toast(width: u32, height: u32, state: &ShellState) -> Pixmap {
    let t = Theme::from(state);
    let mut pm = new_pixmap(width, height);
    let (w, h) = (pm.width() as f32, pm.height() as f32);
    card(&mut pm, 0.0, 0.0, w, h, t.radius, t.surface, with_alpha(t.accent, 0.78));

    // Direct Visor Bot emblem in Kiri Yellow without a redundant square box behind it.
    let emblem_size = 44.0_f32.min(h - 24.0);
    render_visor_bot_emblem(
        &mut pm,
        38.0,
        h / 2.0 + 2.0,
        emblem_size,
        hex(KIRI_MARK_YELLOW),
        t.bg,
    );

    let tx = 72.0;
    let max_w = w - tx - 16.0;
    draw_text(
        &mut pm,
        &ellipsize(&state.toast_title, 15.0, max_w),
        tx,
        36.0,
        15.0,
        t.text,
        0.0,
    );
    for (index, line) in wrap_text(&state.toast_body, 12.0, max_w, 2)
        .iter()
        .enumerate()
    {
        draw_text(
            &mut pm,
            line,
            tx,
            56.0 + index as f32 * 16.0,
            12.0,
            t.muted,
            0.0,
        );
    }
    pm
}

/// Autohide dock: a centred pill with five app glyphs. The first app is the focused one.
pub fn render_dock(width: u32, height: u32, state: &ShellState) -> Pixmap {
    let t = Theme::from(state);
    let mut pm = new_pixmap(width, height);
    let (w, h) = (pm.width() as f32, pm.height() as f32);
    card(&mut pm, 0.0, 0.0, w, h, h / 2.0, t.surface, t.border);

    let slot = 46.0;
    let start = (w - slot * DOCK_APPS.len() as f32) / 2.0;
    for (index, app) in DOCK_APPS.iter().enumerate() {
        let cx = start + slot * index as f32 + slot / 2.0;
        let cy = h / 2.0;
        let focused = index == 0;
        let color = if focused {
            fill_rrect(
                &mut pm,
                cx - 18.0,
                cy - 18.0,
                36.0,
                36.0,
                12.0,
                t.accent_soft,
            );
            t.accent
        } else {
            t.muted
        };
        draw_dock_icon(&mut pm, app, cx, cy, color);
    }
    pm
}

fn draw_dock_icon(pm: &mut Pixmap, app: &str, cx: f32, cy: f32, color: Color) {
    let width = 1.6;
    match app {
        "Terminal" => {
            stroke_rrect(pm, cx - 11.0, cy - 9.0, 22.0, 18.0, 3.0, width, color);
            stroke_polyline(
                pm,
                &[(cx - 5.0, cy - 3.5), (cx - 2.0, cy), (cx - 5.0, cy + 3.5)],
                width,
                color,
            );
            stroke_polyline(
                pm,
                &[(cx + 1.0, cy + 3.5), (cx + 5.0, cy + 3.5)],
                width,
                color,
            );
        }
        "Files" => {
            stroke_rrect(pm, cx - 8.0, cy - 8.5, 8.0, 4.5, 1.5, width, color);
            stroke_rrect(pm, cx - 10.0, cy - 5.0, 20.0, 15.0, 2.5, width, color);
        }
        "Web" => {
            stroke_circle(pm, cx, cy, 9.0, width, color);
            // Meridian: a narrow ellipse, drawn as a 24-segment polyline.
            let meridian: Vec<(f32, f32)> = (0..=24)
                .map(|step| {
                    let angle = step as f32 / 24.0 * std::f32::consts::TAU;
                    (cx + 4.5 * angle.cos(), cy + 9.0 * angle.sin())
                })
                .collect();
            stroke_polyline(pm, &meridian, width, color);
            stroke_polyline(pm, &[(cx - 9.0, cy), (cx + 9.0, cy)], width, color);
        }
        "Deck" => {
            stroke_rrect(pm, cx - 9.0, cy - 9.0, 18.0, 5.0, 1.5, width, color);
            stroke_rrect(pm, cx - 9.0, cy - 2.5, 18.0, 5.0, 1.5, width, color);
            stroke_rrect(pm, cx - 9.0, cy + 4.0, 18.0, 5.0, 1.5, width, color);
        }
        _ => {
            // Settings: a ring with eight teeth.
            stroke_circle(pm, cx, cy, 5.5, width, color);
            for step in 0..8 {
                let angle = step as f32 * std::f32::consts::FRAC_PI_4;
                let (s, c) = angle.sin_cos();
                stroke_polyline(
                    pm,
                    &[(cx + c * 7.5, cy + s * 7.5), (cx + c * 9.5, cy + s * 9.5)],
                    2.0,
                    color,
                );
            }
        }
    }
}

fn stroke_polyline(pm: &mut Pixmap, points: &[(f32, f32)], width: f32, color: Color) {
    let mut pb = PathBuilder::new();
    for (index, (x, y)) in points.iter().enumerate() {
        if index == 0 {
            pb.move_to(*x, *y);
        } else {
            pb.line_to(*x, *y);
        }
    }
    if let Some(path) = pb.finish() {
        let stroke = Stroke {
            width,
            ..Stroke::default()
        };
        pm.stroke_path(
            &path,
            &paint_for(color),
            &stroke,
            Transform::identity(),
            None,
        );
    }
}

fn stroke_circle(pm: &mut Pixmap, cx: f32, cy: f32, r: f32, width: f32, color: Color) {
    if let Some(path) = PathBuilder::from_circle(cx, cy, r) {
        let stroke = Stroke {
            width,
            ..Stroke::default()
        };
        pm.stroke_path(
            &path,
            &paint_for(color),
            &stroke,
            Transform::identity(),
            None,
        );
    }
}

// ---------------------------------------------------------------------------
// Composite preview and PNG output
// ---------------------------------------------------------------------------

/// Background, top bar, and whichever overlays the state enables, in one pixmap.
pub fn render_composite_preview(
    width: u32,
    height: u32,
    state: &ShellState,
    clock_str: &str,
) -> Pixmap {
    let mut out = render_background(width, height, state);
    let bar = render_top_bar(width, TOP_BAR_HEIGHT, state, clock_str);
    blit(&mut out, &bar, 0, 0);

    let (w, h) = (out.width() as i32, out.height() as i32);
    if state.layout.show_control_center {
        let (cw, ch) = CONTROL_CENTER_SIZE;
        let card = render_control_center(cw, ch, state);
        blit(&mut out, &card, (w - cw as i32 - 16).max(0), 66);
    }
    if state.layout.show_toast {
        let (tw, th) = TOAST_SIZE;
        let toast = render_toast(tw, th, state);
        blit(&mut out, &toast, 16, (h - th as i32 - 20).max(0));
    }
    if state.layout.dock == "autohide" {
        let (dw, dh) = DOCK_SIZE;
        let dock = render_dock(dw, dh, state);
        blit(
            &mut out,
            &dock,
            ((w - dw as i32) / 2).max(0),
            (h - dh as i32 - 14).max(0),
        );
    }
    out
}

/// Write `pixmap` as an 8-bit RGBA PNG (unpremultiplied).
pub fn write_pixmap_png(pixmap: &Pixmap, path: &Path) -> io::Result<()> {
    fs::write(path, encode_png(pixmap)?)
}

/// Encode `pixmap` as PNG bytes.
pub fn encode_png(pixmap: &Pixmap) -> io::Result<Vec<u8>> {
    let (w, h) = (pixmap.width(), pixmap.height());
    let stride = w as usize * 4;
    let mut raw = Vec::with_capacity((stride + 1) * h as usize);
    for row in pixmap.data().chunks_exact(stride) {
        raw.push(0);
        for px in row.as_chunks::<4>().0 {
            let a = px[3];
            if a == 0 {
                raw.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                let unpremultiply =
                    |c: u8| ((u32::from(c) * 255 + u32::from(a) / 2) / u32::from(a)).min(255) as u8;
                raw.extend_from_slice(&[
                    unpremultiply(px[0]),
                    unpremultiply(px[1]),
                    unpremultiply(px[2]),
                    a,
                ]);
            }
        }
    }

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw)?;
    let compressed = encoder.finish()?;

    let mut out = Vec::with_capacity(compressed.len() + 128);
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    write_chunk(&mut out, b"IHDR", &ihdr);
    write_chunk(&mut out, b"IDAT", &compressed);
    write_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

fn write_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(&[kind, data]).to_be_bytes());
}

const CRC_TABLE: [u32; 256] = make_crc_table();

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
}

/// CRC-32 (IEEE) over the concatenation of `parts`.
fn crc32(parts: &[&[u8]]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for part in parts {
        for &byte in *part {
            crc = CRC_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize] ^ (crc >> 8);
        }
    }
    crc ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_known_values() {
        assert_eq!(crc32(&[b"IEND"]), 0xAE42_6082);
        assert_eq!(crc32(&[b"123456789"]), 0xCBF4_3926);
    }

    fn pixel(pm: &Pixmap, x: u32, y: u32) -> [u8; 4] {
        let offset = ((y * pm.width() + x) * 4) as usize;
        let d = pm.data();
        [d[offset], d[offset + 1], d[offset + 2], d[offset + 3]]
    }

    #[test]
    fn background_has_requested_size_and_is_opaque() {
        let state = ShellState::default();
        let pm = render_background(320, 200, &state);
        assert_eq!((pm.width(), pm.height()), (320, 200));
        assert_eq!(pixel(&pm, 0, 0)[3], 255);
    }

    #[test]
    fn top_bar_draws_the_green_slot_pill() {
        let state = ShellState::default();
        let pm = render_top_bar(1280, TOP_BAR_HEIGHT, &state, "23:30");
        // The right-hand SLOT pill sits inside the bar. Sample its interior: the success
        // colour (#3FB950) should dominate there.
        let found = (0..pm.width()).any(|x| {
            let p = pixel(&pm, x, 29);
            p[3] == 255 && p[1] > 150 && p[0] < 120 && p[2] < 120
        });
        assert!(found, "no green pill pixels found in the top bar");
    }

    #[test]
    fn overlays_render_nonempty_at_their_sizes() {
        let state = ShellState::default();
        let (cw, ch) = CONTROL_CENTER_SIZE;
        let cc = render_control_center(cw, ch, &state);
        assert_eq!((cc.width(), cc.height()), (cw, ch));
        assert!(cc.data().iter().any(|&b| b != 0));

        let (tw, th) = TOAST_SIZE;
        let toast = render_toast(tw, th, &state);
        assert_eq!((toast.width(), toast.height()), (tw, th));

        let (dw, dh) = DOCK_SIZE;
        let dock = render_dock(dw, dh, &state);
        assert_eq!((dock.width(), dock.height()), (dw, dh));
        assert!(dock.data().iter().any(|&b| b != 0));
    }

    #[test]
    fn wrap_text_limits_lines() {
        let lines = wrap_text(
            "one two three four five six seven eight nine ten eleven twelve thirteen fourteen",
            12.0,
            120.0,
            2,
        );
        assert!(lines.len() <= 2);
        assert!(lines.last().is_some_and(|l| l.ends_with("...")));
    }

    #[test]
    fn composite_preview_round_trips_through_png() {
        let state = ShellState::default();
        let pm = render_composite_preview(640, 400, &state, "12:34");
        let bytes = encode_png(&pm).expect("encode");
        assert_eq!(
            &bytes[..8],
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        );
        let decoded = Pixmap::decode_png(&bytes).expect("decode our own PNG");
        assert_eq!((decoded.width(), decoded.height()), (640, 400));
        assert_eq!(decoded.data(), pm.data());
    }
}
