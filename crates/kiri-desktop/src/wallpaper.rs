//! Procedural wallpaper: the Visor Bot emblem, `KIRI LINUX` lettering and four background styles,
//! rendered per pixel and encoded as a 24-bit RGB PNG. Pure Rust; the only dependency is `flate2`
//! for the zlib stream. Shapes use signed distance fields with one-pixel anti-aliasing, and a small
//! deterministic dither keeps the gradients free of banding.

use crate::theme::{Theme, parse_hex_rgb};
use flate2::{Compression, write::ZlibEncoder};
use kiri_node_config::WallpaperStyle;
use std::io::Write;

type Rgb = [f32; 3];
type Point = (f32, f32);
type Polyline = [Point; 3];

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];

// Emblem layout sizing, in units of the shorter screen side (`m`).
const HEAD_HY: f32 = 0.088;
const CHIN_GAP: f32 = 0.022;
const CHIN_HY: f32 = 0.009;
/// Vertical distance from the chin bar's bottom edge to the top of the lettering.
const TEXT_GAP: f32 = 0.042;
/// Vertical extent of the emblem block (head top to chin bottom) plus the lettering gap.
const GROUP_ABOVE_TEXT: f32 = 2.0 * HEAD_HY + CHIN_GAP + CHIN_HY + TEXT_GAP;
/// Lettering is 5x7 cells; `LETTER_ADVANCE` includes 3 cells of tracking.
const GLYPH_W: f32 = 5.0;
const GLYPH_H: f32 = 7.0;
const LETTER_ADVANCE: f32 = 8.0;
const WORD_GAP: f32 = 6.0;
/// Horizon position for the amber horizon style, as a fraction of the height.
const HORIZON: f32 = 0.80;

/// Renders the wallpaper as PNG bytes. `width` and `height` are clamped to at least 1 pixel.
/// Callers validate the size range; colors come from the theme's palette (invalid hex falls back to black).
pub fn render_wallpaper_png(theme: &Theme, style: WallpaperStyle, width: u32, height: u32) -> Vec<u8> {
    let width = width.max(1);
    let height = height.max(1);
    let scene = Scene::new(theme, style, width, height);
    let row_bytes = width as usize * 3;
    let mut raw = Vec::with_capacity(height as usize * (row_bytes + 1));
    for y in 0..height {
        raw.push(0); // PNG filter type 0 (none) for every scanline.
        for x in 0..width {
            let color = scene.shade(x as f32 + 0.5, y as f32 + 0.5);
            raw.extend_from_slice(&to_bytes(color, x, y));
        }
    }
    encode_png(width, height, &raw)
}

struct Scene {
    style: WallpaperStyle,
    w: f32,
    h: f32,
    /// Shorter side; all emblem geometry scales with it.
    m: f32,
    bg: Rgb,
    surface: Rgb,
    muted: Rgb,
    accent: Rgb,
    accent_soft: Rgb,
    /// Emblem center x and head center y, in pixels.
    cx: f32,
    head_cy: f32,
    /// Lettering: pixel size of one cell, top-left origin, and glyph placements in cell units.
    cell: f32,
    text_x: f32,
    text_y: f32,
    text_cells_w: f32,
    glyphs: Vec<(f32, [&'static str; 7])>,
    /// Circuit traces as three-point polylines, plus node dots at their joints.
    traces: Vec<Polyline>,
    nodes: Vec<Point>,
}

impl Scene {
    fn new(theme: &Theme, style: WallpaperStyle, width: u32, height: u32) -> Self {
        let w = width as f32;
        let h = height as f32;
        let m = w.min(h);
        let palette = &theme.palette;
        let cell = (m / 360.0).max(1.4);
        let group_h = GROUP_ABOVE_TEXT * m + GLYPH_H * cell;
        let head_cy = (h - group_h) / 2.0 + HEAD_HY * m;
        let (glyphs, text_cells_w) = layout_text("KIRI LINUX");
        let text_y = head_cy + (HEAD_HY + CHIN_GAP + CHIN_HY + TEXT_GAP) * m;
        let (traces, nodes) = circuit_traces(w / 2.0, head_cy, m);

        Self {
            style,
            w,
            h,
            m,
            bg: rgb(&palette.bg),
            surface: rgb(&palette.surface),
            muted: rgb(&palette.muted),
            accent: rgb(&palette.accent),
            accent_soft: rgb(&palette.accent_soft),
            cx: w / 2.0,
            head_cy,
            cell,
            text_x: w / 2.0 - text_cells_w * cell / 2.0,
            text_y,
            text_cells_w,
            glyphs,
            traces,
            nodes,
        }
    }

    fn shade(&self, x: f32, y: f32) -> Rgb {
        let mut c = match self.style {
            WallpaperStyle::AmberHorizon => self.horizon_background(y),
            _ => self.plain_background(x, y),
        };
        match self.style {
            WallpaperStyle::VisorEmblem | WallpaperStyle::AmberHorizon => {}
            WallpaperStyle::VisorCircuit => self.circuits(&mut c, x, y),
            WallpaperStyle::MinimalGrid => self.grid(&mut c, x, y),
        }
        self.emblem(&mut c, x, y);
        self.lettering(&mut c, x, y);
        c
    }

    fn plain_background(&self, x: f32, y: f32) -> Rgb {
        let v = y / self.h;
        let mut c = lerp(self.bg, self.surface, 0.35 * smoothstep(0.0, 1.0, v));
        // Subtle warm ambient radial glow from upper-left toward center, matching the Visor Bot studio aesthetic.
        let reach = 0.72 * self.w.max(self.h);
        glow(&mut c, x, y, self.w * 0.24, self.h * 0.26, reach, self.accent, 0.13);
        glow(&mut c, x, y, self.cx, self.head_cy, 0.42 * self.m, self.accent, 0.05);
        c
    }

    fn horizon_background(&self, y: f32) -> Rgb {
        let horizon_y = HORIZON * self.h;
        let mut c = if y < horizon_y {
            let t = (y / horizon_y).clamp(0.0, 1.0);
            let warm = smoothstep(0.35, 1.0, t);
            lerp(lerp(self.bg, self.surface, t * 0.5), self.accent_soft, warm * 0.85)
        } else {
            let t = ((y - horizon_y) / (self.h - horizon_y)).clamp(0.0, 1.0);
            lerp(self.accent_soft, self.surface, smoothstep(0.0, 1.0, t))
        };
        // Sun-line glow along the horizon: a tight core and a wide bloom.
        let core = (-((y - horizon_y) / (0.012 * self.h)).powi(2)).exp();
        let bloom = (-((y - horizon_y) / (0.16 * self.h)).powi(2)).exp();
        over(&mut c, self.accent, 0.55 * core + 0.16 * bloom);
        c
    }

    /// Thin precision traces radiating from the emblem, each with a node dot at its joints.
    fn circuits(&self, c: &mut Rgb, x: f32, y: f32) {
        let width = (self.m / 900.0).max(1.0);
        let center_d = ((x - self.cx).powi(2) + (y - self.head_cy).powi(2)).sqrt();
        let fade = 1.0 - smoothstep(0.25 * self.m, 0.95 * self.m, center_d);
        if fade <= 0.0 {
            return;
        }
        let mut best = f32::MAX;
        for trace in &self.traces {
            for pair in trace.windows(2) {
                best = best.min(segment_distance(x, y, pair[0], pair[1]));
            }
        }
        over(c, self.accent, coverage(best - width * 0.5) * 0.26 * fade);
        let dot_r = (self.m / 420.0).max(1.8);
        for &(nx, ny) in &self.nodes {
            let d = ((x - nx).powi(2) + (y - ny).powi(2)).sqrt();
            over(c, self.accent, coverage(d - dot_r) * 0.55 * fade);
        }
    }

    /// Architectural dot grid with four corner crosshair ticks.
    fn grid(&self, c: &mut Rgb, x: f32, y: f32) {
        let spacing = self.m / 22.0;
        let radius = (self.m / 700.0).max(1.0);
        let gx = (x / spacing).round() * spacing;
        let gy = (y / spacing).round() * spacing;
        let dist = ((x - gx).powi(2) + (y - gy).powi(2)).sqrt();
        let center_d = ((x - self.w / 2.0).powi(2) + (y - self.h / 2.0).powi(2)).sqrt();
        let fade = 0.35 + 0.65 * (1.0 - smoothstep(0.3 * self.w.max(self.h), 0.75 * self.w.max(self.h), center_d));
        over(c, self.muted, coverage(dist - radius) * 0.32 * fade);

        let inset = (0.05 * self.m).max(24.0);
        let arm = 0.022 * self.m;
        let tick = (self.m / 900.0).max(1.0) * 0.75;
        for (px, py) in [(inset, inset), (self.w - inset, inset), (inset, self.h - inset), (self.w - inset, self.h - inset)] {
            let d = segment_distance(x, y, (px - arm, py), (px + arm, py)).min(segment_distance(x, y, (px, py - arm), (px, py + arm)));
            over(c, self.muted, coverage(d - tick) * 0.6);
        }
    }

    /// Visor Bot (Emblem G): exact skewed geometry from assets/kiri-linux-logo.svg rendered
    /// as a subtle matte watermark in the active theme's accent palette.
    fn emblem(&self, c: &mut Rgb, x: f32, y: f32) {
        // Map screen coordinates into the 64x64 SVG logo coordinate space with inverse skewX(-10deg).
        let scale = self.m * 0.28;
        let k = 64.0 / scale;
        let ly = (y - self.head_cy) * k + 24.0;
        let lx_screen = (x - self.cx) * k + 24.0;
        // Inverse of x' = x - tan(10deg) * y  =>  x = x' + tan(10deg) * y
        let skew_t = 0.176_326_98_f32;
        let lx = lx_screen + skew_t * ly;

        let aa = k.max(0.12);
        let cov = |d: f32| (0.5 - d / aa).clamp(0.0, 1.0);

        // Head: rect x=6..50 (cx=28, hx=22), y=4..40 (cy=22, hy=18), rx=10
        let d_head = sd_round_box(lx, ly, 28.0, 22.0, 22.0, 18.0, 10.0);
        // Visor cutout: rect x=17..43 (cx=30, hx=13), y=16..28 (cy=22, hy=6), rx=6
        let d_visor = sd_round_box(lx, ly, 30.0, 22.0, 13.0, 6.0, 6.0);
        // Eyes: circles (24, 22) and (36, 22), r=2.6
        let d_eye_l = ((lx - 24.0).powi(2) + (ly - 22.0).powi(2)).sqrt() - 2.6;
        let d_eye_r = ((lx - 36.0).powi(2) + (ly - 22.0).powi(2)).sqrt() - 2.6;
        let d_eyes = d_eye_l.min(d_eye_r);
        // Chin bar: rect x=14..42 (cx=28, hx=14), y=44..48 (cy=46, hy=2), rx=2
        let d_chin = sd_round_box(lx, ly, 28.0, 46.0, 14.0, 2.0, 2.0);

        let head_cov = cov(d_head);
        let visor_cov = cov(d_visor);
        let eyes_cov = cov(d_eyes);
        let chin_cov = cov(d_chin);

        // Refined watermark opacity so windows and widgets pop cleanly on top.
        let body_alpha = (head_cov * (1.0 - visor_cov * 0.88) + eyes_cov * 0.85).clamp(0.0, 1.0);
        if body_alpha > 0.0 {
            over(c, self.accent, body_alpha * 0.24);
        }
        if chin_cov > 0.0 {
            over(c, self.accent, chin_cov * 0.14);
        }
    }

    /// Draws `KIRI LINUX` with 4x4 supersampling for anti-aliased cell edges.
    fn lettering(&self, c: &mut Rgb, x: f32, y: f32) {
        let cell = self.cell;
        let left = self.text_x;
        let top = self.text_y;
        if x < left - cell || x > left + (self.text_cells_w + 1.0) * cell || y < top - cell || y > top + (GLYPH_H + 1.0) * cell {
            return;
        }
        let mut hits = 0u32;
        for sy in 0..4 {
            for sx in 0..4 {
                let px = x - 0.5 + (sx as f32 + 0.5) / 4.0;
                let py = y - 0.5 + (sy as f32 + 0.5) / 4.0;
                let u = (px - left) / cell;
                let v = (py - top) / cell;
                if self.glyph_lit(u, v) {
                    hits += 1;
                }
            }
        }
        if hits > 0 {
            over(c, self.muted, hits as f32 / 16.0 * 0.65);
        }
    }

    fn glyph_lit(&self, u: f32, v: f32) -> bool {
        if !(0.0..GLYPH_H).contains(&v) {
            return false;
        }
        for (gx, rows) in &self.glyphs {
            let lu = u - gx;
            if (0.0..GLYPH_W).contains(&lu) {
                let row = rows[v as usize].as_bytes();
                if row[lu as usize] == b'#' {
                    return true;
                }
            }
        }
        false
    }
}

/// Places each letter of `text` on a 5x7 grid with tracking. Returns glyph origins in cell units
/// and the total width in cells.
fn layout_text(text: &str) -> (Vec<(f32, [&'static str; 7])>, f32) {
    let mut x = 0.0_f32;
    let mut out = Vec::new();
    let mut last_end = 0.0_f32;
    for ch in text.chars() {
        if ch == ' ' {
            x += WORD_GAP;
            continue;
        }
        out.push((x, glyph(ch)));
        last_end = x + GLYPH_W;
        x += LETTER_ADVANCE;
    }
    (out, last_end)
}

fn glyph(ch: char) -> [&'static str; 7] {
    match ch {
        'K' => ["#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#"],
        'I' => ["#####", "..#..", "..#..", "..#..", "..#..", "..#..", "#####"],
        'R' => ["####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"],
        'L' => ["#....", "#....", "#....", "#....", "#....", "#....", "#####"],
        'N' => ["#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#", "#...#"],
        'U' => ["#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."],
        'X' => ["#...#", "#...#", ".#.#.", "..#..", ".#.#.", "#...#", "#...#"],
        _ => [".....", ".....", ".....", ".....", ".....", ".....", "....."],
    }
}

/// Builds two rings of radiating traces: a radial stub, a 90-degree jog and node dots at the joints.
fn circuit_traces(cx: f32, cy: f32, m: f32) -> (Vec<Polyline>, Vec<Point>) {
    let mut traces = Vec::new();
    let mut nodes = Vec::new();
    let d = std::f32::consts::FRAC_1_SQRT_2;
    let directions: [Point; 8] = [(0.0, -1.0), (d, -d), (1.0, 0.0), (d, d), (0.0, 1.0), (-d, d), (-1.0, 0.0), (-d, -d)];
    for (start, jog) in [(0.24 * m, 0.22 * m), (0.38 * m, 0.42 * m)] {
        for (dx, dy) in directions {
            // Jog direction: horizontal for vertical rays, vertical for horizontal rays, horizontal for diagonals.
            let (jx, jy) = if dx.abs() < 0.5 {
                (1.0, 0.0)
            } else if dy.abs() < 0.5 {
                (0.0, 1.0)
            } else {
                (dx.signum(), 0.0)
            };
            let p0 = (cx + dx * start, cy + dy * start);
            let p1 = (p0.0 + dx * 0.10 * m, p0.1 + dy * 0.10 * m);
            let p2 = (p1.0 + jx * jog, p1.1 + jy * jog);
            traces.push([p0, p1, p2]);
            nodes.push(p1);
            nodes.push(p2);
        }
    }
    (traces, nodes)
}

fn sd_round_box(px: f32, py: f32, cx: f32, cy: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - (hx - r);
    let qy = (py - cy).abs() - (hy - r);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
}

fn segment_distance(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let (abx, aby) = (b.0 - a.0, b.1 - a.1);
    let (apx, apy) = (px - a.0, py - a.1);
    let len2 = abx * abx + aby * aby;
    let t = if len2 > 0.0 { ((apx * abx + apy * aby) / len2).clamp(0.0, 1.0) } else { 0.0 };
    let (dx, dy) = (apx - abx * t, apy - aby * t);
    (dx * dx + dy * dy).sqrt()
}

/// Anti-aliased coverage for a signed distance: 1 inside, 0 outside, a one-pixel ramp at the edge.
fn coverage(d: f32) -> f32 {
    (0.5 - d).clamp(0.0, 1.0)
}

fn smoothstep(edge0: f32, edge1: f32, x: f32) -> f32 {
    let t = ((x - edge0) / (edge1 - edge0)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn lerp(a: Rgb, b: Rgb, t: f32) -> Rgb {
    [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]
}

/// Source-over blend of `src` onto `dst` with alpha `a`.
fn over(dst: &mut Rgb, src: Rgb, a: f32) {
    let a = a.clamp(0.0, 1.0);
    if a <= 0.0 {
        return;
    }
    for (d, s) in dst.iter_mut().zip(src) {
        *d += (s - *d) * a;
    }
}

/// Quadratic radial falloff: `strength` at the center, zero at `radius`.
#[allow(clippy::too_many_arguments)]
fn glow(c: &mut Rgb, x: f32, y: f32, gx: f32, gy: f32, radius: f32, color: Rgb, strength: f32) {
    let t = (((x - gx).powi(2) + (y - gy).powi(2)).sqrt() / radius).min(1.0);
    over(c, color, strength * (1.0 - t) * (1.0 - t));
}

fn rgb(hex: &str) -> Rgb {
    match parse_hex_rgb(hex) {
        Some([r, g, b]) => [f32::from(r) / 255.0, f32::from(g) / 255.0, f32::from(b) / 255.0],
        None => [0.0, 0.0, 0.0],
    }
}

/// Converts a color in 0..1 to bytes, adding +-0.5 LSB triangular dither so smooth gradients do not band.
fn to_bytes(c: Rgb, x: u32, y: u32) -> [u8; 3] {
    let mut out = [0u8; 3];
    for (i, channel) in c.iter().enumerate() {
        let noise = hash_unit(x, y, i as u32 * 2) + hash_unit(x, y, i as u32 * 2 + 1) - 1.0;
        let v = (channel * 255.0 + noise * 0.5).round().clamp(0.0, 255.0);
        out[i] = v as u8;
    }
    out
}

/// Deterministic hash of a pixel position and salt, mapped to 0..1.
fn hash_unit(x: u32, y: u32, salt: u32) -> f32 {
    let mut h = x.wrapping_mul(0x9E37_79B1) ^ y.wrapping_mul(0x85EB_CA77) ^ salt.wrapping_mul(0xC2B2_AE3D);
    h ^= h >> 15;
    h = h.wrapping_mul(0x2C1B_3C6D);
    h ^= h >> 12;
    h = h.wrapping_mul(0x297A_2D39);
    h ^= h >> 15;
    h as f32 / u32::MAX as f32
}

const CRC_TABLE: [u32; 256] = build_crc_table();

const fn build_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
}

/// CRC-32 (ISO 3309, as used by PNG) over the concatenation of `parts`.
fn crc32(parts: &[&[u8]]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for part in parts {
        for &b in *part {
            c = CRC_TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
        }
    }
    c ^ 0xFFFF_FFFF
}

fn write_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(&[kind, data]).to_be_bytes());
}

/// Encodes 8-bit RGB scanlines (each prefixed by its filter byte) as a PNG file.
fn encode_png(width: u32, height: u32, scanlines: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    // Writes to a Vec cannot fail.
    encoder.write_all(scanlines).expect("zlib write to Vec");
    let idat = encoder.finish().expect("zlib finish to Vec");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    // Bit depth 8, color type 2 (RGB), compression 0, filter 0, no interlace.
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);

    let mut out = Vec::with_capacity(idat.len() + 64);
    out.extend_from_slice(&PNG_SIGNATURE);
    write_chunk(&mut out, b"IHDR", &ihdr);
    write_chunk(&mut out, b"IDAT", &idat);
    write_chunk(&mut out, b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::builtin_themes;
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    fn theme(name: &str) -> Theme {
        builtin_themes().into_iter().find(|t| t.name == name).unwrap()
    }

    fn decode(png: &[u8]) -> (u32, u32, Vec<u8>) {
        assert_eq!(&png[..8], &PNG_SIGNATURE);
        assert_eq!(&png[12..16], b"IHDR");
        let width = u32::from_be_bytes(png[16..20].try_into().unwrap());
        let height = u32::from_be_bytes(png[20..24].try_into().unwrap());
        assert_eq!(&png[24..29], &[8, 2, 0, 0, 0]);
        let idat_len = u32::from_be_bytes(png[33..37].try_into().unwrap()) as usize;
        assert_eq!(&png[37..41], b"IDAT");
        let mut raw = Vec::new();
        ZlibDecoder::new(&png[41..41 + idat_len]).read_to_end(&mut raw).unwrap();
        let iend = &png[png.len() - 12..];
        assert_eq!(&iend[4..8], b"IEND");
        (width, height, raw)
    }

    #[test]
    fn crc_matches_known_values() {
        assert_eq!(crc32(&[b"IEND"]), 0xAE42_6082);
        assert_eq!(crc32(&[b"123456789"]), 0xCBF4_3926);
    }

    #[test]
    fn every_style_renders_a_valid_rgb_png() {
        let t = theme("obsidian-amber");
        for style in WallpaperStyle::ALL {
            let png = render_wallpaper_png(&t, style, 96, 64);
            let (w, h, raw) = decode(&png);
            assert_eq!((w, h), (96, 64), "{style:?}");
            assert_eq!(raw.len(), 64 * (96 * 3 + 1), "{style:?}");
            assert!(raw.chunks(96 * 3 + 1).all(|row| row[0] == 0), "filter byte must be 0");
        }
    }

    #[test]
    fn emblem_and_lettering_draw_bright_pixels_over_background() {
        let t = theme("obsidian-amber");
        let (w, h) = (320u32, 240u32);
        let png = render_wallpaper_png(&t, WallpaperStyle::VisorEmblem, w, h);
        let (_, _, raw) = decode(&png);
        let pixel = |x: u32, y: u32| {
            let i = y as usize * (w as usize * 3 + 1) + 1 + x as usize * 3;
            [raw[i], raw[i + 1], raw[i + 2]]
        };
        // Center of the eye row is inside the glowing eyes: at least one bright (text-or-accent) pixel.
        let max_luma = (0..h).flat_map(|y| (0..w).map(move |x| (x, y))).map(|(x, y)| {
            let p = pixel(x, y);
            u32::from(p[0]) + u32::from(p[1]) + u32::from(p[2])
        });
        assert!(max_luma.max().unwrap() > 160, "emblem or lettering should stand out over dark obsidian base");
        // Corners stay dark: the background is an obsidian base.
        assert!(pixel(2, 2).iter().all(|&v| v < 90), "corner {:?}", pixel(2, 2));
    }

    #[test]
    fn kyoto_light_stays_light_and_horizon_style_warms_the_horizon() {
        let light = theme("kyoto-light");
        let png = render_wallpaper_png(&light, WallpaperStyle::VisorEmblem, 64, 64);
        let (_, _, raw) = decode(&png);
        assert!(raw[1] > 180, "light background should stay bright");

        let dark = theme("obsidian-amber");
        let png = render_wallpaper_png(&dark, WallpaperStyle::AmberHorizon, 64, 64);
        let (_, _, raw) = decode(&png);
        let row = |y: usize| {
            let start = y * (64 * 3 + 1) + 1;
            (raw[start..start + 3].to_vec(), y)
        };
        let (near_horizon, _) = row((HORIZON * 64.0) as usize);
        let (top, _) = row(0);
        let warmth = |p: &[u8]| i32::from(p[0]) - i32::from(p[2]);
        assert!(warmth(&near_horizon) > warmth(&top), "horizon should be warmer than the sky");
    }

    #[test]
    fn grid_and_circuit_styles_render_at_tiny_and_large_sizes() {
        let t = theme("rose-pine");
        for (w, h) in [(1, 1), (7, 300), (300, 7), (200, 120)] {
            for style in [WallpaperStyle::VisorCircuit, WallpaperStyle::MinimalGrid] {
                let (rw, rh, raw) = decode(&render_wallpaper_png(&t, style, w, h));
                assert_eq!((rw, rh), (w, h));
                assert_eq!(raw.len(), (h as usize) * (w as usize * 3 + 1));
            }
        }
    }

    #[test]
    fn lettering_layout_is_tracked_and_centered() {
        let (glyphs, width) = layout_text("KIRI LINUX");
        assert_eq!(glyphs.len(), 9);
        assert_eq!(glyphs[0].0, 0.0);
        assert_eq!(width, 70.0 + GLYPH_W);
    }
}
