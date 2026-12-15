//! Pure-Rust Linux Framebuffer (`/dev/fb0`) Graphical Boot Installer UI (Red Hat Anaconda style).
//!
//! Draws a smooth, anti-aliased graphical mouse + keyboard installer straight to `/dev/fb0`
//! with **zero X11, zero Wayland, zero GTK, and zero browser engine**:
//! - Bundled anti-aliased TrueType fonts (`Instrument Sans` + `JetBrains Mono`) rasterized by `fontdue`.
//! - Signed-distance-field (SDF) anti-aliased rounded corners, circles, and Kiri Yellow (`#E0B420`)
//!   Visor Bot brand mark.
//! - Kiri Blue (`#0D6EFD`) primary buttons, active step rail, and selection highlights.
//! - Real graphical mouse pointer (`/dev/input/mice`) + keyboard input (`/dev/tty0`), with
//!   automatic fallback to the ANSI `/dev/tty0` TUI on headless serial consoles.

use crate::fleet::FleetHudState;
use crate::installer::{Action, InstallStep, InstallerState, Key, NetworkMode, WorkloadMode};
use fontdue::{Font, FontSettings};
use kiri_node_proto::{BootState, NodeStatus};
use std::net::Ipv4Addr;
use std::sync::OnceLock;

const FONT_SANS_MED_BYTES: &[u8] = include_bytes!("../assets/fonts/InstrumentSans-Medium.ttf");
const FONT_SANS_BOLD_BYTES: &[u8] = include_bytes!("../assets/fonts/InstrumentSans-SemiBold.ttf");
const FONT_MONO_BYTES: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-SemiBold.ttf");

struct FontKit {
    sans_med: Font,
    sans_bold: Font,
    mono: Font,
}

fn fonts() -> &'static FontKit {
    static KIT: OnceLock<FontKit> = OnceLock::new();
    KIT.get_or_init(|| FontKit {
        sans_med: Font::from_bytes(FONT_SANS_MED_BYTES, FontSettings::default())
            .expect("bundled InstrumentSans-Medium.ttf"),
        sans_bold: Font::from_bytes(FONT_SANS_BOLD_BYTES, FontSettings::default())
            .expect("bundled InstrumentSans-SemiBold.ttf"),
        mono: Font::from_bytes(FONT_MONO_BYTES, FontSettings::default())
            .expect("bundled JetBrainsMono-SemiBold.ttf"),
    })
}

/// Font face selector for anti-aliased text rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Face {
    SansMed,
    SansBold,
    Mono,
}

// Kiri signature palette (0x00RRGGBB)
const COL_BG: u32 = 0x000F_1419;
const COL_SIDE: u32 = 0x0012_1920;
const COL_SURFACE: u32 = 0x0017_1D24;
const COL_SURFACE_2: u32 = 0x001E_252D;
const COL_LINE: u32 = 0x002A_313A;
const COL_LINE_STRONG: u32 = 0x0036_404C;
const COL_INK: u32 = 0x00F2_F0EB;
const COL_TEXT_2: u32 = 0x00C9_CDD2;
const COL_MUTED: u32 = 0x0098_A1AC;
const COL_BLUE: u32 = 0x000D_6EFD;
const COL_BLUE_SOFT: u32 = 0x0013_2845;
const COL_BLUE_LIGHT: u32 = 0x006E_A8FE;
const COL_YELLOW: u32 = 0x00E0_B420;
const COL_MOSS: u32 = 0x003F_B68B;
const COL_MOSS_SOFT: u32 = 0x0011_291F;
const COL_CRIT: u32 = 0x00F8_7171;
const COL_CRIT_SOFT: u32 = 0x002B_1415;
const COL_WHITE: u32 = 0x00FF_FFFF;
const COL_BLACK: u32 = 0x0007_0B10;

/// Clickable UI region recorded during each frame render.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClickTarget {
    Step(InstallStep),
    Disk(usize),
    NetMode(NetworkMode),
    Workload(WorkloadMode),
    Back,
    Next,
    Reboot,
}

#[derive(Debug, Clone, Copy)]
pub struct HitRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub target: ClickTarget,
}

impl HitRect {
    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

/// 2D RGB32 software canvas for rendering directly to `/dev/fb0` (or exporting PPM in tests).
#[derive(Debug, Clone)]
pub struct Canvas {
    pub w: usize,
    pub h: usize,
    pub pixels: Vec<u32>,
    pub hits: Vec<HitRect>,
}

#[inline]
fn blend_rgb(bg: u32, fg: u32, alpha: u8) -> u32 {
    if alpha == 0 {
        return bg;
    }
    if alpha == 255 {
        return fg;
    }
    let a = u32::from(alpha);
    let inv = 255 - a;
    let r = (((fg >> 16) & 0xff) * a + ((bg >> 16) & 0xff) * inv + 127) / 255;
    let g = (((fg >> 8) & 0xff) * a + ((bg >> 8) & 0xff) * inv + 127) / 255;
    let b = ((fg & 0xff) * a + (bg & 0xff) * inv + 127) / 255;
    (r << 16) | (g << 8) | b
}

impl Canvas {
    pub fn new(w: usize, h: usize) -> Self {
        Self {
            w,
            h,
            pixels: vec![COL_BG; w * h],
            hits: Vec::with_capacity(32),
        }
    }

    pub fn clear(&mut self, color: u32) {
        self.pixels.fill(color);
        self.hits.clear();
    }

    #[inline]
    pub fn put_pixel(&mut self, x: i32, y: i32, color: u32) {
        if x >= 0 && y >= 0 && (x as usize) < self.w && (y as usize) < self.h {
            self.pixels[(y as usize) * self.w + (x as usize)] = color;
        }
    }

    #[inline]
    pub fn blend_pixel(&mut self, x: i32, y: i32, color: u32, alpha: u8) {
        if alpha == 0 || x < 0 || y < 0 || (x as usize) >= self.w || (y as usize) >= self.h {
            return;
        }
        let idx = (y as usize) * self.w + (x as usize);
        self.pixels[idx] = blend_rgb(self.pixels[idx], color, alpha);
    }

    pub fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        let x0 = x.max(0) as usize;
        let y0 = y.max(0) as usize;
        let x1 = (x + w).min(self.w as i32).max(0) as usize;
        let y1 = (y + h).min(self.h as i32).max(0) as usize;
        for row in y0..y1 {
            let start = row * self.w + x0;
            self.pixels[start..row * self.w + x1].fill(color);
        }
    }

    /// SDF anti-aliased rounded rectangle with optional smooth 1px border.
    #[allow(clippy::too_many_arguments)]
    pub fn fill_rounded_rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, fill: u32, border: Option<u32>) {
        if w <= 0 || h <= 0 {
            return;
        }
        let r = (r as f32).min(w as f32 * 0.5).min(h as f32 * 0.5).max(0.0);
        let half_w = w as f32 * 0.5;
        let half_h = h as f32 * 0.5;
        let cx = x as f32 + half_w;
        let cy = y as f32 + half_h;
        let bx = half_w - r;
        let by = half_h - r;

        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(self.w as i32);
        let y1 = (y + h).min(self.h as i32);

        for py in y0..y1 {
            let dy = ((py as f32 + 0.5) - cy).abs() - by;
            for px in x0..x1 {
                let dx = ((px as f32 + 0.5) - cx).abs() - bx;
                let qx = dx.max(0.0);
                let qy = dy.max(0.0);
                let dist = (qx * qx + qy * qy).sqrt() + dx.max(dy).min(0.0) - r;
                if dist > 0.75 {
                    continue;
                }
                let outer_cov = (0.5 - dist).clamp(0.0, 1.0);
                if let Some(bc) = border {
                    let inner_cov = (-0.5 - dist).clamp(0.0, 1.0);
                    let border_cov = (outer_cov - inner_cov).clamp(0.0, 1.0);
                    if inner_cov > 0.0 {
                        self.blend_pixel(px, py, fill, (inner_cov * 255.0) as u8);
                    }
                    if border_cov > 0.0 {
                        self.blend_pixel(px, py, bc, (border_cov * 255.0) as u8);
                    }
                } else {
                    self.blend_pixel(px, py, fill, (outer_cov * 255.0) as u8);
                }
            }
        }
    }

    /// SDF anti-aliased filled circle.
    pub fn draw_circle(&mut self, cx: i32, cy: i32, r: i32, color: u32) {
        let rf = r as f32;
        let pad = r + 2;
        for dy in -pad..=pad {
            for dx in -pad..=pad {
                let dist = ((dx * dx + dy * dy) as f32).sqrt() - rf;
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(cx + dx, cy + dy, color, (cov * 255.0) as u8);
                }
            }
        }
    }

    /// Draws the signature Kiri Yellow Visor Bot logo natively with smooth SDF edges.
    pub fn draw_kiri_logo(&mut self, x: i32, y: i32, size: i32) {
        let s = size.max(20);
        let head_h = (s * 54) / 100;
        let head_w = (s * 78) / 100;
        let hx = x + (s - head_w) / 2;
        let hy = y + (s * 12) / 100;
        self.fill_rounded_rect(hx, hy, head_w, head_h, s / 5, COL_YELLOW, None);

        let vw = (head_w * 58) / 100;
        let vh = (head_h * 42) / 100;
        let vx = hx + (head_w - vw) / 2;
        let vy = hy + (head_h - vh) / 2;
        self.fill_rounded_rect(vx, vy, vw, vh, vh / 2, COL_BG, None);

        let er = (vh / 4).max(2);
        self.draw_circle(vx + vw / 3, vy + vh / 2, er, COL_YELLOW);
        self.draw_circle(vx + (vw * 2) / 3, vy + vh / 2, er, COL_YELLOW);

        let bw = (s * 62) / 100;
        let bh = ((s * 11) / 100).max(3);
        let bx = x + (s - bw) / 2;
        let by = hy + head_h + (s * 10) / 100;
        self.fill_rounded_rect(bx, by, bw, bh, bh / 2, COL_YELLOW, None);
    }

    /// Measures the pixel width of `text` rendered in `face` at `px_size`.
    pub fn measure_text(&self, text: &str, face: Face, px_size: f32) -> i32 {
        let font = match face {
            Face::SansMed => &fonts().sans_med,
            Face::SansBold => &fonts().sans_bold,
            Face::Mono => &fonts().mono,
        };
        let mut width = 0.0f32;
        let mut prev: Option<char> = None;
        for ch in text.chars() {
            if let Some(p) = prev
                && let Some(kern) = font.horizontal_kern(p, ch, px_size)
            {
                width += kern;
            }
            width += font.metrics(ch, px_size).advance_width;
            prev = Some(ch);
        }
        width.ceil() as i32
    }

    /// Draws text clipped with `...` so long values never overflow narrow 800x600 framebuffers.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text_clipped(&mut self, x: i32, y: i32, max_w: i32, text: &str, color: u32, face: Face, px_size: f32) {
        if max_w <= 12 {
            return;
        }
        if self.measure_text(text, face, px_size) <= max_w {
            self.draw_text(x, y, text, color, face, px_size);
            return;
        }
        let mut s = String::new();
        for ch in text.chars() {
            s.push(ch);
            if self.measure_text(&format!("{s}..."), face, px_size) > max_w {
                s.pop();
                break;
            }
        }
        s.push_str("...");
        self.draw_text(x, y, &s, color, face, px_size);
    }

    /// Draws smooth anti-aliased TrueType text (`y` is the top of the text box).
    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, color: u32, face: Face, px_size: f32) {
        let font = match face {
            Face::SansMed => &fonts().sans_med,
            Face::SansBold => &fonts().sans_bold,
            Face::Mono => &fonts().mono,
        };
        let ascent = font
            .horizontal_line_metrics(px_size)
            .map(|m| m.ascent)
            .unwrap_or(px_size * 0.8);
        let baseline_y = y as f32 + ascent;

        let mut cursor_x = x as f32;
        let mut prev: Option<char> = None;
        for ch in text.chars() {
            if let Some(p) = prev
                && let Some(kern) = font.horizontal_kern(p, ch, px_size)
            {
                cursor_x += kern;
            }
            let (metrics, bitmap) = font.rasterize(ch, px_size);
            let gx = cursor_x.round() as i32 + metrics.xmin;
            let gy = baseline_y.round() as i32 - metrics.height as i32 - metrics.ymin;
            for row in 0..metrics.height {
                let py = gy + row as i32;
                let row_off = row * metrics.width;
                for col in 0..metrics.width {
                    let cov = bitmap[row_off + col];
                    if cov > 0 {
                        self.blend_pixel(gx + col as i32, py, color, cov);
                    }
                }
            }
            cursor_x += metrics.advance_width;
            prev = Some(ch);
        }
    }

    /// Draws a crisp arrow mouse cursor at `(mx, my)`.
    pub fn draw_cursor(&mut self, mx: i32, my: i32) {
        const SHAPE: [&str; 16] = [
            "X...............",
            "XX..............",
            "XOX.............",
            "XOOX............",
            "XOOOX...........",
            "XOOOOX..........",
            "XOOOOOX.........",
            "XOOOOOOX........",
            "XOOOOOOOX.......",
            "XOOOOOOOOX......",
            "XOOOOOXXXXX.....",
            "XOOXOOX.........",
            "XOX.XOOX........",
            "XX..XOOX........",
            ".....XOOX.......",
            "......XX........",
        ];
        for (dy, row) in SHAPE.iter().enumerate() {
            for (dx, ch) in row.chars().enumerate() {
                match ch {
                    'X' => self.put_pixel(mx + dx as i32, my + dy as i32, COL_BLACK),
                    'O' => self.put_pixel(mx + dx as i32, my + dy as i32, COL_WHITE),
                    _ => {}
                }
            }
        }
    }

    pub fn hit_test(&self, mx: i32, my: i32) -> Option<ClickTarget> {
        self.hits.iter().rev().find(|h| h.contains(mx, my)).map(|h| h.target)
    }

    /// Exports the canvas as a binary PPM (`P6`) image for visual inspection and tests.
    pub fn to_ppm_bytes(&self) -> Vec<u8> {
        let header = format!("P6\n{} {}\n255\n", self.w, self.h);
        let mut out = Vec::with_capacity(header.len() + self.pixels.len() * 3);
        out.extend_from_slice(header.as_bytes());
        for &px in &self.pixels {
            out.push(((px >> 16) & 0xff) as u8);
            out.push(((px >> 8) & 0xff) as u8);
            out.push((px & 0xff) as u8);
        }
        out
    }
}

/// Renders the full Red Hat-style Kiri Linux Graphical Boot Installer frame onto `canvas`.
pub fn render_gui_frame(canvas: &mut Canvas, state: &InstallerState, mouse: Option<(i32, i32)>) {
    let w = canvas.w as i32;
    let h = canvas.h as i32;
    canvas.clear(COL_BG);

    // Top Header Bar (58px)
    let top_h = 58;
    canvas.fill_rect(0, 0, w, top_h, COL_SIDE);
    canvas.fill_rect(0, top_h - 1, w, 1, COL_LINE);
    canvas.draw_kiri_logo(18, 13, 32);
    canvas.draw_text(60, 19, "Kiri Linux Installer", COL_INK, Face::SansBold, 17.0);

    let badge_lbl = "ISO v0.2.0-beta.3";
    let bw_top = canvas.measure_text(badge_lbl, Face::Mono, 11.5) + 18;
    canvas.fill_rounded_rect(226, 17, bw_top, 24, 4, COL_BLUE_SOFT, Some(COL_BLUE));
    canvas.draw_text(235, 22, badge_lbl, COL_BLUE_LIGHT, Face::Mono, 11.5);

    let lan_hint = format!("LAN Web Installer: http://{}:8080", state.live_ip);
    let hint_w = canvas.measure_text(&lan_hint, Face::Mono, 12.0);
    canvas.draw_text((w - hint_w - 24).max(400), 22, &lan_hint, COL_BLUE_LIGHT, Face::Mono, 12.0);

    // Left Step Rail (252px)
    let rail_w = 252;
    canvas.fill_rect(0, top_h, rail_w, h - top_h, COL_SIDE);
    canvas.fill_rect(rail_w - 1, top_h, 1, h - top_h, COL_LINE);
    canvas.draw_text(20, top_h + 22, "INSTALLATION STEPS", COL_MUTED, Face::Mono, 10.5);

    let steps = [
        (InstallStep::Disk, "1", "Target Disk"),
        (InstallStep::Network, "2", "Hostname & Network"),
        (InstallStep::Workload, "3", "Workload & Fleet"),
        (InstallStep::Review, "4", "Review & Wipe"),
        (InstallStep::Installing, "5", "Install & Reboot"),
    ];
    let cur_rank = step_idx(state.step);
    for (i, (st, num, label)) in steps.iter().enumerate() {
        let sy = top_h + 48 + (i as i32) * 46;
        let is_active = *st == state.step || (state.step == InstallStep::Done && *st == InstallStep::Installing);
        let is_done = cur_rank > i || state.step == InstallStep::Done;
        if is_active {
            canvas.fill_rect(0, sy, rail_w - 1, 42, COL_SURFACE_2);
            canvas.fill_rect(0, sy, 3, 42, COL_BLUE);
            canvas.fill_rect(0, sy, rail_w - 1, 1, COL_LINE);
            canvas.fill_rect(0, sy + 41, rail_w - 1, 1, COL_LINE);
        }
        let circle_col = if is_active {
            COL_BLUE
        } else if is_done {
            COL_MOSS
        } else {
            COL_SURFACE
        };
        canvas.draw_circle(30, sy + 21, 11, circle_col);
        let num_col = if is_active || is_done { COL_WHITE } else { COL_MUTED };
        let nw = canvas.measure_text(num, Face::Mono, 12.0);
        canvas.draw_text(30 - nw / 2, sy + 14, num, num_col, Face::Mono, 12.0);
        canvas.draw_text(
            52,
            sy + 13,
            label,
            if is_active { COL_INK } else { COL_TEXT_2 },
            if is_active { Face::SansBold } else { Face::SansMed },
            14.5,
        );
        if i < cur_rank && state.step != InstallStep::Installing && state.step != InstallStep::Done {
            canvas.hits.push(HitRect {
                x: 0,
                y: sy,
                w: rail_w,
                h: 42,
                target: ClickTarget::Step(*st),
            });
        }
    }

    // Left rail bottom hardware badge
    canvas.fill_rect(0, h - 78, rail_w - 1, 1, COL_LINE);
    canvas.draw_text(20, h - 62, "PID 1 = kiri-initd", COL_INK, Face::Mono, 12.0);
    canvas.draw_text(20, h - 42, "Zero SSH · A/B Immutable", COL_MUTED, Face::SansMed, 12.5);
    canvas.draw_text(20, h - 23, "89.4 MiB Installed OS", COL_MOSS, Face::Mono, 11.5);

    // Main Content Area
    let mx = rail_w + 38;
    let my = top_h + 30;
    let mw = (w - mx - 38).max(320);

    match state.step {
        InstallStep::Disk => {
            canvas.draw_text(mx, my, "Select Target Installation Disk", COL_INK, Face::SansBold, 26.0);
            canvas.draw_text(
                mx,
                my + 36,
                "Click a local drive below (Up/Down + Enter). Live boot media is protected.",
                COL_MUTED,
                Face::SansMed,
                14.0,
            );
            for (i, disk) in state.disks.iter().enumerate() {
                let cy = my + 74 + (i as i32) * 84;
                let selected = i == state.selected_disk;
                let fill = if selected { COL_BLUE_SOFT } else { COL_SURFACE };
                let border = if selected { COL_BLUE } else { COL_LINE_STRONG };
                canvas.fill_rounded_rect(mx, cy, mw, 72, 7, fill, Some(border));
                if selected {
                    canvas.fill_rect(mx + 1, cy + 8, 3, 56, COL_BLUE);
                }
                let title_col = if disk.protected { COL_MUTED } else { COL_INK };
                let title = format!("{}  -  {}", disk.dev, disk.model);
                canvas.draw_text(mx + 20, cy + 14, &title, title_col, Face::SansBold, 16.0);
                let sub = format!("{}  ·  {}", disk.transport, disk.note);
                canvas.draw_text(mx + 20, cy + 41, &sub, COL_MUTED, Face::SansMed, 13.0);

                let badge_txt = if disk.protected {
                    "Boot Media".to_string()
                } else {
                    disk.size_human()
                };
                let bw = canvas.measure_text(&badge_txt, Face::Mono, 12.0) + 22;
                let bx = mx + mw - bw - 18;
                let bfill = if disk.protected { COL_SURFACE_2 } else { COL_MOSS_SOFT };
                let bcol = if disk.protected { COL_MUTED } else { COL_MOSS };
                canvas.fill_rounded_rect(bx, cy + 21, bw, 28, 5, bfill, Some(bcol));
                canvas.draw_text(bx + 11, cy + 28, &badge_txt, bcol, Face::Mono, 12.0);

                if !disk.protected {
                    canvas.hits.push(HitRect {
                        x: mx,
                        y: cy,
                        w: mw,
                        h: 72,
                        target: ClickTarget::Disk(i),
                    });
                }
            }
        }
        InstallStep::Network => {
            canvas.draw_text(mx, my, "Hostname & Network Configuration", COL_INK, Face::SansBold, 26.0);
            canvas.draw_text(
                mx,
                my + 36,
                "Static IP changes are guarded by the 90-second automatic network rollback watchdog.",
                COL_MUTED,
                Face::SansMed,
                14.0,
            );
            draw_field(canvas, mx, my + 70, mw, "HOSTNAME", &state.hostname, state.net_focus == 0);
            draw_field(canvas, mx, my + 140, mw, "PRIMARY INTERFACE", &state.interface, state.net_focus == 1);

            let by = my + 216;
            let bw = (mw - 14) / 2;
            let dhcp_sel = state.net_mode == NetworkMode::Dhcp;
            canvas.fill_rounded_rect(
                mx,
                by,
                bw,
                46,
                6,
                if dhcp_sel { COL_BLUE_SOFT } else { COL_SURFACE },
                Some(if dhcp_sel { COL_BLUE } else { COL_LINE_STRONG }),
            );
            canvas.draw_text(mx + 16, by + 14, "DHCP (Automatic)", if dhcp_sel { COL_WHITE } else { COL_TEXT_2 }, Face::SansBold, 14.5);
            canvas.hits.push(HitRect {
                x: mx,
                y: by,
                w: bw,
                h: 46,
                target: ClickTarget::NetMode(NetworkMode::Dhcp),
            });

            let sx = mx + bw + 14;
            let st_sel = !dhcp_sel;
            canvas.fill_rounded_rect(
                sx,
                by,
                bw,
                46,
                6,
                if st_sel { COL_BLUE_SOFT } else { COL_SURFACE },
                Some(if st_sel { COL_BLUE } else { COL_LINE_STRONG }),
            );
            canvas.draw_text(sx + 16, by + 14, "Static IPv4 / CIDR", if st_sel { COL_WHITE } else { COL_TEXT_2 }, Face::SansBold, 14.5);
            canvas.hits.push(HitRect {
                x: sx,
                y: by,
                w: bw,
                h: 46,
                target: ClickTarget::NetMode(NetworkMode::Static),
            });

            if st_sel {
                draw_field(canvas, mx, by + 64, bw, "IPV4 CIDR", &state.static_cidr, state.net_focus == 3);
                draw_field(canvas, sx, by + 64, bw, "GATEWAY", &state.gateway, state.net_focus == 4);
                draw_field(canvas, mx, by + 134, mw, "DNS SERVER", &state.dns, state.net_focus == 5);
            } else {
                canvas.fill_rounded_rect(mx, by + 66, mw, 46, 6, COL_MOSS_SOFT, Some(COL_MOSS));
                let msg = format!("Active DHCP lease on {}: {}", state.interface, state.live_ip);
                canvas.draw_text(mx + 16, by + 81, &msg, COL_MOSS, Face::Mono, 13.0);
            }
        }
        InstallStep::Workload => {
            canvas.draw_text(mx, my, "Workload Mode & Fleet Enrollment", COL_INK, Face::SansBold, 26.0);
            canvas.draw_text(
                mx,
                my + 36,
                "Choose how this machine boots after installation. Zero host SSH in every mode.",
                COL_MUTED,
                Face::SansMed,
                14.0,
            );
            let modes = [
                (WorkloadMode::Fleet, "Join Kiri Fleet Controller", "CA-pinned TLS :8443 + encrypted WireGuard mesh + 6-char pairing"),
                (WorkloadMode::Kubernetes, "Kubernetes Node (Kiri CRI + k3s)", "Single-node or 3-node HA embedded-etcd control plane"),
                (WorkloadMode::Containers, "Standalone Containers", "Kiri CRI + Docker Engine API with zero kubelet overhead"),
            ];
            for (i, (m, title, desc)) in modes.iter().enumerate() {
                let cy = my + 68 + (i as i32) * 76;
                let sel = state.workload == *m;
                canvas.fill_rounded_rect(
                    mx,
                    cy,
                    mw,
                    64,
                    7,
                    if sel { COL_BLUE_SOFT } else { COL_SURFACE },
                    Some(if sel { COL_BLUE } else { COL_LINE_STRONG }),
                );
                canvas.draw_text(mx + 18, cy + 12, title, if sel { COL_WHITE } else { COL_INK }, Face::SansBold, 15.5);
                canvas.draw_text(mx + 18, cy + 37, desc, COL_MUTED, Face::SansMed, 13.0);
                canvas.hits.push(HitRect {
                    x: mx,
                    y: cy,
                    w: mw,
                    h: 64,
                    target: ClickTarget::Workload(*m),
                });
            }
            if state.workload == WorkloadMode::Fleet {
                draw_field(canvas, mx, my + 306, mw, "FLEET CONTROLLER URL", &state.fleet_url, state.workload_focus == 1);
            }
        }
        InstallStep::Review => {
            let dev = state.current_disk().map(|d| d.dev.as_str()).unwrap_or("none");
            let sz = state.current_disk().map(|d| d.size_human()).unwrap_or_default();
            canvas.draw_text(mx, my, "Review Partition Plan & Confirm", COL_INK, Face::SansBold, 26.0);
            canvas.draw_text(
                mx,
                my + 36,
                &format!("Target: {dev} ({sz})  ·  Host: {}  ·  Mode: {}", state.hostname, state.workload.label()),
                COL_TEXT_2,
                Face::SansMed,
                13.5,
            );

            let ty = my + 68;
            canvas.fill_rounded_rect(mx, ty, mw, 160, 7, COL_SURFACE, Some(COL_LINE_STRONG));
            canvas.draw_text(mx + 16, ty + 14, "PARTITION         FS       SIZE        ROLE", COL_MUTED, Face::Mono, 11.5);
            canvas.fill_rect(mx + 1, ty + 35, mw - 2, 1, COL_LINE);
            let rows = [
                "1. KIRI_BOOT      FAT32    512 MiB     UEFI ESP + GRUB + Slot A/B",
                "2. KIRI_ROOT_A    RAW      1.0 GiB     Immutable OS Slot A (active)",
                "3. KIRI_ROOT_B    RAW      1.0 GiB     Immutable OS Slot B (upgrade)",
                "4. KIRI_STATE     ext4     Remainder   /var/lib/kiri persistent state",
            ];
            for (i, r) in rows.iter().enumerate() {
                canvas.draw_text(mx + 16, ty + 47 + (i as i32) * 26, r, COL_INK, Face::Mono, 12.5);
            }

            let wy = ty + 174;
            canvas.fill_rounded_rect(mx, wy, mw, 58, 7, COL_CRIT_SOFT, Some(COL_CRIT));
            canvas.draw_text(
                mx + 16,
                wy + 12,
                &format!("Destructive action: all data on {dev} will be permanently erased."),
                COL_CRIT,
                Face::SansBold,
                13.5,
            );
            canvas.draw_text(mx + 16, wy + 34, "Type INSTALL on the keyboard to unlock Wipe & Install.", COL_TEXT_2, Face::SansMed, 12.5);

            draw_field(canvas, mx, wy + 72, mw, "CONFIRMATION (TYPE INSTALL)", &state.confirm_input, true);
        }
        InstallStep::Installing | InstallStep::Done => {
            let title = if state.step == InstallStep::Done {
                "Installation Complete"
            } else {
                "Installing Kiri Linux..."
            };
            canvas.draw_text(mx, my, title, COL_INK, Face::SansBold, 26.0);
            canvas.draw_text(mx, my + 36, &format!("Progress: {}%", state.progress_pct), COL_BLUE_LIGHT, Face::Mono, 14.0);

            let py = my + 68;
            canvas.fill_rounded_rect(mx, py, mw, 18, 5, COL_SURFACE, Some(COL_LINE_STRONG));
            let fw = ((mw - 4) * (state.progress_pct as i32)) / 100;
            if fw > 0 {
                let pcol = if state.step == InstallStep::Done { COL_MOSS } else { COL_BLUE };
                canvas.fill_rounded_rect(mx + 2, py + 2, fw, 14, 4, pcol, None);
            }

            let ly = py + 34;
            canvas.fill_rounded_rect(mx, ly, mw, 226, 7, COL_BLACK, Some(COL_LINE));
            for (i, line) in state.logs.iter().rev().take(9).rev().enumerate() {
                let lcol = if line.starts_with("[done]") { COL_MOSS } else { COL_TEXT_2 };
                canvas.draw_text(mx + 16, ly + 14 + (i as i32) * 22, line, lcol, Face::Mono, 12.5);
            }

            if state.step == InstallStep::Done {
                canvas.fill_rounded_rect(mx, ly + 240, mw, 50, 7, COL_MOSS_SOFT, Some(COL_MOSS));
                canvas.draw_text_clipped(
                    mx + 14,
                    ly + 257,
                    mw - 28,
                    "Installed cleanly! Eject ISO / USB media and click Reboot Server.",
                    COL_MOSS,
                    Face::SansBold,
                    13.5,
                );
            }
        }
    }

    if let Some(err) = &state.error {
        let ey = h - 114;
        canvas.fill_rounded_rect(mx, ey, mw, 36, 5, COL_CRIT_SOFT, Some(COL_CRIT));
        canvas.draw_text(mx + 14, ey + 11, err, COL_CRIT, Face::SansMed, 13.0);
    }

    // Bottom Action Bar
    let fy = h - 62;
    canvas.fill_rect(rail_w, fy - 14, w - rail_w, 1, COL_LINE);

    if state.step != InstallStep::Disk && state.step != InstallStep::Installing && state.step != InstallStep::Done {
        canvas.fill_rounded_rect(mx, fy, 108, 38, 6, COL_SURFACE, Some(COL_LINE_STRONG));
        let bw = canvas.measure_text("Back", Face::SansBold, 14.0);
        canvas.draw_text(mx + (108 - bw) / 2, fy + 11, "Back", COL_INK, Face::SansBold, 14.0);
        canvas.hits.push(HitRect {
            x: mx,
            y: fy,
            w: 108,
            h: 38,
            target: ClickTarget::Back,
        });
    }

    let (next_lbl, next_enabled, next_target) = match state.step {
        InstallStep::Review => ("Wipe & Install", state.can_confirm_install(), ClickTarget::Next),
        InstallStep::Installing => ("Installing...", false, ClickTarget::Next),
        InstallStep::Done => ("Reboot Server", true, ClickTarget::Reboot),
        _ => ("Continue", true, ClickTarget::Next),
    };
    let text_w = canvas.measure_text(next_lbl, Face::SansBold, 14.0);
    let nw = (text_w + 38).max(118);
    let nx = mx + mw - nw;
    let nfill = if next_enabled { COL_BLUE } else { COL_SURFACE_2 };
    let ncol = if next_enabled { COL_WHITE } else { COL_MUTED };
    canvas.fill_rounded_rect(nx, fy, nw, 38, 6, nfill, Some(if next_enabled { COL_BLUE } else { COL_LINE }));
    canvas.draw_text(nx + (nw - text_w) / 2, fy + 11, next_lbl, ncol, Face::SansBold, 14.0);
    if next_enabled {
        canvas.hits.push(HitRect {
            x: nx,
            y: fy,
            w: nw,
            h: 38,
            target: next_target,
        });
    }

    if let Some((cx, cy)) = mouse {
        canvas.draw_cursor(cx, cy);
    }
}

fn draw_field(canvas: &mut Canvas, x: i32, y: i32, w: i32, label: &str, value: &str, focused: bool) {
    canvas.draw_text(x, y, label, COL_MUTED, Face::Mono, 11.0);
    let border = if focused { COL_BLUE } else { COL_LINE_STRONG };
    canvas.fill_rounded_rect(x, y + 18, w, 38, 6, COL_BLACK, Some(border));
    let shown = if focused { format!("{value}_") } else { value.to_string() };
    canvas.draw_text(x + 14, y + 29, &shown, COL_INK, Face::Mono, 14.0);
}

fn step_idx(step: InstallStep) -> usize {
    match step {
        InstallStep::Disk => 0,
        InstallStep::Network => 1,
        InstallStep::Workload => 2,
        InstallStep::Review => 3,
        InstallStep::Installing | InstallStep::Done => 4,
    }
}

/// Interactive DCUI overlay active on the post-boot monitor (ESXi style, zero root shell).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DcuiModal {
    None,
    /// `F2`: Configure static IPv4 / DHCP / gateway with 90s automatic rollback watchdog.
    NetworkConfig {
        interface: String,
        dhcp: bool,
        cidr: String,
        gateway: String,
        focus: usize,
        saved_msg: Option<String>,
    },
    /// `F12`: Safe reboot or power-off confirmation (no local shell).
    PowerConfirm {
        selected: u8, // 0 = Reboot, 1 = Shutdown, 2 = Cancel
    },
}

/// Action triggered by an interactive `F2` / `F12` DCUI key press on the post-boot screen.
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

/// Key inputs handled on the post-boot monitor DCUI (`F2` = Network, `F12` = Power).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DcuiKey {
    F2,
    F12,
    Esc,
    Tab,
    Up,
    Down,
    Enter,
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

/// Renders the smooth TrueType `/dev/fb0` live node screen shown on the monitor AFTER
/// Kiri Linux is installed and reboots into Slot A (ESXi DCUI style, zero SSH).
pub fn render_post_install_hud(
    canvas: &mut Canvas,
    status: &NodeStatus,
    primary_ip: Option<Ipv4Addr>,
    fleet: Option<&FleetHudState>,
) {
    render_post_install_hud_with_modal(canvas, status, primary_ip, fleet, &DcuiModal::None);
}

/// Renders the post-boot live node screen plus optional `F2` (Network) or `F12` (Reboot/Shutdown) modal.
pub fn render_post_install_hud_with_modal(
    canvas: &mut Canvas,
    status: &NodeStatus,
    primary_ip: Option<Ipv4Addr>,
    fleet: Option<&FleetHudState>,
    modal: &DcuiModal,
) {
    let w = canvas.w as i32;
    let h = canvas.h as i32;
    canvas.clear(COL_BG);

    // Top bar (62px)
    let top_h = 62;
    canvas.fill_rect(0, 0, w, top_h, COL_SIDE);
    canvas.fill_rect(0, top_h - 1, w, 1, COL_LINE);
    canvas.draw_kiri_logo(22, 15, 32);
    canvas.draw_text(64, 21, "Kiri Linux", COL_INK, Face::SansBold, 18.0);

    let slot_txt = match &status.boot_state {
        BootState::Committed => format!("SLOT {:?} · COMMITTED (RO)", status.active_slot),
        BootState::Trial { .. } => format!("SLOT {:?} · TRIAL BOOT", status.active_slot),
    };
    let sw = canvas.measure_text(&slot_txt, Face::Mono, 11.5) + 20;
    canvas.fill_rounded_rect(176, 19, sw, 24, 4, COL_MOSS_SOFT, Some(COL_MOSS));
    canvas.draw_text(186, 24, &slot_txt, COL_MOSS, Face::Mono, 11.5);

    let right_meta = format!("{}  ·  {} ({})", status.hostname, status.telemetry.kernel_version, status.telemetry.arch);
    let rw = canvas.measure_text(&right_meta, Face::Mono, 12.0);
    canvas.draw_text((w - rw - 24).max(460), 24, &right_meta, COL_MUTED, Face::Mono, 12.0);

    let pad = 32;
    let col_gap = 20;
    let half_w = (w - pad * 2 - col_gap) / 2;
    let y0 = top_h + 26;

    let ip_str = primary_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "offline (no link)".to_string());
    let mem_total_mib = status.telemetry.mem_total_kib / 1024;
    let mem_used_mib = status
        .telemetry
        .mem_total_kib
        .saturating_sub(status.telemetry.mem_available_kib)
        / 1024;

    // Card 1 (Left): System & Network
    canvas.fill_rounded_rect(pad, y0, half_w, 250, 8, COL_SURFACE, Some(COL_LINE_STRONG));
    canvas.fill_rect(pad + 1, y0 + 44, half_w - 2, 1, COL_LINE);
    canvas.draw_text(pad + 18, y0 + 14, "System & Network", COL_INK, Face::SansBold, 15.5);
    canvas.draw_text(pad + half_w - 134, y0 + 16, "PID 1 = kiri-initd", COL_MUTED, Face::Mono, 11.5);

    let sys_rows = [
        ("OS Release", format!("{} (rev {})", status.image, status.config_revision), COL_INK),
        ("IPv4 Address", ip_str.clone(), COL_BLUE_LIGHT),
        ("Control API", format!("mtls://{ip_str}:7443"), COL_BLUE_LIGHT),
        (
            "State Disk",
            if status.telemetry.state_disk_mounted {
                "KIRI_STATE mounted (/var/lib/kiri)".to_string()
            } else {
                "Ephemeral RAM mode".to_string()
            },
            if status.telemetry.state_disk_mounted { COL_MOSS } else { COL_BLUE_LIGHT },
        ),
        (
            "Compute",
            format!("{} vCPU  ·  {} / {} MiB RAM  ·  up {}s", status.telemetry.cpu_cores, mem_used_mib, mem_total_mib, status.telemetry.uptime_secs),
            COL_TEXT_2,
        ),
        ("Host SSH", "Disabled (0 sshd shipped · mTLS RBAC)".to_string(), COL_MOSS),
    ];
    for (i, (k, v, col)) in sys_rows.iter().enumerate() {
        let ry = y0 + 60 + (i as i32) * 30;
        let val_x = if half_w < 440 { pad + 114 } else { pad + 142 };
        let font_sz = if half_w < 440 { 11.5 } else { 12.5 };
        canvas.draw_text(pad + 16, ry, k, COL_MUTED, Face::SansMed, if half_w < 440 { 12.0 } else { 13.0 });
        canvas.draw_text_clipped(val_x, ry, pad + half_w - val_x - 14, v, *col, Face::Mono, font_sz);
    }

    // Card 2 (Right): Kiri Fleet & WireGuard Mesh
    let rx = pad + half_w + col_gap;
    canvas.fill_rounded_rect(rx, y0, half_w, 250, 8, COL_SURFACE, Some(COL_LINE_STRONG));
    canvas.fill_rect(rx + 1, y0 + 44, half_w - 2, 1, COL_LINE);
    let fleet_title = if half_w < 440 { "Kiri Fleet & Mesh" } else { "Kiri Fleet & WireGuard Mesh" };
    canvas.draw_text(rx + 16, y0 + 14, fleet_title, COL_INK, Face::SansBold, 15.0);

    if let Some(fl) = fleet {
        let badge = if fl.approved { "ENROLLED" } else { "PAIRING" };
        let bcol = if fl.approved { COL_MOSS } else { COL_BLUE_LIGHT };
        let bbg = if fl.approved { COL_MOSS_SOFT } else { COL_BLUE_SOFT };
        let bw = canvas.measure_text(badge, Face::Mono, 11.0) + 18;
        canvas.fill_rounded_rect(rx + half_w - bw - 14, y0 + 11, bw, 22, 4, bbg, Some(bcol));
        canvas.draw_text(rx + half_w - bw - 5, y0 + 16, badge, bcol, Face::Mono, 11.0);

        let fval_x = if half_w < 440 { rx + 106 } else { rx + 136 };
        let fmax_w = rx + half_w - fval_x - 14;
        let fsz = if half_w < 440 { 11.5 } else { 12.5 };
        canvas.draw_text(rx + 16, y0 + 62, "Controller", COL_MUTED, Face::SansMed, 12.5);
        canvas.draw_text_clipped(fval_x, y0 + 62, fmax_w, &fl.controller, COL_INK, Face::Mono, fsz);
        canvas.draw_text(rx + 16, y0 + 92, "Machine ID", COL_MUTED, Face::SansMed, 12.5);
        canvas.draw_text_clipped(fval_x, y0 + 92, fmax_w, &fl.machine_id, COL_TEXT_2, Face::Mono, fsz);

        if !fl.approved {
            canvas.fill_rounded_rect(rx + 16, y0 + 130, half_w - 32, 96, 7, COL_BLUE_SOFT, Some(COL_BLUE));
            canvas.draw_text_clipped(rx + 28, y0 + 142, half_w - 56, "PAIRING CODE (APPROVE IN FLEET)", COL_BLUE_LIGHT, Face::Mono, 10.5);
            canvas.draw_text(rx + 28, y0 + 166, &fl.pairing_code, COL_WHITE, Face::Mono, if half_w < 440 { 26.0 } else { 30.0 });
            if half_w >= 460 {
                canvas.draw_text(rx + 206, y0 + 178, "Zero-PKI CA-pinned TLS", COL_TEXT_2, Face::SansMed, 13.0);
            } else {
                canvas.draw_text(rx + 28, y0 + 204, "Zero-PKI CA-pinned TLS", COL_TEXT_2, Face::SansMed, 11.5);
            }
        } else {
            let mesh = fl.mesh_ip.as_deref().unwrap_or("pending");
            let cl = fl.cluster.as_deref().unwrap_or("free (unassigned)");
            canvas.draw_text(rx + 16, y0 + 124, "Cluster", COL_MUTED, Face::SansMed, 12.5);
            canvas.draw_text_clipped(fval_x, y0 + 124, fmax_w, cl, COL_MOSS, Face::SansBold, 13.5);
            canvas.draw_text(rx + 16, y0 + 154, "WireGuard", COL_MUTED, Face::SansMed, 12.5);
            canvas.draw_text_clipped(fval_x, y0 + 154, fmax_w, &format!("{mesh} ({} peers)", fl.peer_count), COL_BLUE_LIGHT, Face::Mono, fsz);
            canvas.fill_rounded_rect(rx + 16, y0 + 190, half_w - 32, 40, 6, COL_MOSS_SOFT, Some(COL_MOSS));
            canvas.draw_text_clipped(rx + 28, y0 + 203, half_w - 56, "Node approved & synced with Fleet.", COL_MOSS, Face::SansMed, 12.5);
        }
    } else {
        canvas.draw_text_clipped(rx + 16, y0 + 70, half_w - 32, "Standalone Direct mTLS Mode", COL_TEXT_2, Face::SansMed, 14.0);
        canvas.draw_text_clipped(rx + 16, y0 + 104, half_w - 32, &format!("kirictl status --addr {ip_str}:7443"), COL_BLUE_LIGHT, Face::Mono, 12.0);
    }

    // Card 3 (Bottom full-width): Active Workloads & Telemetry
    let y1 = y0 + 272;
    let wh = h - y1 - 74;
    canvas.fill_rounded_rect(pad, y1, w - pad * 2, wh, 8, COL_SURFACE, Some(COL_LINE_STRONG));
    canvas.fill_rect(pad + 1, y1 + 44, w - pad * 2 - 2, 1, COL_LINE);
    canvas.draw_text(pad + 18, y1 + 14, "Supervised Workloads & eBPF Telemetry", COL_INK, Face::SansBold, 15.5);
    canvas.draw_text(
        pad + 340,
        y1 + 16,
        &format!("{} active", status.workloads.len()),
        COL_MOSS,
        Face::Mono,
        12.0,
    );

    if status.workloads.is_empty() {
        canvas.draw_text_clipped(
            pad + 18,
            y1 + 72,
            w - pad * 2 - 36,
            "Node is idle and ready. Assign this machine to a cluster in Kiri Fleet or push config via kirictl.",
            COL_MUTED,
            Face::SansMed,
            13.5,
        );
    } else {
        let kind_x = pad + 148;
        let state_x = pad + 236;
        let detail_x = pad + 332;
        let detail_w = (w - pad - 18 - detail_x).max(120);
        canvas.draw_text(pad + 18, y1 + 56, "WORKLOAD", COL_MUTED, Face::Mono, 11.0);
        canvas.draw_text(kind_x, y1 + 56, "KIND", COL_MUTED, Face::Mono, 11.0);
        canvas.draw_text(state_x, y1 + 56, "STATE", COL_MUTED, Face::Mono, 11.0);
        canvas.draw_text(detail_x, y1 + 56, "DETAILS", COL_MUTED, Face::Mono, 11.0);
        for (i, wk) in status.workloads.iter().take(6).enumerate() {
            let wy = y1 + 80 + (i as i32) * 32;
            let scol = if wk.state == "running" { COL_MOSS } else { COL_BLUE_LIGHT };
            canvas.draw_text_clipped(pad + 18, wy, 122, &wk.name, COL_INK, Face::Mono, 12.5);
            canvas.draw_text_clipped(kind_x, wy, 82, &wk.kind, COL_TEXT_2, Face::Mono, 12.0);
            canvas.draw_text_clipped(state_x, wy, 88, &wk.state, scol, Face::Mono, 12.0);
            canvas.draw_text_clipped(detail_x, wy, detail_w, &wk.detail, COL_MUTED, Face::Mono, 11.5);
        }
    }

    // Bottom status bar with ESXi-style F2 / F12 local recovery hotkeys
    let fy = h - 48;
    canvas.fill_rect(0, fy, w, 48, COL_SIDE);
    canvas.fill_rect(0, fy, w, 1, COL_LINE);

    // F2 keycap
    canvas.fill_rounded_rect(pad, fy + 11, 34, 24, 4, COL_BLUE_SOFT, Some(COL_BLUE));
    canvas.draw_text(pad + 9, fy + 16, "F2", COL_BLUE_LIGHT, Face::Mono, 12.0);
    canvas.draw_text(pad + 44, fy + 16, "Configure Network / Static IP", COL_INK, Face::SansMed, 13.0);

    // F12 keycap
    let f12x = pad + 266;
    canvas.fill_rounded_rect(f12x, fy + 11, 42, 24, 4, COL_CRIT_SOFT, Some(COL_CRIT));
    canvas.draw_text(f12x + 9, fy + 16, "F12", COL_CRIT, Face::Mono, 12.0);
    canvas.draw_text(f12x + 52, fy + 16, "Reboot / Shutdown", COL_INK, Face::SansMed, 13.0);

    let right_f = format!("kirictl status --addr {ip_str}:7443  ·  Zero SSH");
    let rfw = canvas.measure_text(&right_f, Face::Mono, 12.0);
    canvas.draw_text((w - rfw - pad).max(f12x + 210), fy + 16, &right_f, COL_MUTED, Face::Mono, 12.0);

    // Optional F2 / F12 modal overlay
    match modal {
        DcuiModal::None => {}
        DcuiModal::NetworkConfig {
            interface,
            dhcp,
            cidr,
            gateway,
            focus,
            saved_msg,
        } => {
            // Subtle dark scrim
            for px in canvas.pixels.iter_mut() {
                *px = blend_rgb(*px, COL_BLACK, 165);
            }
            let mw = 620;
            let mh = 390;
            let mx = (w - mw) / 2;
            let my = (h - mh) / 2;
            canvas.fill_rounded_rect(mx, my, mw, mh, 10, COL_SURFACE, Some(COL_BLUE));
            canvas.fill_rect(mx + 1, my + 52, mw - 2, 1, COL_LINE);
            canvas.draw_text(mx + 22, my + 16, "F2 · Configure Network & Static IP", COL_INK, Face::SansBold, 17.0);
            canvas.draw_text(mx + mw - 122, my + 20, "Esc to cancel", COL_MUTED, Face::Mono, 11.5);

            let mode_txt = if *dhcp {
                "[ DHCP (Automatic) ]   (Space to switch to Static IPv4)"
            } else {
                "[ Static IPv4 / CIDR ]  (Space to switch to DHCP)"
            };
            draw_field(canvas, mx + 22, my + 68, mw - 44, "ADDRESSING MODE", mode_txt, *focus == 0);
            draw_field(canvas, mx + 22, my + 136, mw - 44, "INTERFACE", interface, *focus == 1);
            if !*dhcp {
                let hw = (mw - 58) / 2;
                draw_field(canvas, mx + 22, my + 204, hw, "STATIC IPV4 CIDR", cidr, *focus == 2);
                draw_field(canvas, mx + 36 + hw, my + 204, hw, "DEFAULT GATEWAY", gateway, *focus == 3);
            }
            if let Some(msg) = saved_msg {
                canvas.fill_rounded_rect(mx + 22, my + 276, mw - 44, 38, 5, COL_MOSS_SOFT, Some(COL_MOSS));
                canvas.draw_text(mx + 34, my + 288, msg, COL_MOSS, Face::SansMed, 13.0);
            } else {
                canvas.draw_text(
                    mx + 22,
                    my + 286,
                    "90-second automatic rollback watchdog reverts unreachable changes.",
                    COL_MUTED,
                    Face::SansMed,
                    12.5,
                );
            }
            canvas.fill_rounded_rect(mx + mw - 196, my + mh - 54, 174, 36, 6, COL_BLUE, Some(COL_BLUE));
            canvas.draw_text(mx + mw - 176, my + mh - 43, "Enter · Apply Now", COL_WHITE, Face::SansBold, 13.5);
        }
        DcuiModal::PowerConfirm { selected } => {
            for px in canvas.pixels.iter_mut() {
                *px = blend_rgb(*px, COL_BLACK, 165);
            }
            let mw = 480;
            let mh = 280;
            let mx = (w - mw) / 2;
            let my = (h - mh) / 2;
            canvas.fill_rounded_rect(mx, my, mw, mh, 10, COL_SURFACE, Some(COL_CRIT));
            canvas.fill_rect(mx + 1, my + 52, mw - 2, 1, COL_LINE);
            canvas.draw_text(mx + 22, my + 16, "F12 · Reboot or Shut Down Server", COL_INK, Face::SansBold, 17.0);
            canvas.draw_text(mx + 22, my + 66, "Choose power action (Up/Down + Enter, Esc to cancel):", COL_MUTED, Face::SansMed, 13.0);

            let opts = [
                (0u8, "Reboot Server", "Flush KIRI_STATE and restart cleanly into Slot A"),
                (1u8, "Shut Down Server", "Gracefully stop workloads and power off hardware"),
                (2u8, "Cancel", "Return to live Kiri Linux status screen"),
            ];
            for (idx, title, sub) in opts {
                let oy = my + 98 + (idx as i32) * 54;
                let sel = *selected == idx;
                let fill = if sel && idx < 2 {
                    COL_CRIT_SOFT
                } else if sel {
                    COL_BLUE_SOFT
                } else {
                    COL_BG
                };
                let bdr = if sel && idx < 2 {
                    COL_CRIT
                } else if sel {
                    COL_BLUE
                } else {
                    COL_LINE_STRONG
                };
                canvas.fill_rounded_rect(mx + 22, oy, mw - 44, 46, 6, fill, Some(bdr));
                canvas.draw_text(mx + 36, oy + 7, title, COL_INK, Face::SansBold, 14.0);
                canvas.draw_text(mx + 36, oy + 26, sub, COL_MUTED, Face::SansMed, 11.5);
            }
        }
    }
}

/// Switches `/dev/tty0` from `KD_TEXT` to `KD_GRAPHICS` (`KDSETMODE = 0x4B3A, KD_GRAPHICS = 1`)
/// so Linux `fbcon` never paints kernel/stderr text or a blinking cursor over `/dev/fb0`.
#[cfg(target_os = "linux")]
fn enable_tty0_graphics_mode() {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;
    use std::sync::Once;

    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        const KDSETMODE: libc::Ioctl = 0x4B3A;
        const KD_GRAPHICS: libc::c_int = 1;
        if let Ok(tty) = OpenOptions::new().read(true).write(true).open("/dev/tty0") {
            // SAFETY: valid tty0 fd and standard Linux KDSETMODE ioctl with KD_GRAPHICS.
            unsafe {
                libc::ioctl(tty.as_raw_fd(), KDSETMODE, KD_GRAPHICS);
            }
        }
    });
}

/// Paints one frame of the smooth TrueType post-install HUD directly to `/dev/fb0` on Linux.
/// Returns `true` if `/dev/fb0` was updated, or `false` so the caller can fall back to `/dev/tty0`.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn try_draw_fb0_hud(
    status: &NodeStatus,
    primary_ip: Option<Ipv4Addr>,
    fleet: Option<&FleetHudState>,
) -> bool {
    try_draw_fb0_hud_with_modal(status, primary_ip, fleet, &DcuiModal::None)
}

/// Paints one frame of the smooth TrueType post-install HUD plus an optional `F2`/`F12` modal to `/dev/fb0`.
#[cfg(target_os = "linux")]
pub fn try_draw_fb0_hud_with_modal(
    status: &NodeStatus,
    primary_ip: Option<Ipv4Addr>,
    fleet: Option<&FleetHudState>,
    modal: &DcuiModal,
) -> bool {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;

    let Ok(fb_file) = OpenOptions::new().read(true).write(true).open("/dev/fb0") else {
        return false;
    };
    enable_tty0_graphics_mode();

    #[repr(C)]
    struct FbVarScreenInfo {
        xres: u32,
        yres: u32,
        xres_virtual: u32,
        yres_virtual: u32,
        xoffset: u32,
        yoffset: u32,
        bits_per_pixel: u32,
        _pad: [u32; 33],
    }

    const FBIOGET_VSCREENINFO: libc::Ioctl = 0x4600;
    // SAFETY: FbVarScreenInfo is plain-old-data C struct filled by FBIOGET_VSCREENINFO.
    let mut vinfo: FbVarScreenInfo = unsafe { std::mem::zeroed() };
    // SAFETY: valid fb0 fd and properly sized FBIOGET_VSCREENINFO struct.
    if unsafe { libc::ioctl(fb_file.as_raw_fd(), FBIOGET_VSCREENINFO, &mut vinfo) } != 0 {
        return false;
    }
    let w = (vinfo.xres as usize).clamp(640, 3840);
    let h = (vinfo.yres as usize).clamp(480, 2160);
    let bpp = vinfo.bits_per_pixel;
    if bpp != 32 && bpp != 16 {
        return false;
    }
    let stride = (vinfo.xres_virtual as usize).max(w) * (bpp as usize / 8);
    let map_len = stride * h;
    // SAFETY: valid mmap of /dev/fb0.
    let fb_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            map_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fb_file.as_raw_fd(),
            0,
        )
    };
    if fb_ptr == libc::MAP_FAILED {
        return false;
    }

    let mut canvas = Canvas::new(w, h);
    render_post_install_hud_with_modal(&mut canvas, status, primary_ip, fleet, modal);

    // SAFETY: fb_ptr is a valid mmap of size `map_len = stride * h`.
    unsafe {
        let dst = std::slice::from_raw_parts_mut(fb_ptr as *mut u8, map_len);
        if bpp == 32 {
            for y in 0..h {
                let row_off = y * stride;
                for x in 0..w {
                    let px = canvas.pixels[y * w + x];
                    let o = row_off + x * 4;
                    dst[o] = (px & 0xff) as u8;
                    dst[o + 1] = ((px >> 8) & 0xff) as u8;
                    dst[o + 2] = ((px >> 16) & 0xff) as u8;
                    dst[o + 3] = 0xff;
                }
            }
        } else {
            for y in 0..h {
                let row_off = y * stride;
                for x in 0..w {
                    let px = canvas.pixels[y * w + x];
                    let r = ((px >> 16) & 0xff) >> 3;
                    let g = ((px >> 8) & 0xff) >> 2;
                    let b = (px & 0xff) >> 3;
                    let rgb565 = ((r << 11) | (g << 5) | b) as u16;
                    let o = row_off + x * 2;
                    dst[o..o + 2].copy_from_slice(&rgb565.to_le_bytes());
                }
            }
        }
        libc::munmap(fb_ptr, map_len);
    }
    true
}

/// Applies a mouse click target to `InstallerState`.
pub fn apply_click(state: &mut InstallerState, target: ClickTarget) -> Action {
    match target {
        ClickTarget::Step(st) => {
            if state.step != InstallStep::Installing && state.step != InstallStep::Done {
                state.step = st;
            }
            Action::None
        }
        ClickTarget::Disk(idx) => {
            if idx < state.disks.len() && !state.disks[idx].protected {
                state.selected_disk = idx;
                state.error = None;
            }
            Action::None
        }
        ClickTarget::NetMode(nm) => {
            state.net_mode = nm;
            Action::None
        }
        ClickTarget::Workload(wl) => {
            state.workload = wl;
            Action::None
        }
        ClickTarget::Back => state.handle_key(Key::Esc),
        ClickTarget::Next => state.handle_key(Key::Enter),
        ClickTarget::Reboot => Action::Reboot,
    }
}

/// Attempts to open `/dev/fb0` on Linux and run the graphical framebuffer installer loop.
/// Returns `Ok(None)` if `/dev/fb0` is absent so the caller falls back cleanly to the ANSI TUI.
#[cfg(target_os = "linux")]
pub fn try_run_framebuffer_installer(
    shared: std::sync::Arc<std::sync::Mutex<InstallerState>>,
    on_start_install: impl Fn() + Send + 'static,
) -> Result<Option<bool>, String> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::fd::AsRawFd;

    let Ok(fb_file) = OpenOptions::new().read(true).write(true).open("/dev/fb0") else {
        return Ok(None);
    };
    enable_tty0_graphics_mode();

    #[repr(C)]
    struct FbVarScreenInfo {
        xres: u32,
        yres: u32,
        xres_virtual: u32,
        yres_virtual: u32,
        xoffset: u32,
        yoffset: u32,
        bits_per_pixel: u32,
        _pad: [u32; 33],
    }

    const FBIOGET_VSCREENINFO: libc::Ioctl = 0x4600;
    // SAFETY: FbVarScreenInfo is plain-old-data C struct filled by FBIOGET_VSCREENINFO.
    let mut vinfo: FbVarScreenInfo = unsafe { std::mem::zeroed() };
    // SAFETY: valid fb0 fd and properly sized FBIOGET_VSCREENINFO buffer.
    if unsafe { libc::ioctl(fb_file.as_raw_fd(), FBIOGET_VSCREENINFO, &mut vinfo) } != 0 {
        return Ok(None);
    }
    let w = (vinfo.xres as usize).clamp(640, 3840);
    let h = (vinfo.yres as usize).clamp(480, 2160);
    let bpp = vinfo.bits_per_pixel;
    if bpp != 32 && bpp != 16 {
        return Ok(None);
    }
    let stride = (vinfo.xres_virtual as usize).max(w) * (bpp as usize / 8);
    let map_len = stride * h;
    // SAFETY: valid mmap of Linux framebuffer device /dev/fb0.
    let fb_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            map_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fb_file.as_raw_fd(),
            0,
        )
    };
    if fb_ptr == libc::MAP_FAILED {
        return Ok(None);
    }

    let mut canvas = Canvas::new(w, h);
    let mut mx = (w / 2) as i32;
    let mut my = (h / 2) as i32;

    let mut mice = OpenOptions::new().read(true).open("/dev/input/mice").ok();
    if let Some(ref mf) = mice {
        // SAFETY: set O_NONBLOCK on /dev/input/mice fd.
        unsafe {
            let flags = libc::fcntl(mf.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(mf.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let mut kbd = OpenOptions::new()
        .read(true)
        .open("/dev/tty0")
        .or_else(|_| OpenOptions::new().read(true).open("/dev/console"))
        .ok();
    if let Some(ref kf) = kbd {
        // SAFETY: raw + non-blocking mode on tty fd.
        unsafe {
            let mut tio: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(kf.as_raw_fd(), &mut tio) == 0 {
                tio.c_lflag &= !(libc::ICANON | libc::ECHO);
                libc::tcsetattr(kf.as_raw_fd(), libc::TCSANOW, &tio);
            }
            let flags = libc::fcntl(kf.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(kf.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let mut prev_left = false;
    loop {
        if let Some(ref mut mf) = mice {
            let mut pkt = [0u8; 3];
            while mf.read(&mut pkt).unwrap_or(0) == 3 {
                let left = (pkt[0] & 1) != 0;
                let dx = pkt[1] as i8 as i32;
                let dy = -(pkt[2] as i8 as i32);
                mx = (mx + dx).clamp(0, w as i32 - 1);
                my = (my + dy).clamp(0, h as i32 - 1);
                if left && !prev_left
                    && let Some(hit) = canvas.hit_test(mx, my)
                {
                    let act = {
                        let mut st = shared.lock().unwrap();
                        apply_click(&mut st, hit)
                    };
                    match act {
                        Action::StartInstall => on_start_install(),
                        Action::Reboot => {
                            // SAFETY: munmap fb0 before returning reboot signal.
                            unsafe { libc::munmap(fb_ptr, map_len); }
                            return Ok(Some(true));
                        }
                        Action::ExitToLive => {
                            // SAFETY: munmap fb0 before returning live signal.
                            unsafe { libc::munmap(fb_ptr, map_len); }
                            return Ok(Some(false));
                        }
                        Action::None => {}
                    }
                }
                prev_left = left;
            }
        }

        if let Some(ref mut kf) = kbd {
            let mut b = [0u8; 3];
            if let Ok(n) = kf.read(&mut b) && n > 0 {
                let key = match (n, b[0], b[1], b[2]) {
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
                    let act = {
                        let mut st = shared.lock().unwrap();
                        st.handle_key(k)
                    };
                    match act {
                        Action::StartInstall => on_start_install(),
                        Action::Reboot => {
                            // SAFETY: munmap fb0 before returning reboot signal.
                            unsafe { libc::munmap(fb_ptr, map_len); }
                            return Ok(Some(true));
                        }
                        Action::ExitToLive => {
                            // SAFETY: munmap fb0 before returning live signal.
                            unsafe { libc::munmap(fb_ptr, map_len); }
                            return Ok(Some(false));
                        }
                        Action::None => {}
                    }
                }
            }
        }

        {
            let st = shared.lock().unwrap();
            render_gui_frame(&mut canvas, &st, Some((mx, my)));
        }
        // SAFETY: fb_ptr points to valid mmap of size `map_len = stride * h`.
        unsafe {
            let dst = std::slice::from_raw_parts_mut(fb_ptr as *mut u8, map_len);
            if bpp == 32 {
                for y in 0..h {
                    let row_off = y * stride;
                    for x in 0..w {
                        let px = canvas.pixels[y * w + x];
                        let o = row_off + x * 4;
                        dst[o] = (px & 0xff) as u8;
                        dst[o + 1] = ((px >> 8) & 0xff) as u8;
                        dst[o + 2] = ((px >> 16) & 0xff) as u8;
                        dst[o + 3] = 0xff;
                    }
                }
            } else {
                for y in 0..h {
                    let row_off = y * stride;
                    for x in 0..w {
                        let px = canvas.pixels[y * w + x];
                        let r = ((px >> 16) & 0xff) >> 3;
                        let g = ((px >> 8) & 0xff) >> 2;
                        let b = (px & 0xff) >> 3;
                        let rgb565 = ((r << 11) | (g << 5) | b) as u16;
                        let o = row_off + x * 2;
                        dst[o..o + 2].copy_from_slice(&rgb565.to_le_bytes());
                    }
                }
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(33));
    }
}

/// Spawns a non-blocking `/dev/tty0` keyboard watcher for ESXi-style `F2` (Network) and
/// `F12` (Reboot/Shutdown) DCUI recovery overlays on Linux PID 1.
#[cfg(target_os = "linux")]
pub fn spawn_dcui_input_loop(
    modal: std::sync::Arc<std::sync::Mutex<DcuiModal>>,
    on_action: impl Fn(DcuiAction) + Send + 'static,
    on_redraw: impl Fn(&DcuiModal) + Send + 'static,
) {
    use std::fs::OpenOptions;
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
                        let ip = crate::console::detect_primary_ipv4();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installer::DiskCandidate;

    fn sample_state() -> InstallerState {
        InstallerState::new(
            vec![
                DiskCandidate {
                    dev: "/dev/nvme0n1".into(),
                    model: "Samsung PM9A3 1.92TB".into(),
                    size_bytes: 1920 * 1024 * 1024 * 1024,
                    transport: "NVMe".into(),
                    protected: false,
                    note: "Empty disk (recommended)".into(),
                },
                DiskCandidate {
                    dev: "/dev/sda".into(),
                    model: "Intel S4520 960GB".into(),
                    size_bytes: 960 * 1024 * 1024 * 1024,
                    transport: "SATA".into(),
                    protected: false,
                    note: "Contains existing partitions".into(),
                },
                DiskCandidate {
                    dev: "/dev/sdb".into(),
                    model: "SanDisk Live USB".into(),
                    size_bytes: 32 * 1024 * 1024 * 1024,
                    transport: "USB".into(),
                    protected: true,
                    note: "Mounted live boot media".into(),
                },
            ],
            "192.168.1.42".into(),
        )
    }

    #[test]
    fn renders_smooth_truetype_1280x720_framebuffer_with_mouse_hits() {
        let mut st = sample_state();
        let mut canvas = Canvas::new(1280, 720);
        render_gui_frame(&mut canvas, &st, Some((640, 360)));

        assert!(canvas.pixels.contains(&COL_YELLOW));
        assert!(canvas.pixels.contains(&COL_BLUE));
        assert!(canvas.pixels.contains(&COL_MOSS));

        let disk1_hit = canvas
            .hits
            .iter()
            .find(|h| h.target == ClickTarget::Disk(1))
            .expect("disk 1 clickable");
        assert_eq!(canvas.hit_test(disk1_hit.x + 10, disk1_hit.y + 10), Some(ClickTarget::Disk(1)));
        apply_click(&mut st, ClickTarget::Disk(1));
        assert_eq!(st.selected_disk, 1);

        let next_hit = canvas
            .hits
            .iter()
            .find(|h| h.target == ClickTarget::Next)
            .expect("continue button clickable");
        apply_click(&mut st, next_hit.target);
        assert_eq!(st.step, InstallStep::Network);

        let ppm = canvas.to_ppm_bytes();
        assert!(ppm.starts_with(b"P6\n1280 720\n255\n"));
        assert_eq!(ppm.len(), b"P6\n1280 720\n255\n".len() + 1280 * 720 * 3);
    }

    #[test]
    fn dcui_f2_network_and_f12_power_keys_and_modals_work() {
        assert_eq!(parse_dcui_escape(b"\x1b[[B"), Some(DcuiKey::F2));
        assert_eq!(parse_dcui_escape(b"\x1bOQ"), Some(DcuiKey::F2));
        assert_eq!(parse_dcui_escape(b"\x1b[12~"), Some(DcuiKey::F2));
        assert_eq!(parse_dcui_escape(b"\x1b[24~"), Some(DcuiKey::F12));
        assert_eq!(parse_dcui_escape(b"\x1b"), Some(DcuiKey::Esc));

        let ip = Some(Ipv4Addr::new(10, 120, 4, 21));
        let mut modal = DcuiModal::None;
        assert_eq!(modal.handle_key(DcuiKey::F2, ip), DcuiAction::None);
        assert!(matches!(modal, DcuiModal::NetworkConfig { dhcp: false, .. }));

        // Toggle DHCP on (focus 0 -> Space -> Space back to static)
        modal.handle_key(DcuiKey::Up, ip);
        modal.handle_key(DcuiKey::Char(' '), ip);
        assert!(matches!(modal, DcuiModal::NetworkConfig { dhcp: true, .. }));
        modal.handle_key(DcuiKey::Char(' '), ip);
        assert!(matches!(modal, DcuiModal::NetworkConfig { dhcp: false, .. }));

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

        let status = NodeStatus {
            hostname: "hv-eu-01".into(),
            image: "v0.2.0-beta.3".into(),
            active_slot: kiri_node_proto::Slot::A,
            boot_state: BootState::Committed,
            config_revision: 1,
            ssh_enabled: false,
            break_glass_available: true,
            telemetry: kiri_node_proto::HostTelemetry {
                kernel_version: "6.12.120-0-lts".into(),
                arch: "x86_64".into(),
                uptime_secs: 120,
                load_avg: [0.1, 0.1, 0.0],
                cpu_cores: 8,
                mem_total_kib: 16 * 1024 * 1024,
                mem_available_kib: 14 * 1024 * 1024,
                state_disk_mounted: true,
                interfaces: vec![],
            },
            workloads: vec![],
        };
        let mut canvas = Canvas::new(1280, 720);
        render_post_install_hud_with_modal(&mut canvas, &status, ip, None, &modal);
        assert!(canvas.pixels.contains(&COL_BLUE));
        assert!(canvas.pixels.contains(&COL_MOSS));

        // Esc closes F2, F12 opens PowerConfirm -> Down selects Shut Down -> Enter emits Shutdown
        modal.handle_key(DcuiKey::Esc, ip);
        assert_eq!(modal, DcuiModal::None);
        modal.handle_key(DcuiKey::F12, ip);
        assert_eq!(modal, DcuiModal::PowerConfirm { selected: 0 });
        render_post_install_hud_with_modal(&mut canvas, &status, ip, None, &modal);
        assert!(canvas.pixels.contains(&COL_CRIT));
        modal.handle_key(DcuiKey::Down, ip);
        assert_eq!(modal.handle_key(DcuiKey::Enter, ip), DcuiAction::Shutdown);
    }
}
