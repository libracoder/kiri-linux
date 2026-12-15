//! Pure-Rust Linux Framebuffer (`/dev/fb0`) Graphical Boot Installer UI (Red Hat Anaconda style).
//!
//! Draws a crisp graphical mouse + keyboard installer straight to the Linux framebuffer with
//! **zero X11, zero Wayland, zero GTK, and zero external crate dependencies**:
//! - Kiri Yellow (`#E0B420`) Visor Bot brand mark in the top-left header.
//! - Kiri Blue (`#0D6EFD`) primary buttons, active step rail, and selection highlights.
//! - Clickable disk cards, network toggles, workload cards, partition table, progress bar,
//!   and a real graphical mouse pointer (`/dev/input/mice`) + keyboard input (`/dev/tty0`).
//! - Automatically falls back to the ANSI `/dev/tty0` TUI when `/dev/fb0` is unavailable
//!   (such as headless serial `ttyS0` consoles).

use crate::installer::{Action, InstallStep, InstallerState, Key, NetworkMode, WorkloadMode};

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
const COL_BLACK: u32 = 0x0005_080C;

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

    pub fn stroke_rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        self.fill_rect(x, y, w, 1, color);
        self.fill_rect(x, y + h - 1, w, 1, color);
        self.fill_rect(x, y, 1, h, color);
        self.fill_rect(x + w - 1, y, 1, h, color);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fill_rounded_rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, fill: u32, border: Option<u32>) {
        if w <= 0 || h <= 0 {
            return;
        }
        let r = r.min(w / 2).min(h / 2).max(0);
        for dy in 0..h {
            let py = y + dy;
            let inset = if dy < r {
                let d = r - dy;
                r - (((r * r - d * d) as f32).sqrt() as i32)
            } else if dy >= h - r {
                let d = dy - (h - 1 - r);
                r - (((r * r - d * d) as f32).sqrt() as i32)
            } else {
                0
            };
            self.fill_rect(x + inset, py, w - 2 * inset, 1, fill);
            if let Some(bc) = border {
                if dy == 0 || dy == h - 1 {
                    self.fill_rect(x + inset, py, w - 2 * inset, 1, bc);
                } else {
                    self.put_pixel(x + inset, py, bc);
                    self.put_pixel(x + w - 1 - inset, py, bc);
                }
            }
        }
    }

    pub fn draw_circle(&mut self, cx: i32, cy: i32, r: i32, color: u32) {
        let r2 = r * r;
        for dy in -r..=r {
            for dx in -r..=r {
                if dx * dx + dy * dy <= r2 {
                    self.put_pixel(cx + dx, cy + dy, color);
                }
            }
        }
    }

    /// Draws the signature Kiri Yellow Visor Bot logo natively in pixels.
    pub fn draw_kiri_logo(&mut self, x: i32, y: i32, size: i32) {
        let s = size.max(16);
        let head_h = (s * 54) / 100;
        let head_w = (s * 78) / 100;
        let hx = x + (s - head_w) / 2;
        let hy = y + (s * 12) / 100;
        self.fill_rounded_rect(hx, hy, head_w, head_h, s / 6, COL_YELLOW, None);

        // Dark visor slot
        let vw = (head_w * 58) / 100;
        let vh = (head_h * 42) / 100;
        let vx = hx + (head_w - vw) / 2;
        let vy = hy + (head_h - vh) / 2;
        self.fill_rounded_rect(vx, vy, vw, vh, vh / 2, COL_BG, None);

        // Two glowing yellow eyes
        let er = (vh / 4).max(2);
        self.draw_circle(vx + vw / 3, vy + vh / 2, er, COL_YELLOW);
        self.draw_circle(vx + (vw * 2) / 3, vy + vh / 2, er, COL_YELLOW);

        // Base bar
        let bw = (s * 62) / 100;
        let bh = (s * 10) / 100;
        let bx = x + (s - bw) / 2;
        let by = hy + head_h + (s * 10) / 100;
        self.fill_rounded_rect(bx, by, bw, bh.max(3), bh / 2, COL_YELLOW, None);
    }

    /// Draws crisp ASCII text using the built-in 5x7 pixel font scaled by `scale`.
    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, color: u32, scale: i32) {
        let sc = scale.max(1);
        let advance = 6 * sc;
        let mut cx = x;
        for ch in text.chars() {
            let glyph = glyph_5x7(ch);
            for (row, &bits) in glyph.iter().enumerate() {
                for col in 0..5 {
                    if (bits & (1 << (4 - col))) != 0 {
                        self.fill_rect(cx + col * sc, y + (row as i32) * sc, sc, sc, color);
                    }
                }
            }
            cx += advance;
        }
    }

    /// Draws a graphical arrow mouse cursor at `(mx, my)`.
    pub fn draw_cursor(&mut self, mx: i32, my: i32) {
        const SHAPE: [&str; 14] = [
            "X.............",
            "XX............",
            "XOX...........",
            "XOOX..........",
            "XOOOX.........",
            "XOOOOX........",
            "XOOOOOX.......",
            "XOOOOOOX......",
            "XOOOOOOOX.....",
            "XOOOOOXXXX....",
            "XOOXOOX.......",
            "XOX.XOOX......",
            "XX..XOOX......",
            ".....XX.......",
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

    // Top Header Bar (56px)
    let top_h = 56;
    canvas.fill_rect(0, 0, w, top_h, COL_SIDE);
    canvas.fill_rect(0, top_h - 1, w, 1, COL_LINE);
    canvas.draw_kiri_logo(18, 12, 32);
    canvas.draw_text(60, 18, "KIRI LINUX INSTALLER", COL_INK, 2);
    canvas.fill_rounded_rect(316, 16, 134, 24, 4, COL_BLUE_SOFT, Some(COL_BLUE));
    canvas.draw_text(332, 24, "ISO v0.2.0-beta.3", COL_BLUE_LIGHT, 1);

    let lan_hint = format!("LAN WEB UI: http://{}:8080", state.live_ip);
    let hint_x = (w - (lan_hint.len() as i32 * 6) - 24).max(470);
    canvas.draw_text(hint_x, 24, &lan_hint, COL_BLUE_LIGHT, 1);

    // Left Step Rail (268px)
    let rail_w = 268;
    canvas.fill_rect(0, top_h, rail_w, h - top_h, COL_SIDE);
    canvas.fill_rect(rail_w - 1, top_h, 1, h - top_h, COL_LINE);
    canvas.draw_text(20, top_h + 20, "INSTALLATION STEPS", COL_MUTED, 1);

    let steps = [
        (InstallStep::Disk, "1", "Target Disk"),
        (InstallStep::Network, "2", "Hostname & Net"),
        (InstallStep::Workload, "3", "Workload & Fleet"),
        (InstallStep::Review, "4", "Review & Wipe"),
        (InstallStep::Installing, "5", "Install & Reboot"),
    ];
    let cur_rank = step_idx(state.step);
    for (i, (st, num, label)) in steps.iter().enumerate() {
        let sy = top_h + 46 + (i as i32) * 46;
        let is_active = *st == state.step || (state.step == InstallStep::Done && *st == InstallStep::Installing);
        let is_done = cur_rank > i || state.step == InstallStep::Done;
        if is_active {
            canvas.fill_rect(0, sy, rail_w - 1, 40, COL_SURFACE_2);
            canvas.fill_rect(0, sy, 4, 40, COL_BLUE);
            canvas.fill_rect(0, sy, rail_w - 1, 1, COL_LINE);
            canvas.fill_rect(0, sy + 39, rail_w - 1, 1, COL_LINE);
        }
        let circle_col = if is_active {
            COL_BLUE
        } else if is_done {
            COL_MOSS
        } else {
            COL_SURFACE
        };
        canvas.draw_circle(30, sy + 20, 11, circle_col);
        let num_col = if is_active || is_done { COL_WHITE } else { COL_MUTED };
        canvas.draw_text(27, sy + 16, num, num_col, 1);
        canvas.draw_text(52, sy + 13, label, if is_active { COL_INK } else { COL_TEXT_2 }, 2);
        if i < cur_rank && state.step != InstallStep::Installing && state.step != InstallStep::Done {
            canvas.hits.push(HitRect {
                x: 0,
                y: sy,
                w: rail_w,
                h: 40,
                target: ClickTarget::Step(*st),
            });
        }
    }

    // Left rail bottom hardware badge
    canvas.fill_rect(0, h - 68, rail_w - 1, 1, COL_LINE);
    canvas.draw_text(18, h - 52, "PID 1 = kiri-initd", COL_INK, 1);
    canvas.draw_text(18, h - 36, "Zero SSH | A/B Root", COL_MUTED, 1);
    canvas.draw_text(18, h - 20, "89.4 MiB Installed OS", COL_MOSS, 1);

    // Main Content Area
    let mx = rail_w + 36;
    let my = top_h + 28;
    let mw = (w - mx - 36).max(320);

    match state.step {
        InstallStep::Disk => {
            canvas.draw_text(mx, my, "Select Target Installation Disk", COL_INK, 3);
            canvas.draw_text(
                mx,
                my + 32,
                "Click a drive below (or use Up/Down + Enter). Live boot media is protected.",
                COL_MUTED,
                1,
            );
            for (i, disk) in state.disks.iter().enumerate() {
                let cy = my + 62 + (i as i32) * 76;
                let selected = i == state.selected_disk;
                let fill = if selected { COL_BLUE_SOFT } else { COL_SURFACE };
                let border = if selected { COL_BLUE } else { COL_LINE_STRONG };
                canvas.fill_rounded_rect(mx, cy, mw, 64, 6, fill, Some(border));
                if selected {
                    canvas.fill_rect(mx + 1, cy + 6, 4, 52, COL_BLUE);
                }
                let title_col = if disk.protected { COL_MUTED } else { COL_INK };
                let title = format!("{}  -  {}", disk.dev, disk.model);
                canvas.draw_text(mx + 18, cy + 14, &title, title_col, 2);
                let sub = format!("{}  |  {}", disk.transport, disk.note);
                canvas.draw_text(mx + 18, cy + 40, &sub, COL_MUTED, 1);

                let badge_txt = if disk.protected {
                    "PROTECTED".to_string()
                } else {
                    disk.size_human()
                };
                let bw = (badge_txt.len() as i32 * 6) + 20;
                let bx = mx + mw - bw - 16;
                let bfill = if disk.protected { COL_SURFACE_2 } else { COL_MOSS_SOFT };
                let bcol = if disk.protected { COL_MUTED } else { COL_MOSS };
                canvas.fill_rounded_rect(bx, cy + 18, bw, 26, 4, bfill, Some(bcol));
                canvas.draw_text(bx + 10, cy + 27, &badge_txt, bcol, 1);

                if !disk.protected {
                    canvas.hits.push(HitRect {
                        x: mx,
                        y: cy,
                        w: mw,
                        h: 64,
                        target: ClickTarget::Disk(i),
                    });
                }
            }
        }
        InstallStep::Network => {
            canvas.draw_text(mx, my, "Hostname & Network Configuration", COL_INK, 3);
            canvas.draw_text(
                mx,
                my + 32,
                "90-second automatic rollback watchdog protects all static network changes.",
                COL_MUTED,
                1,
            );
            draw_field(canvas, mx, my + 60, mw, "HOSTNAME", &state.hostname, state.net_focus == 0);
            draw_field(canvas, mx, my + 122, mw, "PRIMARY INTERFACE", &state.interface, state.net_focus == 1);

            // DHCP vs Static toggle buttons
            let by = my + 190;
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
            canvas.draw_text(mx + 16, by + 16, "DHCP (Automatic)", if dhcp_sel { COL_WHITE } else { COL_TEXT_2 }, 2);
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
            canvas.draw_text(sx + 16, by + 16, "Static IPv4 / CIDR", if st_sel { COL_WHITE } else { COL_TEXT_2 }, 2);
            canvas.hits.push(HitRect {
                x: sx,
                y: by,
                w: bw,
                h: 46,
                target: ClickTarget::NetMode(NetworkMode::Static),
            });

            if st_sel {
                draw_field(canvas, mx, by + 62, bw, "IPV4 CIDR", &state.static_cidr, state.net_focus == 3);
                draw_field(canvas, sx, by + 62, bw, "GATEWAY", &state.gateway, state.net_focus == 4);
                draw_field(canvas, mx, by + 124, mw, "DNS SERVER", &state.dns, state.net_focus == 5);
            } else {
                canvas.fill_rounded_rect(mx, by + 64, mw, 44, 6, COL_MOSS_SOFT, Some(COL_MOSS));
                let msg = format!("Active DHCP lease on {}: {}", state.interface, state.live_ip);
                canvas.draw_text(mx + 16, by + 82, &msg, COL_MOSS, 1);
            }
        }
        InstallStep::Workload => {
            canvas.draw_text(mx, my, "Workload Mode & Fleet Enrollment", COL_INK, 3);
            canvas.draw_text(
                mx,
                my + 32,
                "Choose how this server boots after installation. Zero SSH in every mode.",
                COL_MUTED,
                1,
            );
            let modes = [
                (WorkloadMode::Fleet, "Join Kiri Fleet Controller", "CA-pinned TLS :8443 + WireGuard mesh + 6-char pairing"),
                (WorkloadMode::Kubernetes, "Kubernetes Node (Kiri CRI + k3s)", "Single-node or HA embedded-etcd control plane"),
                (WorkloadMode::Containers, "Standalone Containers", "Kiri CRI + Docker Engine API with zero kubelet overhead"),
            ];
            for (i, (m, title, desc)) in modes.iter().enumerate() {
                let cy = my + 58 + (i as i32) * 70;
                let sel = state.workload == *m;
                canvas.fill_rounded_rect(
                    mx,
                    cy,
                    mw,
                    58,
                    6,
                    if sel { COL_BLUE_SOFT } else { COL_SURFACE },
                    Some(if sel { COL_BLUE } else { COL_LINE_STRONG }),
                );
                canvas.draw_text(mx + 16, cy + 12, title, if sel { COL_WHITE } else { COL_INK }, 2);
                canvas.draw_text(mx + 16, cy + 38, desc, COL_MUTED, 1);
                canvas.hits.push(HitRect {
                    x: mx,
                    y: cy,
                    w: mw,
                    h: 58,
                    target: ClickTarget::Workload(*m),
                });
            }
            if state.workload == WorkloadMode::Fleet {
                draw_field(canvas, mx, my + 278, mw, "FLEET CONTROLLER URL", &state.fleet_url, state.workload_focus == 1);
            }
        }
        InstallStep::Review => {
            let dev = state.current_disk().map(|d| d.dev.as_str()).unwrap_or("none");
            let sz = state.current_disk().map(|d| d.size_human()).unwrap_or_default();
            canvas.draw_text(mx, my, "Review Partition Plan & Confirm", COL_INK, 3);
            canvas.draw_text(
                mx,
                my + 32,
                &format!("Target: {dev} ({sz})  |  Host: {}  |  Mode: {}", state.hostname, state.workload.label()),
                COL_TEXT_2,
                1,
            );

            // Partition summary table
            let ty = my + 58;
            canvas.fill_rounded_rect(mx, ty, mw, 146, 6, COL_SURFACE, Some(COL_LINE_STRONG));
            canvas.draw_text(mx + 14, ty + 14, "PARTITION         FS       SIZE       ROLE", COL_MUTED, 1);
            canvas.fill_rect(mx + 1, ty + 30, mw - 2, 1, COL_LINE);
            let rows = [
                "1. KIRI_BOOT      FAT32    512 MiB    UEFI ESP + GRUB + Slot A/B",
                "2. KIRI_ROOT_A    RAW      1.0 GiB    Immutable OS Slot A (active)",
                "3. KIRI_ROOT_B    RAW      1.0 GiB    Immutable OS Slot B (upgrade)",
                "4. KIRI_STATE     ext4     Remainder  /var/lib/kiri persistent state",
            ];
            for (i, r) in rows.iter().enumerate() {
                canvas.draw_text(mx + 14, ty + 42 + (i as i32) * 24, r, COL_INK, 1);
            }

            // Destructive wipe banner
            let wy = ty + 162;
            canvas.fill_rounded_rect(mx, wy, mw, 52, 6, COL_CRIT_SOFT, Some(COL_CRIT));
            canvas.draw_text(
                mx + 16,
                wy + 12,
                &format!("DESTRUCTIVE ACTION: ALL DATA ON {dev} WILL BE PERMANENTLY ERASED."),
                COL_CRIT,
                1,
            );
            canvas.draw_text(mx + 16, wy + 30, "Type INSTALL on keyboard to unlock Wipe & Install.", COL_TEXT_2, 1);

            draw_field(canvas, mx, wy + 66, mw, "CONFIRMATION (TYPE INSTALL)", &state.confirm_input, true);
        }
        InstallStep::Installing | InstallStep::Done => {
            let title = if state.step == InstallStep::Done {
                "Installation Complete"
            } else {
                "Installing Kiri Linux..."
            };
            canvas.draw_text(mx, my, title, COL_INK, 3);
            canvas.draw_text(mx, my + 32, &format!("Progress: {}%", state.progress_pct), COL_BLUE_LIGHT, 2);

            // Progress bar
            let py = my + 64;
            canvas.fill_rounded_rect(mx, py, mw, 22, 4, COL_SURFACE, Some(COL_LINE_STRONG));
            let fw = ((mw - 4) * (state.progress_pct as i32)) / 100;
            if fw > 0 {
                let pcol = if state.step == InstallStep::Done { COL_MOSS } else { COL_BLUE };
                canvas.fill_rounded_rect(mx + 2, py + 2, fw, 18, 3, pcol, None);
            }

            // Log console box
            let ly = py + 38;
            canvas.fill_rounded_rect(mx, ly, mw, 210, 6, COL_BLACK, Some(COL_LINE));
            for (i, line) in state.logs.iter().rev().take(9).rev().enumerate() {
                let lcol = if line.starts_with("[done]") { COL_MOSS } else { COL_TEXT_2 };
                canvas.draw_text(mx + 14, ly + 14 + (i as i32) * 20, line, lcol, 1);
            }

            if state.step == InstallStep::Done {
                canvas.fill_rounded_rect(mx, ly + 224, mw, 48, 6, COL_MOSS_SOFT, Some(COL_MOSS));
                canvas.draw_text(
                    mx + 16,
                    ly + 244,
                    "Kiri Linux installed cleanly! Remove USB/ISO media and click Reboot Server.",
                    COL_MOSS,
                    1,
                );
            }
        }
    }

    if let Some(err) = &state.error {
        let ey = h - 108;
        canvas.fill_rounded_rect(mx, ey, mw, 34, 4, COL_CRIT_SOFT, Some(COL_CRIT));
        canvas.draw_text(mx + 12, ey + 13, err, COL_CRIT, 1);
    }

    // Bottom Action Bar
    let fy = h - 62;
    canvas.fill_rect(rail_w, fy - 12, w - rail_w, 1, COL_LINE);

    if state.step != InstallStep::Disk && state.step != InstallStep::Installing && state.step != InstallStep::Done {
        canvas.fill_rounded_rect(mx, fy, 110, 38, 6, COL_SURFACE, Some(COL_LINE_STRONG));
        canvas.draw_text(mx + 32, fy + 12, "Back", COL_INK, 2);
        canvas.hits.push(HitRect {
            x: mx,
            y: fy,
            w: 110,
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
    let nw = (next_lbl.len() as i32 * 12) + 34;
    let nx = mx + mw - nw;
    let nfill = if next_enabled { COL_BLUE } else { COL_SURFACE_2 };
    let ncol = if next_enabled { COL_WHITE } else { COL_MUTED };
    canvas.fill_rounded_rect(nx, fy, nw, 38, 6, nfill, Some(if next_enabled { COL_BLUE } else { COL_LINE }));
    canvas.draw_text(nx + 17, fy + 12, next_lbl, ncol, 2);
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
    canvas.draw_text(x, y, label, COL_MUTED, 1);
    let border = if focused { COL_BLUE } else { COL_LINE_STRONG };
    canvas.fill_rounded_rect(x, y + 14, w, 36, 5, COL_BLACK, Some(border));
    let shown = if focused { format!("{value}_") } else { value.to_string() };
    canvas.draw_text(x + 12, y + 25, &shown, COL_INK, 2);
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

    #[repr(C)]
    #[derive(Default)]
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

    const FBIOGET_VSCREENINFO: libc::c_ulong = 0x4600;
    let mut vinfo = FbVarScreenInfo::default();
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

    // Optional non-blocking mouse reader (/dev/input/mice)
    let mut mice = OpenOptions::new().read(true).open("/dev/input/mice").ok();
    if let Some(ref mf) = mice {
        // SAFETY: set O_NONBLOCK on /dev/input/mice fd.
        unsafe {
            let flags = libc::fcntl(mf.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(mf.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    // Optional non-blocking keyboard reader (/dev/tty0 or stdin)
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
        // Poll PS/2 mouse packets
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

        // Poll keyboard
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

        // Render current frame into framebuffer memory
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
                        dst[o] = (px & 0xff) as u8; // B
                        dst[o + 1] = ((px >> 8) & 0xff) as u8; // G
                        dst[o + 2] = ((px >> 16) & 0xff) as u8; // R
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

/// Compact 5x7 ASCII bitmap font (uppercase/lowercase/digits/punctuation).
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x01, 0x0E],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        ':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '%' => [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '>' => [0x10, 0x08, 0x04, 0x02, 0x04, 0x08, 0x10],
        _ => [0x00; 7],
    }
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
    fn renders_1280x720_framebuffer_with_yellow_logo_blue_cta_and_mouse_hits() {
        let mut st = sample_state();
        let mut canvas = Canvas::new(1280, 720);
        render_gui_frame(&mut canvas, &st, Some((640, 360)));

        // Must contain Kiri Yellow Visor Bot logo pixels AND Kiri Blue accent pixels
        assert!(canvas.pixels.contains(&COL_YELLOW));
        assert!(canvas.pixels.contains(&COL_BLUE));
        assert!(canvas.pixels.contains(&COL_MOSS));

        // Clicking Disk(1) switches selection, clicking Continue advances to Network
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

        // PPM export header check
        let ppm = canvas.to_ppm_bytes();
        assert!(ppm.starts_with(b"P6\n1280 720\n255\n"));
        assert_eq!(ppm.len(), b"P6\n1280 720\n255\n".len() + 1280 * 720 * 3);
    }
}
