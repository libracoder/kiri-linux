//! Pure-Rust Wayland client for the Kiri shell (Linux only).
//!
//! Five `zwlr_layer_surface_v1` surfaces make up the desktop:
//! background, top bar, and the optional Control Center, toast and dock overlays.
//! Each frame is rendered with `tiny-skia` and copied into a memfd-backed `wl_shm`
//! buffer. The state file and telemetry are polled once a second, and the clock
//! is redrawn when the minute changes.

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use tiny_skia::Pixmap;
use wayland_client::backend::WaylandError;
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{
    wl_buffer, wl_compositor, wl_output, wl_pointer, wl_registry, wl_seat, wl_shm, wl_shm_pool,
    wl_surface,
};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, WEnum, delegate_noop};
use wayland_protocols_wlr::layer_shell::v1::client::{zwlr_layer_shell_v1, zwlr_layer_surface_v1};

use crate::render::{self, CONTROL_CENTER_SIZE, DOCK_SIZE, TOAST_SIZE, TOP_BAR_HEIGHT};
use crate::state::{self, ShellState};

const BTN_LEFT: u32 = 0x110;
const CHECK_INTERVAL: Duration = Duration::from_secs(1);
const POLL_TIMEOUT_MS: i32 = 1000;

/// The five desktop surfaces. The discriminant is also the index into `App::slots`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Background = 0,
    TopBar = 1,
    ControlCenter = 2,
    Toast = 3,
    Dock = 4,
}

const ROLES: [Role; 5] = [
    Role::Background,
    Role::TopBar,
    Role::ControlCenter,
    Role::Toast,
    Role::Dock,
];

/// One live layer surface and the size it was last configured to.
struct LayerSurface {
    surface: wl_surface::WlSurface,
    layer: zwlr_layer_surface_v1::ZwlrLayerSurfaceV1,
    width: u32,
    height: u32,
    configured: bool,
    dirty: bool,
}

/// Placement of one role, fixed by the design.
struct Spec {
    layer: zwlr_layer_shell_v1::Layer,
    anchor: zwlr_layer_surface_v1::Anchor,
    width: u32,
    height: u32,
    exclusive: i32,
    /// top, right, bottom, left
    margin: [i32; 4],
}

fn spec_for(role: Role) -> Spec {
    use zwlr_layer_shell_v1::Layer;
    use zwlr_layer_surface_v1::Anchor;
    match role {
        Role::Background => Spec {
            layer: Layer::Background,
            anchor: Anchor::Top | Anchor::Bottom | Anchor::Left | Anchor::Right,
            width: 0,
            height: 0,
            exclusive: -1,
            margin: [0; 4],
        },
        Role::TopBar => Spec {
            layer: Layer::Top,
            anchor: Anchor::Top | Anchor::Left | Anchor::Right,
            width: 0,
            height: TOP_BAR_HEIGHT,
            exclusive: TOP_BAR_HEIGHT as i32,
            margin: [0; 4],
        },
        Role::ControlCenter => Spec {
            layer: Layer::Top,
            anchor: Anchor::Top | Anchor::Right,
            width: CONTROL_CENTER_SIZE.0,
            height: CONTROL_CENTER_SIZE.1,
            exclusive: 0,
            margin: [66, 16, 0, 0],
        },
        Role::Toast => Spec {
            layer: Layer::Top,
            anchor: Anchor::Bottom | Anchor::Left,
            width: TOAST_SIZE.0,
            height: TOAST_SIZE.1,
            exclusive: 0,
            margin: [0, 0, 20, 16],
        },
        Role::Dock => Spec {
            layer: Layer::Top,
            anchor: Anchor::Bottom,
            width: DOCK_SIZE.0,
            height: DOCK_SIZE.1,
            exclusive: 0,
            margin: [0, 0, 14, 0],
        },
    }
}

/// Key for "this toast content was dismissed". A new title or body shows the toast again.
fn toast_key(state: &ShellState) -> String {
    format!("{}\n{}", state.toast_title, state.toast_body)
}

struct App {
    compositor: Option<wl_compositor::WlCompositor>,
    shm: Option<wl_shm::WlShm>,
    layer_shell: Option<zwlr_layer_shell_v1::ZwlrLayerShellV1>,
    output: Option<wl_output::WlOutput>,
    /// Kept so the seat object stays alive for the pointer created from it.
    #[allow(dead_code)]
    seat: Option<wl_seat::WlSeat>,
    pointer: Option<wl_pointer::WlPointer>,
    pointer_over: Option<Role>,
    pointer_pos: (f64, f64),
    slots: [Option<LayerSurface>; 5],
    /// Buffers handed to the compositor, destroyed on their `release` event.
    buffers: Vec<wl_buffer::WlBuffer>,
    state: ShellState,
    state_path: PathBuf,
    telemetry_path: PathBuf,
    state_mtime: Option<SystemTime>,
    telemetry_mtime: Option<SystemTime>,
    toast_dismissed_for: Option<String>,
    clock: String,
    last_check: Instant,
}

impl App {
    fn new(state_path: &Path, telemetry_path: &Path) -> Self {
        let state = state::load_state(state_path, telemetry_path);
        eprintln!(
            "kiri-shell: theme {} ({}, {})",
            state.theme_name,
            state.display_name,
            if state.dark { "dark" } else { "light" }
        );
        Self {
            compositor: None,
            shm: None,
            layer_shell: None,
            output: None,
            seat: None,
            pointer: None,
            pointer_over: None,
            pointer_pos: (0.0, 0.0),
            slots: [None, None, None, None, None],
            buffers: Vec::new(),
            state,
            state_path: state_path.to_path_buf(),
            telemetry_path: telemetry_path.to_path_buf(),
            state_mtime: state::file_mtime(state_path),
            telemetry_mtime: state::file_mtime(telemetry_path),
            toast_dismissed_for: None,
            clock: local_clock(),
            last_check: Instant::now(),
        }
    }

    fn role_of(&self, surface: &wl_surface::WlSurface) -> Option<Role> {
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            slot.as_ref()
                .filter(|s| s.surface.id() == surface.id())
                .map(|_| ROLES[index])
        })
    }

    /// Bring the live surfaces in line with the state: create what is wanted, destroy the rest.
    fn reconcile(&mut self, qh: &QueueHandle<App>) {
        let toast_wanted = self.state.layout.show_toast
            && self.toast_dismissed_for.as_deref() != Some(toast_key(&self.state).as_str());
        let wanted = [
            true,
            true,
            self.state.layout.show_control_center,
            toast_wanted,
            self.state.layout.dock == "autohide",
        ];
        for (index, want) in wanted.into_iter().enumerate() {
            match (want, self.slots[index].is_some()) {
                (true, false) => self.create(index, qh),
                (false, true) => self.destroy(index),
                _ => {}
            }
        }
    }

    fn create(&mut self, index: usize, qh: &QueueHandle<App>) {
        let (Some(compositor), Some(layer_shell)) =
            (self.compositor.as_ref(), self.layer_shell.as_ref())
        else {
            return;
        };
        let spec = spec_for(ROLES[index]);
        let surface = compositor.create_surface(qh, ());
        let layer = layer_shell.get_layer_surface(
            &surface,
            self.output.as_ref(),
            spec.layer,
            "kiri-shell".to_string(),
            qh,
            index,
        );
        layer.set_size(spec.width, spec.height);
        layer.set_anchor(spec.anchor);
        layer.set_exclusive_zone(spec.exclusive);
        let [top, right, bottom, left] = spec.margin;
        layer.set_margin(top, right, bottom, left);
        layer.set_keyboard_interactivity(zwlr_layer_surface_v1::KeyboardInteractivity::None);
        surface.commit();
        self.slots[index] = Some(LayerSurface {
            surface,
            layer,
            width: spec.width,
            height: spec.height,
            configured: false,
            dirty: true,
        });
    }

    fn destroy(&mut self, index: usize) {
        if let Some(slot) = self.slots[index].take() {
            slot.layer.destroy();
            slot.surface.destroy();
        }
    }

    fn mark_all_dirty(&mut self) {
        for slot in self.slots.iter_mut().flatten() {
            slot.dirty = true;
        }
    }

    /// Interactive left click across all Kiri Shell surfaces.
    fn on_click(&mut self, role: Role, qh: &QueueHandle<App>) {
        let (x, y) = self.pointer_pos;
        match role {
            Role::Toast => {
                self.toast_dismissed_for = Some(toast_key(&self.state));
                self.destroy(role as usize);
            }
            Role::TopBar => {
                let bar_w = self.slots[Role::TopBar as usize].as_ref().map_or(1280.0, |s| f64::from(s.width));
                if x < 54.0 {
                    // Clicking the Visor Bot emblem opens the terminal.
                    spawn_detached("foot", &[]);
                } else if x > bar_w - 320.0 {
                    // Clicking the right status cluster toggles the Control Center card.
                    self.state.layout.show_control_center = !self.state.layout.show_control_center;
                    self.reconcile(qh);
                } else {
                    // Workspace pills start around x=60; estimate clicked workspace 1..N.
                    let idx = (((x - 56.0).max(0.0) / 86.0) as usize).min(self.state.workspaces.len().saturating_sub(1));
                    self.state.active_workspace = idx;
                    let ws_num = (idx + 1).to_string();
                    if std::env::var("SWAYSOCK").is_ok() {
                        spawn_detached("swaymsg", &["workspace", "number", &ws_num]);
                    } else {
                        spawn_detached("niri", &["msg", "action", "focus-workspace", &ws_num]);
                    }
                    if let Some(slot) = self.slots[Role::TopBar as usize].as_mut() {
                        slot.dirty = true;
                    }
                }
            }
            Role::ControlCenter => {
                let cw = f64::from(CONTROL_CENTER_SIZE.0);
                let pad = 16.0;
                let mid = cw / 2.0;
                if (46.0..112.0).contains(&y) {
                    if x < mid {
                        // Wi-Fi (iwd) tile: open interactive iwctl inside foot terminal.
                        spawn_detached("foot", &["-e", "iwctl"]);
                    } else {
                        // WireGuard / Network tile: show live interfaces.
                        spawn_detached("foot", &["-e", "bash", "-c", "ip -br a; echo; read -p 'Press Enter to close...'"]);
                    }
                } else if (114.0..178.0).contains(&y) {
                    // eBPF Shield / Break-Glass row: open terminal.
                    spawn_detached("foot", &[]);
                } else if (180.0..208.0).contains(&y) {
                    // Brightness slider row.
                    let track_x = pad + 64.0;
                    let track_w = (cw - pad * 2.0 - 110.0).max(40.0);
                    let pct = (((x - track_x) / track_w).clamp(0.05, 1.0) * 100.0).round() as u8;
                    self.state.brightness_pct = pct;
                    let arg = format!("{pct}%");
                    spawn_detached("kiri-theme", &["brightness", &arg]);
                    if let Some(slot) = self.slots[Role::ControlCenter as usize].as_mut() {
                        slot.dirty = true;
                    }
                } else if (208.0..238.0).contains(&y) {
                    // Audio slider row.
                    let track_x = pad + 64.0;
                    let track_w = (cw - pad * 2.0 - 110.0).max(40.0);
                    let pct = (((x - track_x) / track_w).clamp(0.0, 1.0) * 100.0).round() as u8;
                    self.state.audio_pct = pct;
                    let arg = format!("{pct}%");
                    spawn_detached("wpctl", &["set-volume", "@DEFAULT_AUDIO_SINK@", &arg]);
                    if let Some(slot) = self.slots[Role::ControlCenter as usize].as_mut() {
                        slot.dirty = true;
                    }
                } else if y >= 242.0 && x > mid {
                    // Footer right: cycle through all 10 built-in themes live!
                    spawn_detached("kiri-theme", &["next-theme", "--width", "1280", "--height", "800"]);
                }
            }
            Role::Dock => {
                let dw = f64::from(DOCK_SIZE.0);
                let slot = 46.0;
                let start = (dw - slot * 5.0) / 2.0;
                let idx = ((x - start) / slot).floor() as i32;
                match idx {
                    0 => spawn_detached("foot", &[]),
                    1 => spawn_detached("thunar", &[]),
                    2 => spawn_detached("kiri-browser", &[]),
                    3 => spawn_detached("fuzzel", &[]),
                    4 => spawn_detached("kiri-theme", &["next-theme", "--width", "1280", "--height", "800"]),
                    _ => {}
                }
            }
            Role::Background => {}
        }
    }

    /// Reload files that changed on disk, and redraw the clock once the minute changes.
    fn tick(&mut self, qh: &QueueHandle<App>) {
        if self.last_check.elapsed() >= CHECK_INTERVAL {
            self.last_check = Instant::now();
            let state_mtime = state::file_mtime(&self.state_path);
            let telemetry_mtime = state::file_mtime(&self.telemetry_path);
            let hw_bright = read_hardware_brightness_pct();
            let bright_changed = hw_bright.is_some_and(|b| b != self.state.brightness_pct);
            if state_mtime != self.state_mtime || telemetry_mtime != self.telemetry_mtime || bright_changed {
                if state_mtime != self.state_mtime || telemetry_mtime != self.telemetry_mtime {
                    self.state_mtime = state_mtime;
                    self.telemetry_mtime = telemetry_mtime;
                    self.state = state::load_state(&self.state_path, &self.telemetry_path);
                    eprintln!("kiri-shell: reloaded theme {}", self.state.theme_name);
                    self.mark_all_dirty();
                    self.reconcile(qh);
                }
                if let Some(b) = hw_bright {
                    self.state.brightness_pct = b;
                    if let Some(slot) = self.slots[Role::ControlCenter as usize].as_mut() {
                        slot.dirty = true;
                    }
                }
            }
        }
        let clock = local_clock();
        if clock != self.clock {
            self.clock = clock;
            if let Some(slot) = self.slots[Role::TopBar as usize].as_mut() {
                slot.dirty = true;
            }
        }
    }

    fn render_role(&self, role: Role, width: u32, height: u32) -> Pixmap {
        match role {
            Role::Background => render::render_background(width, height, &self.state),
            Role::TopBar => render::render_top_bar(width, height, &self.state, &self.clock),
            Role::ControlCenter => render::render_control_center(width, height, &self.state),
            Role::Toast => render::render_toast(width, height, &self.state),
            Role::Dock => render::render_dock(width, height, &self.state),
        }
    }

    /// Draw and commit every surface that is configured and marked dirty.
    fn render_dirty(&mut self, qh: &QueueHandle<App>) {
        let Some(shm) = self.shm.clone() else {
            return;
        };
        for (index, &role) in ROLES.iter().enumerate() {
            let Some((width, height)) = self.slots[index]
                .as_ref()
                .filter(|s| s.configured && s.dirty)
                .map(|s| (s.width, s.height))
            else {
                continue;
            };
            let pixmap = self.render_role(role, width, height);
            let Some(slot) = self.slots[index].as_mut() else {
                continue;
            };
            slot.dirty = false;
            match attach_pixmap(&shm, qh, &slot.surface, &pixmap) {
                Ok(buffer) => self.buffers.push(buffer),
                Err(err) => eprintln!("kiri-shell: frame for {role:?} failed: {err}"),
            }
        }
    }
}

/// Copy `pixmap` into a fresh shm buffer and attach it to `surface`.
fn attach_pixmap(
    shm: &wl_shm::WlShm,
    qh: &QueueHandle<App>,
    surface: &wl_surface::WlSurface,
    pixmap: &Pixmap,
) -> Result<wl_buffer::WlBuffer, String> {
    let (width, height) = (pixmap.width(), pixmap.height());
    let stride = width * 4;
    let size = stride as usize * height as usize;
    let fd = create_shm_file(size)?;
    let mut map = ShmMap::new(&fd, size)?;
    // tiny-skia stores premultiplied RGBA. wl_shm ARGB8888 is premultiplied BGRA in memory.
    let (dst, _) = map.as_mut_slice().as_chunks_mut::<4>();
    let (src, _) = pixmap.data().as_chunks::<4>();
    for (out, px) in dst.iter_mut().zip(src) {
        out[0] = px[2];
        out[1] = px[1];
        out[2] = px[0];
        out[3] = px[3];
    }
    let pool = shm.create_pool(fd.as_fd(), size as i32, qh, ());
    let buffer = pool.create_buffer(
        0,
        width as i32,
        height as i32,
        stride as i32,
        wl_shm::Format::Argb8888,
        qh,
        (),
    );
    pool.destroy();
    surface.attach(Some(&buffer), 0, 0);
    surface.damage_buffer(0, 0, width as i32, height as i32);
    surface.commit();
    Ok(buffer)
}

/// Anonymous shared-memory file: memfd first, then an unlinked file under /tmp.
fn create_shm_file(size: usize) -> Result<OwnedFd, String> {
    let name = CString::new("kiri-shell").map_err(|e| e.to_string())?;
    // SAFETY: `name` is a valid NUL-terminated string that outlives the call.
    let raw = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    let fd = if raw >= 0 {
        // SAFETY: memfd_create returned a fresh descriptor that nothing else owns.
        unsafe { OwnedFd::from_raw_fd(raw) }
    } else {
        tmp_file()?
    };
    let len = libc::off_t::try_from(size).map_err(|e| e.to_string())?;
    // SAFETY: `fd` is a valid descriptor we own; ftruncate only resizes it.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), len) } != 0 {
        return Err(format!("ftruncate: {}", io::Error::last_os_error()));
    }
    Ok(fd)
}

fn tmp_file() -> Result<OwnedFd, String> {
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = PathBuf::from(format!("/tmp/kiri-shell-{}-{n}", std::process::id()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    // The name is no longer needed once the descriptor is open.
    let _ = fs::remove_file(&path);
    Ok(OwnedFd::from(file))
}

/// Read-write shared mapping of a shm file. Unmapped on drop.
struct ShmMap {
    ptr: *mut libc::c_void,
    len: usize,
}

impl ShmMap {
    fn new(fd: &OwnedFd, len: usize) -> Result<Self, String> {
        // SAFETY: `fd` is a descriptor of at least `len` bytes, and we ask for a shared mapping.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!("mmap: {}", io::Error::last_os_error()));
        }
        Ok(Self { ptr, len })
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr..ptr+len` is our live mapping, and `&mut self` makes it exclusive.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.cast::<u8>(), self.len) }
    }
}

impl Drop for ShmMap {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the region `new` mapped.
        unsafe {
            libc::munmap(self.ptr, self.len);
        }
    }
}

/// Current local time as HH:MM.
fn local_clock() -> String {
    // SAFETY: `time` with a null pointer just returns the current time.
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    // SAFETY: a zeroed `tm` is a valid value for localtime_r to fill in.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the duration of the call.
    unsafe {
        libc::localtime_r(&now, &mut tm);
    }
    format!("{:02}:{:02}", tm.tm_hour, tm.tm_min)
}

/// Connect to the compositor, retrying for up to `timeout` while it is still starting.
fn connect(timeout: Duration) -> Result<Connection, String> {
    let start = Instant::now();
    loop {
        match Connection::connect_to_env() {
            Ok(conn) => return Ok(conn),
            Err(err) => {
                if start.elapsed() >= timeout {
                    return Err(format!("cannot reach the Wayland compositor: {err}"));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

/// Run the shell until the compositor goes away.
pub fn run(state_path: &Path, telemetry_path: &Path) -> Result<(), String> {
    let conn = connect(Duration::from_secs(5))?;
    let (globals, mut queue) =
        registry_queue_init::<App>(&conn).map_err(|e| format!("registry: {e}"))?;
    let qh = queue.handle();
    let mut app = App::new(state_path, telemetry_path);

    app.compositor = Some(
        globals
            .bind::<wl_compositor::WlCompositor, App, ()>(&qh, 1..=4, ())
            .map_err(|e| format!("wl_compositor: {e}"))?,
    );
    app.shm = Some(
        globals
            .bind::<wl_shm::WlShm, App, ()>(&qh, 1..=1, ())
            .map_err(|e| format!("wl_shm: {e}"))?,
    );
    app.layer_shell = Some(
        globals
            .bind::<zwlr_layer_shell_v1::ZwlrLayerShellV1, App, ()>(&qh, 1..=4, ())
            .map_err(|e| {
                format!("zwlr_layer_shell_v1 (is this a wlroots-style compositor?): {e}")
            })?,
    );
    app.output = globals
        .bind::<wl_output::WlOutput, App, ()>(&qh, 1..=4, ())
        .ok();
    app.seat = globals
        .bind::<wl_seat::WlSeat, App, ()>(&qh, 1..=5, ())
        .ok();

    queue
        .roundtrip(&mut app)
        .map_err(|e| format!("initial roundtrip: {e}"))?;
    app.reconcile(&qh);

    loop {
        queue
            .dispatch_pending(&mut app)
            .map_err(|e| format!("dispatch: {e}"))?;
        app.tick(&qh);
        app.render_dirty(&qh);
        queue.flush().map_err(|e| format!("flush: {e}"))?;

        if let Some(guard) = queue.prepare_read() {
            let mut fds = [libc::pollfd {
                fd: guard.connection_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            // SAFETY: one valid pollfd entry, and the timeout is a plain millisecond count.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), 1, POLL_TIMEOUT_MS) };
            if ready > 0 {
                match guard.read() {
                    Ok(_) => {}
                    // Another reader drained the socket first, or the poll woke spuriously.
                    Err(WaylandError::Io(err)) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => return Err(format!("read: {err}")),
                }
            }
        }
        queue
            .dispatch_pending(&mut app)
            .map_err(|e| format!("dispatch: {e}"))?;
    }
}

// ---------------------------------------------------------------------------
// Protocol event handlers
// ---------------------------------------------------------------------------

delegate_noop!(App: ignore wl_compositor::WlCompositor);
delegate_noop!(App: ignore wl_shm::WlShm);
delegate_noop!(App: ignore wl_shm_pool::WlShmPool);
delegate_noop!(App: ignore wl_surface::WlSurface);
delegate_noop!(App: ignore wl_output::WlOutput);
delegate_noop!(App: ignore zwlr_layer_shell_v1::ZwlrLayerShellV1);

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for App {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_buffer::WlBuffer, ()> for App {
    fn event(
        app: &mut Self,
        buffer: &wl_buffer::WlBuffer,
        event: wl_buffer::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_buffer::Event::Release = event
            && let Some(pos) = app.buffers.iter().position(|b| b.id() == buffer.id())
        {
            let released = app.buffers.swap_remove(pos);
            released.destroy();
        }
    }
}

impl Dispatch<zwlr_layer_surface_v1::ZwlrLayerSurfaceV1, usize> for App {
    fn event(
        app: &mut Self,
        proxy: &zwlr_layer_surface_v1::ZwlrLayerSurfaceV1,
        event: zwlr_layer_surface_v1::Event,
        index: &usize,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_layer_surface_v1::Event::Configure {
                serial,
                width,
                height,
            } => {
                proxy.ack_configure(serial);
                if let Some(slot) = app.slots.get_mut(*index).and_then(Option::as_mut) {
                    if width > 0 {
                        slot.width = width;
                    }
                    if height > 0 {
                        slot.height = height;
                    }
                    slot.configured = true;
                    slot.dirty = true;
                }
            }
            zwlr_layer_surface_v1::Event::Closed => app.destroy(*index),
            _ => {}
        }
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for App {
    fn event(
        app: &mut Self,
        seat: &wl_seat::WlSeat,
        event: wl_seat::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_seat::Event::Capabilities { capabilities } = event
            && let WEnum::Value(caps) = capabilities
            && caps.contains(wl_seat::Capability::Pointer)
            && app.pointer.is_none()
        {
            app.pointer = Some(seat.get_pointer(qh, ()));
        }
    }
}

impl Dispatch<wl_pointer::WlPointer, ()> for App {
    fn event(
        app: &mut Self,
        _: &wl_pointer::WlPointer,
        event: wl_pointer::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        match event {
            wl_pointer::Event::Enter {
                surface,
                surface_x,
                surface_y,
                ..
            } => {
                app.pointer_over = app.role_of(&surface);
                app.pointer_pos = (surface_x, surface_y);
            }
            wl_pointer::Event::Motion {
                surface_x,
                surface_y,
                ..
            } => {
                app.pointer_pos = (surface_x, surface_y);
            }
            wl_pointer::Event::Leave { .. } => app.pointer_over = None,
            wl_pointer::Event::Button { button, state, .. } => {
                let pressed = matches!(state, WEnum::Value(wl_pointer::ButtonState::Pressed));
                if pressed
                    && button == BTN_LEFT
                    && let Some(role) = app.pointer_over
                {
                    app.on_click(role, qh);
                }
            }
            _ => {}
        }
    }
}

fn spawn_detached(program: &str, args: &[&str]) {
    let _ = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn read_hardware_brightness_pct() -> Option<u8> {
    let entries = fs::read_dir("/sys/class/backlight").ok()?;
    for entry in entries.flatten() {
        let dir = entry.path();
        let max_b: u64 = fs::read_to_string(dir.join("max_brightness")).ok()?.trim().parse().ok()?;
        let cur_b: u64 = fs::read_to_string(dir.join("brightness")).ok()?.trim().parse().ok()?;
        if max_b > 0 {
            return Some(((cur_b * 100) / max_b).min(100) as u8);
        }
    }
    None
}
