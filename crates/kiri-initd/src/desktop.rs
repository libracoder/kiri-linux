//! Zero-systemd Desktop Profile supervisor for Kiri Linux.
//!
//! When `[desktop] enabled = true` in `node.toml`, PID 1 mounts the immutable active A/B rootfs
//! (`ROOT_A` or `ROOT_B`) read-only at `/sysroot`, bind-mounts writable user state (`/home` and
//! `/var/lib/flatpak`) from `KIRI_STATE`, starts minimal hardware plumbing (`systemd-udevd`,
//! `seatd`, `dbus-broker`, `iwd`), runs `kiri-theme apply` to sync `~/.config/kiri/desktop.toml`,
//! and supervises the `niri` Wayland compositor (which launches `kiri-shell`).

use kiri_node_config::{DesktopConfig, DockMode, WallpaperStyle};
use kiri_node_proto::{BootState, NodeStatus, Slot};
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
const SYSROOT: &str = "/sysroot";
#[cfg(target_os = "linux")]
const TELEMETRY_PATH: &str = "/run/kiri/telemetry.json";

/// Live host telemetry written atomically to `/run/kiri/telemetry.json` for `kiri-shell`.
#[derive(Debug, Clone, Serialize)]
pub struct ShellTelemetry {
    pub hostname: String,
    pub os_version: String,
    pub active_slot: String,
    pub boot_state: String,
    pub ebpf_drops: u64,
    pub ebpf_containers: usize,
    pub mtls_ok: bool,
}

/// Builds the live telemetry snapshot read by `kiri-shell`.
pub fn build_telemetry_snapshot(status: &NodeStatus) -> ShellTelemetry {
    let active_slot = match status.active_slot {
        Slot::A => "A",
        Slot::B => "B",
    }
    .to_string();
    let boot_state = match &status.boot_state {
        BootState::Committed => "RO".to_string(),
        BootState::Trial { .. } => "TRIAL".to_string(),
    };
    let ebpf_containers = status.workloads.iter().filter(|w| w.kind == "container" && w.state == "running").count();
    let ebpf_drops = status
        .workloads
        .iter()
        .filter_map(|w| {
            let after = w.detail.split("drop=").nth(1)?;
            let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u64>().ok()
        })
        .sum();

    ShellTelemetry {
        hostname: status.hostname.clone(),
        os_version: status.image.clone(),
        active_slot,
        boot_state,
        ebpf_drops,
        ebpf_containers,
        mtls_ok: true,
    }
}

/// Parses numeric GIDs for named groups from `/etc/group` text.
pub fn parse_group_gids(etc_group: &str, wanted: &[&str]) -> Vec<u32> {
    let mut gids = Vec::new();
    for line in etc_group.lines() {
        let mut parts = line.split(':');
        let Some(name) = parts.next() else { continue };
        let _passwd = parts.next();
        let Some(gid_str) = parts.next() else { continue };
        if wanted.contains(&name)
            && let Ok(gid) = gid_str.trim().parse::<u32>()
            && !gids.contains(&gid)
        {
            gids.push(gid);
        }
    }
    gids
}

/// Formats the initial `~/.config/kiri/desktop.toml` from `node.toml`'s `[desktop]` section.
pub fn format_initial_desktop_toml(cfg: &DesktopConfig) -> String {
    let dock = match cfg.dock {
        DockMode::Hidden => "hidden",
        DockMode::Autohide => "autohide",
    };
    let wallpaper = match cfg.wallpaper {
        WallpaperStyle::VisorEmblem => "visor-emblem",
        WallpaperStyle::VisorCircuit => "visor-circuit",
        WallpaperStyle::AmberHorizon => "amber-horizon",
        WallpaperStyle::MinimalGrid => "minimal-grid",
    };
    format!(
        "# Kiri Desktop user customization (edit live or use `kiri-theme`)\n\
         theme = {:?}\n\
         dock = {:?}\n\
         wallpaper = {:?}\n\
         gaps_px = {}\n\
         corner_radius_px = {}\n\
         terminal = {:?}\n\
         show_control_center = true\n\
         show_toast = true\n\
         workspaces = [\"1: Code\", \"2: Web\", \"3: Fleet\"]\n",
        cfg.theme, dock, wallpaper, cfg.gaps_px, cfg.corner_radius_px, cfg.terminal
    )
}

/// Atomically writes `/run/kiri/telemetry.json` on Linux when PID 1 runs with desktop enabled.
#[cfg(target_os = "linux")]
pub fn write_live_telemetry(status: &NodeStatus) {
    let snap = build_telemetry_snapshot(status);
    let Ok(json) = serde_json::to_vec_pretty(&snap) else { return };
    let path = Path::new(TELEMETRY_PATH);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, &json).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn write_live_telemetry(_status: &NodeStatus) {}

/// Returns true when kernel cmdline asks for the graphical Kiri Linux Desktop Live Installer
/// (`kiri.desktop_install=1`).
pub fn cmdline_requests_desktop_install(cmdline: &str) -> bool {
    cmdline.split_whitespace().any(|tok| tok == "kiri.desktop_install=1")
}

/// Starts the background desktop supervisor thread on Linux PID 1.
#[cfg(target_os = "linux")]
pub fn start_supervisor(
    cfg: DesktopConfig,
    active_slot: Slot,
    store_root: std::path::PathBuf,
    live_install_mode: bool,
) -> bool {
    if (!cfg.enabled && !live_install_mode) || std::process::id() != 1 {
        return false;
    }
    std::thread::spawn(move || {
        if let Err(e) = imp::run_desktop_supervisor(&cfg, active_slot, &store_root, live_install_mode) {
            eprintln!("desktop: supervisor exited with error: {e}");
        }
    });
    true
}

#[cfg(not(target_os = "linux"))]
pub fn start_supervisor(
    _cfg: DesktopConfig,
    _active_slot: Slot,
    _store_root: std::path::PathBuf,
    _live_install_mode: bool,
) -> bool {
    false
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::hw;
    use std::ffi::CString;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::ptr;
    use std::time::{Duration, Instant};

    fn mount_call(src: &str, target: &str, fstype: Option<&str>, flags: libc::c_ulong) -> Result<(), String> {
        let _ = fs::create_dir_all(target);
        let c_src = CString::new(src).map_err(|e| e.to_string())?;
        let c_tgt = CString::new(target).map_err(|e| e.to_string())?;
        let c_fs = fstype.map(|s| CString::new(s).unwrap());
        let fs_ptr = c_fs.as_ref().map_or(ptr::null(), |s| s.as_ptr());
        // SAFETY: valid NUL-terminated C strings passed to Linux mount(2).
        let rc = unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), fs_ptr, flags, ptr::null()) };
        if rc == 0 {
            Ok(())
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EBUSY) {
                Ok(())
            } else {
                Err(format!("mount {src} -> {target} failed: {err}"))
            }
        }
    }

    fn bind_mount(src: &str, target: &str, recursive: bool) -> Result<(), String> {
        let flags = if recursive { libc::MS_BIND | libc::MS_REC } else { libc::MS_BIND };
        mount_call(src, target, None, flags)
    }

    fn chown_path(path: &Path, uid: u32, gid: u32) {
        if let Ok(c_path) = CString::new(path.to_string_lossy().as_bytes()) {
            // SAFETY: valid NUL-terminated C string passed to chown(2).
            unsafe {
                let _ = libc::chown(c_path.as_ptr(), uid, gid);
            }
        }
    }

    fn spawn_in_sysroot(program: &str, args: &[&str], uid: Option<u32>, gid: Option<u32>, extra_gids: &[u32], envs: &[(&str, &str)], log_path: Option<&Path>) -> Result<std::process::Child, String> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        cmd.env_clear();
        for (k, v) in envs {
            cmd.env(k, v);
        }
        if let Some(lp) = log_path {
            if let Ok(f) = fs::OpenOptions::new().create(true).append(true).open(lp)
                && let Ok(f2) = f.try_clone()
            {
                cmd.stdout(Stdio::from(f));
                cmd.stderr(Stdio::from(f2));
            }
        } else {
            cmd.stdout(Stdio::null());
            cmd.stderr(Stdio::null());
        }

        let gids_owned = extra_gids.to_vec();
        // SAFETY: pre_exec runs only async-signal-safe syscalls (chroot, chdir, setgroups, setgid, setuid).
        unsafe {
            cmd.pre_exec(move || {
                let root = CString::new(SYSROOT).unwrap();
                if libc::chroot(root.as_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let slash = CString::new("/").unwrap();
                if libc::chdir(slash.as_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(g) = gid {
                    if !gids_owned.is_empty() {
                        let _ = libc::setgroups(gids_owned.len(), gids_owned.as_ptr());
                    }
                    if libc::setgid(g) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if let Some(u) = uid
                    && libc::setuid(u) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.spawn().map_err(|e| format!("spawn {program} failed: {e}"))
    }

    fn spawn_tty1_login_in_sysroot(user: &str) -> Result<std::process::Child, String> {
        let mut cmd = Command::new("/bin/login");
        cmd.args(["-f", user]);
        cmd.env_clear();
        cmd.env("TERM", "linux");
        cmd.env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        // SAFETY: pre_exec runs only async-signal-safe syscalls to detach, claim /dev/tty1 as
        // controlling terminal (so pam_elogind registers seat0/VT1), and chroot into /sysroot.
        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::setsid();
                let tty = CString::new("/dev/tty1").unwrap();
                let fd = libc::open(tty.as_ptr(), libc::O_RDWR);
                if fd >= 0 {
                    let _ = libc::ioctl(fd, libc::TIOCSCTTY as _, 0);
                    let _ = libc::dup2(fd, 0);
                    let _ = libc::dup2(fd, 1);
                    let _ = libc::dup2(fd, 2);
                    if fd > 2 {
                        libc::close(fd);
                    }
                }
                let root = CString::new(SYSROOT).unwrap();
                if libc::chroot(root.as_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let slash = CString::new("/").unwrap();
                if libc::chdir(slash.as_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.spawn().map_err(|e| format!("spawn /bin/login -f {user} failed: {e}"))
    }

    /// Mounts the live Desktop ISO rootfs image (`/kiri/desktop/rootfs.img`) read-only via loop.
    fn mount_live_iso_desktop_rootfs() -> Result<(), String> {
        let mnt_iso = "/tmp/kiri-live-iso";
        let _ = fs::create_dir_all(mnt_iso);
        let mut iso_root: Option<&str> = None;
        if Path::new("/boot/kiri/kiri/desktop/rootfs.img").exists() {
            iso_root = Some("/boot/kiri");
        } else {
            for dev in ["/dev/sr0", "/dev/sr1", "/dev/cdrom", "/dev/vda", "/dev/vdb", "/dev/sda"] {
                if Path::new(dev).exists() && mount_call(dev, mnt_iso, Some("iso9660"), libc::MS_RDONLY).is_ok() {
                    iso_root = Some(mnt_iso);
                    break;
                }
            }
        }
        let root = iso_root.ok_or_else(|| "no live Desktop ISO media found at /boot/kiri or /dev/sr0".to_string())?;
        let candidates = [
            format!("{root}/kiri/desktop/rootfs.img"),
            format!("{root}/KIRI/DESKTOP/ROOTFS.IMG"),
        ];
        let img = candidates
            .into_iter()
            .find(|p| Path::new(p).exists())
            .ok_or_else(|| format!("live ISO mounted at {root}, but /kiri/desktop/rootfs.img not found"))?;
        let _ = fs::create_dir_all(SYSROOT);
        // Prefer squashfs or ext4 loop mount via busybox mount (handles loop device allocation cleanly).
        for fstype in ["squashfs", "ext4"] {
            let st = Command::new("/bin/mount")
                .args(["-o", "loop,ro", "-t", fstype, &img, SYSROOT])
                .status();
            if st.is_ok_and(|s| s.success()) {
                eprintln!("desktop: mounted live desktop rootfs {img} ({fstype}, ro) at {SYSROOT}");
                return Ok(());
            }
        }
        Err(format!("failed to loop-mount live desktop rootfs {img} at {SYSROOT}"))
    }

    pub fn run_desktop_supervisor(
        cfg: &DesktopConfig,
        active_slot: Slot,
        store_root: &Path,
        live_install_mode: bool,
    ) -> Result<(), String> {
        let disks = hw::discover_gpt_partitions();
        let root_dev = match active_slot {
            Slot::A => disks.root_a.as_deref(),
            Slot::B => disks.root_b.as_deref(),
        };
        if live_install_mode {
            mount_live_iso_desktop_rootfs()?;
        } else if let Some(dev) = root_dev {
            eprintln!("desktop: mounting immutable {dev} (slot {active_slot:?}) read-only at {SYSROOT}");
            mount_call(dev, SYSROOT, Some("squashfs"), libc::MS_RDONLY)
                .or_else(|_| mount_call(dev, SYSROOT, Some("ext4"), libc::MS_RDONLY))?;
        } else {
            // Fall back to live ISO desktop image if booted directly from a Desktop ISO.
            mount_live_iso_desktop_rootfs()?;
        }

        let has_gnome = Path::new(SYSROOT).join("usr/bin/gnome-shell").exists();
        let has_niri = Path::new(SYSROOT).join("usr/bin/niri").exists();
        let has_sway = Path::new(SYSROOT).join("usr/bin/sway").exists();
        if !has_gnome && !has_niri && !has_sway {
            return Err(format!(
                "desktop rootfs at {SYSROOT} has no supported compositor (gnome-shell, niri, or sway)"
            ));
        }

        // Bind-mount ROOT_A firmware into host /lib/firmware so late GPU/Wi-Fi drivers (i915, amdgpu,
        // iwlwifi) can fetch firmware blobs cleanly on physical ThinkPads before udev/Niri start.
        let sysroot_fw = Path::new(SYSROOT).join("usr/lib/firmware");
        if sysroot_fw.is_dir() {
            let _ = bind_mount(&sysroot_fw.to_string_lossy(), "/lib/firmware", false);
        }
        let late_mods = Path::new("/lib/modules-late");
        if late_mods.is_dir() {
            let n = hw::load_kernel_modules(late_mods);
            eprintln!("desktop: loaded {n} late firmware-backed GPU/Wi-Fi/audio modules");
        }

        // Ensure /tmp, /tmp/.X11-unix, and /tmp/.ICE-unix are sticky world-writable (01777) for XWayland/GNOME.
        let _ = fs::set_permissions("/tmp", fs::Permissions::from_mode(0o1777));
        for xdir in ["/tmp/.X11-unix", "/tmp/.ICE-unix"] {
            let _ = fs::create_dir_all(xdir);
            let _ = fs::set_permissions(xdir, fs::Permissions::from_mode(0o1777));
        }

        // Bind virtual filesystems and persistent writable user state into read-only sysroot.
        bind_mount("/dev", &format!("{SYSROOT}/dev"), true)?;
        bind_mount("/proc", &format!("{SYSROOT}/proc"), true)?;
        bind_mount("/sys", &format!("{SYSROOT}/sys"), true)?;
        bind_mount("/run", &format!("{SYSROOT}/run"), true)?;
        bind_mount("/tmp", &format!("{SYSROOT}/tmp"), true)?;

        let host_home_root = store_root.join("home");
        let host_user_home = host_home_root.join(&cfg.user);
        let host_flatpak = store_root.join("flatpak");
        let host_nix = store_root.join("nix");
        let host_iwd = store_root.join("iwd");
        let _ = fs::create_dir_all(&host_user_home);
        let _ = fs::create_dir_all(&host_flatpak);
        let _ = fs::create_dir_all(&host_iwd);
        let _ = fs::set_permissions(&host_iwd, fs::Permissions::from_mode(0o700));
        chown_path(&host_user_home, 1000, 1000);

        bind_mount(&host_home_root.to_string_lossy(), &format!("{SYSROOT}/home"), false)?;
        let sysroot_flatpak = Path::new(SYSROOT).join("var/lib/flatpak");
        if cfg.flatpak && sysroot_flatpak.is_dir() {
            let _ = bind_mount(&host_flatpak.to_string_lossy(), &sysroot_flatpak.to_string_lossy(), false);
        }
        let sysroot_nix = Path::new(SYSROOT).join("nix");
        if cfg.nix && sysroot_nix.is_dir() {
            let _ = fs::create_dir_all(&host_nix);
            chown_path(&host_nix, 1000, 1000);
            let _ = bind_mount(&host_nix.to_string_lossy(), &sysroot_nix.to_string_lossy(), false);
            eprintln!("desktop: bind-mounted persistent KIRI_STATE/nix -> {SYSROOT}/nix");
        }
        let sysroot_iwd = Path::new(SYSROOT).join("var/lib/iwd");
        if sysroot_iwd.is_dir() {
            let _ = bind_mount(&host_iwd.to_string_lossy(), &sysroot_iwd.to_string_lossy(), false);
        }
        // Persistent writable mounts required by GNOME 48 daemons on an immutable read-only rootfs.
        for (state_sub, sysroot_rel, mode) in [
            ("nm-connections", "etc/NetworkManager/system-connections", 0o700u32),
            ("nm-state", "var/lib/NetworkManager", 0o755u32),
            ("bluetooth", "var/lib/bluetooth", 0o700u32),
            ("upower", "var/lib/upower", 0o755u32),
            ("accounts", "var/lib/AccountsService", 0o755u32),
        ] {
            let dst = Path::new(SYSROOT).join(sysroot_rel);
            if dst.is_dir() {
                let src = store_root.join(state_sub);
                let _ = fs::create_dir_all(&src);
                let _ = fs::set_permissions(&src, fs::Permissions::from_mode(mode));
                let _ = bind_mount(&src.to_string_lossy(), &dst.to_string_lossy(), false);
            }
        }
        for tmp_rel in ["var/tmp", "var/cache"] {
            let dst = Path::new(SYSROOT).join(tmp_rel);
            if dst.is_dir() {
                let _ = mount_call("tmpfs", &dst.to_string_lossy(), Some("tmpfs"), 0);
            }
        }
        // Share DHCPv4 DNS resolution into the read-only desktop rootfs so browsers have live DNS.
        if Path::new("/etc/resolv.conf").is_file() && Path::new(SYSROOT).join("etc/resolv.conf").exists() {
            let _ = bind_mount("/etc/resolv.conf", &format!("{SYSROOT}/etc/resolv.conf"), false);
        }
        // Ensure PTY allocation works for unprivileged terminal emulators (foot/ghostty).
        let _ = fs::set_permissions("/dev/ptmx", fs::Permissions::from_mode(0o666));

        // Runtime directories for seatd, dbus, Wayland XDG_RUNTIME_DIR, and telemetry/logs.
        let runtime_dir = Path::new("/run/user/1000");
        let _ = fs::create_dir_all(runtime_dir);
        let _ = fs::set_permissions(runtime_dir, fs::Permissions::from_mode(0o700));
        chown_path(runtime_dir, 1000, 1000);
        let _ = fs::create_dir_all("/run/dbus");
        let _ = fs::create_dir_all("/run/kiri");
        if live_install_mode {
            let _ = fs::write("/run/kiri/live-install", "1\n");
        } else {
            let _ = fs::remove_file("/run/kiri/live-install");
        }

        // 1. Populate /run/udev/data so Smithay/Niri and libinput discover /dev/dri/card0 and input devices.
        // SYSTEMD_IGNORE_CHROOT=1 is required because PID 1 stays in initramfs while udevd runs in /sysroot.
        let root_env = [
            ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            ("SYSTEMD_IGNORE_CHROOT", "1"),
        ];
        let udev_log = Path::new("/run/kiri/udevd.log");
        if Path::new(SYSROOT).join("usr/lib/systemd/systemd-udevd").exists() {
            eprintln!("desktop: starting standalone udevd for DRM and input discovery");
            if let Ok(mut c) = spawn_in_sysroot("/usr/lib/systemd/systemd-udevd", &["--daemon"], None, None, &[], &root_env, Some(udev_log)) {
                let _ = c.wait();
            }
            if let Ok(mut c) = spawn_in_sysroot("/usr/bin/udevadm", &["trigger", "--action=add"], None, None, &[], &root_env, Some(udev_log)) {
                let _ = c.wait();
            }
            if let Ok(mut c) = spawn_in_sysroot("/usr/bin/udevadm", &["settle", "--timeout=5"], None, None, &[], &root_env, Some(udev_log)) {
                let _ = c.wait();
            }
            if let Ok(txt) = fs::read_to_string(udev_log) {
                for line in txt.lines().take(12) {
                    eprintln!("udevd: {line}");
                }
            }
            let udev_count = fs::read_dir("/run/udev/data").map(|d| d.count()).unwrap_or(0);
            eprintln!("desktop: /run/udev/data has {udev_count} device entries");
        }

        // Parse supplementary group GIDs from the desktop rootfs /etc/group early so backlight/audio perms are set.
        let etc_group = fs::read_to_string(Path::new(SYSROOT).join("etc/group")).unwrap_or_default();
        let extra_gids = parse_group_gids(&etc_group, &["seat", "video", "render", "input", "audio"]);
        let video_gid = parse_group_gids(&etc_group, &["video"]).into_iter().next().unwrap_or(0);

        // Allow group `video` (user `kiri`) to control ThinkPad screen brightness without root.
        if let Ok(entries) = fs::read_dir("/sys/class/backlight") {
            for entry in entries.flatten() {
                let b_path = entry.path().join("brightness");
                if b_path.exists() {
                    chown_path(&b_path, 0, video_gid);
                    let _ = fs::set_permissions(&b_path, fs::Permissions::from_mode(0o664));
                }
            }
        }

        // 2. Start standalone D-Bus system daemon (required by elogind, NetworkManager, and portals, zero systemd).
        if Path::new(SYSROOT).join("usr/bin/dbus-daemon").exists() {
            eprintln!("desktop: starting system dbus-daemon");
            let _ = spawn_in_sysroot(
                "/usr/bin/dbus-daemon",
                &["--system", "--nofork", "--nopidfile"],
                None,
                None,
                &[],
                &root_env,
                Some(Path::new("/run/kiri/dbus.log")),
            );
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && !Path::new("/run/dbus/system_bus_socket").exists() {
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        // Full elogind-managed desktop path (GNOME 48 or Kiri Studio Omarchy-Style):
        // elogind + Polkit + NetworkManager + UPower + UDisks2 + Bluetooth, then launch PAM
        // login on /dev/tty1 so pam_elogind registers seat0/VT1 for the Wayland compositor.
        let has_studio = Path::new(SYSROOT).join("usr/local/bin/kiri-studio-session").exists();
        if has_gnome || has_studio {
            let edition_label = if has_gnome { "GNOME 48" } else { "Kiri Studio (Omarchy-Style)" };
            let session_log_path = if has_gnome {
                "/tmp/gnome-session.log"
            } else {
                "/tmp/desktop-session.log"
            };
            let elogind_bin = ["/usr/libexec/elogind", "/lib/elogind/elogind", "/usr/lib/elogind/elogind"]
                .into_iter()
                .find(|p| Path::new(SYSROOT).join(p.trim_start_matches('/')).exists());
            if let Some(bin) = elogind_bin {
                eprintln!("desktop: starting elogind ({bin})");
                let _ = spawn_in_sysroot(bin, &[], None, None, &[], &root_env, Some(Path::new("/run/kiri/elogind.log")));
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline && !Path::new("/run/systemd/seats").exists() {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            for (label, candidates, args, log) in [
                (
                    "polkitd",
                    &["/usr/lib/polkit-1/polkitd", "/usr/libexec/polkitd"][..],
                    &["--no-debug"][..],
                    "/run/kiri/polkitd.log",
                ),
                (
                    "NetworkManager",
                    &["/usr/sbin/NetworkManager", "/usr/bin/NetworkManager"][..],
                    &["--no-daemon"][..],
                    "/run/kiri/networkmanager.log",
                ),
                (
                    "upowerd",
                    &["/usr/libexec/upowerd", "/usr/lib/upower/upowerd"][..],
                    &[][..],
                    "/run/kiri/upowerd.log",
                ),
                (
                    "udisksd",
                    &["/usr/libexec/udisks2/udisksd", "/usr/lib/udisks2/udisksd"][..],
                    &[][..],
                    "/run/kiri/udisksd.log",
                ),
                (
                    "bluetoothd",
                    &["/usr/libexec/bluetooth/bluetoothd", "/usr/lib/bluetooth/bluetoothd"][..],
                    &[][..],
                    "/run/kiri/bluetoothd.log",
                ),
            ] {
                if let Some(bin) = candidates
                    .iter()
                    .find(|p| Path::new(SYSROOT).join(p.trim_start_matches('/')).exists())
                {
                    eprintln!("desktop: starting {label} ({bin})");
                    let _ = spawn_in_sysroot(bin, args, None, None, &[], &root_env, Some(Path::new(log)));
                }
            }

            // Mirror desktop session logs to PID 1 console for diagnostics.
            let log_watch = session_log_path.to_string();
            std::thread::spawn(move || {
                let mut off: usize = 0;
                for _ in 0..60 {
                    std::thread::sleep(Duration::from_secs(1));
                    if let Ok(bytes) = fs::read(&log_watch)
                        && bytes.len() > off
                    {
                        let chunk = String::from_utf8_lossy(&bytes[off..]);
                        for line in chunk.lines() {
                            eprintln!("session: {line}");
                        }
                        off = bytes.len();
                    }
                }
            });

            loop {
                eprintln!(
                    "desktop: launching {edition_label} Wayland session on /dev/tty1 for {} (live_install={live_install_mode})",
                    cfg.user
                );
                match spawn_tty1_login_in_sysroot(&cfg.user) {
                    Ok(mut child) => {
                        let status = child.wait();
                        eprintln!("desktop: {edition_label} session exited ({status:?}), restarting in 2s");
                        if let Ok(txt) = fs::read_to_string(session_log_path) {
                            for line in txt.lines().rev().take(12).collect::<Vec<_>>().into_iter().rev() {
                                eprintln!("session-log: {line}");
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("desktop: failed to launch {edition_label} session ({e}), retrying in 3s");
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        }

        // 3. Start seatd for rootless DRM/input session handoff (Arch: /usr/bin/seatd, Debian: /usr/sbin/seatd).
        let seatd_bin = if Path::new(SYSROOT).join("usr/bin/seatd").exists() {
            Some("/usr/bin/seatd")
        } else if Path::new(SYSROOT).join("usr/sbin/seatd").exists() {
            Some("/usr/sbin/seatd")
        } else {
            None
        };
        if let Some(bin) = seatd_bin {
            eprintln!("desktop: starting seatd ({bin})");
            let _ = spawn_in_sysroot(bin, &["-g", "seat"], None, None, &[], &root_env, Some(Path::new("/run/kiri/seatd.log")));
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && !Path::new("/run/seatd.sock").exists() {
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        // 4. Start iwd for native Wi-Fi (after D-Bus system bus is live).
        let iwd_bin = if Path::new(SYSROOT).join("usr/lib/iwd/iwd").exists() {
            Some("/usr/lib/iwd/iwd")
        } else if Path::new(SYSROOT).join("usr/libexec/iwd").exists() {
            Some("/usr/libexec/iwd")
        } else {
            None
        };
        if let Some(bin) = iwd_bin {
            eprintln!("desktop: starting iwd wireless daemon ({bin})");
            let _ = spawn_in_sysroot(bin, &[], None, None, &[], &root_env, Some(Path::new("/run/kiri/iwd.log")));
        }

        // Seed ~/.config/kiri/desktop.toml on first boot (never overwrites existing user customizations).
        let user_kiri_cfg_dir = host_user_home.join(".config/kiri");
        let _ = fs::create_dir_all(&user_kiri_cfg_dir);
        chown_path(&host_user_home.join(".config"), 1000, 1000);
        chown_path(&user_kiri_cfg_dir, 1000, 1000);
        let desktop_toml_path = user_kiri_cfg_dir.join("desktop.toml");
        if !desktop_toml_path.exists() {
            if let Ok(mut f) = fs::File::create(&desktop_toml_path) {
                let _ = f.write_all(format_initial_desktop_toml(cfg).as_bytes());
                let _ = f.sync_all();
            }
            chown_path(&desktop_toml_path, 1000, 1000);
        }

        let user_home_str = format!("/home/{}", cfg.user);
        let has_hw_gpu = fs::read_dir("/sys/class/drm")
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                if !s.starts_with("card") || s.contains('-') {
                    return false;
                }
                let ue = fs::read_to_string(e.path().join("device/uevent")).unwrap_or_default();
                ue.contains("DRIVER=i915") || ue.contains("DRIVER=amdgpu") || ue.contains("DRIVER=xe") || ue.contains("DRIVER=nouveau")
            });
        let is_virtual_gpu = !has_hw_gpu && !Path::new("/dev/dri/renderD128").exists();
        let use_sway = !has_niri || (is_virtual_gpu && has_sway);
        let compositor_name = if use_sway { "sway" } else { "niri" };
        let mut user_env: Vec<(&str, String)> = vec![
            ("HOME", user_home_str.clone()),
            ("USER", cfg.user.clone()),
            ("LOGNAME", cfg.user.clone()),
            ("PATH", "/nix/var/nix/profiles/default/bin:/usr/local/bin:/usr/bin:/bin".to_string()),
            ("TZ", cfg.timezone.clone()),
            ("XKB_DEFAULT_LAYOUT", cfg.keyboard_layout.clone()),
            ("XDG_RUNTIME_DIR", "/run/user/1000".to_string()),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus".to_string()),
            ("XDG_SESSION_TYPE", "wayland".to_string()),
            ("XDG_CURRENT_DESKTOP", compositor_name.to_string()),
            ("XDG_VTNR", "1".to_string()),
            ("LIBSEAT_BACKEND", "seatd".to_string()),
            ("SEATD_SOCK", "/run/seatd.sock".to_string()),
            ("NIRI_LOG", "info".to_string()),
        ];
        if use_sway {
            user_env.push(("WLR_RENDERER", "pixman".to_string()));
            user_env.push(("WLR_NO_HARDWARE_CURSORS", "1".to_string()));
            user_env.push(("WLR_RENDERER_ALLOW_SOFTWARE", "1".to_string()));
        } else if is_virtual_gpu {
            user_env.push(("LIBGL_ALWAYS_SOFTWARE", "1".to_string()));
            user_env.push(("GALLIUM_DRIVER", "llvmpipe".to_string()));
        }
        let user_env_refs: Vec<(&str, &str)> = user_env.iter().map(|(k, v)| (*k, v.as_str())).collect();

        // 5. Start user-session D-Bus + PipeWire + WirePlumber for native audio & wpctl.
        if Path::new(SYSROOT).join("usr/bin/dbus-daemon").exists() {
            let _ = spawn_in_sysroot(
                "/usr/bin/dbus-daemon",
                &["--session", "--nofork", "--nopidfile", "--address=unix:path=/run/user/1000/bus"],
                Some(1000),
                Some(1000),
                &extra_gids,
                &user_env_refs,
                Some(Path::new("/run/kiri/dbus-session.log")),
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline && !Path::new("/run/user/1000/bus").exists() {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        if Path::new(SYSROOT).join("usr/bin/pipewire").exists() {
            let _ = spawn_in_sysroot("/usr/bin/pipewire", &[], Some(1000), Some(1000), &extra_gids, &user_env_refs, Some(Path::new("/run/kiri/pipewire.log")));
            std::thread::sleep(Duration::from_millis(200));
            if Path::new(SYSROOT).join("usr/bin/pipewire-pulse").exists() {
                let _ = spawn_in_sysroot("/usr/bin/pipewire-pulse", &[], Some(1000), Some(1000), &extra_gids, &user_env_refs, None);
            }
            if Path::new(SYSROOT).join("usr/bin/wireplumber").exists() {
                let _ = spawn_in_sysroot("/usr/bin/wireplumber", &[], Some(1000), Some(1000), &extra_gids, &user_env_refs, None);
            }
        }

        // 6. Compile user's desktop.toml into Niri/Sway/Fuzzel/foot/Ghostty/GTK/wallpaper/shell-state.json on first boot.
        let sway_cfg_exists = host_user_home.join(".config/sway/config").is_file();
        let niri_cfg_text = fs::read_to_string(host_user_home.join(".config/niri/config.kdl")).unwrap_or_default();
        let needs_theme_apply = !host_user_home.join(".config/kiri/shell-state.json").is_file()
            || !sway_cfg_exists
            || !niri_cfg_text.contains("XF86MonBrightnessUp");
        if needs_theme_apply && Path::new(SYSROOT).join("usr/bin/kiri-theme").exists() {
            eprintln!("desktop: running initial kiri-theme apply for {}", cfg.user);
            if let Ok(mut c) = spawn_in_sysroot(
                "/usr/bin/kiri-theme",
                &["apply", "--home", &user_home_str, "--width", "1280", "--height", "800"],
                Some(1000),
                Some(1000),
                &extra_gids,
                &user_env_refs,
                Some(Path::new("/run/kiri/kiri-theme.log")),
            ) {
                let _ = c.wait();
            }
            if let Ok(txt) = fs::read_to_string("/run/kiri/kiri-theme.log") {
                for line in txt.lines().take(20) {
                    eprintln!("kiri-theme: {line}");
                }
            }
        }

        // Mirror desktop daemon logs to PID 1 stderr (serial console) for live diagnostics.
        std::thread::spawn(|| {
            let mut niri_off: usize = 0;
            let mut seatd_off: usize = 0;
            for _ in 0..40 {
                std::thread::sleep(Duration::from_secs(1));
                if let Ok(bytes) = fs::read("/run/kiri/seatd.log")
                    && bytes.len() > seatd_off
                {
                    let chunk = String::from_utf8_lossy(&bytes[seatd_off..]);
                    for line in chunk.lines() {
                        eprintln!("seatd: {line}");
                    }
                    seatd_off = bytes.len();
                }
                if let Ok(bytes) = fs::read("/run/kiri/niri.log")
                    && bytes.len() > niri_off
                {
                    let chunk = String::from_utf8_lossy(&bytes[niri_off..]);
                    for line in chunk.lines() {
                        eprintln!("niri: {line}");
                    }
                    niri_off = bytes.len();
                }
            }
        });

        // 7. In live Desktop ISO mode, launch the Ubuntu-style Kiri Desktop Installer window
        // once the Wayland display socket appears so the user can Try or Install Kiri Linux Desktop.
        if live_install_mode && Path::new(SYSROOT).join("usr/local/bin/kiri-desktop-install").exists() {
            let mut inst_env = user_env.clone();
            inst_env.push(("WAYLAND_DISPLAY", "wayland-1".to_string()));
            let inst_gids = extra_gids.clone();
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(20);
                while Instant::now() < deadline && !Path::new("/run/user/1000/wayland-1").exists() {
                    std::thread::sleep(Duration::from_millis(200));
                }
                if Path::new("/run/user/1000/wayland-1").exists() {
                    let refs: Vec<(&str, &str)> = inst_env.iter().map(|(k, v)| (*k, v.as_str())).collect();
                    eprintln!("desktop: launching Kiri Linux Desktop Graphical Installer");
                    let _ = spawn_in_sysroot(
                        "/usr/local/bin/kiri-desktop-install",
                        &[],
                        Some(1000),
                        Some(1000),
                        &inst_gids,
                        &refs,
                        Some(Path::new("/run/kiri/desktop-installer.log")),
                    );
                }
            });
        }

        // 8. Supervise Wayland compositor (Niri on bare-metal HW GPU, Sway pixman in VMs).
        let (comp_bin, comp_args): (&str, &[&str]) = if use_sway {
            ("/usr/bin/sway", &["--unsupported-gpu"])
        } else {
            ("/usr/bin/niri", &[])
        };
        loop {
            eprintln!("desktop: launching {compositor_name} Wayland session for {} (virtual_gpu={is_virtual_gpu})", cfg.user);
            match spawn_in_sysroot(
                comp_bin,
                comp_args,
                Some(1000),
                Some(1000),
                &extra_gids,
                &user_env_refs,
                Some(Path::new("/run/kiri/niri.log")),
            ) {
                Ok(mut child) => {
                    let status = child.wait();
                    eprintln!("desktop: {compositor_name} exited ({status:?}), restarting in 2s");
                }
                Err(e) => {
                    eprintln!("desktop: failed to start {compositor_name} ({e}), retrying in 3s");
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_node_proto::{HostTelemetry, WorkloadStatus};

    #[test]
    fn parses_linux_group_gids_without_duplicates() {
        let sample = "\
root:x:0:root
video:x:986:kiri
input:x:994:kiri
seat:x:970:kiri
render:x:989:kiri
audio:x:995:kiri
seat:x:970:kiri
";
        let gids = parse_group_gids(sample, &["seat", "video", "render", "input", "audio"]);
        assert_eq!(gids, vec![986, 994, 970, 989, 995]);
    }

    #[test]
    fn formats_initial_desktop_toml_with_valid_fields() {
        let cfg = DesktopConfig {
            enabled: true,
            theme: "thinkpad-red".into(),
            dock: DockMode::Autohide,
            wallpaper: WallpaperStyle::VisorCircuit,
            gaps_px: 12,
            corner_radius_px: 14,
            ..DesktopConfig::default()
        };
        let toml_text = format_initial_desktop_toml(&cfg);
        assert!(toml_text.contains("theme = \"thinkpad-red\""));
        assert!(toml_text.contains("dock = \"autohide\""));
        assert!(toml_text.contains("wallpaper = \"visor-circuit\""));
        assert!(toml_text.contains("gaps_px = 12"));
        assert!(toml_text.contains("corner_radius_px = 14"));
    }

    #[test]
    fn builds_telemetry_snapshot_with_ebpf_drop_sum() {
        let status = NodeStatus {
            hostname: "kiri-thinkpad-01".into(),
            image: "Kiri Linux Desktop 0.2.0".into(),
            active_slot: Slot::A,
            boot_state: BootState::Committed,
            config_revision: 1,
            ssh_enabled: false,
            break_glass_available: true,
            telemetry: HostTelemetry {
                kernel_version: "6.12.120-0-lts".into(),
                arch: "x86_64".into(),
                uptime_secs: 15,
                load_avg: [0.1, 0.1, 0.0],
                cpu_cores: 2,
                mem_total_kib: 1024 * 1024,
                mem_available_kib: 800 * 1024,
                state_disk_mounted: true,
                interfaces: vec![],
            },
            workloads: vec![WorkloadStatus {
                name: "web".into(),
                kind: "container".into(),
                state: "running".into(),
                detail: "pid=12 · ebpf(rx=10p/500B tx=8p/400B drop=3) · alpine".into(),
            }],
        };
        let snap = build_telemetry_snapshot(&status);
        assert_eq!(snap.active_slot, "A");
        assert_eq!(snap.boot_state, "RO");
        assert_eq!(snap.ebpf_containers, 1);
        assert_eq!(snap.ebpf_drops, 3);
    }
}
