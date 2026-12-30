//! Minimal Linux PID 1 bootstrap: mounts virtual filesystems, loads early hardware modules,
//! discovers GPT partitions by label across virtio/NVMe/SATA/USB, configures interfaces via
//! modern `rtnetlink` + DHCPv4 + WireGuard, sets hostname, and reaps zombies.

#[cfg(target_os = "linux")]
mod imp {
    use crate::{dhcp, hw, netlink};
    use kiri_node_config::NodeConfig;
    use std::ffi::CString;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::path::Path;
    use std::ptr;
    use std::time::{Duration, Instant};

    const BOOT_MOUNT: &str = "/boot/kiri";
    const STATE_MOUNT: &str = "/var/lib/kiri";
    const MODULES_DIR: &str = "/lib/modules";
    const ROOT_SWITCH_MARKER: &str = "/.kiri-root-switched";

    static REAPER_REGISTRY: std::sync::OnceLock<std::sync::Mutex<super::ReaperRegistry>> =
        std::sync::OnceLock::new();

    fn reaper_registry() -> &'static std::sync::Mutex<super::ReaperRegistry> {
        REAPER_REGISTRY.get_or_init(|| std::sync::Mutex::new(super::ReaperRegistry::default()))
    }

    /// Registers a supervised child PID so PID 1's background zombie reaper forwards its
    /// raw wait status if it reaps the child before the supervisor's `waitpid` call.
    pub fn register_supervised_pid(pid: libc::pid_t) -> std::sync::mpsc::Receiver<libc::c_int> {
        reaper_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .register(pid)
    }

    /// Removes a previously registered supervised child PID after its exit has been handled.
    pub fn unregister_supervised_pid(pid: libc::pid_t) {
        reaper_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unregister(pid);
    }
    const RAMFS_MAGIC: u64 = 0x8584_58f6;
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    /// Wait for the kernel and loaded storage drivers (including external USB SSDs) to publish GPT
    /// partitions in sysfs. Returns immediately as soon as `KIRI_STATE` is discovered.
    const PARTITION_WAIT_MAX: Duration = Duration::from_millis(6000);
    const PARTITION_WAIT_STEP: Duration = Duration::from_millis(50);
    const PARTITION_NO_TABLE_GRACE: Duration = Duration::from_millis(400);
    const DHCP_TIMEOUT: Duration = Duration::from_secs(12);

    fn mount_fs(src: &str, target: &str, fstype: &str, flags: libc::c_ulong) {
        let _ = fs::create_dir_all(target);
        let c_src = CString::new(src).unwrap();
        let c_tgt = CString::new(target).unwrap();
        let c_fs = CString::new(fstype).unwrap();
        // SAFETY: valid NUL-terminated C strings passed to Linux mount(2).
        let rc = unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), flags, ptr::null()) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EBUSY) {
                eprintln!("pid1: mount {target} ({fstype}) failed: {err}");
            }
        }
    }

    fn set_hostname(name: &str) {
        // SAFETY: valid pointer and length for sethostname(2).
        let rc = unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) };
        if rc != 0 {
            eprintln!("pid1: sethostname({name}) failed: {}", std::io::Error::last_os_error());
        }
    }

    fn parse_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
        let (ip_str, prefix_str) = cidr.split_once('/')?;
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let prefix: u8 = prefix_str.parse().ok()?;
        if prefix > 32 {
            return None;
        }
        Some((ip, prefix))
    }

    /// Turns on IPv4 forwarding and high-density container/Kubernetes kernel sysctls. Best effort:
    /// optional sysctls that a kernel config omits are skipped quietly so boot always continues.
    fn tune_kernel_for_containers() {
        if let Err(e) = fs::write("/proc/sys/net/ipv4/ip_forward", "1\n") {
            eprintln!("pid1: enable ip_forward failed: {e}");
        }
        for (path, val) in [
            ("/proc/sys/fs/inotify/max_user_instances", "8192\n"),
            ("/proc/sys/fs/inotify/max_user_watches", "1048576\n"),
            ("/proc/sys/fs/inotify/max_queued_events", "65536\n"),
            ("/proc/sys/fs/file-max", "2097152\n"),
            ("/proc/sys/vm/max_map_count", "262144\n"),
            ("/proc/sys/net/core/somaxconn", "32768\n"),
            ("/proc/sys/net/netfilter/nf_conntrack_max", "262144\n"),
            ("/proc/sys/net/ipv4/neigh/default/gc_thresh1", "1024\n"),
            ("/proc/sys/net/ipv4/neigh/default/gc_thresh2", "4096\n"),
            ("/proc/sys/net/ipv4/neigh/default/gc_thresh3", "8192\n"),
        ] {
            let _ = fs::write(path, val);
        }
        // Raise PID 1 open-file limit so supervised CRI/k3s daemons handle 100+ pods per node cleanly.
        for limit in [1_048_576u64, 262_144u64, 65_536u64] {
            let rl = libc::rlimit {
                rlim_cur: limit as libc::rlim_t,
                rlim_max: limit as libc::rlim_t,
            };
            // SAFETY: valid rlimit struct passed to setrlimit(RLIMIT_NOFILE).
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) } == 0 {
                break;
            }
        }
    }

    /// Waits for GPT partitions (`KIRI_BOOT` / `KIRI_STATE`) to appear in sysfs across virtio,
    /// NVMe, SATA, USB, or eMMC block devices.
    fn wait_for_disks() -> hw::DiscoveredDisks {
        // Live ISO install mode: don't stall waiting for a KIRI_STATE partition that doesn't exist yet.
        if fs::read_to_string("/proc/cmdline")
            .ok()
            .is_some_and(|c| crate::installer::cmdline_requests_install(&c))
        {
            std::thread::sleep(Duration::from_millis(350));
            return hw::discover_gpt_partitions();
        }
        let start = Instant::now();
        let has_modules = Path::new(MODULES_DIR).is_dir();
        loop {
            let disks = hw::discover_gpt_partitions();
            if disks.state_part.is_some() {
                return disks;
            }
            let elapsed = start.elapsed();
            let any_part = disks.boot_part.is_some() || disks.root_a.is_some() || disks.root_b.is_some();
            // On bare-metal images that load USB/storage modules at boot, wait the full window for
            // external USB SSD enumeration instead of bailing early when an internal NVMe appears.
            let allow_legacy_early = !has_modules && elapsed >= PARTITION_NO_TABLE_GRACE && !any_part && disks.fallback_disk.is_some();
            if elapsed >= PARTITION_WAIT_MAX || allow_legacy_early {
                return disks;
            }
            std::thread::sleep(PARTITION_WAIT_STEP);
        }
    }

    /// Mounts `dev` as ext4, read-write, at `target`. Returns `false` and logs when the mount fails.
    fn mount_ext4(dev: &str, target: &str) -> bool {
        match try_mount(dev, target, "ext4", 0, None) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("pid1: {dev} mount at {target} skipped: {e}");
                false
            }
        }
    }

    fn try_mount(dev: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: Option<&str>) -> std::io::Result<()> {
        let _ = fs::create_dir_all(target);
        let c_src = CString::new(dev)?;
        let c_tgt = CString::new(target)?;
        let c_fs = CString::new(fstype)?;
        let c_data = data.map(CString::new).transpose()?;
        let data_ptr = c_data.as_ref().map_or(ptr::null(), |d| d.as_ptr().cast());
        // SAFETY: valid NUL-terminated C strings passed to Linux mount(2); data is NUL-terminated or null.
        let rc = unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), flags, data_ptr) };
        if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }

    /// Mounts the boot partition read-write at `target`. A UEFI ESP is FAT32 (`vfat`, mounted
    /// with `flush` so slot writes reach the disk promptly); older test disks use ext4. The type
    /// found in the superblock is tried first, then the other one.
    fn mount_boot(dev: &str, target: &str) -> Option<&'static str> {
        let order: [&'static str; 2] = match hw::probe_fs_type(dev) {
            Some("ext4") => ["ext4", "vfat"],
            _ => ["vfat", "ext4"],
        };
        let mut errors = Vec::new();
        for fstype in order {
            if fstype == "vfat" {
                let flags = libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NOATIME;
                for opts in [Some("flush,umask=0077"), Some("flush,umask=0077,iocharset=iso8859-1"), None] {
                    match try_mount(dev, target, fstype, flags, opts) {
                        Ok(()) => return Some(fstype),
                        Err(e) => errors.push(format!("{fstype}({opts:?}): {e}")),
                    }
                }
            } else {
                let flags = libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOATIME;
                match try_mount(dev, target, fstype, flags, None) {
                    Ok(()) => return Some(fstype),
                    Err(e) => errors.push(format!("{fstype}: {e}")),
                }
            }
        }
        let _ = fs::remove_dir(target);
        eprintln!("pid1: boot partition {dev} not mounted at {target} ({})", errors.join("; "));
        None
    }

    fn make_mount_shared(target: &str) {
        let c_tgt = CString::new(target).unwrap();
        // SAFETY: valid NUL-terminated path for mount propagation update.
        let _ = unsafe { libc::mount(ptr::null(), c_tgt.as_ptr(), ptr::null(), libc::MS_REC | libc::MS_SHARED, ptr::null()) };
    }

    fn copy_tree_entry(src: &Path, dst: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(src)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(src)?;
            let _ = fs::remove_file(dst);
            std::os::unix::fs::symlink(target, dst)?;
        } else if ft.is_dir() {
            fs::create_dir_all(dst)?;
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(meta.permissions().mode() & 0o7777));
            for entry in fs::read_dir(src)? {
                let entry = entry?;
                copy_tree_entry(&entry.path(), &dst.join(entry.file_name()))?;
            }
        } else if ft.is_file() {
            fs::copy(src, dst)?;
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(meta.permissions().mode() & 0o7777));
        }
        Ok(())
    }

    /// When booted directly from Linux initramfs (`rootfs`), `pivot_root(2)` returns `EINVAL`
    /// for every container runtime (`runc`, `kiri`, `crun`) because the kernel forbids pivoting
    /// off the initial `rootfs`. Move the initramfs tree onto a real `tmpfs` mount (`MS_MOVE` +
    /// `chroot`) and re-exec PID 1 so `/` is a normal pivotable filesystem.
    fn ensure_pivotable_root() {
        if Path::new(ROOT_SWITCH_MARKER).exists() {
            make_mount_shared("/");
            return;
        }
        let c_slash = CString::new("/").unwrap();
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: valid NUL-terminated "/" path and zeroed stat/statfs buffers.
        let stat_ok = unsafe { libc::stat(c_slash.as_ptr(), &mut st) == 0 && libc::statfs(c_slash.as_ptr(), &mut sfs) == 0 };
        if !stat_ok {
            make_mount_shared("/");
            return;
        }
        let f_type = sfs.f_type as u64;
        let is_initramfs = libc::major(st.st_dev) == 0 && (f_type == RAMFS_MAGIC || f_type == TMPFS_MAGIC);
        if !is_initramfs {
            make_mount_shared("/");
            return;
        }

        let newroot = Path::new("/newroot");
        if fs::create_dir_all(newroot).is_err() {
            return;
        }
        let c_src = CString::new("tmpfs").unwrap();
        let c_tgt = CString::new("/newroot").unwrap();
        let c_fs = CString::new("tmpfs").unwrap();
        let c_opts = CString::new("mode=0755").unwrap();
        // SAFETY: valid NUL-terminated C strings passed to mount(2).
        if unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), 0, c_opts.as_ptr().cast()) } != 0 {
            eprintln!("pid1: switch_root mount tmpfs failed: {}", std::io::Error::last_os_error());
            return;
        }

        let skip = ["newroot", "proc", "sys", "dev", "run", "tmp"];
        let mut copied_names = Vec::new();
        if let Ok(entries) = fs::read_dir("/") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if skip.iter().any(|s| *s == name_str.as_ref()) {
                    continue;
                }
                if let Err(e) = copy_tree_entry(&entry.path(), &newroot.join(&name)) {
                    eprintln!("pid1: switch_root copy /{} failed: {e}", name_str);
                    return;
                }
                copied_names.push(entry.path());
            }
        }
        if let Err(e) = fs::write(newroot.join(ROOT_SWITCH_MARKER.trim_start_matches('/')), "1\n") {
            eprintln!("pid1: switch_root marker write failed: {e}");
            return;
        }

        // Free old initramfs files before moving tmpfs over `/` (running `/init` stays valid until execv).
        for old in &copied_names {
            if let Ok(meta) = fs::symlink_metadata(old) {
                if meta.file_type().is_dir() {
                    let _ = fs::remove_dir_all(old);
                } else {
                    let _ = fs::remove_file(old);
                }
            }
        }

        let c_dot = CString::new(".").unwrap();
        // SAFETY: standard Linux switch_root sequence (chdir + MS_MOVE + chroot + chdir).
        unsafe {
            if libc::chdir(c_tgt.as_ptr()) != 0 {
                eprintln!("pid1: switch_root chdir(/newroot) failed: {}", std::io::Error::last_os_error());
                return;
            }
            if libc::mount(c_dot.as_ptr(), c_slash.as_ptr(), ptr::null(), libc::MS_MOVE, ptr::null()) != 0 {
                eprintln!("pid1: switch_root MS_MOVE failed: {}", std::io::Error::last_os_error());
                return;
            }
            if libc::chroot(c_dot.as_ptr()) != 0 {
                eprintln!("pid1: switch_root chroot failed: {}", std::io::Error::last_os_error());
                return;
            }
            let _ = libc::chdir(c_slash.as_ptr());
        }
        make_mount_shared("/");
        eprintln!("pid1: switched root from initramfs to tmpfs (pivot_root enabled)");

        // Re-exec `/init` so `/proc/self/exe` resolves cleanly on the new tmpfs root and releases
        // the old initramfs `/init` inode immediately.
        let init_path = CString::new("/init").unwrap();
        let args: Vec<CString> = std::env::args()
            .filter_map(|a| CString::new(a).ok())
            .collect();
        let argv_store: Vec<CString> = if args.is_empty() { vec![init_path.clone()] } else { args };
        let mut argv_ptrs: Vec<*const libc::c_char> = argv_store.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(ptr::null());
        // SAFETY: valid NUL-terminated path and NULL-terminated argv array for execv(2).
        unsafe {
            libc::execv(init_path.as_ptr(), argv_ptrs.as_ptr());
        }
        eprintln!("pid1: switch_root execv(/init) skipped: {}", std::io::Error::last_os_error());
    }

    /// Discovers GPT partitions by label (`KIRI_BOOT` -> `/boot/kiri`, `KIRI_STATE` -> `/var/lib/kiri`)
    /// across virtio, NVMe, SATA, USB, and eMMC, unlocking or provisioning LUKS2 + TPM 2.0
    /// encryption when present/requested, and falling back to a single-partition whole disk.
    pub fn mount_state_disk(params: &std::collections::BTreeMap<String, String>) -> (bool, bool) {
        if std::process::id() != 1 {
            return (false, false);
        }
        let disks = wait_for_disks();

        if let Some(boot_dev) = &disks.boot_part
            && let Some(fstype) = mount_boot(boot_dev, BOOT_MOUNT)
        {
            eprintln!("pid1: mounted boot partition {boot_dev} ({fstype}, rw) at {BOOT_MOUNT}");
        }

        if let Some(state_dev) = &disks.state_part {
            let (mount_dev, encrypted) = match crate::luks::prepare_state_partition(state_dev, Path::new(BOOT_MOUNT), params) {
                Ok(res) => {
                    eprintln!("pid1: security: {}", res.summary);
                    (res.mount_device, res.encrypted)
                }
                Err(e) => {
                    eprintln!("pid1: security: LUKS2 state unlock/provision failed ({e}); attempting plain mount");
                    (state_dev.clone(), false)
                }
            };
            if mount_ext4(&mount_dev, STATE_MOUNT) {
                make_mount_shared(STATE_MOUNT);
                eprintln!(
                    "pid1: mounted GPT state partition {mount_dev} at {STATE_MOUNT}{}",
                    if encrypted { " (LUKS2 encrypted)" } else { "" }
                );
                return (true, encrypted);
            }
            return (false, encrypted);
        }

        if let Some(legacy_dev) = &disks.fallback_disk
            && mount_ext4(legacy_dev, STATE_MOUNT)
        {
            make_mount_shared(STATE_MOUNT);
            eprintln!("pid1: mounted persistent state disk {legacy_dev} at {STATE_MOUNT} (ext4)");
            return (true, false);
        }
        (false, false)
    }

    pub fn bootstrap_early() -> bool {
        if std::process::id() != 1 {
            return false;
        }
        ensure_pivotable_root();
        eprintln!("kiri-initd: booting as PID 1 (no systemd, no sshd, no shell)");
        mount_fs("proc", "/proc", "proc", 0);
        mount_fs("sysfs", "/sys", "sysfs", 0);
        mount_fs("devtmpfs", "/dev", "devtmpfs", 0);
        mount_fs("tmpfs", "/dev/shm", "tmpfs", 0);
        mount_fs("tmpfs", "/run", "tmpfs", 0);
        make_mount_shared("/run");
        mount_fs("tmpfs", "/tmp", "tmpfs", 0);
        make_mount_shared("/tmp");
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions("/dev/shm", fs::Permissions::from_mode(0o1777));
            let _ = fs::set_permissions("/tmp", fs::Permissions::from_mode(0o1777));
        }
        // cgroup v2 for container limits & eBPF; devpts for container terminals.
        mount_fs("cgroup2", "/sys/fs/cgroup", "cgroup2", 0);
        crate::cgroup::enable_subtree_controllers(std::path::Path::new("/sys/fs/cgroup"));
        mount_fs("devpts", "/dev/pts", "devpts", 0);
        tune_kernel_for_containers();

        // Load early hardware drivers (NVMe, ext4, e1000e, r8169, virtio) when bundled in initramfs.
        let mod_dir = Path::new(MODULES_DIR);
        if mod_dir.is_dir() {
            let n = hw::load_kernel_modules(mod_dir);
            eprintln!("pid1: loaded {n} kernel modules from {MODULES_DIR}");
            // Cloud and bare-metal drivers (Hetzner virtio_scsi -> /dev/sda, FAT32 ESP, k3s
            // netfilter, dm-crypt/dm-verity). Missing modules are logged, never fatal.
            let n = hw::load_named_modules(mod_dir, hw::CLOUD_MODULES);
            eprintln!("pid1: loaded {n} cloud/bare-metal modules");
        }

        let params = crate::fleet::parse_cmdline_params(&fs::read_to_string("/proc/cmdline").unwrap_or_default());
        let (state_mounted, state_encrypted) = mount_state_disk(&params);
        log_security_posture(&params, state_encrypted);

        // Always bring up loopback via rtnetlink.
        if let Err(e) = netlink::configure_ipv4_interface("lo", Ipv4Addr::LOCALHOST, 8, None) {
            eprintln!("pid1: failed to configure lo via netlink: {e}");
        }

        // Write default DNS resolver (QEMU slirp 10.0.2.3 + Cloudflare 1.1.1.1 fallback) before DHCP overrides it.
        let _ = fs::create_dir_all("/etc");
        let _ = fs::write("/etc/resolv.conf", "nameserver 10.0.2.3\nnameserver 1.1.1.1\n");
        // The initramfs carries the version it was built as; fall back to the 0.2.0 baseline.
        let os_version = crate::ab::read_os_version(Path::new(crate::ab::OS_VERSION_FILE));
        let pretty = os_version.clone().unwrap_or_else(|| "Kiri Linux 0.2.0".into());
        let _ = fs::write("/etc/os-release", super::os_release_text(&pretty));
        let booted_slot = params.get("kiri.slot").map(String::as_str).unwrap_or("unknown");
        eprintln!(
            "pid1: running {pretty} from slot {booted_slot}{}",
            if os_version.is_none() { " (no /etc/kiri/os-version)" } else { "" }
        );

        // Install embedded Mozilla root CA bundle so Go/containerd/k3s/TLS workloads verify
        // Docker Hub, ghcr.io, and registry.k8s.io certificates cleanly on zero-distro Kiri Linux.
        if let Err(e) = super::install_ca_bundle(Path::new("/etc/ssl")) {
            eprintln!("pid1: CA bundle install warning: {e}");
        }

        // Background zombie reaper
        std::thread::spawn(|| loop {
            let mut status: libc::c_int = 0;
            // SAFETY: reaping any orphaned child processes as PID 1.
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid > 0 {
                reaper_registry()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .notify(pid, status);
            } else {
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        });
        state_mounted
    }

    pub fn apply_network_and_hostname(cfg: &NodeConfig) {
        if std::process::id() != 1 {
            return;
        }
        set_hostname(&cfg.node.hostname);
        // Write /etc/hosts and deterministic /etc/machine-id so k3s/kubelet resolve the local node on scratch Linux.
        let _ = fs::create_dir_all("/etc");
        let _ = fs::write("/etc/hosts", format!("127.0.0.1 localhost {}\n::1 localhost\n", cfg.node.hostname));
        if !Path::new("/etc/machine-id").exists() {
            let hash = ring::digest::digest(&ring::digest::SHA256, cfg.node.hostname.as_bytes());
            let id: String = hash.as_ref()[..16].iter().map(|b| format!("{b:02x}")).collect();
            let _ = fs::write("/etc/machine-id", format!("{id}\n"));
        }

        for (name, iface) in &cfg.network.interfaces {
            let resolved_name = if name == "auto" {
                match hw::discover_primary_ethernet() {
                    Some(nic) => {
                        eprintln!("pid1: auto-discovered primary Ethernet NIC '{nic}'");
                        nic
                    }
                    None => {
                        eprintln!("pid1: no physical Ethernet NIC discovered for 'auto'");
                        continue;
                    }
                }
            } else {
                name.clone()
            };

            if iface.dhcp {
                match dhcp::acquire_lease(&resolved_name, DHCP_TIMEOUT) {
                    Ok(lease) => {
                        match netlink::configure_ipv4_interface(&resolved_name, lease.ip, lease.prefix_len, lease.gateway) {
                            Ok(()) => eprintln!(
                                "pid1: DHCPv4 {resolved_name} up at {}/{} gw={:?} dns={:?}",
                                lease.ip, lease.prefix_len, lease.gateway, lease.dns
                            ),
                            Err(e) => eprintln!("pid1: netlink apply DHCPv4 on {resolved_name} failed: {e}"),
                        }
                        if !lease.dns.is_empty() {
                            let resolv: String = lease.dns.iter().map(|d| format!("nameserver {d}\n")).collect();
                            let _ = fs::write("/etc/resolv.conf", resolv);
                        }
                    }
                    Err(e) => eprintln!("pid1: DHCPv4 on {resolved_name} failed: {e}"),
                }
                continue;
            }

            if let Some(cidr) = iface.addresses.first()
                && let Some((ip, prefix)) = parse_cidr(cidr)
            {
                let gw = iface.gateway.as_deref().and_then(|g| g.parse::<Ipv4Addr>().ok());
                match netlink::configure_ipv4_interface(&resolved_name, ip, prefix, gw) {
                    Ok(()) => {
                        eprintln!("pid1: interface {resolved_name} up at {cidr} (rtnetlink)");
                        if let Some(g) = gw {
                            eprintln!("pid1: default route via {g} (rtnetlink)");
                        }
                    }
                    Err(e) => eprintln!("pid1: interface {resolved_name} ({cidr}) failed: {e}"),
                }
            }
        }

        if cfg.network.wireguard.enabled {
            match netlink::ensure_wireguard_link("wg0") {
                Ok(()) => {
                    if let Some(cidr) = cfg.network.wireguard.address.as_deref()
                        && let Some((ip, prefix)) = parse_cidr(cidr)
                    {
                        let _ = netlink::configure_ipv4_interface("wg0", ip, prefix, None);
                    }
                    eprintln!("pid1: kernel WireGuard interface wg0 ready");
                }
                Err(e) => eprintln!("pid1: WireGuard setup skipped: {e}"),
            }
        }
        if cfg.network.firewall.enabled {
            match crate::firewall::apply_host_firewall(
                &cfg.network.firewall,
                cfg.fleet.mesh_port,
                crate::firewall::DEFAULT_MTLS_CONTROL_PORT,
            ) {
                Ok(backend) => eprintln!(
                    "pid1: host firewall applied via {} (input={}, output={}, ingress={}, egress={})",
                    backend.as_str(),
                    cfg.network.firewall.default_input.as_str(),
                    cfg.network.firewall.default_output.as_str(),
                    cfg.network.firewall.ingress.len(),
                    cfg.network.firewall.egress.len(),
                ),
                Err(e) => eprintln!("pid1: host firewall apply failed: {e}"),
            }
        }
        if !cfg.storage.disks.is_empty() {
            crate::storage::reconcile_extra_disks(&cfg.storage);
        }
        // Note: SNTP clock sync runs in a background thread from main() so boot never blocks on UDP/DNS.

        // `kiri.install=/dev/sdX`: install to a local disk now that the network is up.
        let params = crate::fleet::parse_cmdline_params(&fs::read_to_string("/proc/cmdline").unwrap_or_default());
        if params.contains_key("kiri.install") {
            run_installer(&params);
        }
    }

    /// Logs the disk-encryption and root-integrity posture asked for on the kernel command line.
    fn log_security_posture(params: &std::collections::BTreeMap<String, String>, state_encrypted: bool) {
        let tpm = crate::luks::tpm2_present();
        let dm_crypt = Path::new("/sys/module/dm_crypt").exists();
        let dm_verity = Path::new("/sys/module/dm_verity").exists();
        let want_luks = params.get("kiri.encrypt_state").is_some_and(|v| v == "1" || v == "true");
        let verity_root = params.get("kiri.verity_root").filter(|v| !v.is_empty());
        if state_encrypted {
            eprintln!(
                "pid1: security: KIRI_STATE mounted encrypted via LUKS2 dm-crypt (TPM2={}, dm_crypt={})",
                if tpm { "present" } else { "absent" },
                if dm_crypt { "loaded" } else { "built-in" },
            );
        } else if want_luks {
            eprintln!(
                "pid1: security: LUKS2 state encryption requested (dm_crypt={}, TPM2={}); KIRI_STATE fell back to plain mount",
                if dm_crypt { "loaded" } else { "missing" },
                if tpm { "present" } else { "absent" },
            );
        }
        let verity_outcome =
            crate::verity::verify_and_enforce(Path::new(BOOT_MOUNT), params);
        match verity_outcome {
            crate::verity::VerityOutcome::NotRequested => {}
            crate::verity::VerityOutcome::Verified { mode, digest } => {
                eprintln!(
                    "pid1: security: root integrity VERIFIED via {mode} ({}..., dm_verity={})",
                    &digest[..digest.len().min(12)],
                    if dm_verity { "loaded" } else { "built-in" },
                );
            }
            crate::verity::VerityOutcome::Failed { reason, enforced } => {
                eprintln!(
                    "pid1: security: root integrity FAILED (enforced={enforced}): {reason}"
                );
                if enforced {
                    eprintln!("pid1: security: kiri.verity_enforce=1 active; halting boot");
                    // SAFETY: PID 1 sync + power-off on enforced integrity failure.
                    unsafe {
                        libc::sync();
                        libc::reboot(libc::RB_POWER_OFF);
                    }
                    std::process::exit(1);
                }
            }
        }
        if !want_luks && verity_root.is_none() {
            eprintln!(
                "pid1: security: no kiri.encrypt_state / kiri.verity_root requested (TPM2={}, dm_crypt={}, dm_verity={})",
                if tpm { "present" } else { "absent" },
                dm_crypt,
                dm_verity
            );
        }
    }

    /// Runs the disk installer for `kiri.install=<disk>`. With `kiri.install_url=` (and the
    /// required `kiri.install_sha256=`) the release bundle is downloaded first; otherwise live
    /// optical ISO media (`/dev/sr*`) is preferred when present, falling back to `/boot/kiri`.
    /// Never panics: failures are logged and boot continues.
    fn run_installer(params: &std::collections::BTreeMap<String, String>) {
        struct IsoMountGuard(Option<String>);
        impl Drop for IsoMountGuard {
            fn drop(&mut self) {
                if let Some(m) = self.0.take()
                    && let Ok(c_m) = CString::new(m)
                {
                    // SAFETY: valid NUL-terminated mount point path.
                    let _ = unsafe { libc::umount2(c_m.as_ptr(), libc::MNT_DETACH) };
                }
            }
        }

        let target = params.get("kiri.install").cloned().unwrap_or_default();
        eprintln!("pid1: install: kiri.install={target} requested");
        let bundle = match (params.get("kiri.install_url"), params.get("kiri.install_sha256")) {
            (Some(url), Some(sha)) => {
                let dest = Path::new("/run/kiri/install-bundle.tar.gz");
                match download_install_bundle(url, dest) {
                    Ok(bytes) => {
                        eprintln!("pid1: install: downloaded {bytes} bytes from {url}");
                        Some((dest.to_path_buf(), sha.clone()))
                    }
                    Err(e) => {
                        eprintln!("pid1: install: download of {url} failed: {e}; install aborted");
                        return;
                    }
                }
            }
            (Some(_), None) => {
                eprintln!("pid1: install: kiri.install_url needs kiri.install_sha256; install aborted");
                return;
            }
            _ => None,
        };

        // Prefer live optical ISO (/dev/sr0..) when present so unattended `kiri.install=/dev/sdX`
        // from the hybrid ISO locates slots, EFI binaries, and Legacy BIOS GRUB payloads even when
        // no KIRI_BOOT partition is mounted at /boot/kiri.
        let mut iso_guard = IsoMountGuard(None);
        let mut source_boot_dir = std::path::PathBuf::from(BOOT_MOUNT);
        let iso_mnt = "/run/kiri/install-iso";
        let _ = fs::create_dir_all(iso_mnt);
        for dev in ["/dev/sr0", "/dev/sr1", "/dev/cdrom"] {
            if !Path::new(dev).exists() {
                continue;
            }
            if let (Ok(c_src), Ok(c_dst), Ok(c_fs)) =
                (CString::new(dev), CString::new(iso_mnt), CString::new("iso9660"))
            {
                // SAFETY: valid NUL-terminated strings for read-only mount(2).
                let rc = unsafe {
                    libc::mount(c_src.as_ptr(), c_dst.as_ptr(), c_fs.as_ptr(), libc::MS_RDONLY, ptr::null())
                };
                if rc == 0 {
                    let mnt_path = Path::new(iso_mnt);
                    let has_kernel = mnt_path.join("kiri/slot-a/vmlinuz").is_file()
                        || mnt_path.join("kiri/slot-a/Image").is_file()
                        || mnt_path.join("KIRI/SLOT_A/VMLINUZ").is_file();
                    if has_kernel {
                        iso_guard.0 = Some(iso_mnt.to_string());
                        source_boot_dir = mnt_path.to_path_buf();
                        eprintln!("pid1: install: using live ISO media {dev} mounted at {iso_mnt}");
                        break;
                    }
                    // SAFETY: valid NUL-terminated mount point path.
                    let _ = unsafe { libc::umount2(c_dst.as_ptr(), libc::MNT_DETACH) };
                }
            }
        }

        let opts = crate::ab::InstallOptions {
            target: target.clone(),
            source_boot_dir,
            bundle,
            cmdline: fs::read_to_string("/proc/cmdline").unwrap_or_default(),
            force: params.get("kiri.install_force").is_some_and(|v| v == "1"),
        };
        match crate::ab::install_to_disk(&opts) {
            Ok(report) => {
                eprintln!(
                    "pid1: install: {} done ({} partitions, {} boot files)",
                    report.target,
                    report.partitions.len(),
                    report.boot_files.len()
                );
                drop(iso_guard);
                if params.get("kiri.install_reboot").is_some_and(|v| v == "1") {
                    eprintln!("pid1: install: kiri.install_reboot=1, rebooting into the installed disk");
                    // SAFETY: sync(2) and reboot(2) with a valid command; this process is PID 1.
                    unsafe {
                        libc::sync();
                        libc::reboot(libc::RB_AUTOBOOT);
                    }
                }
            }
            Err(e) => eprintln!("pid1: install: {target} failed: {e}"),
        }
        let _ = fs::remove_file("/run/kiri/install-bundle.tar.gz");
    }

    fn download_install_bundle(url: &str, dest: &Path) -> Result<u64, String> {
        if !url.starts_with("https://") {
            return Err("kiri.install_url must use https://".into());
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(60))
            .build();
        let resp = agent.get(url).call().map_err(|e| e.to_string())?;
        let mut reader = std::io::Read::take(resp.into_reader(), 4 << 30);
        let mut out = fs::File::create(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
        let n = std::io::copy(&mut reader, &mut out).map_err(|e| format!("download: {e}"))?;
        out.sync_all().map_err(|e| format!("sync {}: {e}", dest.display()))?;
        Ok(n)
    }

    /// Minimal SNTPv4 client (RFC 4330): sends one 48-byte UDP packet and sets CLOCK_REALTIME
    /// so TLS certificate verification works even on VMs/boards without an RTC driver.
    pub fn sync_clock_sntp() {
        use std::net::UdpSocket;
        use std::time::Duration;

        // Only sync if clock looks unset (before 2020-01-01).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > 1_577_836_800 {
            return;
        }

        const NTP_EPOCH_OFFSET: u64 = 2_208_988_800; // seconds between 1900-01-01 and 1970-01-01
        let servers = ["time.cloudflare.com:123", "time.google.com:123", "pool.ntp.org:123"];
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));

        let mut req = [0u8; 48];
        req[0] = 0x23; // LI=0, VN=4, Mode=3 (client)

        for srv in servers {
            if sock.send_to(&req, srv).is_err() {
                continue;
            }
            let mut resp = [0u8; 48];
            if let Ok((n, _)) = sock.recv_from(&mut resp)
                && n >= 48
            {
                let ntp_secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]) as u64;
                if ntp_secs > NTP_EPOCH_OFFSET {
                    let unix_secs = (ntp_secs - NTP_EPOCH_OFFSET) as i64;
                    let ts = libc::timespec { tv_sec: unix_secs as _, tv_nsec: 0 };
                    // SAFETY: valid timespec passed to clock_settime(CLOCK_REALTIME).
                    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } == 0 {
                        eprintln!("pid1: clock synced via SNTP ({srv}) -> unix={unix_secs}");
                        return;
                    }
                }
            }
        }
        eprintln!("pid1: SNTP clock sync failed (TLS verification may fail if RTC is unset)");
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use kiri_node_config::NodeConfig;
    pub fn bootstrap_early() -> bool {
        false
    }
    pub fn apply_network_and_hostname(_cfg: &NodeConfig) {}
    pub fn sync_clock_sntp() {}
}

pub use imp::{apply_network_and_hostname, bootstrap_early, sync_clock_sntp};

#[cfg(target_os = "linux")]
pub use imp::{register_supervised_pid, unregister_supervised_pid};

#[cfg(any(target_os = "linux", test))]
const MAX_RECENTLY_REAPED: usize = 64;

/// Coordinates exit status delivery between PID 1's background zombie reaper and
/// per-service supervisor threads so a reaped child never causes spurious `ECHILD` errors.
#[cfg(any(target_os = "linux", test))]
#[derive(Default)]
struct ReaperRegistry {
    waiters: std::collections::HashMap<i32, std::sync::mpsc::Sender<i32>>,
    recently_reaped: std::collections::VecDeque<(i32, i32)>,
}

#[cfg(any(target_os = "linux", test))]
impl ReaperRegistry {
    fn register(&mut self, pid: i32) -> std::sync::mpsc::Receiver<i32> {
        let (tx, rx) = std::sync::mpsc::channel();
        if let Some(pos) = self.recently_reaped.iter().position(|(p, _)| *p == pid)
            && let Some((_, status)) = self.recently_reaped.remove(pos)
        {
            let _ = tx.send(status);
            return rx;
        }
        self.waiters.insert(pid, tx);
        rx
    }

    fn unregister(&mut self, pid: i32) {
        self.waiters.remove(&pid);
        self.recently_reaped.retain(|(p, _)| *p != pid);
    }

    fn notify(&mut self, pid: i32, status: i32) {
        if let Some(tx) = self.waiters.remove(&pid) {
            let _ = tx.send(status);
            return;
        }
        if self.recently_reaped.len() >= MAX_RECENTLY_REAPED {
            self.recently_reaped.pop_front();
        }
        self.recently_reaped.push_back((pid, status));
    }
}

/// `/etc/os-release` for a pretty name such as `Kiri Linux 0.2.1`.
#[cfg(any(target_os = "linux", test))]
fn os_release_text(pretty: &str) -> String {
    let pretty: String = pretty.chars().filter(|c| !matches!(c, '"' | '\\' | '`' | '$') && !c.is_control()).collect();
    let version = pretty.rsplit(' ').next().filter(|v| v.starts_with(|c: char| c.is_ascii_digit())).unwrap_or("0.2.0");
    format!("NAME=\"Kiri Linux\"\nID=kiri\nVERSION=\"{version}\"\nVERSION_ID=\"{version}\"\nPRETTY_NAME=\"{pretty}\"\n")
}

#[cfg(any(target_os = "linux", test))]
const CA_BUNDLE_GZ: &[u8] = include_bytes!("../assets/ca-certificates.crt.gz");

/// Unpacks the embedded Mozilla root CA bundle to `<ssl_dir>/certs/ca-certificates.crt`
/// and `<ssl_dir>/cert.pem` if not already present.
#[cfg(any(target_os = "linux", test))]
pub fn install_ca_bundle(ssl_dir: &std::path::Path) -> Result<usize, String> {
    use flate2::read::GzDecoder;
    use std::io::Read;

    let certs_dir = ssl_dir.join("certs");
    let crt_path = certs_dir.join("ca-certificates.crt");
    let pem_path = ssl_dir.join("cert.pem");
    if crt_path.is_file() && pem_path.is_file() {
        return Ok(0);
    }
    std::fs::create_dir_all(&certs_dir).map_err(|e| format!("create {}: {e}", certs_dir.display()))?;
    let mut decoder = GzDecoder::new(CA_BUNDLE_GZ);
    let mut pem = Vec::with_capacity(280 * 1024);
    decoder
        .read_to_end(&mut pem)
        .map_err(|e| format!("decompress CA bundle: {e}"))?;
    std::fs::write(&crt_path, &pem).map_err(|e| format!("write {}: {e}", crt_path.display()))?;
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&pem_path);
        let _ = std::os::unix::fs::symlink(&crt_path, &pem_path);
    }
    Ok(pem.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_follows_os_version_file() {
        let text = os_release_text("Kiri Linux 0.2.1");
        assert!(text.contains("VERSION_ID=\"0.2.1\""));
        assert!(text.contains("PRETTY_NAME=\"Kiri Linux 0.2.1\""));
        assert!(os_release_text("Kiri Linux").contains("VERSION_ID=\"0.2.0\""));
        assert!(!os_release_text("Kiri \"Linux\" 0.3.0").contains("\"Linux\""));
    }

    #[test]
    fn embedded_ca_bundle_unpacks_valid_pem_roots() {
        let dir = std::env::temp_dir().join(format!("kiri-ca-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let n = install_ca_bundle(&dir).expect("install CA bundle");
        assert!(n > 100_000, "expected full root CA bundle, got {n} bytes");
        let raw = std::fs::read_to_string(dir.join("certs/ca-certificates.crt")).unwrap();
        assert!(raw.contains("-----BEGIN CERTIFICATE-----"));
        assert!(dir.join("cert.pem").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reaper_registry_delivers_status_both_before_and_after_register() {
        let mut reg = ReaperRegistry::default();

        // Register before reaper runs.
        let rx1 = reg.register(42);
        reg.notify(42, 0x0100);
        assert_eq!(rx1.try_recv().unwrap(), 0x0100);

        // Reaper runs before supervisor registers.
        reg.notify(99, 0x0200);
        let rx2 = reg.register(99);
        assert_eq!(rx2.try_recv().unwrap(), 0x0200);

        // Unregister removes waiting channel cleanly.
        let rx3 = reg.register(123);
        reg.unregister(123);
        reg.notify(123, 0);
        assert!(rx3.try_recv().is_err());
    }
}
