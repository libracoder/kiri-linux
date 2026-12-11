//! Minimal Linux PID 1 bootstrap: mounts virtual filesystems, configures loopback + static IPv4
//! interfaces via kernel ioctls (no external `ip` binary required), sets hostname, and reaps zombies.

#[cfg(target_os = "linux")]
mod imp {
    use kiri_node_config::NodeConfig;
    use std::ffi::CString;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::path::Path;
    use std::ptr;
    use std::time::{Duration, Instant};

    /// GPT layout written by `scripts/build-ab-disk.py`: partition 1 is KIRI_BOOT, partition 4 is
    /// KIRI_STATE. A disk without GPT falls back to the legacy single-partition layout on `/dev/vda`.
    const LEGACY_DISK: &str = "/dev/vda";
    const BOOT_PART: &str = "/dev/vda1";
    const STATE_PART: &str = "/dev/vda4";
    const BOOT_MOUNT: &str = "/boot/kiri";
    const STATE_MOUNT: &str = "/var/lib/kiri";
    /// The kernel publishes partition nodes asynchronously, so a very fast boot may see `/dev/vda`
    /// before its partitions. Wait at most this long, in steps, for them.
    const PARTITION_WAIT_MAX: Duration = Duration::from_millis(500);
    const PARTITION_WAIT_STEP: Duration = Duration::from_millis(50);
    /// If no partition node has appeared by this point, the disk has no GPT and the wait ends.
    const PARTITION_NO_TABLE_GRACE: Duration = Duration::from_millis(250);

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

    fn make_sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr {
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_addr = libc::in_addr { s_addr: u32::from(ip).to_be() };
        // SAFETY: sockaddr_in and sockaddr have identical size (16 bytes) on Linux.
        unsafe { std::mem::transmute(sin) }
    }

    fn parse_cidr(cidr: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
        let (ip_str, prefix_str) = cidr.split_once('/')?;
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let prefix: u32 = prefix_str.parse().ok()?;
        if prefix > 32 {
            return None;
        }
        let mask_bits: u32 = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
        Some((ip, Ipv4Addr::from(mask_bits)))
    }

    fn configure_iface(name: &str, ip: Ipv4Addr, netmask: Ipv4Addr) -> Result<(), std::io::Error> {
        // SAFETY: standard Linux AF_INET datagram socket for SIOC* ioctls.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        for (i, b) in name.bytes().take(libc::IFNAMSIZ - 1).enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }

        // 1. Set IPv4 address
        ifr.ifr_ifru.ifru_addr = make_sockaddr_in(ip);
        if unsafe { libc::ioctl(fd, libc::SIOCSIFADDR as _, &ifr) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        // 2. Set netmask
        ifr.ifr_ifru.ifru_netmask = make_sockaddr_in(netmask);
        if unsafe { libc::ioctl(fd, libc::SIOCSIFNETMASK as _, &ifr) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        // 3. Bring interface UP + RUNNING
        if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut ifr) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        unsafe {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        }
        if unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &ifr) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        unsafe { libc::close(fd) };
        Ok(())
    }

    fn add_default_route(gateway: Ipv4Addr) -> Result<(), std::io::Error> {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
        rt.rt_dst = make_sockaddr_in(Ipv4Addr::UNSPECIFIED);
        rt.rt_genmask = make_sockaddr_in(Ipv4Addr::UNSPECIFIED);
        rt.rt_gateway = make_sockaddr_in(gateway);
        rt.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
        let rc = unsafe { libc::ioctl(fd, libc::SIOCADDRT as _, &rt) };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        if rc < 0 && err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
        Ok(())
    }

    /// Turns on IPv4 forwarding so container bridges and NAT can route. Best effort: a kernel without
    /// the sysctl only loses routing, so the failure is logged and boot continues.
    fn enable_ipv4_forwarding() {
        if let Err(e) = fs::write("/proc/sys/net/ipv4/ip_forward", "1\n") {
            eprintln!("pid1: enable ip_forward failed: {e}");
        }
    }

    fn partition_node_exists() -> bool {
        (1..=4).any(|n| Path::new(&format!("{LEGACY_DISK}{n}")).exists())
    }

    /// Waits for the kernel to publish `/dev/vda1..4` after `/dev/vda` appears. Stops as soon as
    /// `/dev/vda4` exists, after the grace period when no partition node has appeared at all, or
    /// when the 500 ms cap is reached.
    fn wait_for_gpt_partitions() {
        if !Path::new(LEGACY_DISK).exists() || Path::new(STATE_PART).exists() {
            return;
        }
        let start = Instant::now();
        loop {
            if Path::new(STATE_PART).exists() {
                return;
            }
            let elapsed = start.elapsed();
            if elapsed >= PARTITION_WAIT_MAX || (elapsed >= PARTITION_NO_TABLE_GRACE && !partition_node_exists()) {
                return;
            }
            std::thread::sleep(PARTITION_WAIT_STEP);
        }
    }

    /// Mounts `dev` as ext4, read-write, at `target`. Returns `false` and logs when the mount fails.
    fn mount_ext4(dev: &str, target: &str) -> bool {
        let _ = fs::create_dir_all(target);
        let c_src = CString::new(dev).unwrap();
        let c_tgt = CString::new(target).unwrap();
        let c_fs = CString::new("ext4").unwrap();
        // SAFETY: valid NUL-terminated C strings passed to Linux mount(2); no data pointer is passed.
        let rc = unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), 0, ptr::null()) };
        if rc == 0 {
            true
        } else {
            eprintln!("pid1: {dev} mount at {target} skipped: {}", std::io::Error::last_os_error());
            false
        }
    }

    /// Mounts the GPT boot partition (`/dev/vda1` at `/boot/kiri`) and the GPT state partition
    /// (`/dev/vda4` at `/var/lib/kiri`). Returns `true` when the state partition is mounted. When
    /// there is no GPT state partition, the legacy single-partition `/dev/vda` is mounted at
    /// `/var/lib/kiri` instead, so existing `state.img` disks keep working.
    pub fn mount_state_disk() -> bool {
        if std::process::id() != 1 {
            return false;
        }
        wait_for_gpt_partitions();

        if Path::new(BOOT_PART).exists() && mount_ext4(BOOT_PART, BOOT_MOUNT) {
            eprintln!("pid1: mounted GPT boot partition {BOOT_PART} at {BOOT_MOUNT}");
        }

        if Path::new(STATE_PART).exists() {
            if mount_ext4(STATE_PART, STATE_MOUNT) {
                // Make state mount shared so k3s kubelet/containerd pod mounts propagate cleanly.
                let c_state = CString::new(STATE_MOUNT).unwrap();
                // SAFETY: valid NUL-terminated path for mount propagation update.
                let _ = unsafe { libc::mount(ptr::null(), c_state.as_ptr(), ptr::null(), libc::MS_REC | libc::MS_SHARED, ptr::null()) };
                eprintln!("pid1: mounted GPT state partition {STATE_PART} at {STATE_MOUNT}");
                return true;
            }
            return false;
        }

        if !Path::new(LEGACY_DISK).exists() {
            return false;
        }
        if mount_ext4(LEGACY_DISK, STATE_MOUNT) {
            let c_state = CString::new(STATE_MOUNT).unwrap();
            // SAFETY: valid NUL-terminated path for mount propagation update.
            let _ = unsafe { libc::mount(ptr::null(), c_state.as_ptr(), ptr::null(), libc::MS_REC | libc::MS_SHARED, ptr::null()) };
            eprintln!("pid1: mounted persistent state disk {LEGACY_DISK} at {STATE_MOUNT} (ext4)");
            true
        } else {
            false
        }
    }

    pub fn bootstrap_early() -> bool {
        if std::process::id() != 1 {
            return false;
        }
        eprintln!("kiri-initd: booting as PID 1 (no systemd, no sshd, no shell)");
        mount_fs("proc", "/proc", "proc", 0);
        mount_fs("sysfs", "/sys", "sysfs", 0);
        mount_fs("devtmpfs", "/dev", "devtmpfs", 0);
        mount_fs("tmpfs", "/run", "tmpfs", 0);
        mount_fs("tmpfs", "/tmp", "tmpfs", 0);
        // cgroup v2 for container limits; devpts for container terminals (/dev is already mounted above).
        mount_fs("cgroup2", "/sys/fs/cgroup", "cgroup2", 0);
        crate::cgroup::enable_subtree_controllers(std::path::Path::new("/sys/fs/cgroup"));
        mount_fs("devpts", "/dev/pts", "devpts", 0);
        enable_ipv4_forwarding();
        let state_mounted = mount_state_disk();

        // Always bring up loopback
        if let Err(e) = configure_iface("lo", Ipv4Addr::LOCALHOST, Ipv4Addr::new(255, 0, 0, 0)) {
            eprintln!("pid1: failed to configure lo: {e}");
        }

        // Write default DNS resolver (QEMU slirp 10.0.2.3 + Cloudflare 1.1.1.1 fallback) so OCI pulls resolve
        let _ = fs::create_dir_all("/etc");
        let _ = fs::write("/etc/resolv.conf", "nameserver 10.0.2.3\nnameserver 1.1.1.1\n");

        // Background zombie reaper
        std::thread::spawn(|| loop {
            let mut status: libc::c_int = 0;
            // SAFETY: reaping any orphaned child processes as PID 1.
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid <= 0 {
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
            if let Some(cidr) = iface.addresses.first()
                && let Some((ip, mask)) = parse_cidr(cidr)
            {
                match configure_iface(name, ip, mask) {
                    Ok(()) => eprintln!("pid1: interface {name} up at {cidr}"),
                    Err(e) => eprintln!("pid1: interface {name} ({cidr}) failed: {e}"),
                }
            }
            if let Some(gw_str) = &iface.gateway
                && let Ok(gw) = gw_str.parse::<Ipv4Addr>()
            {
                match add_default_route(gw) {
                    Ok(()) => eprintln!("pid1: default route via {gw}"),
                    Err(e) => eprintln!("pid1: default route via {gw} failed: {e}"),
                }
            }
        }
        // Note: SNTP clock sync runs in a background thread from main() so boot never blocks on UDP/DNS.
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
