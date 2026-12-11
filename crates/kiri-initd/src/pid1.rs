//! Minimal Linux PID 1 bootstrap: mounts virtual filesystems, configures loopback + static IPv4
//! interfaces via kernel ioctls (no external `ip` binary required), sets hostname, and reaps zombies.

#[cfg(target_os = "linux")]
mod imp {
    use kiri_node_config::NodeConfig;
    use std::ffi::CString;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::ptr;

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
        rt.rt_flags = (libc::RTF_UP | libc::RTF_GATEWAY) as u16;
        let rc = unsafe { libc::ioctl(fd, libc::SIOCADDRT as _, &rt) };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        if rc < 0 && err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
        Ok(())
    }

    pub fn mount_state_disk() -> bool {
        if std::process::id() != 1 {
            return false;
        }
        let dev = "/dev/vda";
        if !std::path::Path::new(dev).exists() {
            return false;
        }
        let target = "/var/lib/kiri";
        let _ = fs::create_dir_all(target);
        let c_src = CString::new(dev).unwrap();
        let c_tgt = CString::new(target).unwrap();
        let c_fs = CString::new("ext4").unwrap();
        // SAFETY: valid NUL-terminated C strings passed to Linux mount(2).
        let rc = unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), 0, ptr::null()) };
        if rc == 0 {
            eprintln!("pid1: mounted persistent state disk {dev} at {target} (ext4)");
            true
        } else {
            eprintln!("pid1: state disk {dev} mount skipped: {}", std::io::Error::last_os_error());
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
        let state_mounted = mount_state_disk();

        // Always bring up loopback
        if let Err(e) = configure_iface("lo", Ipv4Addr::LOCALHOST, Ipv4Addr::new(255, 0, 0, 0)) {
            eprintln!("pid1: failed to configure lo: {e}");
        }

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
        for (name, iface) in &cfg.network.interfaces {
            if let Some(cidr) = iface.addresses.first() {
                if let Some((ip, mask)) = parse_cidr(cidr) {
                    match configure_iface(name, ip, mask) {
                        Ok(()) => eprintln!("pid1: interface {name} up at {cidr}"),
                        Err(e) => eprintln!("pid1: interface {name} ({cidr}) failed: {e}"),
                    }
                }
            }
            if let Some(gw_str) = &iface.gateway {
                if let Ok(gw) = gw_str.parse::<Ipv4Addr>() {
                    match add_default_route(gw) {
                        Ok(()) => eprintln!("pid1: default route via {gw}"),
                        Err(e) => eprintln!("pid1: default route via {gw} failed: {e}"),
                    }
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use kiri_node_config::NodeConfig;
    pub fn bootstrap_early() -> bool {
        false
    }
    pub fn apply_network_and_hostname(_cfg: &NodeConfig) {}
}

pub use imp::{apply_network_and_hostname, bootstrap_early};
