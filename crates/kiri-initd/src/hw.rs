//! Pillar 6: dynamic hardware discovery and early kernel module loading.
//!
//! The ThinkPad image does not hardcode device names. Disks are found by their GPT
//! partition labels (`/sys/class/block/*/uevent`), so one image boots from virtio
//! (`vda1`), NVMe (`nvme0n1p1`), SATA or USB (`sda1`) and eMMC (`mmcblk0p1`).
//! Drivers are loaded from `/lib/modules` in the order given by `load.order`, which
//! the image builder writes with dependencies first.
//!
//! The parsers and classifiers are pure functions, so their tests run on any host.
//! Only the sysfs scans and the module syscalls are Linux-specific.

use std::fs;
use std::path::{Path, PathBuf};

/// GPT partition labels written by `scripts/build-thinkpad-usb.py`.
pub const LABEL_BOOT: &str = "KIRI_BOOT";
pub const LABEL_ROOT_A: &str = "ROOT_A";
pub const LABEL_ROOT_B: &str = "ROOT_B";
pub const LABEL_STATE: &str = "KIRI_STATE";

/// Whole-disk device nodes used when no labelled partition is found (older images).
const LEGACY_DISKS: [&str; 3] = ["/dev/vda", "/dev/sda", "/dev/nvme0n1"];

/// Interface name prefixes of virtual or tunnel devices, never physical wired Ethernet.
const VIRTUAL_NIC_PREFIXES: &[&str] = &[
    "dummy", "bond", "gre", "gretap", "ip6", "sit", "tunl", "ifb", "erspan", "veth", "docker", "cni", "flannel", "wg", "virbr", "br-",
];

const LOAD_ORDER_FILE: &str = "load.order";

/// Where the four Kiri partitions were found. Each field is a `/dev/...` path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredDisks {
    pub boot_part: Option<String>,
    pub root_a: Option<String>,
    pub root_b: Option<String>,
    pub state_part: Option<String>,
    pub fallback_disk: Option<String>,
}

/// Reads `DEVNAME` and `PARTNAME` from the text of a `/sys/class/block/*/uevent` file.
///
/// Returns `(devname, partname)`, for example `("nvme0n1p2", "ROOT_A")`. The device name has
/// no `/dev/` prefix. Returns `None` when either key is missing or empty, as for whole disks.
pub fn parse_uevent_partname(uevent_contents: &str) -> Option<(String, String)> {
    let mut devname = None;
    let mut partname = None;
    for line in uevent_contents.lines() {
        if let Some(value) = line.strip_prefix("DEVNAME=") {
            devname = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("PARTNAME=") {
            partname = Some(value.trim().to_string());
        }
    }
    match (devname, partname) {
        (Some(dev), Some(part)) if !dev.is_empty() && !part.is_empty() => Some((dev, part)),
        _ => None,
    }
}

/// Maps `(devname, partname)` pairs onto the four Kiri slots. Pairs are sorted by device name
/// first, so the result does not depend on directory order. The first match for a label wins.
fn assign_partitions(parts: &[(String, String)]) -> DiscoveredDisks {
    let mut sorted = parts.to_vec();
    sorted.sort();
    let mut disks = DiscoveredDisks::default();
    for (dev, label) in &sorted {
        let slot = match label.as_str() {
            LABEL_BOOT => &mut disks.boot_part,
            LABEL_ROOT_A => &mut disks.root_a,
            LABEL_ROOT_B => &mut disks.root_b,
            LABEL_STATE => &mut disks.state_part,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(format!("/dev/{dev}"));
        }
    }
    disks
}

/// The first legacy whole-disk node that exists, in the order of `LEGACY_DISKS`.
fn legacy_fallback(exists: impl Fn(&str) -> bool) -> Option<String> {
    LEGACY_DISKS.iter().find(|disk| exists(disk)).map(|disk| (*disk).to_string())
}

/// Reads every block device's uevent under `/sys/class/block`. Empty off Linux.
fn scan_partition_uevents() -> Vec<(String, String)> {
    let mut parts = Vec::new();
    if !cfg!(target_os = "linux") {
        return parts;
    }
    if let Ok(entries) = fs::read_dir("/sys/class/block") {
        for entry in entries.flatten() {
            let uevent = fs::read_to_string(entry.path().join("uevent")).ok();
            if let Some(pair) = uevent.as_deref().and_then(parse_uevent_partname) {
                parts.push(pair);
            }
        }
    }
    parts
}

/// Finds the Kiri partitions by GPT label, then records the legacy whole-disk fallback.
///
/// Labels are matched exactly: `KIRI_BOOT`, `ROOT_A`, `ROOT_B`, `KIRI_STATE`. On hosts other
/// than Linux every field is `None`.
pub fn discover_gpt_partitions() -> DiscoveredDisks {
    let mut disks = assign_partitions(&scan_partition_uevents());
    if cfg!(target_os = "linux") {
        disks.fallback_disk = legacy_fallback(|path| Path::new(path).exists());
    }
    disks
}

/// True for physical wired Ethernet names: `eth*`, and `en*` such as `enp0s31f6`, `eno1`,
/// `ens3` or `enx<mac>`. False for loopback and virtual or tunnel devices.
pub fn is_physical_ethernet_name(name: &str) -> bool {
    if name.is_empty() || name == "lo" {
        return false;
    }
    if VIRTUAL_NIC_PREFIXES.iter().any(|prefix| name.starts_with(prefix)) {
        return false;
    }
    let wired_prefix = name.starts_with("eth") || name.starts_with("en");
    wired_prefix && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Picks the primary NIC from `(name, has_carrier)` pairs: the first by name among those with
/// carrier, or else the first by name overall.
fn pick_primary_ethernet(mut candidates: Vec<(String, bool)>) -> Option<String> {
    candidates.sort();
    candidates.iter().find(|(_, carrier)| *carrier).or(candidates.first()).map(|(name, _)| name.clone())
}

/// The primary physical Ethernet interface under `/sys/class/net`, or `None`.
///
/// Carrier is read from sysfs. An interface that is down reports no carrier, and is still used
/// when no interface has carrier. Always `None` off Linux.
pub fn discover_primary_ethernet() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let entries = fs::read_dir("/sys/class/net").ok()?;
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_physical_ethernet_name(&name) {
            continue;
        }
        let carrier = fs::read_to_string(entry.path().join("carrier")).map(|s| s.trim() == "1").unwrap_or(false);
        candidates.push((name, carrier));
    }
    pick_primary_ethernet(candidates)
}

/// Parses `load.order`: one module file name per line. Blank lines and `#` comments are skipped.
/// Names that contain a path separator, or that are `.` or `..`, are rejected, so a module name
/// cannot point outside the module directory.
pub fn parse_load_order(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|name| !name.contains('/') && *name != "." && *name != "..")
        .map(str::to_string)
        .collect()
}

/// The module files to load from `dir`, in order. With a `load.order` file that is its list.
/// Without one, every `*.ko` and `*.ko.gz` in `dir`, sorted by name. Listed files that are
/// missing are reported and dropped.
fn module_load_list(dir: &Path) -> Vec<PathBuf> {
    let names = match fs::read_to_string(dir.join(LOAD_ORDER_FILE)) {
        Ok(text) => parse_load_order(&text),
        Err(_) => scan_module_names(dir),
    };
    let mut paths = Vec::with_capacity(names.len());
    for name in names {
        let path = dir.join(&name);
        if path.is_file() {
            paths.push(path);
        } else {
            eprintln!("hw: module {name} is listed but missing from {}", dir.display());
        }
    }
    paths
}

fn scan_module_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = match fs::read_dir(dir) {
        Ok(entries) => entries
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".ko") || name.ends_with(".ko.gz"))
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

/// Loads the kernel modules in `dir` (on Linux PID 1 this is `/lib/modules`). Returns how many
/// were loaded now. Modules that are already loaded (`EEXIST`) are skipped without an error, and
/// so are modules the kernel refuses; each one is reported on stderr. Always `0` off Linux.
///
/// Plain `.ko` files load with `finit_module` from their file descriptor. Gzipped `.ko.gz` files
/// are decompressed in memory and loaded with `init_module`. If `finit_module` is missing
/// (`ENOSYS`), the file is read and loaded with `init_module`.
pub fn load_kernel_modules(dir: &Path) -> usize {
    if !cfg!(target_os = "linux") {
        return 0;
    }
    let mut loaded = 0;
    for path in module_load_list(dir) {
        match load_module_file(&path) {
            Ok(true) => {
                eprintln!("hw: loaded {}", path.display());
                loaded += 1;
            }
            Ok(false) => eprintln!("hw: already loaded {}", path.display()),
            Err(err) => eprintln!("hw: could not load {}: {err}", path.display()),
        }
    }
    loaded
}

/// `Ok(true)` when the module was loaded, `Ok(false)` when it was already loaded.
#[cfg(target_os = "linux")]
fn load_module_file(path: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    use std::os::unix::io::AsRawFd;

    let params = std::ffi::CString::default();
    let file = fs::File::open(path)?;
    let gzipped = path.extension().is_some_and(|ext| ext == "gz");
    let outcome = if gzipped {
        let mut image = Vec::new();
        flate2::read::GzDecoder::new(file).read_to_end(&mut image)?;
        init_module_image(&image, &params)
    } else {
        match finit_module_fd(file.as_raw_fd(), &params) {
            Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => init_module_image(&fs::read(path)?, &params),
            other => other,
        }
    };
    match outcome {
        Ok(()) => Ok(true),
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Ok(false),
        Err(err) => Err(err),
    }
}

#[cfg(not(target_os = "linux"))]
fn load_module_file(_path: &Path) -> std::io::Result<bool> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "kernel module loading needs Linux"))
}

#[cfg(target_os = "linux")]
fn finit_module_fd(fd: std::os::unix::io::RawFd, params: &std::ffi::CStr) -> std::io::Result<()> {
    // SAFETY: `fd` is an open descriptor owned by the caller, and `params` is NUL-terminated.
    let rc = unsafe { libc::syscall(libc::SYS_finit_module, fd, params.as_ptr(), 0) };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(target_os = "linux")]
fn init_module_image(image: &[u8], params: &std::ffi::CStr) -> std::io::Result<()> {
    // SAFETY: `image` is a live slice of `image.len()` bytes, and `params` is NUL-terminated.
    let rc = unsafe { libc::syscall(libc::SYS_init_module, image.as_ptr(), image.len(), params.as_ptr()) };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uevent_virtio_partition() {
        let text = "MAJOR=253\nMINOR=2\nDEVNAME=vda2\nDEVTYPE=partition\nPARTN=2\nPARTNAME=ROOT_A\n";
        assert_eq!(parse_uevent_partname(text), Some(("vda2".into(), "ROOT_A".into())));
    }

    #[test]
    fn uevent_nvme_partition() {
        let text = "MAJOR=259\nDEVNAME=nvme0n1p1\nDEVTYPE=partition\nPARTNAME=KIRI_BOOT\n";
        assert_eq!(parse_uevent_partname(text), Some(("nvme0n1p1".into(), "KIRI_BOOT".into())));
    }

    #[test]
    fn uevent_sata_partition_with_crlf_and_spaces() {
        let text = "DEVNAME=sda4\r\nPARTNAME=KIRI_STATE  \r\n";
        assert_eq!(parse_uevent_partname(text), Some(("sda4".into(), "KIRI_STATE".into())));
    }

    #[test]
    fn uevent_emmc_partition() {
        let text = "DEVNAME=mmcblk0p3\nPARTNAME=ROOT_B\n";
        assert_eq!(parse_uevent_partname(text), Some(("mmcblk0p3".into(), "ROOT_B".into())));
    }

    #[test]
    fn uevent_whole_disk_has_no_partname() {
        assert_eq!(parse_uevent_partname("MAJOR=8\nMINOR=0\nDEVNAME=sda\nDEVTYPE=disk\n"), None);
    }

    #[test]
    fn uevent_partition_without_devname_is_rejected() {
        assert_eq!(parse_uevent_partname("PARTNAME=ROOT_A\n"), None);
        assert_eq!(parse_uevent_partname("DEVNAME=\nPARTNAME=ROOT_A\n"), None);
        assert_eq!(parse_uevent_partname(""), None);
    }

    #[test]
    fn assign_maps_each_label_to_its_slot_across_disk_types() {
        let parts = vec![
            ("nvme0n1p4".to_string(), "KIRI_STATE".to_string()),
            ("nvme0n1p3".to_string(), "ROOT_B".to_string()),
            ("nvme0n1p2".to_string(), "ROOT_A".to_string()),
            ("nvme0n1p1".to_string(), "KIRI_BOOT".to_string()),
            ("nvme0n1p5".to_string(), "EFI".to_string()),
        ];
        let disks = assign_partitions(&parts);
        assert_eq!(disks.boot_part.as_deref(), Some("/dev/nvme0n1p1"));
        assert_eq!(disks.root_a.as_deref(), Some("/dev/nvme0n1p2"));
        assert_eq!(disks.root_b.as_deref(), Some("/dev/nvme0n1p3"));
        assert_eq!(disks.state_part.as_deref(), Some("/dev/nvme0n1p4"));
        assert_eq!(disks.fallback_disk, None);
    }

    #[test]
    fn assign_works_for_virtio_sata_and_emmc() {
        let virtio = vec![("vda1".to_string(), "KIRI_BOOT".to_string()), ("vda2".to_string(), "ROOT_A".to_string())];
        let d = assign_partitions(&virtio);
        assert_eq!((d.boot_part.as_deref(), d.root_a.as_deref()), (Some("/dev/vda1"), Some("/dev/vda2")));

        let sata = vec![("sdb3".to_string(), "ROOT_B".to_string()), ("sdb4".to_string(), "KIRI_STATE".to_string())];
        let d = assign_partitions(&sata);
        assert_eq!((d.root_b.as_deref(), d.state_part.as_deref()), (Some("/dev/sdb3"), Some("/dev/sdb4")));

        let emmc = vec![("mmcblk0p1".to_string(), "KIRI_BOOT".to_string())];
        assert_eq!(assign_partitions(&emmc).boot_part.as_deref(), Some("/dev/mmcblk0p1"));
    }

    #[test]
    fn assign_is_deterministic_on_duplicate_labels() {
        let parts = vec![("vdb2".to_string(), "ROOT_A".to_string()), ("vda2".to_string(), "ROOT_A".to_string())];
        assert_eq!(assign_partitions(&parts).root_a.as_deref(), Some("/dev/vda2"));
        assert_eq!(assign_partitions(&parts).root_a.as_deref(), Some("/dev/vda2"));
    }

    #[test]
    fn assign_ignores_labels_that_do_not_match_exactly() {
        let parts = vec![("vda1".to_string(), "kiri_boot".to_string()), ("vda2".to_string(), "ROOT_A_OLD".to_string())];
        assert_eq!(assign_partitions(&parts), DiscoveredDisks::default());
    }

    #[test]
    fn legacy_fallback_follows_listed_order() {
        assert_eq!(legacy_fallback(|p| p == "/dev/sda" || p == "/dev/nvme0n1").as_deref(), Some("/dev/sda"));
        assert_eq!(legacy_fallback(|p| p == "/dev/nvme0n1").as_deref(), Some("/dev/nvme0n1"));
        assert_eq!(legacy_fallback(|_| false), None);
    }

    #[test]
    fn physical_ethernet_names_are_accepted() {
        for name in ["eth0", "eth12", "enp0s31f6", "eno1", "ens3", "enx00e04c680001", "enp2s0"] {
            assert!(is_physical_ethernet_name(name), "{name} should be physical");
        }
    }

    #[test]
    fn virtual_and_loopback_names_are_rejected() {
        for name in [
            "lo", "dummy0", "bond0", "gre0", "gretap0", "ip6tnl0", "ip6gre0", "sit0", "tunl0", "ifb0", "erspan0", "veth9a1b2c",
            "docker0", "cni0", "flannel.1", "wg0", "virbr0", "br-1a2b3c", "",
        ] {
            assert!(!is_physical_ethernet_name(name), "{name} should be virtual");
        }
    }

    #[test]
    fn other_interface_kinds_are_not_wired_ethernet() {
        for name in ["wlan0", "wlp3s0", "ww0", "can0", "usb0/x", "en0 bad"] {
            assert!(!is_physical_ethernet_name(name), "{name} should not count as wired");
        }
    }

    #[test]
    fn primary_prefers_carrier_then_name_order() {
        let picked = pick_primary_ethernet(vec![
            ("enp0s31f6".into(), false),
            ("eno1".into(), true),
            ("eth0".into(), true),
        ]);
        assert_eq!(picked.as_deref(), Some("eno1"));
    }

    #[test]
    fn primary_falls_back_to_first_name_without_carrier() {
        let picked = pick_primary_ethernet(vec![("enp3s0".into(), false), ("enp0s31f6".into(), false)]);
        assert_eq!(picked.as_deref(), Some("enp0s31f6"));
        assert_eq!(pick_primary_ethernet(Vec::new()), None);
    }

    #[test]
    fn load_order_skips_comments_blanks_and_unsafe_names() {
        let text = "# ThinkPad set, deps first\ncrc32c.ko\n\n  ext4.ko  \n../escape.ko\nsub/x.ko\n.\n..\nnvme.ko.gz\n";
        assert_eq!(parse_load_order(text), vec!["crc32c.ko", "ext4.ko", "nvme.ko.gz"]);
    }

    #[test]
    fn load_order_empty_text_gives_no_modules() {
        assert!(parse_load_order("").is_empty());
        assert!(parse_load_order("# only a comment\n\n").is_empty());
    }

    #[test]
    fn scan_without_load_order_takes_only_ko_files_sorted() {
        let dir = std::env::temp_dir().join(format!("kiri-hw-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for name in ["ext4.ko", "e1000e.ko.gz", "README", "crc32c.ko.zst"] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        assert_eq!(scan_module_names(&dir), vec!["e1000e.ko.gz", "ext4.ko"]);

        fs::write(dir.join(LOAD_ORDER_FILE), "ext4.ko\nmissing.ko\n").unwrap();
        let list = module_load_list(&dir);
        assert_eq!(list, vec![dir.join("ext4.ko")]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_kernel_modules_on_missing_dir_loads_nothing() {
        assert_eq!(load_kernel_modules(Path::new("/nonexistent/kiri-modules")), 0);
    }
}
