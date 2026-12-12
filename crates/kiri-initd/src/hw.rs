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
/// GPT names an EFI system partition commonly carries. Used for the boot partition only when no
/// partition is named `KIRI_BOOT` (matched without regard to case).
pub const EFI_LABELS: &[&str] = &["EFI", "ESP", "EFI System", "EFI system partition", "EFI-SYSTEM"];

/// Kernel modules a cloud or bare-metal node needs (Hetzner `virtio_scsi` disks, FAT32 ESP,
/// k3s networking, dm-crypt and dm-verity), loaded when present under `/lib/modules`.
pub const CLOUD_MODULES: &[&str] = &[
    "scsi_mod", "sd_mod", "virtio_scsi", "virtio_blk", "virtio_net", "fat", "vfat", "nls_cp437", "nls_iso8859-1", "nls_utf8",
    "nls_ascii", "ext4",
    "overlay", "wireguard", "vxlan", "bridge", "br_netfilter", "veth", "tun", "nf_tables", "nft_compat", "ip_tables", "iptable_filter",
    "iptable_nat", "iptable_mangle", "iptable_raw", "ip6_tables", "ip6table_filter", "ip6table_nat", "ip6table_mangle", "nf_conntrack",
    "xt_MASQUERADE", "xt_REDIRECT", "xt_conntrack", "xt_comment", "xt_mark", "xt_addrtype", "xt_statistic", "xt_multiport", "xt_nat",
    "xt_limit", "xt_owner", "xt_recent", "xt_rpfilter", "xt_physdev", "dm_mod",
    "dm_crypt", "dm_verity",
];

/// Helpers the modules above depend on. Loaded first when present so dependency order works
/// without `modules.dep`.
const CLOUD_MODULE_DEPS: &[&str] = &[
    "crc16", "crc32c_generic", "libcrc32c", "mbcache", "jbd2", "x_tables", "nf_defrag_ipv4", "nf_defrag_ipv6", "nf_nat",
    "udp_tunnel", "ip6_udp_tunnel", "llc", "stp", "dm_bufio", "virtio", "virtio_ring", "virtio_pci",
];

/// Partition nodes probed for filesystem labels when sysfs gives no GPT names: SATA/SCSI
/// (Hetzner `virtio_scsi` shows up as `/dev/sda`), virtio, Xen, NVMe and eMMC.
fn label_probe_candidates() -> Vec<String> {
    let mut out = Vec::new();
    for disk in ["sda", "sdb", "sdc", "sdd", "vda", "vdb", "vdc", "vdd", "xvda", "xvdb"] {
        out.extend((1..=8).map(|n| format!("/dev/{disk}{n}")));
    }
    for disk in ["nvme0n1", "nvme1n1", "mmcblk0", "mmcblk1"] {
        out.extend((1..=8).map(|n| format!("/dev/{disk}p{n}")));
    }
    out
}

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
    /// A partition with an EFI system partition name. Also used as `boot_part` when no
    /// `KIRI_BOOT` partition exists.
    pub efi_part: Option<String>,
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
            other if EFI_LABELS.iter().any(|l| l.eq_ignore_ascii_case(other)) => &mut disks.efi_part,
            _ => continue,
        };
        if slot.is_none() {
            let dev = dev.strip_prefix("/dev/").unwrap_or(dev);
            *slot = Some(format!("/dev/{dev}"));
        }
    }
    if disks.boot_part.is_none() {
        disks.boot_part = disks.efi_part.clone();
    }
    disks
}

/// Reads the filesystem label and type from the first 2 KiB of a partition: ext2/3/4 (label at
/// superblock offset 120) or FAT12/16/32 (volume label in the boot sector). Returns
/// `(label, "ext4" | "vfat")`, or `None` for other or unlabelled filesystems.
pub fn parse_fs_label(head: &[u8]) -> Option<(String, &'static str)> {
    let clean = |raw: &[u8]| {
        let s: String = raw.iter().take_while(|b| **b != 0).map(|b| *b as char).collect();
        let s = s.trim().to_string();
        (!s.is_empty() && s != "NO NAME").then_some(s)
    };
    if head.len() >= 1024 + 136 && head[1024 + 56] == 0x53 && head[1024 + 57] == 0xEF {
        return clean(&head[1024 + 120..1024 + 136]).map(|l| (l, "ext4"));
    }
    if head.len() >= 512 && head[510] == 0x55 && head[511] == 0xAA {
        if &head[82..87] == b"FAT32" {
            return clean(&head[71..82]).map(|l| (l, "vfat"));
        }
        if &head[54..59] == b"FAT16" || &head[54..59] == b"FAT12" {
            return clean(&head[43..54]).map(|l| (l, "vfat"));
        }
    }
    None
}

/// Filesystem type found on `dev` by its superblock (`"ext4"` or `"vfat"`), if readable.
pub fn probe_fs_type(dev: &str) -> Option<&'static str> {
    let head = read_head(dev)?;
    if head.len() >= 1024 + 58 && head[1024 + 56] == 0x53 && head[1024 + 57] == 0xEF {
        return Some("ext4");
    }
    if head.len() >= 512 && head[510] == 0x55 && head[511] == 0xAA && (&head[82..87] == b"FAT32" || &head[54..57] == b"FAT") {
        return Some("vfat");
    }
    None
}

fn read_head(dev: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut head = vec![0u8; 2048];
    let mut f = fs::File::open(dev).ok()?;
    let mut filled = 0;
    while filled < head.len() {
        match f.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return None,
        }
    }
    head.truncate(filled);
    Some(head)
}

/// Finds Kiri partitions by filesystem label (`mkfs.vfat -n KIRI_BOOT`, `mkfs.ext4 -L
/// KIRI_STATE`) on the usual partition nodes. Used when sysfs has no GPT partition names.
fn scan_fs_labels() -> Vec<(String, String)> {
    let mut parts = Vec::new();
    if !cfg!(target_os = "linux") {
        return parts;
    }
    for dev in label_probe_candidates() {
        if !Path::new(&dev).exists() {
            continue;
        }
        if let Some((label, _)) = read_head(&dev).as_deref().and_then(parse_fs_label) {
            parts.push((dev, label));
        }
    }
    parts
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
    if disks.boot_part.is_none() || disks.state_part.is_none() {
        let by_fs = assign_partitions(&scan_fs_labels());
        disks.boot_part = disks.boot_part.or(by_fs.boot_part);
        disks.state_part = disks.state_part.or(by_fs.state_part);
        disks.root_a = disks.root_a.or(by_fs.root_a);
        disks.root_b = disks.root_b.or(by_fs.root_b);
        disks.efi_part = disks.efi_part.or(by_fs.efi_part);
    }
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

/// Module name for a module file name: `nls_iso8859-1.ko.gz` -> `nls_iso8859_1`. Only `.ko` and
/// `.ko.gz` count, since those are the formats this loader can read.
pub fn module_name_from_file(file_name: &str) -> Option<String> {
    let stem = file_name.strip_suffix(".ko.gz").or_else(|| file_name.strip_suffix(".ko"))?;
    (!stem.is_empty()).then(|| stem.replace('-', "_"))
}

/// Indexes every loadable module file under `dir` (searched to depth 6, so both a flat
/// `/lib/modules` and `/lib/modules/<release>/kernel/...` work) by normalized module name.
fn index_module_files(dir: &Path) -> std::collections::BTreeMap<String, PathBuf> {
    let mut index = std::collections::BTreeMap::new();
    let mut stack = vec![(dir.to_path_buf(), 0u32)];
    while let Some((d, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else { continue };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            let path = entry.path();
            if ft.is_dir() && depth < 6 {
                stack.push((path, depth + 1));
            } else if ft.is_file()
                && let Some(name) = module_name_from_file(&entry.file_name().to_string_lossy())
            {
                index.entry(name).or_insert(path);
            }
        }
    }
    index
}

/// Loads each named module found under `dir`, best effort. Names may use `-` or `_`. Modules
/// already present in `/sys/module` are skipped. Failures are retried for a few passes so that
/// dependency order does not matter, then reported and ignored: a missing module never fails
/// boot. Returns how many were loaded now. Always `0` off Linux.
pub fn load_named_modules(dir: &Path, names: &[&str]) -> usize {
    if !cfg!(target_os = "linux") {
        return 0;
    }
    let index = index_module_files(dir);
    let mut pending: Vec<(String, PathBuf)> = Vec::new();
    for raw in CLOUD_MODULE_DEPS.iter().chain(names.iter()) {
        let name = raw.replace('-', "_");
        if Path::new("/sys/module").join(&name).exists() || pending.iter().any(|(n, _)| *n == name) {
            continue;
        }
        match index.get(&name) {
            Some(path) => pending.push((name, path.clone())),
            None if names.contains(raw) => eprintln!("hw: module {raw} not on this image (built in or not needed)"),
            None => {}
        }
    }
    let mut loaded = 0;
    let mut errors: Vec<(String, String)> = Vec::new();
    for _pass in 0..4 {
        let before = pending.len();
        let mut retry = Vec::new();
        errors.clear();
        for (name, path) in pending {
            match load_module_file(&path) {
                Ok(true) => {
                    eprintln!("hw: loaded {name}");
                    loaded += 1;
                }
                Ok(false) => {}
                Err(err) => {
                    errors.push((name.clone(), err.to_string()));
                    retry.push((name, path));
                }
            }
        }
        pending = retry;
        if pending.is_empty() || pending.len() == before {
            break;
        }
    }
    for (name, err) in &errors {
        eprintln!("hw: could not load {name}: {err}");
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

    #[test]
    fn efi_partition_is_the_boot_fallback_and_kiri_boot_wins() {
        let only_efi = vec![("sda1".to_string(), "EFI System".to_string()), ("sda2".to_string(), "KIRI_STATE".to_string())];
        let d = assign_partitions(&only_efi);
        assert_eq!(d.boot_part.as_deref(), Some("/dev/sda1"));
        assert_eq!(d.efi_part.as_deref(), Some("/dev/sda1"));
        assert_eq!(d.state_part.as_deref(), Some("/dev/sda2"));

        let both = vec![("nvme0n1p1".to_string(), "esp".to_string()), ("nvme0n1p2".to_string(), "KIRI_BOOT".to_string())];
        let d = assign_partitions(&both);
        assert_eq!(d.boot_part.as_deref(), Some("/dev/nvme0n1p2"));
        assert_eq!(d.efi_part.as_deref(), Some("/dev/nvme0n1p1"));
    }

    #[test]
    fn fs_label_pairs_with_dev_prefix_are_not_doubled() {
        let parts = vec![("/dev/sda1".to_string(), "KIRI_BOOT".to_string())];
        assert_eq!(assign_partitions(&parts).boot_part.as_deref(), Some("/dev/sda1"));
    }

    #[test]
    fn fs_label_reads_fat32_and_ext4_superblocks() {
        let mut fat = vec![0u8; 2048];
        fat[71..82].copy_from_slice(b"KIRI_BOOT  ");
        fat[82..90].copy_from_slice(b"FAT32   ");
        fat[510] = 0x55;
        fat[511] = 0xAA;
        assert_eq!(parse_fs_label(&fat), Some(("KIRI_BOOT".to_string(), "vfat")));

        let mut ext = vec![0u8; 2048];
        ext[1024 + 56] = 0x53;
        ext[1024 + 57] = 0xEF;
        ext[1024 + 120..1024 + 130].copy_from_slice(b"KIRI_STATE");
        assert_eq!(parse_fs_label(&ext), Some(("KIRI_STATE".to_string(), "ext4")));

        let mut unnamed = fat.clone();
        unnamed[71..82].copy_from_slice(b"NO NAME    ");
        assert_eq!(parse_fs_label(&unnamed), None);
        assert_eq!(parse_fs_label(&[0u8; 2048]), None);
        assert_eq!(parse_fs_label(&[]), None);
    }

    #[test]
    fn label_probe_covers_hetzner_virtio_and_nvme_nodes() {
        let c = label_probe_candidates();
        for dev in ["/dev/sda1", "/dev/sdd8", "/dev/vda1", "/dev/nvme0n1p1", "/dev/nvme0n1p2"] {
            assert!(c.iter().any(|d| d == dev), "{dev} should be probed");
        }
    }

    #[test]
    fn module_names_normalize_dashes_and_extensions() {
        assert_eq!(module_name_from_file("nls_iso8859-1.ko").as_deref(), Some("nls_iso8859_1"));
        assert_eq!(module_name_from_file("virtio_scsi.ko.gz").as_deref(), Some("virtio_scsi"));
        assert_eq!(module_name_from_file("xt_MASQUERADE.ko").as_deref(), Some("xt_MASQUERADE"));
        assert_eq!(module_name_from_file("dm-verity.ko.zst"), None);
        assert_eq!(module_name_from_file(".ko"), None);
        assert!(CLOUD_MODULES.contains(&"virtio_scsi") && CLOUD_MODULES.contains(&"dm_verity"));
    }

    #[test]
    fn module_index_finds_nested_release_trees() {
        let dir = std::env::temp_dir().join(format!("kiri-hw-index-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let nested = dir.join("6.8.0/kernel/drivers/scsi");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("virtio_scsi.ko"), b"x").unwrap();
        fs::write(dir.join("nls_iso8859-1.ko.gz"), b"x").unwrap();
        let index = index_module_files(&dir);
        assert_eq!(index.get("virtio_scsi"), Some(&nested.join("virtio_scsi.ko")));
        assert!(index.contains_key("nls_iso8859_1"));
        assert_eq!(load_named_modules(Path::new("/nonexistent/kiri-modules"), CLOUD_MODULES), 0);
        fs::remove_dir_all(&dir).unwrap();
    }
}
