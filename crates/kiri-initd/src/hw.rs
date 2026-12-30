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

/// GPT partition labels written by `kiri-imgbuild` and the `kiri-initd` disk installers.
pub const LABEL_BOOT: &str = "KIRI_BOOT";
pub const LABEL_ROOT_A: &str = "ROOT_A";
pub const LABEL_ROOT_B: &str = "ROOT_B";
pub const LABEL_KIRI_ROOT_A: &str = "KIRI_ROOT_A";
pub const LABEL_KIRI_ROOT_B: &str = "KIRI_ROOT_B";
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
            LABEL_ROOT_A | LABEL_KIRI_ROOT_A => &mut disks.root_a,
            LABEL_ROOT_B | LABEL_KIRI_ROOT_B => &mut disks.root_b,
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

/// Device counters remain cumulative so consumers can compute rates across samples.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CockpitNic {
    pub name: String,
    pub mac: Option<String>,
    pub model: Option<String>,
    pub driver: Option<String>,
    /// Link speed in Mbps.
    pub speed: Option<u32>,
    pub state: Option<String>,
    pub up: Option<bool>,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CockpitDrive {
    pub name: String,
    pub model: Option<String>,
    pub gb: Option<f64>,
    pub read_sectors: Option<u64>,
    pub write_sectors: Option<u64>,
    pub temp: Option<f64>,
    pub life: Option<u8>,
    pub mount: Option<String>,
    pub used: Option<f64>,
}

fn attribute(path: impl AsRef<Path>) -> Option<String> {
    let value = fs::read_to_string(path).ok()?;
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn number<T: std::str::FromStr>(path: impl AsRef<Path>) -> Option<T> {
    attribute(path)?.parse().ok()
}

fn directories(parent: &Path, prefix: &str) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut paths: Vec<_> = entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    paths.sort();
    paths
}

/// The root contains sys/ and proc/. Allow fixture trees even on non-Linux hosts.
pub fn cockpit_nics(root: &Path) -> Vec<CockpitNic> {
    let mut nics = Vec::new();
    for dir in directories(&root.join("sys/class/net"), "") {
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == "lo" {
            continue;
        }
        let device = dir.join("device");
        let uevent = attribute(device.join("uevent")).unwrap_or_default();
        let field = |key: &str| {
            uevent
                .lines()
                .find_map(|s| s.strip_prefix(key))
                .map(str::to_owned)
        };
        let driver = field("DRIVER=").or_else(|| {
            let path = fs::read_link(device.join("driver")).ok()?;
            Some(path.file_name()?.to_string_lossy().into_owned())
        });
        let state = attribute(dir.join("operstate"));
        let up = match state.as_deref() {
            Some("up") => Some(true),
            Some("down" | "lowerlayerdown" | "notpresent" | "dormant") => Some(false),
            _ => number::<u8>(dir.join("carrier")).map(|c| c == 1),
        };
        nics.push(CockpitNic {
            name: name.into(),
            mac: attribute(dir.join("address")),
            model: attribute(device.join("model"))
                .or_else(|| field("MODEL="))
                .or_else(|| driver.clone())
                .or_else(|| field("PCI_ID=")),
            driver,
            speed: number::<u32>(dir.join("speed")).filter(|s| *s != 0 && *s != u32::MAX),
            state,
            up,
            rx_bytes: number(dir.join("statistics/rx_bytes")),
            tx_bytes: number(dir.join("statistics/tx_bytes")),
        });
    }
    nics
}

fn temperature(path: &Path) -> Option<f64> {
    number::<i64>(path)
        .filter(|t| (-100_000..=200_000).contains(t))
        .map(|t| t as f64 / 1000.0)
}

fn drive_sensors(device: &Path, controller: Option<&Path>) -> (Option<f64>, Option<u8>) {
    let mut paths = vec![device.to_owned()];
    if let Some(ctrl) = controller {
        paths.push(ctrl.to_owned());
    }
    for dir in std::iter::once(device)
        .chain(controller)
        .flat_map(|dir| directories(dir, "hwmon"))
    {
        if dir.ends_with("hwmon") {
            paths.extend(directories(&dir, "hwmon"));
        }
        paths.push(dir);
    }
    let temp = paths.iter().find_map(|p| {
        temperature(&p.join("temp1_input")).or_else(|| temperature(&p.join("temperature")))
    });
    let life = paths.iter().find_map(|p| {
        number::<u8>(p.join("life_remaining"))
            .or_else(|| number(p.join("life_left")))
            .filter(|v| *v <= 100)
            .or_else(|| {
                // NVMe Percentage Used can exceed 100 after rated endurance.
                let wear = number::<u8>(p.join("percentage_used"))
                    .or_else(|| number(p.join("percent_used")))?;
                Some(100u8.saturating_sub(wear))
            })
    });
    (temp, life)
}

#[derive(Debug, Default)]
pub struct DiskUsage {
    pub used_gb: f64,
    pub total_gb: f64,
}

impl DiskUsage {
    pub fn percent(&self) -> Option<f64> {
        (self.total_gb > 0.0).then_some(100.0 * self.used_gb / self.total_gb)
    }
}

#[cfg(target_os = "linux")]
fn filesystem_usage(path: &Path) -> Option<DiskUsage> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: name is NUL-terminated and buf is writable for the entire call.
    if unsafe { libc::statvfs(name.as_ptr(), buf.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: statvfs initialized the structure on success.
    let stat = unsafe { buf.assume_init() };
    let gb = stat.f_frsize as f64 / 1_000_000_000.0;
    Some(DiskUsage {
        total_gb: stat.f_blocks as f64 * gb,
        used_gb: stat.f_blocks.saturating_sub(stat.f_bfree) as f64 * gb,
    })
}

#[cfg(not(target_os = "linux"))]
fn filesystem_usage(_: &Path) -> Option<DiskUsage> {
    None
}

fn virtual_disk(name: &str) -> bool {
    ["loop", "ram", "zram"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn belongs_to_disk(source: &str, disk: &str) -> bool {
    let Some(mut suffix) = source.strip_prefix(disk) else {
        return false;
    };
    if suffix.is_empty() {
        return true;
    }
    if disk.ends_with(|c: char| c.is_ascii_digit()) {
        let Some(part) = suffix.strip_prefix('p') else {
            return false;
        };
        suffix = part;
    }
    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

fn unescape_mount(path: &str) -> String {
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Prefer the writable state volume to the immutable system partition. Count each
/// filesystem once for host usage even when it has multiple bind mounts.
pub fn cockpit_drives(root: &Path) -> (Vec<CockpitDrive>, DiskUsage) {
    use std::collections::BTreeMap;
    let stats = attribute(root.join("proc/diskstats")).unwrap_or_default();
    let counters: BTreeMap<_, _> = stats
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.nth(2)?;
            let read = fields.nth(2)?.parse::<u64>().ok()?;
            let written = fields.nth(3)?.parse::<u64>().ok()?;
            Some((name, (read, written)))
        })
        .collect();
    let mounts = attribute(root.join("proc/mounts")).unwrap_or_default();
    let mut volumes = BTreeMap::new();
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let Some(dev) = fields.next().and_then(|s| s.strip_prefix("/dev/")) else {
            continue;
        };
        let Some(mount) = fields.next() else { continue };
        let mount = unescape_mount(mount);
        let source = fs::canonicalize(root.join("dev").join(dev))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| dev.to_owned());
        if !virtual_disk(&source) {
            volumes.entry(source).or_insert(mount);
        }
    }

    let mut usage = DiskUsage::default();
    let mut mounted = Vec::new();
    for (source, mount) in volumes {
        let fs_usage =
            filesystem_usage(&root.join(mount.trim_start_matches('/'))).unwrap_or_default();
        usage.used_gb += fs_usage.used_gb;
        usage.total_gb += fs_usage.total_gb;
        let mut devices = vec![source.clone()];
        if source.starts_with("dm-") {
            // Kiri's encrypted state disk is mounted through a device mapper.
            for slave in directories(&root.join("sys/block").join(&source).join("slaves"), "") {
                if let Some(name) = slave.file_name() {
                    devices.push(name.to_string_lossy().into_owned());
                }
            }
        }
        mounted.push((devices, mount, fs_usage));
    }
    mounted.sort_by(|(_, ma, a), (_, mb, b)| {
        (mb == "/var/lib/kiri")
            .cmp(&(ma == "/var/lib/kiri"))
            .then_with(|| b.total_gb.total_cmp(&a.total_gb))
    });

    let mut drives = Vec::new();
    for dir in directories(&root.join("sys/block"), "") {
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if virtual_disk(name) || name.starts_with("dm-") {
            continue;
        }
        let device = dir.join("device");
        // nvme0n1 is a namespace, while model and wear can live on nvme0.
        let controller = name
            .strip_prefix("nvme")
            .and_then(|s| s.split_once('n'))
            .map(|(id, _)| root.join(format!("sys/class/nvme/nvme{id}")));
        let (temp, life) = drive_sensors(&device, controller.as_deref());
        let volume = mounted
            .iter()
            .find(|(devs, _, _)| devs.iter().any(|s| belongs_to_disk(s, name)));
        let io = counters.get(name);
        drives.push(CockpitDrive {
            name: name.into(),
            model: attribute(device.join("model")).or_else(|| attribute(controller?.join("model"))),
            gb: number::<u64>(dir.join("size")).map(|n| n as f64 * 512.0 / 1_000_000_000.0),
            read_sectors: io.map(|c| c.0),
            write_sectors: io.map(|c| c.1),
            temp,
            life,
            mount: volume.map(|(_, path, _)| path.clone()),
            used: volume.and_then(|(_, _, u)| u.percent()),
        });
    }
    (drives, usage)
}

fn rapl_delta(start: u64, end: u64, range: Option<u64>) -> Option<u64> {
    end.checked_sub(start)
        .or_else(|| range?.checked_sub(start)?.checked_add(end))
}

fn rapl_watts(root: &Path) -> Option<f64> {
    let cap = root.join("sys/class/powercap");
    let (package, start) = ["intel-rapl:0", "amd-rapl:0"].iter().find_map(|name| {
        let dir = cap.join(name);
        let energy = number::<u64>(dir.join("energy_uj"))?;
        Some((dir, energy))
    })?;
    let at = std::time::Instant::now();
    std::thread::sleep(std::time::Duration::from_millis(25));
    let end = number(package.join("energy_uj"))?;
    let elapsed = at.elapsed().as_secs_f64();
    let delta = rapl_delta(start, end, number(package.join("max_energy_range_uj")))?;
    Some(delta as f64 / 1_000_000.0 / elapsed)
}

/// Report only CPU-labelled thermal sensors. GPU and drive sensors frequently
/// appear earlier than the package in the hwmon directory.
pub fn cockpit_thermals(root: &Path) -> (Option<f64>, Option<f64>) {
    let mut temp = directories(&root.join("sys/class/thermal"), "thermal_zone")
        .iter()
        .find_map(|dir| {
            let kind = attribute(dir.join("type"))?.to_ascii_lowercase();
            if kind.contains("cpu") || kind.contains("pkg_temp") || kind.contains("package") {
                temperature(&dir.join("temp"))
            } else {
                None
            }
        });
    let mut watts = None;
    for dir in directories(&root.join("sys/class/hwmon"), "hwmon") {
        let name = attribute(dir.join("name")).unwrap_or_default();
        let label = attribute(dir.join("temp1_label")).unwrap_or_default();
        if name == "coretemp"
            || name == "k10temp"
            || name == "zenpower"
            || name.contains("cpu")
            || label.starts_with("Package")
            || label.starts_with("CPU")
        {
            temp = temp.or_else(|| temperature(&dir.join("temp1_input")));
        }
        if !matches!(
            name.as_str(),
            "amdgpu" | "nouveau" | "i915" | "xe" | "nvme" | "drivetemp"
        ) {
            watts = watts.or_else(|| {
                let uw = number::<u64>(dir.join("power1_average"))
                    .or_else(|| number(dir.join("power1_input")))?;
                Some(uw as f64 / 1_000_000.0)
            });
        }
    }
    (temp, watts.or_else(|| rapl_watts(root)))
}

const CONTAINER_CGROUP_MARKERS: &[&str] = &["docker", "containerd", "kubepods", "podman"];

const VM_DMI_MARKERS: &[&str] = &[
    "qemu",
    "kvm",
    "vmware",
    "virtualbox",
    "hyper-v",
    "virtual machine",
    "hetzner",
    "amazon",
    "aws",
    "ec2",
    "google compute engine",
    "gcp",
    "xen",
    "bochs",
    "bhyve",
    "parallels",
    "openstack",
];

fn detect_node_environment_with_override(
    root: &Path,
    runtime_override: Option<&str>,
) -> &'static str {
    if runtime_override.is_some_and(|v| v.trim().eq_ignore_ascii_case("docker")) {
        return "docker";
    }
    if root.join(".dockerenv").exists() {
        return "docker";
    }
    if let Ok(cgroup) = fs::read_to_string(root.join("proc/1/cgroup")) {
        let lower = cgroup.to_ascii_lowercase();
        if CONTAINER_CGROUP_MARKERS.iter().any(|m| lower.contains(m)) {
            return "docker";
        }
    }
    for rel in [
        "sys/class/dmi/id/product_name",
        "sys/class/dmi/id/sys_vendor",
    ] {
        if let Some(val) = attribute(root.join(rel)) {
            let lower = val.to_ascii_lowercase();
            if VM_DMI_MARKERS.iter().any(|m| lower.contains(m)) {
                return "vm";
            }
        }
    }
    if let Ok(cpuinfo) = fs::read_to_string(root.join("proc/cpuinfo"))
        && cpuinfo.to_ascii_lowercase().contains("hypervisor")
    {
        return "vm";
    }
    "bare-metal"
}

/// Classifies the node runtime environment (`"docker"`, `"vm"`, or `"bare-metal"`)
/// by inspecting container markers, DMI product/vendor strings, and CPU flags under `root`.
pub fn detect_node_environment(root: &Path) -> &'static str {
    let runtime_override = std::env::var("KIRI_NODE_RUNTIME").ok();
    detect_node_environment_with_override(root, runtime_override.as_deref())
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
    fn assign_partitions_recognizes_three_and_five_partition_bios_gpt_layouts() {
        // 3-partition cloud / kiri.install= layout (no separate ROOT_A/ROOT_B partitions).
        let three = vec![
            ("vda1".to_string(), "BIOS_BOOT".to_string()),
            ("vda2".to_string(), "KIRI_BOOT".to_string()),
            ("vda3".to_string(), "KIRI_STATE".to_string()),
        ];
        let d3 = assign_partitions(&three);
        assert_eq!(d3.boot_part.as_deref(), Some("/dev/vda2"));
        assert_eq!(d3.state_part.as_deref(), Some("/dev/vda3"));
        assert_eq!(d3.root_a, None);
        assert_eq!(d3.root_b, None);

        // 5-partition interactive installer layout (KIRI_ROOT_A / KIRI_ROOT_B at p3 / p4).
        let five = vec![
            ("vda1".to_string(), "BIOS_BOOT".to_string()),
            ("vda2".to_string(), "KIRI_BOOT".to_string()),
            ("vda3".to_string(), "KIRI_ROOT_A".to_string()),
            ("vda4".to_string(), "KIRI_ROOT_B".to_string()),
            ("vda5".to_string(), "KIRI_STATE".to_string()),
        ];
        let d5 = assign_partitions(&five);
        assert_eq!(d5.boot_part.as_deref(), Some("/dev/vda2"));
        assert_eq!(d5.root_a.as_deref(), Some("/dev/vda3"));
        assert_eq!(d5.root_b.as_deref(), Some("/dev/vda4"));
        assert_eq!(d5.state_part.as_deref(), Some("/dev/vda5"));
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

#[cfg(test)]
mod cockpit_tests {
    use super::*;

    #[test]
    fn reads_linux_device_tree_and_proc_counters() {
        let root = std::env::temp_dir().join(format!("kiri-sensors-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (name, value) in [
            ("sys/class/net/lo/operstate", "unknown"),
            (
                "sys/class/net/eth0/device/uevent",
                "DRIVER=virtio_net\nPCI_ID=1AF4:1000\n",
            ),
            ("sys/class/net/eth0/address", "00:11:22:33:44:55\n"),
            ("sys/class/net/eth0/speed", "25000"),
            ("sys/class/net/eth0/operstate", "up"),
            ("sys/class/net/eth0/statistics/rx_bytes", "4294967297"),
            ("sys/class/net/eth0/statistics/tx_bytes", "12345"),
            ("sys/class/net/eth1/speed", "-1"),
            ("sys/class/net/eth1/carrier", "0"),
            ("sys/block/loop0/size", "1"),
            ("sys/block/ram1/size", "1"),
            ("sys/block/dm-0/size", "1"),
            ("sys/block/nvme0n1/size", "1953125000"),
            ("sys/block/nvme0n1/device/model", "Fast SSD\n"),
            ("sys/block/nvme0n1/device/hwmon/hwmon5/temp1_input", "35500"),
            ("sys/class/nvme/nvme0/percentage_used", "7"),
            ("sys/block/sda/size", "bad"),
            (
                "proc/diskstats",
                "259 0 nvme0n1 10 11 12 13 14 15 16 17 18 19 20\n8 0 sda 0",
            ),
            (
                "proc/mounts",
                "/dev/nvme0n10p1 /other ext4 rw 0 0\n/dev/nvme0n1p2 /mnt/a\\040b ext4 rw 0 0\n",
            ),
            ("sys/class/thermal/thermal_zone0/type", "acpitz"),
            ("sys/class/thermal/thermal_zone0/temp", "99000"),
            ("sys/class/thermal/thermal_zone1/type", "x86_pkg_temp"),
            ("sys/class/thermal/thermal_zone1/temp", "49750"),
            ("sys/class/hwmon/hwmon0/name", "amdgpu"),
            ("sys/class/hwmon/hwmon0/power1_input", "300000000"),
            ("sys/class/hwmon/hwmon1/name", "coretemp"),
            ("sys/class/hwmon/hwmon1/temp1_input", "51000"),
            ("sys/class/hwmon/hwmon1/power1_average", "31250000"),
        ] {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, value).unwrap();
        }
        fs::create_dir_all(root.join("mnt/a b")).unwrap();
        fs::create_dir_all(root.join("sys/class/net/eth1/device")).unwrap();
        std::os::unix::fs::symlink(
            "../../drivers/igc",
            root.join("sys/class/net/eth1/device/driver"),
        )
        .unwrap();
        let nics = cockpit_nics(&root);
        assert_eq!(nics.len(), 2);
        let first = serde_json::to_value(&nics[0]).unwrap();
        assert_eq!(first["name"], "eth0");
        assert_eq!(first["mac"], "00:11:22:33:44:55");
        assert_eq!(first["model"], "virtio_net");
        assert_eq!(first["speed"], 25000);
        assert_eq!(first["up"], true);
        assert_eq!(first["rxBytes"], 4294967297u64);
        assert_eq!(first["txBytes"], 12345);
        assert_eq!(nics[1].driver.as_deref(), Some("igc"));
        assert_eq!((nics[1].up, nics[1].speed), (Some(false), None));

        let (drives, usage) = cockpit_drives(&root);
        assert_eq!(drives.len(), 2);
        let nvme = &drives[0];
        assert_eq!(nvme.model.as_deref(), Some("Fast SSD"));
        assert_eq!(nvme.gb, Some(1000.0));
        assert_eq!(
            (nvme.read_sectors, nvme.write_sectors),
            (Some(12), Some(16))
        );
        assert_eq!((nvme.temp, nvme.life), (Some(35.5), Some(93)));
        assert_eq!(nvme.mount.as_deref(), Some("/mnt/a b"));
        assert_eq!(nvme.used, usage.percent());
        #[cfg(target_os = "linux")]
        assert!((0.0..=100.0).contains(&nvme.used.unwrap()));
        assert_eq!(
            (drives[1].gb, drives[1].temp, drives[1].read_sectors),
            (None, None, None)
        );

        fs::create_dir_all(root.join("sys/block/dm-0/slaves/nvme0n1p4")).unwrap();
        fs::create_dir_all(root.join("var/lib/kiri")).unwrap();
        fs::write(
            root.join("proc/mounts"),
            "/dev/nvme0n1p1 / erofs ro 0 0\n/dev/dm-0 /var/lib/kiri ext4 rw 0 0\n",
        )
        .unwrap();
        let (encrypted, _) = cockpit_drives(&root);
        assert_eq!(encrypted[0].mount.as_deref(), Some("/var/lib/kiri"));
        assert_eq!(cockpit_thermals(&root), (Some(49.75), Some(31.25)));
        fs::remove_dir_all(root.join("sys/class/thermal")).unwrap();
        assert_eq!(cockpit_thermals(&root), (Some(51.0), Some(31.25)));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rapl_energy_counter_can_wrap() {
        assert_eq!(rapl_delta(20, 40, None), Some(20));
        assert_eq!(rapl_delta(90, 10, Some(100)), Some(20));
        assert_eq!(rapl_delta(90, 10, None), None);
    }

    #[test]
    fn detect_node_environment_classifies_docker_vm_and_bare_metal() {
        let base = std::env::temp_dir().join(format!("kiri-env-detect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let write_fixture = |case: &str, files: &[(&str, &str)]| -> PathBuf {
            let root = base.join(case);
            fs::create_dir_all(&root).unwrap();
            for (rel, body) in files {
                let p = root.join(rel);
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(p, body).unwrap();
            }
            root
        };

        // Bare-metal fallback: empty tree and physical server DMI without hypervisor flag.
        let bare = write_fixture(
            "bare",
            &[
                ("sys/class/dmi/id/sys_vendor", "LENOVO\n"),
                ("sys/class/dmi/id/product_name", "20WNS1F800\n"),
                ("proc/cpuinfo", "flags\t\t: fpu vme de pse tsc msr pae\n"),
            ],
        );
        assert_eq!(detect_node_environment_with_override(&bare, None), "bare-metal");
        assert_eq!(
            detect_node_environment_with_override(&bare, Some("docker")),
            "docker"
        );

        // Docker via .dockerenv file.
        let docker_file = write_fixture("docker-file", &[(".dockerenv", "")]);
        assert_eq!(
            detect_node_environment_with_override(&docker_file, None),
            "docker"
        );
        assert_eq!(detect_node_environment(&docker_file), "docker");

        // Docker via /proc/1/cgroup markers.
        for (tag, cgroup) in [
            ("cg-docker", "0::/docker/abcdef123456\n"),
            ("cg-containerd", "1:name=systemd:/system.slice/containerd.service\n"),
            ("cg-kubepods", "0::/kubepods.slice/kubepods-burstable.slice\n"),
            ("cg-podman", "0::/machine.slice/libpod-podman-123.scope\n"),
        ] {
            let root = write_fixture(tag, &[("proc/1/cgroup", cgroup)]);
            assert_eq!(
                detect_node_environment_with_override(&root, None),
                "docker",
                "{tag}"
            );
        }

        // VM via DMI product_name or sys_vendor.
        for (tag, rel, val) in [
            ("vm-qemu", "sys/class/dmi/id/sys_vendor", "QEMU\n"),
            ("vm-kvm", "sys/class/dmi/id/product_name", "KVM\n"),
            ("vm-vmware", "sys/class/dmi/id/sys_vendor", "VMware, Inc.\n"),
            ("vm-vbox", "sys/class/dmi/id/product_name", "VirtualBox\n"),
            ("vm-hyperv", "sys/class/dmi/id/product_name", "Virtual Machine\n"),
            ("vm-hetzner", "sys/class/dmi/id/sys_vendor", "Hetzner\n"),
            ("vm-aws", "sys/class/dmi/id/sys_vendor", "Amazon EC2\n"),
            ("vm-gcp", "sys/class/dmi/id/product_name", "Google Compute Engine\n"),
            ("vm-xen", "sys/class/dmi/id/sys_vendor", "Xen\n"),
        ] {
            let root = write_fixture(tag, &[(rel, val)]);
            assert_eq!(
                detect_node_environment_with_override(&root, None),
                "vm",
                "{tag}"
            );
        }

        // VM via /proc/cpuinfo hypervisor flag.
        let vm_cpu = write_fixture(
            "vm-cpuinfo",
            &[("proc/cpuinfo", "flags\t\t: fpu vme hypervisor avx2\n")],
        );
        assert_eq!(detect_node_environment_with_override(&vm_cpu, None), "vm");

        // Docker takes priority over VM DMI (e.g. Docker running inside a Linux VM).
        let docker_in_vm = write_fixture(
            "docker-in-vm",
            &[
                (".dockerenv", ""),
                ("sys/class/dmi/id/sys_vendor", "QEMU\n"),
                ("proc/cpuinfo", "flags : hypervisor\n"),
            ],
        );
        assert_eq!(
            detect_node_environment_with_override(&docker_in_vm, None),
            "docker"
        );

        fs::remove_dir_all(&base).unwrap();
    }
}
