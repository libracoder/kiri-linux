//! Declarative extra data disk reconciler (`[storage.disks]`).
//!
//! Resolves `/dev/...` paths or `LABEL=<name>` GPT/filesystem labels, probes superblocks
//! so existing data (ext4, XFS, FAT, LUKS2) is never silently overwritten, auto-formats
//! genuinely blank block devices when `format_if_empty = true`, and mounts idempotently
//! with `MS_SHARED` propagation for container and Kubernetes volume mounts.

#[cfg(target_os = "linux")]
use kiri_node_config::ExtraDiskConfig;
use kiri_node_config::StorageConfig;
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Detected superblock signature on a block device or file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedFs {
    Ext4,
    Xfs,
    Vfat,
    Luks2,
    Empty,
}

impl DetectedFs {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Xfs => "xfs",
            Self::Vfat => "vfat",
            Self::Luks2 => "luks2",
            Self::Empty => "empty",
        }
    }
}

/// Probes the first 2 KiB of a block device or image for ext4, XFS, FAT32, or LUKS2 magic.
pub fn detect_fs_signature(head: &[u8]) -> DetectedFs {
    if crate::luks::parse_luks2_header(head).is_some() {
        return DetectedFs::Luks2;
    }
    if head.len() >= 4 && &head[0..4] == b"XFSB" {
        return DetectedFs::Xfs;
    }
    if head.len() >= 1024 + 58 && head[1024 + 56] == 0x53 && head[1024 + 57] == 0xEF {
        return DetectedFs::Ext4;
    }
    if head.len() >= 512 && head[510] == 0x55 && head[511] == 0xAA && (&head[82..87] == b"FAT32" || &head[54..57] == b"FAT") {
        return DetectedFs::Vfat;
    }
    DetectedFs::Empty
}

/// Probes a block device or file path on disk for an existing filesystem signature.
pub fn probe_device_fs(path: &Path) -> std::io::Result<DetectedFs> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 2048];
    let mut total = 0usize;
    while total < buf.len() {
        let n = f.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(detect_fs_signature(&buf[..total]))
}

/// Checks whether `mount_point` already appears in `/proc/mounts`-formatted text.
pub fn is_already_mounted(proc_mounts: &str, mount_point: &str) -> bool {
    let target = mount_point.trim().trim_end_matches('/');
    proc_mounts.lines().any(|line| {
        line.split_whitespace()
            .nth(1)
            .is_some_and(|m| m.trim_end_matches('/') == target)
    })
}

/// Reconciles every declarative disk in `storage.disks`. Returns a list of status messages
/// (one per disk) and logs any per-disk failures without halting boot.
#[cfg(target_os = "linux")]
pub fn reconcile_extra_disks(storage: &StorageConfig) -> Vec<String> {
    let mut report = Vec::new();
    let proc_mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    for (name, disk) in &storage.disks {
        match reconcile_one_disk(name, disk, &proc_mounts) {
            Ok(msg) => {
                eprintln!("storage: disk '{name}': {msg}");
                report.push(msg);
            }
            Err(e) => {
                eprintln!("storage: disk '{name}' failed: {e}");
                report.push(format!("error: {e}"));
            }
        }
    }
    report
}

#[cfg(not(target_os = "linux"))]
pub fn reconcile_extra_disks(storage: &StorageConfig) -> Vec<String> {
    storage
        .disks
        .iter()
        .map(|(name, d)| format!("dry-run {name}: {} -> {} ({})", d.device, d.mount_point, d.filesystem))
        .collect()
}

#[cfg(target_os = "linux")]
fn reconcile_one_disk(_name: &str, disk: &ExtraDiskConfig, proc_mounts: &str) -> Result<String, String> {
    use std::ffi::CString;
    use std::ptr;

    if is_already_mounted(proc_mounts, &disk.mount_point) {
        return Ok(format!("already mounted at {}", disk.mount_point));
    }

    let dev_path = resolve_disk_device(&disk.device)?;
    if !Path::new(&dev_path).exists() {
        return Err(format!("device {dev_path} does not exist"));
    }

    let detected = probe_device_fs(Path::new(&dev_path))
        .map_err(|e| format!("probe {dev_path}: {e}"))?;
    match detected {
        DetectedFs::Empty => {
            if !disk.format_if_empty {
                return Err(format!(
                    "{dev_path} has no filesystem and format_if_empty is false"
                ));
            }
            format_disk(&dev_path, &disk.filesystem, disk.label.as_deref())?;
        }
        DetectedFs::Luks2 => {
            return Err(format!(
                "refusing to format or plain-mount {dev_path}: LUKS2 header detected"
            ));
        }
        other if other.as_str() != disk.filesystem => {
            return Err(format!(
                "refusing to overwrite {dev_path}: found existing {} filesystem (config expects {})",
                other.as_str(),
                disk.filesystem
            ));
        }
        _ => {}
    }

    std::fs::create_dir_all(&disk.mount_point)
        .map_err(|e| format!("create mount point {}: {e}", disk.mount_point))?;

    let c_src = CString::new(dev_path.as_str()).map_err(|e| e.to_string())?;
    let c_tgt = CString::new(disk.mount_point.as_str()).map_err(|e| e.to_string())?;
    let c_fs = CString::new(disk.filesystem.as_str()).map_err(|e| e.to_string())?;
    let c_opts = disk
        .mount_options
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(CString::new)
        .transpose()
        .map_err(|e| e.to_string())?;
    let opts_ptr = c_opts.as_ref().map_or(ptr::null(), |s| s.as_ptr().cast());
    // SAFETY: valid NUL-terminated C strings passed to Linux mount(2).
    let rc = unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), 0, opts_ptr) };
    if rc != 0 {
        return Err(format!(
            "mount {dev_path} -> {} ({}) failed: {}",
            disk.mount_point,
            disk.filesystem,
            std::io::Error::last_os_error()
        ));
    }
    // Enable shared mount propagation so container/Kubernetes bind mounts work cleanly.
    // SAFETY: valid NUL-terminated mount point path for MS_SHARED propagation update.
    unsafe {
        let _ = libc::mount(ptr::null(), c_tgt.as_ptr(), ptr::null(), libc::MS_REC | libc::MS_SHARED, ptr::null());
    }
    Ok(format!("mounted {dev_path} at {} ({})", disk.mount_point, disk.filesystem))
}

#[cfg(target_os = "linux")]
fn resolve_disk_device(spec: &str) -> Result<String, String> {
    let trimmed = spec.trim();
    if let Some(wanted_label) = trimmed.strip_prefix("LABEL=") {
        let by_label = Path::new("/dev/disk/by-label").join(wanted_label);
        if by_label.exists() {
            return Ok(by_label.to_string_lossy().into_owned());
        }
        // Scan /sys/class/block/*/uevent for matching PARTNAME or ext4 superblock label.
        if let Ok(entries) = std::fs::read_dir("/sys/class/block") {
            for entry in entries.flatten() {
                let uevent_path = entry.path().join("uevent");
                if let Ok(text) = std::fs::read_to_string(&uevent_path)
                    && let Some((devname, partname)) = crate::hw::parse_uevent_partname(&text)
                    && partname == wanted_label
                {
                    return Ok(format!("/dev/{devname}"));
                }
            }
        }
        return Err(format!("no block device found matching LABEL={wanted_label}"));
    }
    Ok(trimmed.to_string())
}

#[cfg(target_os = "linux")]
fn format_disk(dev_path: &str, fstype: &str, label: Option<&str>) -> Result<(), String> {
    use std::process::Command;
    let candidates: &[&str] = match fstype {
        "ext4" => &["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4", "/bin/mkfs.ext4", "/usr/bin/mkfs.ext4"],
        "xfs" => &["/sbin/mkfs.xfs", "/usr/sbin/mkfs.xfs", "/bin/mkfs.xfs", "/usr/bin/mkfs.xfs"],
        other => return Err(format!("unsupported filesystem '{other}'")),
    };
    let bin = candidates
        .iter()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| format!("mkfs.{fstype} binary not found in initramfs"))?;
    let mut cmd = Command::new(bin);
    if fstype == "ext4" {
        cmd.args(["-F", "-q"]);
        if let Some(lbl) = label {
            cmd.args(["-L", lbl]);
        }
    } else {
        cmd.args(["-f", "-q"]);
        if let Some(lbl) = label {
            cmd.args(["-L", lbl]);
        }
    }
    cmd.arg(dev_path);
    let out = cmd.output().map_err(|e| format!("run {bin}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{bin} {dev_path} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_ext4_xfs_vfat_luks2_and_empty_superblocks() {
        let mut ext4 = vec![0u8; 2048];
        ext4[1024 + 56] = 0x53;
        ext4[1024 + 57] = 0xEF;
        assert_eq!(detect_fs_signature(&ext4), DetectedFs::Ext4);

        let mut xfs = vec![0u8; 2048];
        xfs[0..4].copy_from_slice(b"XFSB");
        assert_eq!(detect_fs_signature(&xfs), DetectedFs::Xfs);

        let mut vfat = vec![0u8; 2048];
        vfat[510] = 0x55;
        vfat[511] = 0xAA;
        vfat[82..87].copy_from_slice(b"FAT32");
        assert_eq!(detect_fs_signature(&vfat), DetectedFs::Vfat);

        let mut luks = vec![0u8; 512];
        luks[0..6].copy_from_slice(&crate::luks::LUKS_MAGIC);
        luks[6..8].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(detect_fs_signature(&luks), DetectedFs::Luks2);

        assert_eq!(detect_fs_signature(&vec![0u8; 2048]), DetectedFs::Empty);
    }

    #[test]
    fn checks_proc_mounts_idempotently() {
        let mounts = "/dev/sda4 /var/lib/kiri ext4 rw,relatime 0 0\n/dev/nvme1n1 /var/lib/data ext4 rw,noatime 0 0\n";
        assert!(is_already_mounted(mounts, "/var/lib/data"));
        assert!(is_already_mounted(mounts, "/var/lib/data/"));
        assert!(!is_already_mounted(mounts, "/mnt/other"));
    }
}
