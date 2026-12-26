//! ext4 image creation (`mkfs.ext4 -d`), superblock verification, and `debugfs` inspection.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{BuildError, BuildResult, find_in_path};

pub const EXT4_MAGIC: u16 = 0xEF53;
pub const EXT4_MAGIC_OFFSET: usize = 56;
pub const EXT4_LABEL_OFFSET: usize = 120;

const MKFS_FALLBACK: &str = "/opt/homebrew/opt/e2fsprogs/sbin/mkfs.ext4";
const DEBUGFS_FALLBACK: &str = "/opt/homebrew/opt/e2fsprogs/sbin/debugfs";

/// Find `mkfs.ext4` in `$PATH` or Homebrew's e2fsprogs prefix on macOS.
pub fn find_mkfs_ext4() -> BuildResult<PathBuf> {
    if let Some(p) = find_in_path("mkfs.ext4") {
        return Ok(p);
    }
    let fb = PathBuf::from(MKFS_FALLBACK);
    if fb.is_file() {
        return Ok(fb);
    }
    Err(BuildError::msg(
        "mkfs.ext4 not found; install e2fsprogs (brew install e2fsprogs)",
    ))
}

/// Find `debugfs` in `$PATH` or Homebrew's e2fsprogs prefix on macOS.
pub fn find_debugfs() -> Option<PathBuf> {
    if let Some(p) = find_in_path("debugfs") {
        return Some(p);
    }
    let fb = PathBuf::from(DEBUGFS_FALLBACK);
    if fb.is_file() {
        return Some(fb);
    }
    None
}

/// Create a sparse file of `size_bytes` and format it as ext4, optionally populated from `source_dir`.
pub fn make_ext4(
    mkfs: &Path,
    image: &Path,
    size_bytes: u64,
    label: &str,
    source_dir: Option<&Path>,
) -> BuildResult<()> {
    let f = File::create(image)
        .map_err(|e| BuildError::io(format!("create {}", image.display()), e))?;
    f.set_len(size_bytes)
        .map_err(|e| BuildError::io(format!("truncate {}", image.display()), e))?;
    drop(f);

    let mut cmd = Command::new(mkfs);
    cmd.args(["-q", "-F", "-L", label, "-E", "root_owner=0:0"]);
    if let Some(src) = source_dir {
        cmd.arg("-d").arg(src);
    }
    cmd.arg(image);

    let out = cmd
        .output()
        .map_err(|e| BuildError::io(format!("spawn {}", mkfs.display()), e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(BuildError::msg(format!(
            "mkfs.ext4 failed ({}): {detail}",
            out.status
        )));
    }
    Ok(())
}

/// Verify an ext4 superblock buffer (1024 bytes starting at offset 1024 of the partition).
pub fn verify_ext4_superblock(sb: &[u8], expected_label: &str, part_name: &str) -> BuildResult<()> {
    if sb.len() < EXT4_LABEL_OFFSET + 16 {
        return Err(BuildError::msg(format!(
            "{part_name} superblock buffer too short"
        )));
    }
    let magic = u16::from_le_bytes([sb[EXT4_MAGIC_OFFSET], sb[EXT4_MAGIC_OFFSET + 1]]);
    if magic != EXT4_MAGIC {
        return Err(BuildError::msg(format!(
            "{part_name} has no ext4 superblock (magic=0x{magic:x})"
        )));
    }
    let raw_label = &sb[EXT4_LABEL_OFFSET..EXT4_LABEL_OFFSET + 16];
    let nul_pos = raw_label.iter().position(|&b| b == 0).unwrap_or(16);
    let label = std::str::from_utf8(&raw_label[..nul_pos])
        .map_err(|_| BuildError::msg(format!("{part_name} ext4 label is not valid UTF-8")))?;
    if label != expected_label {
        return Err(BuildError::msg(format!(
            "{part_name} ext4 label is '{label}', expected '{expected_label}'"
        )));
    }
    Ok(())
}

/// Read a file out of an ext4 image using `debugfs -R "cat <path>"`.
pub fn debugfs_cat(debugfs: &Path, image: &Path, path: &str) -> BuildResult<Vec<u8>> {
    let out = Command::new(debugfs)
        .arg("-R")
        .arg(format!("cat {path}"))
        .arg(image)
        .output()
        .map_err(|e| BuildError::io(format!("spawn {}", debugfs.display()), e))?;
    if !out.status.success() || out.stdout.is_empty() {
        return Err(BuildError::msg(format!(
            "debugfs could not read {path} from {}",
            image.display()
        )));
    }
    Ok(out.stdout)
}

/// Assert that `path` exists inside an ext4 image using `debugfs -R "stat <path>"`.
pub fn debugfs_require_path(debugfs: &Path, image: &Path, path: &str) -> BuildResult<()> {
    let out = Command::new(debugfs)
        .arg("-R")
        .arg(format!("stat {path}"))
        .arg(image)
        .output()
        .map_err(|e| BuildError::io(format!("spawn {}", debugfs.display()), e))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || !stdout.contains("Inode:") {
        return Err(BuildError::msg(format!(
            "debugfs could not find {path} in {}",
            image.display()
        )));
    }
    Ok(())
}
