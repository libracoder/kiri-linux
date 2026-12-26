//! Pure-Rust SVR4 `newc` CPIO writer/reader and initramfs compression helpers.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use crate::{BuildError, BuildResult, compress_gzip_bytes, find_in_path, log};

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

/// Single entry in an SVR4 `newc` CPIO archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    pub name: String,
    pub mode: u32,
    pub data: Vec<u8>,
}

impl CpioEntry {
    pub fn dir(name: impl Into<String>, perm: u32) -> Self {
        Self {
            name: name.into(),
            mode: S_IFDIR | (perm & 0o7777),
            data: Vec::new(),
        }
    }

    pub fn file(name: impl Into<String>, perm: u32, data: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            mode: S_IFREG | (perm & 0o7777),
            data,
        }
    }

    pub fn symlink(name: impl Into<String>, target: impl AsRef<str>) -> Self {
        Self {
            name: name.into(),
            mode: S_IFLNK | 0o777,
            data: target.as_ref().as_bytes().to_vec(),
        }
    }

    pub fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }
}

/// Validate that a CPIO entry name and payload size fit within SVR4 `newc` 32-bit header fields.
pub fn validate_cpio_lengths(name_len: usize, data_len: usize) -> BuildResult<(u32, u32)> {
    let namesize = name_len
        .checked_add(1)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| {
            BuildError::msg(format!(
                "cpio filename length ({name_len}) exceeds newc u32::MAX limit"
            ))
        })?;
    let filesize = u32::try_from(data_len).map_err(|_| {
        BuildError::msg(format!(
            "cpio entry size ({data_len} bytes) exceeds newc u32::MAX limit"
        ))
    })?;
    Ok((namesize, filesize))
}

/// Serialize entries as an SVR4 `newc` (`070701`) CPIO archive ending with `TRAILER!!!`.
pub fn cpio_newc(entries: &[CpioEntry]) -> BuildResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut ino: u32 = 1;

    let mut emit = |name: &str, mode: u32, data: &[u8]| -> BuildResult<()> {
        let (namesize, filesize) = validate_cpio_lengths(name.len(), data.len())?;
        let mut encoded = name.as_bytes().to_vec();
        encoded.push(0);
        let nlink: u32 = if (mode & S_IFMT) == S_IFDIR { 2 } else { 1 };
        let header = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            ino, mode, 0u32, 0u32, nlink, 0u32, filesize, 0u32, 0u32, 0u32, 0u32, namesize, 0u32,
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&encoded);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        ino = ino.wrapping_add(1);
        Ok(())
    };

    for entry in entries {
        emit(&entry.name, entry.mode, &entry.data)?;
    }
    emit("TRAILER!!!", 0, &[])?;
    Ok(out)
}

/// Parse an SVR4 `newc` CPIO archive back into `name -> (mode, data)`.
pub fn cpio_read(archive: &[u8]) -> BuildResult<BTreeMap<String, (u32, Vec<u8>)>> {
    let mut files = BTreeMap::new();
    let mut pos: usize = 0;
    loop {
        if pos + 110 > archive.len() {
            return Err(BuildError::msg(format!(
                "truncated cpio header at byte {pos}"
            )));
        }
        if &archive[pos..pos + 6] != b"070701" {
            return Err(BuildError::msg(format!(
                "cpio header magic missing at byte {pos}"
            )));
        }
        let mut fields = [0u32; 13];
        for (i, slot) in fields.iter_mut().enumerate() {
            let s = pos + 6 + i * 8;
            let txt = std::str::from_utf8(&archive[s..s + 8])
                .map_err(|_| BuildError::msg("invalid UTF-8 in cpio header"))?;
            *slot = u32::from_str_radix(txt, 16)
                .map_err(|_| BuildError::msg(format!("invalid hex '{txt}' in cpio header")))?;
        }
        let mode = fields[1];
        let filesize = fields[6] as usize;
        let namesize = fields[11] as usize;
        if namesize == 0 {
            return Err(BuildError::msg("zero-length cpio filename"));
        }
        let name_start = pos + 110;
        let name_end = name_start
            .checked_add(namesize)
            .ok_or_else(|| BuildError::msg("cpio filename size overflow"))?;
        if name_end > archive.len() {
            return Err(BuildError::msg("truncated cpio filename"));
        }
        let name = std::str::from_utf8(&archive[name_start..name_end - 1])
            .map_err(|_| BuildError::msg("non-UTF-8 cpio filename"))?
            .to_string();
        let mut data_start = name_end;
        while !data_start.is_multiple_of(4) {
            data_start += 1;
        }
        if name == "TRAILER!!!" {
            return Ok(files);
        }
        let data_end = data_start
            .checked_add(filesize)
            .ok_or_else(|| BuildError::msg("cpio entry size overflow"))?;
        if data_end > archive.len() {
            return Err(BuildError::msg(format!("truncated cpio data for {name}")));
        }
        files.insert(name, (mode, archive[data_start..data_end].to_vec()));
        pos = data_end;
        while !pos.is_multiple_of(4) {
            pos += 1;
        }
    }
}

/// Compress a raw CPIO initramfs with `zstd` (`-19`), `xz` (`--check=crc32`), or deterministic `gzip`.
pub fn compress_initramfs(raw_cpio: &[u8], method: &str) -> BuildResult<Vec<u8>> {
    match method {
        "zstd" => {
            if let Some(zstd) = find_in_path("zstd") {
                return pipe_through(&zstd, &["-19", "-T0", "-c"], raw_cpio);
            }
            log("zstd not found in PATH; falling back to gzip -9 for initramfs");
            compress_gzip_bytes(raw_cpio, 9, 0, None)
        }
        "xz" => {
            if let Some(xz) = find_in_path("xz") {
                return pipe_through(&xz, &["-6", "-T0", "--check=crc32", "-c"], raw_cpio);
            }
            log("xz not found in PATH; falling back to gzip -9 for initramfs");
            compress_gzip_bytes(raw_cpio, 9, 0, None)
        }
        "gzip" => compress_gzip_bytes(raw_cpio, 9, 0, None),
        other => Err(BuildError::msg(format!(
            "unsupported initramfs compression method '{other}' (expected zstd, xz, or gzip)"
        ))),
    }
}

fn pipe_through(bin: &std::path::Path, args: &[&str], input: &[u8]) -> BuildResult<Vec<u8>> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| BuildError::io(format!("spawn {}", bin.display()), e))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| BuildError::msg("failed to open child stdin"))?;
    let input_vec = input.to_vec();
    let writer = std::thread::spawn(move || -> std::io::Result<()> {
        stdin.write_all(&input_vec)?;
        drop(stdin);
        Ok(())
    });

    let output = child
        .wait_with_output()
        .map_err(|e| BuildError::io(format!("wait {}", bin.display()), e))?;
    writer
        .join()
        .map_err(|_| BuildError::msg("compression writer thread panicked"))?
        .map_err(|e| BuildError::io(format!("write stdin to {}", bin.display()), e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(BuildError::msg(format!(
            "{} failed ({}): {}",
            bin.display(),
            output.status,
            stderr.trim()
        )));
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpio_newc_roundtrip_dirs_files_symlinks() {
        let entries = vec![
            CpioEntry::dir("etc", 0o755),
            CpioEntry::file("etc/kiri-release", 0o644, b"SLOT=A\n".to_vec()),
            CpioEntry::symlink("bin/sh", "busybox"),
        ];
        let raw = cpio_newc(&entries).unwrap();
        assert_eq!(raw.len() % 4, 0);
        let parsed = cpio_read(&raw).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed["etc"].0, S_IFDIR | 0o755);
        assert_eq!(parsed["etc/kiri-release"].1, b"SLOT=A\n");
        assert_eq!(parsed["bin/sh"].0, S_IFLNK | 0o777);
        assert_eq!(parsed["bin/sh"].1, b"busybox");
    }

    #[test]
    fn cpio_rejects_oversized_entry_and_name() {
        #[cfg(target_pointer_width = "64")]
        {
            assert!(validate_cpio_lengths(10, (u32::MAX as usize) + 1).is_err());
            assert!(validate_cpio_lengths(u32::MAX as usize, 0).is_err());
            assert!(validate_cpio_lengths(10, u32::MAX as usize).is_ok());
        }
    }

    #[test]
    fn gzip_initramfs_is_deterministic() {
        let entries = vec![CpioEntry::file("init", 0o755, b"\x7fELFtest".to_vec())];
        let raw = cpio_newc(&entries).unwrap();
        let gz1 = compress_gzip_bytes(&raw, 6, 0, Some("initramfs.cpio")).unwrap();
        let gz2 = compress_gzip_bytes(&raw, 6, 0, Some("initramfs.cpio")).unwrap();
        assert_eq!(gz1, gz2);
        assert_eq!(&gz1[0..2], &[0x1F, 0x8B]);
    }
}
