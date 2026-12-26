//! Pure-Rust `.deb` (`ar`), multi-member gzip `.apk`, and `tar` archive helpers with
//! cryptographic stream verification, bounded decompression, and strict symlink confinement.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use flate2::bufread::GzDecoder;
use tar::EntryType;

use crate::{
    BuildError, BuildResult, find_in_path, set_mode, sha1_bytes, sha256_bytes,
    validate_archive_path,
};

/// Maximum compressed archive input size read into memory (512 MiB).
pub const MAX_COMPRESSED_ARCHIVE_BYTES: usize = 512 * 1024 * 1024;
/// Maximum decompressed output size for a single archive stream (1 GiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 1024 * 1024 * 1024;
/// Maximum size of a single extracted archive entry (256 MiB).
pub const MAX_ENTRY_BYTES: usize = 256 * 1024 * 1024;
/// Maximum aggregate bytes extracted from an archive in one call (1 GiB).
pub const MAX_TOTAL_EXTRACTED_BYTES: usize = 1024 * 1024 * 1024;

/// Extracted filesystem entry from a tar/APK archive.
#[derive(Debug, Clone)]
pub struct ExtractedEntry {
    pub path: String,
    pub mode: u32,
    pub is_file: bool,
    pub is_symlink: bool,
    pub data: Vec<u8>,
    pub link_target: String,
}

/// One gzip member inside a concatenated gzip file (`.apk` or `APKINDEX.tar.gz`).
#[derive(Debug, Clone)]
pub struct GzipStream {
    pub raw_start: usize,
    pub raw_end: usize,
    pub decompressed: Vec<u8>,
}

/// Read up to `limit` bytes from `reader`, returning an error if the stream exceeds `limit`.
pub fn read_bounded(reader: &mut dyn Read, limit: usize, context: &str) -> BuildResult<Vec<u8>> {
    let cap = (limit as u64).saturating_add(1);
    let mut limited = reader.take(cap);
    let mut out = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|e| BuildError::io(context, e))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > limit {
            return Err(BuildError::msg(format!(
                "{context} exceeded maximum allowed size ({limit} bytes)"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Validate a symlink target inside a staged Linux rootfs.
///
/// Relative symlink targets are normalized lexically against `link_rel_path` and rejected if they
/// escape above the staging root. Absolute symlink targets (e.g. `/usr/bin/busybox`) are valid
/// inside a guest Linux rootfs and are accepted without ever being followed on the host.
pub fn validate_symlink_target(link_rel_path: &str, target: &str) -> BuildResult<()> {
    if target.is_empty() {
        return Err(BuildError::msg(format!(
            "empty symlink target for {link_rel_path}"
        )));
    }
    if target.contains('\0') {
        return Err(BuildError::msg(format!(
            "symlink target for {link_rel_path} contains NUL byte"
        )));
    }
    if target.starts_with('/') {
        // Guest-absolute symlink target inside rootfs; must never be followed on host.
        return Ok(());
    }
    let norm_link = validate_archive_path(link_rel_path)?;
    let mut depth: usize = norm_link.rsplit_once('/').map_or(0, |(parent, _)| {
        parent.split('/').filter(|p| !p.is_empty()).count()
    });
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return Err(BuildError::msg(format!(
                        "symlink {link_rel_path} -> {target} escapes staging root"
                    )));
                }
                depth -= 1;
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

/// Verify that no existing ancestor component of `rel_path` strictly under `root` is a symlink or
/// non-directory. Also rejects if `reject_target_symlink` is true and the final target is a symlink.
pub fn verify_no_symlink_ancestors(
    root: &Path,
    rel_path: &str,
    reject_target_symlink: bool,
) -> BuildResult<PathBuf> {
    let norm = validate_archive_path(rel_path)?;
    if norm.is_empty() {
        return Err(BuildError::msg("empty staging path"));
    }
    let parts: Vec<&str> = norm.split('/').collect();
    let mut cur = root.to_path_buf();
    for &part in &parts[..parts.len() - 1] {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BuildError::msg(format!(
                        "refusing to traverse symlink ancestor '{}' while staging '{norm}'",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(BuildError::msg(format!(
                        "non-directory ancestor '{}' while staging '{norm}'",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(BuildError::io(format!("lstat {}", cur.display()), e));
            }
        }
    }
    cur.push(parts[parts.len() - 1]);
    if reject_target_symlink
        && let Ok(meta) = fs::symlink_metadata(&cur)
        && meta.file_type().is_symlink()
    {
        return Err(BuildError::msg(format!(
            "refusing to write through existing symlink target '{}'",
            cur.display()
        )));
    }
    Ok(cur)
}

/// Create every missing parent directory under `root` for `rel_path`, verifying that no component is
/// a symlink at any step.
pub fn create_confined_parent_dirs(root: &Path, rel_path: &str) -> BuildResult<PathBuf> {
    let norm = validate_archive_path(rel_path)?;
    if norm.is_empty() {
        return Err(BuildError::msg("empty staging path"));
    }
    let parts: Vec<&str> = norm.split('/').collect();
    let mut cur = root.to_path_buf();
    for &part in &parts[..parts.len() - 1] {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BuildError::msg(format!(
                        "refusing to traverse symlink ancestor '{}' while staging '{norm}'",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(BuildError::msg(format!(
                        "non-directory ancestor '{}' while staging '{norm}'",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|err| BuildError::io(format!("mkdir {}", cur.display()), err))?;
            }
            Err(e) => {
                return Err(BuildError::io(format!("lstat {}", cur.display()), e));
            }
        }
    }
    cur.push(parts[parts.len() - 1]);
    Ok(cur)
}

#[cfg(unix)]
pub fn create_symlink_file(target: &str, dest: &Path) -> BuildResult<()> {
    std::os::unix::fs::symlink(target, dest)
        .map_err(|e| BuildError::io(format!("symlink {} -> {target}", dest.display()), e))
}

#[cfg(not(unix))]
pub fn create_symlink_file(_target: &str, _dest: &Path) -> BuildResult<()> {
    Err(BuildError::msg("symlinks are only supported on Unix hosts"))
}

/// Stage `ExtractedEntry` items into `root` in two passes:
/// 1. Write all regular files (verifying no ancestor or destination is a symlink).
/// 2. Materialize validated symlinks only after all regular files and directories exist.
pub fn stage_entries_two_pass(root: &Path, entries: &[ExtractedEntry]) -> BuildResult<()> {
    let mut deferred_symlinks: Vec<&ExtractedEntry> = Vec::new();

    for entry in entries {
        let norm = validate_archive_path(&entry.path)?;
        if norm.is_empty() {
            continue;
        }
        if entry.is_symlink {
            validate_symlink_target(&norm, &entry.link_target)?;
            deferred_symlinks.push(entry);
            continue;
        }
        if !entry.is_file {
            return Err(BuildError::msg(format!(
                "refusing to stage unsupported non-file entry '{norm}'"
            )));
        }
        let dest = create_confined_parent_dirs(root, &norm)?;
        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if meta.file_type().is_symlink() {
                return Err(BuildError::msg(format!(
                    "refusing to write regular file over existing symlink '{}'",
                    dest.display()
                )));
            }
            if meta.is_dir() {
                return Err(BuildError::msg(format!(
                    "refusing to overwrite directory '{}' with file",
                    dest.display()
                )));
            }
            fs::remove_file(&dest)
                .map_err(|e| BuildError::io(format!("remove {}", dest.display()), e))?;
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .map_err(|e| BuildError::io(format!("create {}", dest.display()), e))?;
        f.write_all(&entry.data)
            .map_err(|e| BuildError::io(format!("write {}", dest.display()), e))?;
        drop(f);
        set_mode(&dest, entry.mode & 0o777)?;
    }

    for entry in deferred_symlinks {
        let norm = validate_archive_path(&entry.path)?;
        validate_symlink_target(&norm, &entry.link_target)?;
        let dest = create_confined_parent_dirs(root, &norm)?;
        verify_no_symlink_ancestors(root, &norm, false)?;
        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if meta.is_dir() {
                return Err(BuildError::msg(format!(
                    "refusing to replace directory '{}' with symlink",
                    dest.display()
                )));
            }
            fs::remove_file(&dest)
                .map_err(|e| BuildError::io(format!("remove {}", dest.display()), e))?;
        }
        create_symlink_file(&entry.link_target, &dest)?;
    }

    Ok(())
}

/// Validate a tar entry type and reject disallowed special types (device nodes, FIFOs, escaping hardlinks).
fn validate_tar_entry_type(
    norm: &str,
    etype: EntryType,
    link_target: Option<&str>,
) -> BuildResult<()> {
    match etype {
        EntryType::Regular | EntryType::Directory => Ok(()),
        EntryType::Symlink => {
            let target = link_target.unwrap_or("");
            validate_symlink_target(norm, target)
        }
        EntryType::Link => {
            let target = link_target.unwrap_or("");
            if target.is_empty() {
                return Err(BuildError::msg(format!(
                    "hardlink '{norm}' has empty link target"
                )));
            }
            let target_norm = validate_archive_path(target).map_err(|_| {
                BuildError::msg(format!(
                    "hardlink '{norm}' -> '{target}' points outside staging root"
                ))
            })?;
            if target_norm.is_empty() {
                return Err(BuildError::msg(format!(
                    "hardlink '{norm}' -> '{target}' points to staging root"
                )));
            }
            Ok(())
        }
        EntryType::Char | EntryType::Block => Err(BuildError::msg(format!(
            "refusing device node entry '{norm}' in archive"
        ))),
        EntryType::Fifo => Err(BuildError::msg(format!(
            "refusing FIFO entry '{norm}' in archive"
        ))),
        other => Err(BuildError::msg(format!(
            "refusing unsupported tar entry type {other:?} for '{norm}'"
        ))),
    }
}

/// Parse an `ar` archive (such as a `.deb` package) into `(member_name, payload)` slices.
pub fn parse_ar_members(deb_bytes: &[u8]) -> BuildResult<Vec<(String, &[u8])>> {
    if deb_bytes.len() > MAX_COMPRESSED_ARCHIVE_BYTES {
        return Err(BuildError::msg(format!(
            ".deb archive exceeds maximum allowed size ({MAX_COMPRESSED_ARCHIVE_BYTES} bytes)"
        )));
    }
    if !deb_bytes.starts_with(b"!<arch>\n") {
        return Err(BuildError::msg(".deb file is not a valid ar archive"));
    }
    let mut pos: usize = 8;
    let n = deb_bytes.len();
    let mut out = Vec::new();
    while pos + 60 <= n {
        let hdr = &deb_bytes[pos..pos + 60];
        if &hdr[58..60] != b"`\n" {
            return Err(BuildError::msg("corrupt ar member header in .deb"));
        }
        let raw_name = std::str::from_utf8(&hdr[0..16])
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            .to_string();
        let size_str = std::str::from_utf8(&hdr[48..58])
            .map_err(|_| BuildError::msg("invalid ar member size encoding"))?
            .trim();
        let size: usize = size_str
            .parse()
            .map_err(|_| BuildError::msg(format!("invalid ar member size '{size_str}'")))?;
        let start = pos + 60;
        let end = start
            .checked_add(size)
            .ok_or_else(|| BuildError::msg("ar member size overflow"))?;
        if end > n {
            return Err(BuildError::msg("truncated ar member in .deb"));
        }
        out.push((raw_name, &deb_bytes[start..end]));
        pos = end
            .checked_add(end % 2)
            .ok_or_else(|| BuildError::msg("ar member offset overflow"))?;
    }
    Ok(out)
}

/// Split concatenated gzip streams into raw compressed byte ranges and bounded decompressed payloads.
pub fn split_gzip_streams(
    raw: &[u8],
    max_decompressed_total: usize,
) -> BuildResult<Vec<GzipStream>> {
    if raw.len() > MAX_COMPRESSED_ARCHIVE_BYTES {
        return Err(BuildError::msg(format!(
            "compressed gzip input exceeds limit ({MAX_COMPRESSED_ARCHIVE_BYTES} bytes)"
        )));
    }
    if raw.is_empty() {
        return Err(BuildError::msg("empty gzip input"));
    }

    let mut cur = Cursor::new(raw);
    let mut streams = Vec::new();
    let mut total_decompressed: usize = 0;

    while (cur.position() as usize) < raw.len() {
        let start = cur.position() as usize;
        if raw.len() - start < 2 || raw[start] != 0x1F || raw[start + 1] != 0x8B {
            return Err(BuildError::msg(format!(
                "invalid gzip header magic at byte offset {start}"
            )));
        }
        let remaining_budget = max_decompressed_total.saturating_sub(total_decompressed);
        let decompressed = {
            let mut dec = GzDecoder::new(&mut cur);
            read_bounded(&mut dec, remaining_budget, "gzip stream decompression")?
        };
        let end = cur.position() as usize;
        if end <= start {
            return Err(BuildError::msg("gzip stream made no forward progress"));
        }
        total_decompressed = total_decompressed.saturating_add(decompressed.len());
        streams.push(GzipStream {
            raw_start: start,
            raw_end: end,
            decompressed,
        });
    }

    Ok(streams)
}

/// Parse `.PKGINFO` key-value lines from an Alpine control tar stream and extract `datahash`.
fn extract_pkginfo_datahash(ctrl_tar: &[u8], label: &str) -> BuildResult<String> {
    let mut archive = tar::Archive::new(Cursor::new(ctrl_tar));
    let entries = archive
        .entries()
        .map_err(|e| BuildError::io(format!("read control tar in {label}"), e))?;
    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|e| BuildError::io(format!("control tar entry in {label}"), e))?;
        let raw_path = entry
            .path()
            .map_err(|e| BuildError::io("control tar path", e))?
            .to_string_lossy()
            .into_owned();
        let norm = validate_archive_path(&raw_path)?;
        if norm == ".PKGINFO" && entry.header().entry_type().is_file() {
            let raw_info = read_bounded(&mut entry, 4 * 1024 * 1024, ".PKGINFO")?;
            let text = std::str::from_utf8(&raw_info)
                .map_err(|_| BuildError::msg(format!("{label}: .PKGINFO is not valid UTF-8")))?;
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=')
                    && k.trim() == "datahash"
                {
                    let digest = v.trim().to_ascii_lowercase();
                    if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Ok(digest);
                    }
                    return Err(BuildError::msg(format!(
                        "{label}: invalid .PKGINFO datahash '{digest}'"
                    )));
                }
            }
            return Err(BuildError::msg(format!(
                "{label}: .PKGINFO is missing required datahash field"
            )));
        }
    }
    Err(BuildError::msg(format!(
        "{label}: control stream is missing .PKGINFO"
    )))
}

/// Verify that a 3-stream `.apk`'s first gzip stream contains a `.SIGN.*` signature entry.
fn verify_signature_stream_has_sig(sig_tar: &[u8], label: &str) -> BuildResult<()> {
    let mut archive = tar::Archive::new(Cursor::new(sig_tar));
    let entries = archive
        .entries()
        .map_err(|e| BuildError::io(format!("read signature tar in {label}"), e))?;
    let mut found_sig = false;
    for entry_res in entries {
        let entry =
            entry_res.map_err(|e| BuildError::io(format!("signature tar entry in {label}"), e))?;
        let raw_path = entry
            .path()
            .map_err(|e| BuildError::io("signature tar path", e))?
            .to_string_lossy()
            .into_owned();
        let norm = validate_archive_path(&raw_path)?;
        if norm.starts_with(".SIGN.") {
            found_sig = true;
        } else if !norm.is_empty() {
            return Err(BuildError::msg(format!(
                "{label}: unexpected entry '{norm}' in signature stream"
            )));
        }
    }
    if !found_sig {
        return Err(BuildError::msg(format!(
            "{label}: 3-stream .apk signature stream has no .SIGN.* entry"
        )));
    }
    Ok(())
}

/// Fully authenticate an Alpine `.apk` byte buffer:
/// - Splits into concatenated gzip streams and requires exactly 2 (unsigned) or 3 (signed) streams.
/// - Verifies `SHA-1(control_stream_raw_bytes) == expected_control_sha1` when provided.
/// - Parses `.PKGINFO` from the control stream and requires a valid 64-hex `datahash`.
/// - Verifies `SHA-256(data_stream_raw_compressed_bytes) == datahash` before returning the
///   uncompressed `data` tar payload.
pub fn verify_apk_bytes(
    raw: &[u8],
    expected_control_sha1: Option<&[u8; 20]>,
    label: &str,
) -> BuildResult<([u8; 20], Vec<u8>)> {
    let streams = split_gzip_streams(raw, MAX_DECOMPRESSED_BYTES)?;
    if streams.len() != 2 && streams.len() != 3 {
        return Err(BuildError::msg(format!(
            "{label}: expected 2 or 3 concatenated gzip streams in .apk, got {}",
            streams.len()
        )));
    }
    if streams.len() == 3 {
        verify_signature_stream_has_sig(&streams[0].decompressed, label)?;
    }
    let ctrl = &streams[streams.len() - 2];
    let data = &streams[streams.len() - 1];

    let ctrl_sha1 = sha1_bytes(&raw[ctrl.raw_start..ctrl.raw_end]);
    if let Some(expected) = expected_control_sha1
        && &ctrl_sha1 != expected
    {
        return Err(BuildError::msg(format!(
            "{label}: control stream SHA-1 does not match authenticated APKINDEX checksum"
        )));
    }

    let expected_datahash = extract_pkginfo_datahash(&ctrl.decompressed, label)?;
    let actual_datahash = sha256_bytes(&raw[data.raw_start..data.raw_end]);
    if actual_datahash != expected_datahash {
        return Err(BuildError::msg(format!(
            "{label}: data stream SHA-256 mismatch (expected {expected_datahash}, got {actual_datahash})"
        )));
    }

    Ok((ctrl_sha1, data.decompressed.clone()))
}

/// Compute SHA-1 of the control gzip stream in an Alpine `.apk` file after verifying stream structure
/// and `datahash` integrity.
pub fn apk_control_sha1(apk_path: &Path) -> BuildResult<[u8; 20]> {
    let raw = read_file_capped(apk_path, MAX_COMPRESSED_ARCHIVE_BYTES)?;
    let (ctrl_sha1, _) = verify_apk_bytes(&raw, None, &apk_path.display().to_string())?;
    Ok(ctrl_sha1)
}

/// Read a file from disk enforcing a maximum byte cap.
pub fn read_file_capped(path: &Path, limit: usize) -> BuildResult<Vec<u8>> {
    let meta =
        fs::metadata(path).map_err(|e| BuildError::io(format!("stat {}", path.display()), e))?;
    if meta.len() > limit as u64 {
        return Err(BuildError::msg(format!(
            "{} ({} bytes) exceeds maximum allowed size ({limit} bytes)",
            path.display(),
            meta.len()
        )));
    }
    let mut f =
        File::open(path).map_err(|e| BuildError::io(format!("open {}", path.display()), e))?;
    read_bounded(&mut f, limit, &format!("read {}", path.display()))
}

/// Extract selected entries from an already-verified tar byte buffer with strict confinement,
/// entry type checks, and per-entry / aggregate byte limits.
pub fn extract_from_tar_bytes<P>(
    tar_bytes: &[u8],
    label: &str,
    predicate: P,
) -> BuildResult<BTreeMap<String, ExtractedEntry>>
where
    P: Fn(&str, bool, bool) -> bool,
{
    let mut found = BTreeMap::new();
    let mut total_extracted: usize = 0;

    let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| BuildError::io(format!("tar entries {label}"), e))?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| BuildError::io(format!("tar entry {label}"), e))?;
        let raw_path = entry
            .path()
            .map_err(|e| BuildError::io("tar entry path", e))?
            .to_string_lossy()
            .into_owned();
        let norm = validate_archive_path(&raw_path)?;
        if norm.is_empty() {
            continue;
        }
        let etype = entry.header().entry_type();
        let link_target = entry
            .link_name()
            .ok()
            .flatten()
            .map(|p| p.to_string_lossy().into_owned());
        validate_tar_entry_type(&norm, etype, link_target.as_deref())?;

        if norm.starts_with('.') {
            continue;
        }
        let is_file = etype.is_file();
        let is_symlink = etype.is_symlink();
        if !is_file && !is_symlink {
            continue;
        }
        let mode = entry.header().mode().unwrap_or(0o644);
        if predicate(&norm, is_file, is_symlink) {
            let data = if is_file {
                let remaining = MAX_TOTAL_EXTRACTED_BYTES.saturating_sub(total_extracted);
                let limit = MAX_ENTRY_BYTES.min(remaining);
                let bytes =
                    read_bounded(&mut entry, limit, &format!("extract {norm} from {label}"))?;
                total_extracted = total_extracted.saturating_add(bytes.len());
                bytes
            } else {
                Vec::new()
            };
            found.insert(
                norm.clone(),
                ExtractedEntry {
                    path: norm,
                    mode,
                    is_file,
                    is_symlink,
                    data,
                    link_target: link_target.unwrap_or_default(),
                },
            );
        }
    }
    Ok(found)
}

/// Verify an Alpine `.apk` (control SHA-1 + `.PKGINFO` `datahash` + stream count) and extract
/// selected entries from its authenticated data stream.
pub fn extract_from_apk_verified<P>(
    apk_path: &Path,
    expected_control_sha1: Option<&[u8; 20]>,
    predicate: P,
) -> BuildResult<BTreeMap<String, ExtractedEntry>>
where
    P: Fn(&str, bool, bool) -> bool,
{
    let raw = read_file_capped(apk_path, MAX_COMPRESSED_ARCHIVE_BYTES)?;
    let label = apk_path.display().to_string();
    let (_, data_tar) = verify_apk_bytes(&raw, expected_control_sha1, &label)?;
    extract_from_tar_bytes(&data_tar, &label, predicate)
}

/// Extract selected entries from an Alpine `.apk` file after verifying stream structure and `datahash`.
pub fn extract_from_apk<P>(
    apk_path: &Path,
    predicate: P,
) -> BuildResult<BTreeMap<String, ExtractedEntry>>
where
    P: Fn(&str, bool, bool) -> bool,
{
    extract_from_apk_verified(apk_path, None, predicate)
}

/// Decompress `.xz` bytes using the system `xz -dc` binary with bounded output size.
pub fn decompress_xz(data: &[u8]) -> BuildResult<Vec<u8>> {
    decompress_xz_limited(data, MAX_DECOMPRESSED_BYTES)
}

/// Decompress `.xz` bytes with an explicit maximum output byte limit.
pub fn decompress_xz_limited(data: &[u8], max_bytes: usize) -> BuildResult<Vec<u8>> {
    let xz = find_in_path("xz").ok_or_else(|| {
        BuildError::msg(
            "xz is required to decompress .xz archives (install xz-utils on Linux or brew install xz on macOS)",
        )
    })?;
    pipe_decompress_limited(&xz, &["-dc"], data, max_bytes)
}

/// Decompress `.zst` bytes using the system `zstd -d -c` binary with bounded output size.
pub fn decompress_zst(data: &[u8]) -> BuildResult<Vec<u8>> {
    decompress_zst_limited(data, MAX_DECOMPRESSED_BYTES)
}

/// Decompress `.zst` bytes with an explicit maximum output byte limit.
pub fn decompress_zst_limited(data: &[u8], max_bytes: usize) -> BuildResult<Vec<u8>> {
    let zstd = find_in_path("zstd").ok_or_else(|| {
        BuildError::msg(
            "zstd is required to decompress .zst archives (install zstd on Linux or brew install zstd on macOS)",
        )
    })?;
    pipe_decompress_limited(&zstd, &["-d", "-c"], data, max_bytes)
}

/// Decompress gzip bytes into memory with bounded output size.
pub fn decompress_gzip(data: &[u8]) -> BuildResult<Vec<u8>> {
    decompress_gzip_limited(data, MAX_DECOMPRESSED_BYTES)
}

/// Decompress gzip bytes into memory with an explicit maximum output byte limit.
pub fn decompress_gzip_limited(data: &[u8], max_bytes: usize) -> BuildResult<Vec<u8>> {
    if data.len() > MAX_COMPRESSED_ARCHIVE_BYTES {
        return Err(BuildError::msg(format!(
            "compressed gzip input exceeds limit ({MAX_COMPRESSED_ARCHIVE_BYTES} bytes)"
        )));
    }
    let mut dec = flate2::read::MultiGzDecoder::new(data);
    read_bounded(&mut dec, max_bytes, "gzip decompression")
}

/// Run an external decompressor binary with bounded stdout, killing + reaping the child immediately
/// if stdout exceeds `max_bytes`.
pub fn pipe_decompress_limited(
    bin: &Path,
    args: &[&str],
    input: &[u8],
    max_bytes: usize,
) -> BuildResult<Vec<u8>> {
    if input.len() > MAX_COMPRESSED_ARCHIVE_BYTES {
        return Err(BuildError::msg(format!(
            "compressed input exceeds limit ({MAX_COMPRESSED_ARCHIVE_BYTES} bytes)"
        )));
    }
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
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| BuildError::msg("failed to open child stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| BuildError::msg("failed to open child stderr"))?;

    let input_owned = input.to_vec();
    let writer = std::thread::spawn(move || -> io::Result<()> {
        let res = stdin.write_all(&input_owned);
        drop(stdin);
        res
    });

    let stderr_reader = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = stderr.take(64 * 1024).read_to_end(&mut buf);
        buf
    });

    let mut out = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    let mut limited = (&mut stdout).take((max_bytes as u64).saturating_add(1));
    let mut exceeded = false;
    let mut read_err: Option<io::Error> = None;

    loop {
        match limited.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    exceeded = true;
                    break;
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }
    drop(stdout);

    if exceeded {
        let _ = child.kill();
        let _ = child.wait();
        let _ = writer.join();
        let _ = stderr_reader.join();
        return Err(BuildError::msg(format!(
            "{} output exceeded maximum allowed size ({max_bytes} bytes)",
            bin.display()
        )));
    }

    if let Some(err) = read_err {
        let _ = child.kill();
        let _ = child.wait();
        let _ = writer.join();
        let _ = stderr_reader.join();
        return Err(BuildError::io(
            format!("read stdout from {}", bin.display()),
            err,
        ));
    }

    let status = child
        .wait()
        .map_err(|e| BuildError::io(format!("wait {}", bin.display()), e))?;
    let write_res = writer
        .join()
        .map_err(|_| BuildError::msg("decompression writer thread panicked"))?;
    let stderr_bytes = stderr_reader.join().unwrap_or_default();

    if !status.success() {
        let stderr_txt = String::from_utf8_lossy(&stderr_bytes);
        return Err(BuildError::msg(format!(
            "{} failed ({status}): {}",
            bin.display(),
            stderr_txt.trim()
        )));
    }
    if let Err(e) = write_res
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(BuildError::io(
            format!("write stdin to {}", bin.display()),
            e,
        ));
    }
    Ok(out)
}

/// Extract selected regular files from a `.deb` package's `data.tar.{xz,gz,zst,}` member with
/// bounded decompression and strict path/type checks.
pub fn extract_deb_files<P>(deb_path: &Path, predicate: P) -> BuildResult<BTreeMap<String, Vec<u8>>>
where
    P: Fn(&str) -> bool,
{
    let deb_bytes = read_file_capped(deb_path, MAX_COMPRESSED_ARCHIVE_BYTES)?;
    let label = deb_path.display().to_string();
    let mut out = BTreeMap::new();
    let mut total_extracted: usize = 0;

    for (name, payload) in parse_ar_members(&deb_bytes)? {
        if !name.starts_with("data.tar") {
            continue;
        }
        let tar_raw = if name.ends_with(".xz") {
            decompress_xz(payload)?
        } else if name.ends_with(".gz") {
            decompress_gzip(payload)?
        } else if name.ends_with(".zst") {
            decompress_zst(payload)?
        } else {
            if payload.len() > MAX_DECOMPRESSED_BYTES {
                return Err(BuildError::msg(format!(
                    "{label}: uncompressed data.tar exceeds limit ({MAX_DECOMPRESSED_BYTES} bytes)"
                )));
            }
            payload.to_vec()
        };

        let mut archive = tar::Archive::new(Cursor::new(tar_raw));
        let entries = archive
            .entries()
            .map_err(|e| BuildError::io(format!("read data.tar in {label}"), e))?;
        for entry_res in entries {
            let mut entry =
                entry_res.map_err(|e| BuildError::io(format!("tar entry in {label}"), e))?;
            let raw_path = entry
                .path()
                .map_err(|e| BuildError::io("tar path", e))?
                .to_string_lossy()
                .into_owned();
            let norm = validate_archive_path(&raw_path)?;
            if norm.is_empty() {
                continue;
            }
            let etype = entry.header().entry_type();
            let link_target = entry
                .link_name()
                .ok()
                .flatten()
                .map(|p| p.to_string_lossy().into_owned());
            validate_tar_entry_type(&norm, etype, link_target.as_deref())?;

            if etype.is_file() && predicate(&norm) {
                let remaining = MAX_TOTAL_EXTRACTED_BYTES.saturating_sub(total_extracted);
                let limit = MAX_ENTRY_BYTES.min(remaining);
                let data = read_bounded(&mut entry, limit, &format!("read {norm} from {label}"))?;
                total_extracted = total_extracted.saturating_add(data.len());
                out.insert(norm, data);
            }
        }
    }
    Ok(out)
}

/// Normalize a relative path under a rootfs for overlap/confinement checks.
pub fn normalize_rel_path(path: &Path) -> BuildResult<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => {
                let text = s
                    .to_str()
                    .ok_or_else(|| BuildError::msg("non-UTF-8 path component"))?;
                parts.push(text);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BuildError::msg(format!(
                    "unsafe relative path '{}'",
                    path.display()
                )));
            }
        }
    }
    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TempDirGuard, compress_gzip_bytes};

    fn make_tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for &(name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn make_ar_bytes(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for &(name, data) in members {
            let hdr = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                name,
                0,
                0,
                0,
                100644,
                data.len()
            );
            assert_eq!(hdr.len(), 60);
            out.extend_from_slice(hdr.as_bytes());
            out.extend_from_slice(data);
            if data.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    fn make_valid_apk(data_entries: &[(&str, &[u8])]) -> (Vec<u8>, [u8; 20]) {
        let sig_tar = make_tar_bytes(&[(".SIGN.RSA.key", b"sigbytes")]);
        let data_tar = make_tar_bytes(data_entries);
        let data_gz = compress_gzip_bytes(&data_tar, 6, 0, None).unwrap();
        let datahash = sha256_bytes(&data_gz);
        let pkginfo = format!("pkgname = test\ndatahash = {datahash}\n");
        let ctrl_tar = make_tar_bytes(&[(".PKGINFO", pkginfo.as_bytes())]);

        let sig_gz = compress_gzip_bytes(&sig_tar, 6, 0, None).unwrap();
        let ctrl_gz = compress_gzip_bytes(&ctrl_tar, 6, 0, None).unwrap();
        let expected_ctrl_sha1 = sha1_bytes(&ctrl_gz);

        let mut apk = Vec::new();
        apk.extend_from_slice(&sig_gz);
        apk.extend_from_slice(&ctrl_gz);
        apk.extend_from_slice(&data_gz);
        (apk, expected_ctrl_sha1)
    }

    #[test]
    fn ar_and_deb_extraction_roundtrip() {
        let tar_data = make_tar_bytes(&[("./usr/lib/grub/grubx64.efi", b"MZ-grub")]);
        let gz_tar = compress_gzip_bytes(&tar_data, 6, 0, None).unwrap();
        let deb = make_ar_bytes(&[("debian-binary", b"2.0\n"), ("data.tar.gz", &gz_tar)]);

        let tmp = TempDirGuard::new("kiri-deb-test-").unwrap();
        let deb_path = tmp.path().join("test.deb");
        std::fs::write(&deb_path, &deb).unwrap();

        let extracted = extract_deb_files(&deb_path, |n| n.ends_with("grubx64.efi")).unwrap();
        assert_eq!(
            extracted.get("usr/lib/grub/grubx64.efi").map(Vec::as_slice),
            Some(&b"MZ-grub"[..])
        );
    }

    #[test]
    fn multi_member_apk_extraction_and_control_sha1_and_datahash() {
        let (apk, expected_ctrl_sha1) = make_valid_apk(&[("usr/bin/hello", b"hello-bin")]);

        let tmp = TempDirGuard::new("kiri-apk-test-").unwrap();
        let apk_path = tmp.path().join("test.apk");
        std::fs::write(&apk_path, &apk).unwrap();

        assert_eq!(apk_control_sha1(&apk_path).unwrap(), expected_ctrl_sha1);
        let found =
            extract_from_apk_verified(&apk_path, Some(&expected_ctrl_sha1), |n, is_file, _| {
                is_file && n == "usr/bin/hello"
            })
            .unwrap();
        assert_eq!(found["usr/bin/hello"].data, b"hello-bin");
    }

    #[test]
    fn apk_rejects_datahash_mismatch_and_extra_stream() {
        let (mut apk, ctrl_sha1) = make_valid_apk(&[("usr/bin/hello", b"hello-bin")]);
        // Append a 4th gzip stream -> rejected!
        let extra = compress_gzip_bytes(b"extra", 6, 0, None).unwrap();
        apk.extend_from_slice(&extra);
        assert!(verify_apk_bytes(&apk, Some(&ctrl_sha1), "extra.apk").is_err());

        // Corrupt datahash in .PKGINFO while keeping valid control stream SHA-1
        let sig_tar = make_tar_bytes(&[(".SIGN.RSA.key", b"sigbytes")]);
        let data_tar = make_tar_bytes(&[("usr/bin/hello", b"tampered-bin")]);
        let data_gz = compress_gzip_bytes(&data_tar, 6, 0, None).unwrap();
        let bad_pkginfo = format!("pkgname = test\ndatahash = {}\n", "0".repeat(64));
        let ctrl_tar = make_tar_bytes(&[(".PKGINFO", bad_pkginfo.as_bytes())]);
        let sig_gz = compress_gzip_bytes(&sig_tar, 6, 0, None).unwrap();
        let ctrl_gz = compress_gzip_bytes(&ctrl_tar, 6, 0, None).unwrap();
        let bad_ctrl_sha1 = sha1_bytes(&ctrl_gz);
        let mut bad_apk = Vec::new();
        bad_apk.extend_from_slice(&sig_gz);
        bad_apk.extend_from_slice(&ctrl_gz);
        bad_apk.extend_from_slice(&data_gz);
        let err = verify_apk_bytes(&bad_apk, Some(&bad_ctrl_sha1), "bad-datahash.apk").unwrap_err();
        assert!(err.to_string().contains("data stream SHA-256 mismatch"));
    }

    #[test]
    fn symlink_confinement_and_two_pass_staging() {
        // Escaping relative symlink rejected
        assert!(validate_symlink_target("usr/bin/foo", "../../../etc/passwd").is_err());
        assert!(validate_symlink_target("a/b", "../../escape").is_err());
        // Valid relative and guest-absolute symlinks accepted
        assert!(
            validate_symlink_target("usr/share/qemu-efi/QEMU_EFI.fd", "../AAVMF/QEMU_EFI.fd")
                .is_ok()
        );
        assert!(validate_symlink_target("bin/sh", "/usr/bin/busybox").is_ok());

        let tmp = TempDirGuard::new("kiri-stage-test-").unwrap();
        let outside = TempDirGuard::new("kiri-outside-").unwrap();

        // Plant a symlink directory inside staging root and ensure ancestor check blocks writing through it
        create_symlink_file(
            &outside.path().to_string_lossy(),
            &tmp.path().join("escaped"),
        )
        .unwrap();
        let evil = vec![ExtractedEntry {
            path: "escaped/pwned.txt".to_string(),
            mode: 0o644,
            is_file: true,
            is_symlink: false,
            data: b"nope".to_vec(),
            link_target: String::new(),
        }];
        assert!(stage_entries_two_pass(tmp.path(), &evil).is_err());
        assert!(!outside.path().join("pwned.txt").exists());

        // Two-pass staging: even if a symlink appears before regular files in input slice,
        // regular files are written first and symlinks are created second without escaping.
        let stage2 = TempDirGuard::new("kiri-stage2-").unwrap();
        let entries = vec![
            ExtractedEntry {
                path: "usr/bin/link".to_string(),
                mode: 0o777,
                is_file: false,
                is_symlink: true,
                data: Vec::new(),
                link_target: "real".to_string(),
            },
            ExtractedEntry {
                path: "usr/bin/real".to_string(),
                mode: 0o755,
                is_file: true,
                is_symlink: false,
                data: b"ok".to_vec(),
                link_target: String::new(),
            },
        ];
        stage_entries_two_pass(stage2.path(), &entries).unwrap();
        assert_eq!(fs::read(stage2.path().join("usr/bin/real")).unwrap(), b"ok");
        assert_eq!(
            fs::read_link(stage2.path().join("usr/bin/link")).unwrap(),
            PathBuf::from("real")
        );
    }

    #[test]
    fn decompression_bomb_limits_enforced() {
        // Compress 256 KiB of zeros (tiny gzip payload) and enforce a 16 KiB limit
        let big = vec![0u8; 256 * 1024];
        let gz = compress_gzip_bytes(&big, 9, 0, None).unwrap();
        assert!(gz.len() < 2048);
        let err = decompress_gzip_limited(&gz, 16 * 1024).unwrap_err();
        assert!(err.to_string().contains("exceeded maximum allowed size"));

        // External decompressor limit test using `gzip -dc` (always present on Unix) or `cat`
        if let Some(bin) = find_in_path("gzip") {
            let err = pipe_decompress_limited(&bin, &["-dc"], &gz, 16 * 1024).unwrap_err();
            assert!(err.to_string().contains("exceeded maximum allowed size"));
        }
    }

    #[test]
    fn tar_rejects_fifo_and_escaping_hardlink() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(EntryType::Fifo);
        hdr.set_size(0);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "dev/myfifo", &[][..])
            .unwrap();
        let fifo_tar = builder.into_inner().unwrap();
        assert!(extract_from_tar_bytes(&fifo_tar, "fifo.tar", |_, _, _| true).is_err());

        let mut builder2 = tar::Builder::new(Vec::new());
        let mut hdr2 = tar::Header::new_gnu();
        hdr2.set_entry_type(EntryType::Link);
        hdr2.set_size(0);
        hdr2.set_mode(0o644);
        builder2
            .append_link(&mut hdr2, "usr/bin/evil", "../../etc/passwd")
            .unwrap();
        let link_tar = builder2.into_inner().unwrap();
        assert!(extract_from_tar_bytes(&link_tar, "link.tar", |_, _, _| true).is_err());
    }
}
