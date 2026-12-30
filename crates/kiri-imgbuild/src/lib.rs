#![forbid(unsafe_code)]

//! Pure-Rust image, ISO, A/B disk, and join-kit builder for Kiri Linux.

pub mod alpine;
pub mod archive;
pub mod bios;
pub mod cmd;
pub mod cpio;
pub mod debian;
pub mod ext4;
pub mod fat32;
pub mod gpt;
pub mod iso9660;

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Maximum HTTP download size (512 MiB) to prevent unbounded disk/memory exhaustion.
pub const DEFAULT_MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

use flate2::Compression;
use flate2::write::GzEncoder;
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use thiserror::Error;

/// Unified error type for all image build and verification operations.
#[derive(Debug, Error)]
pub enum BuildError {
    #[error("{0}")]
    Message(String),

    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },

    #[error("JSON error ({context}): {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },
}

impl BuildError {
    pub fn msg(s: impl Into<String>) -> Self {
        Self::Message(s.into())
    }

    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    pub fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::Json {
            context: context.into(),
            source,
        }
    }
}

pub type BuildResult<T> = Result<T, BuildError>;

/// Print a status message and flush stdout immediately.
pub fn log(msg: &str) {
    println!("{msg}");
    let _ = io::stdout().flush();
}

fn find_workspace_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start;
    loop {
        let cargo = cur.join("Cargo.toml");
        if cargo.is_file()
            && cur.join("crates").is_dir()
            && let Ok(text) = fs::read_to_string(&cargo)
            && text.contains("[workspace]")
        {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

/// Resolve the repository root directory independent of the caller's working directory.
///
/// Checks runtime `CARGO_MANIFEST_DIR`, compile-time `CARGO_MANIFEST_DIR`, and finally
/// walks up from `std::env::current_dir()` looking for the workspace `Cargo.toml` + `crates/`.
pub fn repo_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARGO_MANIFEST_DIR")
        && let Some(root) = find_workspace_root(Path::new(&dir))
    {
        return root;
    }
    if let Some(dir) = option_env!("CARGO_MANIFEST_DIR")
        && let Some(root) = find_workspace_root(Path::new(dir))
    {
        return root;
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(root) = find_workspace_root(&cwd) {
            return root;
        }
        return cwd;
    }
    PathBuf::from(".")
}

/// Encode raw bytes as lowercase hex.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute lowercase hex SHA-256 digest of a byte slice.
pub fn sha256_bytes(data: &[u8]) -> String {
    let digest = ring::digest::digest(&SHA256, data);
    hex_encode(digest.as_ref())
}

/// Compute lowercase hex SHA-256 digest of a file using streaming reads.
pub fn sha256_file(path: &Path) -> BuildResult<String> {
    let mut f =
        File::open(path).map_err(|e| BuildError::io(format!("open {}", path.display()), e))?;
    let mut ctx = Context::new(&SHA256);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| BuildError::io(format!("read {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(hex_encode(ctx.finish().as_ref()))
}

/// Compute raw 20-byte SHA-1 digest (used only for Alpine APKINDEX C:Q1 verification).
pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let digest = ring::digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, data);
    let mut out = [0u8; 20];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Generate a random RFC 4122 UUID v4 encoded in GPT mixed-endian (bytes_le) byte order.
pub fn uuid_v4_le() -> [u8; 16] {
    let mut raw = [0u8; 16];
    let rng = SystemRandom::new();
    if rng.fill(&mut raw).is_err() {
        // Deterministic fallback only if OS CSPRNG fails unexpectedly.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        raw[..16].copy_from_slice(&nanos.to_le_bytes());
    }
    // Set version 4 (in big-endian byte 6 -> mixed-endian byte 7) and RFC 4122 variant (byte 8).
    raw[7] = (raw[7] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    raw
}

/// Parse a canonical hyphenated UUID string into GPT mixed-endian 16-byte layout (`bytes_le`).
pub fn guid_to_le(uuid_str: &str) -> BuildResult<[u8; 16]> {
    let hex: String = uuid_str.chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 {
        return Err(BuildError::msg(format!("invalid UUID: {uuid_str}")));
    }
    let mut be = [0u8; 16];
    for i in 0..16 {
        be[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| BuildError::msg(format!("invalid hex in UUID: {uuid_str}")))?;
    }
    let mut le = [0u8; 16];
    // time_low (4 bytes LE)
    le[0] = be[3];
    le[1] = be[2];
    le[2] = be[1];
    le[3] = be[0];
    // time_mid (2 bytes LE)
    le[4] = be[5];
    le[5] = be[4];
    // time_hi_and_version (2 bytes LE)
    le[6] = be[7];
    le[7] = be[6];
    // clock_seq and node (8 bytes BE)
    le[8..16].copy_from_slice(&be[8..16]);
    Ok(le)
}

/// Format a GPT mixed-endian 16-byte GUID back to canonical uppercase hyphenated UUID string.
pub fn le_to_guid_string(le: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([le[0], le[1], le[2], le[3]]);
    let d2 = u16::from_le_bytes([le[4], le[5]]);
    let d3 = u16::from_le_bytes([le[6], le[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        le[8], le[9], le[10], le[11], le[12], le[13], le[14], le[15]
    )
}

/// Strictly validate and normalize an archive entry path to prevent path traversal or absolute writes.
pub fn validate_archive_path(raw: &str) -> BuildResult<String> {
    if raw.contains('\0') {
        return Err(BuildError::msg("archive path contains NUL byte"));
    }
    let mut trimmed = raw;
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed = trimmed.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(String::new());
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(BuildError::msg(format!(
            "unsafe absolute archive path: {raw}"
        )));
    }
    let path = Path::new(trimmed);
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(p) => {
                let s = p.to_str().ok_or_else(|| {
                    BuildError::msg(format!("non-UTF-8 archive path component in {raw}"))
                })?;
                if s.contains('\\') || s.contains(':') {
                    return Err(BuildError::msg(format!(
                        "unsafe archive path component: {raw}"
                    )));
                }
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BuildError::msg(format!(
                    "unsafe archive traversal path: {raw}"
                )));
            }
        }
    }
    Ok(parts.join("/"))
}

/// Create a unique temporary sibling file next to `dest` using `create_new(true)` so pre-existing
/// symlinks are never followed. Uses mode `0o600` when `sensitive` is true, else `0o644`.
pub fn create_unique_sibling(dest: &Path, sensitive: bool) -> BuildResult<(PathBuf, File)> {
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)
                .map_err(|e| BuildError::io(format!("mkdir {}", p.display()), e))?;
            p
        }
        _ => Path::new("."),
    };
    let stem = dest.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let pid = std::process::id();
    let mode = if sensitive { 0o600 } else { 0o644 };

    for _ in 0..64 {
        let mut rnd = [0u8; 8];
        let _ = SystemRandom::new().fill(&mut rnd);
        let candidate = parent.join(format!(".{stem}.{pid}.{}.tmp", hex_encode(&rnd)));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(BuildError::io(
                    format!("create temp file {}", candidate.display()),
                    e,
                ));
            }
        }
    }
    Err(BuildError::msg(format!(
        "could not allocate unique temp file next to {}",
        dest.display()
    )))
}

/// Download a URL to `dest`, reusing an existing cached copy and verifying SHA-256 when provided.
pub fn fetch_url(
    url: &str,
    dest: &Path,
    expected_sha256: Option<&str>,
    user_agent: &str,
) -> BuildResult<PathBuf> {
    fetch_url_capped(
        url,
        dest,
        expected_sha256,
        user_agent,
        DEFAULT_MAX_DOWNLOAD_BYTES,
    )
}

/// Download a URL to `dest` with an explicit maximum byte cap.
pub fn fetch_url_capped(
    url: &str,
    dest: &Path,
    expected_sha256: Option<&str>,
    user_agent: &str,
    max_bytes: u64,
) -> BuildResult<PathBuf> {
    if dest.is_file() && fs::metadata(dest).map(|m| m.len() > 0).unwrap_or(false) {
        match expected_sha256 {
            None => return Ok(dest.to_path_buf()),
            Some(expected) => {
                if sha256_file(dest)?.eq_ignore_ascii_case(expected) {
                    return Ok(dest.to_path_buf());
                }
                let _ = fs::remove_file(dest);
            }
        }
    }

    let (partial, mut out) = create_unique_sibling(dest, false)?;
    log(&format!("downloading {url}"));

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(180))
        .user_agent(user_agent)
        .build();

    let write_res: BuildResult<()> = (|| {
        let resp = agent
            .get(url)
            .call()
            .map_err(|e| BuildError::msg(format!("failed to download {url}: {e}")))?;
        let mut reader = resp.into_reader().take(max_bytes.saturating_add(1));
        let mut buf = vec![0u8; 1 << 20];
        let mut total: u64 = 0;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| BuildError::io(format!("read response {url}"), e))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                return Err(BuildError::msg(format!(
                    "download {url} exceeded maximum size limit ({max_bytes} bytes)"
                )));
            }
            out.write_all(&buf[..n])
                .map_err(|e| BuildError::io(format!("write {}", partial.display()), e))?;
        }
        out.sync_all()
            .map_err(|e| BuildError::io(format!("sync {}", partial.display()), e))?;
        Ok(())
    })();
    drop(out);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&partial);
        return Err(err);
    }

    if let Some(expected) = expected_sha256 {
        let actual = sha256_file(&partial)?;
        if !actual.eq_ignore_ascii_case(expected) {
            let _ = fs::remove_file(&partial);
            return Err(BuildError::msg(format!(
                "SHA-256 mismatch for {url}: expected {}, got {actual}",
                expected.to_ascii_lowercase()
            )));
        }
    }

    fs::rename(&partial, dest).map_err(|e| {
        let _ = fs::remove_file(&partial);
        BuildError::io(
            format!("rename {} -> {}", partial.display(), dest.display()),
            e,
        )
    })?;
    Ok(dest.to_path_buf())
}

/// Write bytes atomically via a unique `create_new` sibling file and fsync + rename.
pub fn write_atomic(dest: &Path, bytes: &[u8]) -> BuildResult<()> {
    write_atomic_mode(dest, bytes, false)
}

/// Write sensitive bytes (keys, credentials, private images) atomically with mode `0o600`.
pub fn write_atomic_sensitive(dest: &Path, bytes: &[u8]) -> BuildResult<()> {
    write_atomic_mode(dest, bytes, true)
}

/// Write bytes atomically via a unique `create_new` sibling file (`0o600` if `sensitive`, else `0o644`).
pub fn write_atomic_mode(dest: &Path, bytes: &[u8], sensitive: bool) -> BuildResult<()> {
    let (partial, mut f) = create_unique_sibling(dest, sensitive)?;
    let write_res: BuildResult<()> = (|| {
        f.write_all(bytes)
            .map_err(|e| BuildError::io(format!("write {}", partial.display()), e))?;
        f.sync_all()
            .map_err(|e| BuildError::io(format!("sync {}", partial.display()), e))?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&partial);
        return Err(err);
    }
    fs::rename(&partial, dest).map_err(|e| {
        let _ = fs::remove_file(&partial);
        BuildError::io(
            format!("rename {} -> {}", partial.display(), dest.display()),
            e,
        )
    })
}

/// Verify that `path` exists and is an x86_64 ELF binary (`e_machine == 0x3E`).
pub fn verify_elf_x86_64(path: &Path, label: &str) -> BuildResult<()> {
    if !path.is_file() {
        return Err(BuildError::msg(format!(
            "missing {label} binary at {}",
            path.display()
        )));
    }
    let mut f =
        File::open(path).map_err(|e| BuildError::io(format!("open {}", path.display()), e))?;
    let mut hdr = [0u8; 20];
    let n = f
        .read(&mut hdr)
        .map_err(|e| BuildError::io(format!("read {}", path.display()), e))?;
    if n < 20 || &hdr[0..4] != b"\x7fELF" {
        return Err(BuildError::msg(format!(
            "{label} at {} is not an ELF binary",
            path.display()
        )));
    }
    let e_machine = u16::from_le_bytes([hdr[18], hdr[19]]);
    if e_machine != 0x3E {
        return Err(BuildError::msg(format!(
            "{label} at {} is not x86_64 (e_machine=0x{e_machine:x})",
            path.display()
        )));
    }
    Ok(())
}

/// Locate a binary in `$PATH`.
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Locate an ELF-capable `strip` binary (never macOS BSD Mach-O `strip`).
pub fn find_elf_strip() -> Option<PathBuf> {
    let candidates = [
        "llvm-strip",
        "x86_64-linux-gnu-strip",
        "x86_64-alpine-linux-musl-strip",
        "strip",
    ];
    for cand in candidates {
        if cand == "strip" && cfg!(target_os = "macos") {
            continue;
        }
        if let Some(p) = find_in_path(cand) {
            return Some(p);
        }
    }
    let brew_llvm = PathBuf::from("/opt/homebrew/opt/llvm/bin/llvm-strip");
    if brew_llvm.is_file() {
        return Some(brew_llvm);
    }
    if let Ok(entries) = fs::read_dir("/opt/homebrew/Cellar") {
        let mut found = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("llvm")
                && let Ok(vers) = fs::read_dir(entry.path())
            {
                for ver in vers.flatten() {
                    let cand = ver.path().join("bin").join("llvm-strip");
                    if cand.is_file() {
                        found.push(cand);
                    }
                }
            }
        }
        found.sort();
        if let Some(last) = found.pop() {
            return Some(last);
        }
    }
    None
}

/// Strip debug/symbol sections from ELF binaries or `.ko` modules when an ELF strip tool exists.
pub fn maybe_strip_elf(data: &[u8], unneeded_only: bool) -> Vec<u8> {
    if !data.starts_with(b"\x7fELF") {
        return data.to_vec();
    }
    let Some(strip_bin) = find_elf_strip() else {
        return data.to_vec();
    };
    let Ok(tmp) = TempDirGuard::new("kiri-strip-") else {
        return data.to_vec();
    };
    let tmp_path = tmp.path().join("obj.elf");
    if fs::write(&tmp_path, data).is_err() {
        return data.to_vec();
    }
    let flag = if unneeded_only {
        "--strip-unneeded"
    } else {
        "--strip-all"
    };
    let status = Command::new(&strip_bin)
        .arg(flag)
        .arg(&tmp_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if let Ok(st) = status
        && st.success()
        && let Ok(stripped) = fs::read(&tmp_path)
        && stripped.starts_with(b"\x7fELF")
        && stripped.len() <= data.len()
    {
        return stripped;
    }
    data.to_vec()
}

/// Read `SOURCE_DATE_EPOCH` if set, otherwise current Unix timestamp.
pub fn source_date_epoch() -> u64 {
    if let Ok(val) = std::env::var("SOURCE_DATE_EPOCH")
        && let Ok(ts) = val.trim().parse::<u64>()
    {
        return ts;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Compress bytes into a gzip stream with deterministic header (`mtime`, optional `filename`).
pub fn compress_gzip_bytes(
    data: &[u8],
    level: u32,
    mtime: u32,
    filename: Option<&str>,
) -> BuildResult<Vec<u8>> {
    let mut builder = flate2::GzBuilder::new().mtime(mtime);
    if let Some(name) = filename {
        builder = builder.filename(name);
    }
    let mut enc = builder.write(Vec::new(), Compression::new(level));
    enc.write_all(data)
        .map_err(|e| BuildError::io("gzip write", e))?;
    enc.finish().map_err(|e| BuildError::io("gzip finish", e))
}

/// Compress a file on disk into a `.gz` file atomically.
pub fn compress_gzip_file(src: &Path, dst: &Path, level: u32) -> BuildResult<()> {
    let (partial, out_file) = create_unique_sibling(dst, false)?;
    let mtime = source_date_epoch().min(u32::MAX as u64) as u32;
    let src_name = src.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let res: BuildResult<()> = (|| {
        let mut sf =
            File::open(src).map_err(|e| BuildError::io(format!("open {}", src.display()), e))?;
        let mut builder = flate2::GzBuilder::new().mtime(mtime);
        if !src_name.is_empty() {
            builder = builder.filename(src_name);
        }
        let mut enc: GzEncoder<File> = builder.write(out_file, Compression::new(level));
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = sf
                .read(&mut buf)
                .map_err(|e| BuildError::io(format!("read {}", src.display()), e))?;
            if n == 0 {
                break;
            }
            enc.write_all(&buf[..n])
                .map_err(|e| BuildError::io(format!("gzip write {}", partial.display()), e))?;
        }
        let out_file = enc
            .finish()
            .map_err(|e| BuildError::io(format!("gzip finish {}", partial.display()), e))?;
        out_file
            .sync_all()
            .map_err(|e| BuildError::io(format!("sync {}", partial.display()), e))?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = fs::remove_file(&partial);
        return Err(err);
    }
    fs::rename(&partial, dst).map_err(|e| {
        let _ = fs::remove_file(&partial);
        BuildError::io(
            format!("rename {} -> {}", partial.display(), dst.display()),
            e,
        )
    })
}

/// Copy `src` into `dst` at `dst_offset`, skipping all-zero 1 MiB blocks to keep raw disk sparse.
pub fn copy_sparse_into(src: &Path, dst: &mut File, dst_offset: u64) -> BuildResult<()> {
    let mut sf =
        File::open(src).map_err(|e| BuildError::io(format!("open {}", src.display()), e))?;
    let mut buf = vec![0u8; 1 << 20];
    let mut pos: u64 = 0;
    loop {
        let n = sf
            .read(&mut buf)
            .map_err(|e| BuildError::io(format!("read {}", src.display()), e))?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        if slice.iter().any(|&b| b != 0) {
            dst.seek(SeekFrom::Start(dst_offset + pos))
                .map_err(|e| BuildError::io("seek destination disk", e))?;
            dst.write_all(slice)
                .map_err(|e| BuildError::io("write destination disk", e))?;
        }
        pos += n as u64;
    }
    Ok(())
}

/// Copy `src` verbatim into `dst` at `dst_offset`.
pub fn copy_full_into(src: &Path, dst: &mut File, dst_offset: u64) -> BuildResult<()> {
    let mut sf =
        File::open(src).map_err(|e| BuildError::io(format!("open {}", src.display()), e))?;
    dst.seek(SeekFrom::Start(dst_offset))
        .map_err(|e| BuildError::io("seek destination disk", e))?;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = sf
            .read(&mut buf)
            .map_err(|e| BuildError::io(format!("read {}", src.display()), e))?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])
            .map_err(|e| BuildError::io("write destination disk", e))?;
    }
    Ok(())
}

/// Execute an external binary with an explicit argv array (never a shell).
pub fn run_command(program: &OsStr, args: &[&OsStr], cwd: Option<&Path>) -> BuildResult<Output> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.output()
        .map_err(|e| BuildError::io(format!("spawn {}", program.to_string_lossy()), e))
}

/// Set Unix file mode bits (`0o755`, `0o600`, etc.) on Unix targets.
#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) -> BuildResult<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| BuildError::io(format!("chmod {}", path.display()), e))
}

#[cfg(not(unix))]
pub fn set_mode(_path: &Path, _mode: u32) -> BuildResult<()> {
    Ok(())
}

/// RAII temporary directory removed automatically on drop.
#[derive(Debug)]
pub struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    pub fn new(prefix: &str) -> BuildResult<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let mut rnd = [0u8; 8];
            let _ = SystemRandom::new().fill(&mut rnd);
            let name = format!("{prefix}{pid}-{}", hex_encode(&rnd));
            let path = base.join(name);
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(BuildError::io(
                        format!("create temp dir {}", path.display()),
                        e,
                    ));
                }
            }
        }
        Err(BuildError::msg("could not allocate temporary directory"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Normalize architecture aliases to Alpine/Linux uname form (`x86_64` or `aarch64`).
pub fn normalize_arch(arch: &str) -> BuildResult<&'static str> {
    match arch.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => Ok("x86_64"),
        "aarch64" | "arm64" => Ok("aarch64"),
        other => Err(BuildError::msg(format!(
            "unsupported architecture '{other}'; expected x86_64 or arm64"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_roundtrip_matches_uefi_spec() {
        let esp = "C12A7328-F81F-11D2-BA4B-00A0C93EB93B";
        let le = guid_to_le(esp).expect("valid guid");
        assert_eq!(
            le,
            [
                0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xB9, 0x3B
            ]
        );
        assert_eq!(le_to_guid_string(&le), esp);
    }

    #[test]
    fn archive_path_validation_rejects_traversal_and_absolute() {
        assert_eq!(
            validate_archive_path("./usr/bin/qemu-img").unwrap(),
            "usr/bin/qemu-img"
        );
        assert_eq!(validate_archive_path("./").unwrap(), "");
        assert!(validate_archive_path("/etc/passwd").is_err());
        assert!(validate_archive_path("../escape").is_err());
        assert!(validate_archive_path("a/../../b").is_err());
        assert!(validate_archive_path("a\0b").is_err());
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_bytes(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn tempdir_0700_sensitive_0600_and_atomic_ignores_partial_symlink() {
        let tmp = TempDirGuard::new("kiri-sec-test-").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(tmp.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        let target = tmp.path().join("secret.bin");
        let decoy = tmp.path().join("decoy.txt");
        fs::write(&decoy, b"untouched").unwrap();
        // Plant a predictable `.partial` symlink next to `target` to verify write_atomic never follows it.
        #[cfg(unix)]
        std::os::unix::fs::symlink(&decoy, tmp.path().join("secret.bin.partial")).unwrap();

        write_atomic_sensitive(&target, b"top-secret-key").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"top-secret-key");
        assert_eq!(fs::read(&decoy).unwrap(), b"untouched");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
        }
    }

    #[test]
    fn repo_root_resolves_workspace_via_manifest_dir() {
        let root = repo_root();
        assert!(root.join("Cargo.toml").is_file());
        assert!(root.join("crates/kiri-imgbuild/Cargo.toml").is_file());
        assert_eq!(
            find_workspace_root(Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap(),
            root
        );
    }
}
