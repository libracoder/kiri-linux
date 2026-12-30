//! LUKS2 / TPM 2.0 persistent `KIRI_STATE` encryption and unlock hook.
//!
//! Provides:
//! - Pure-Rust LUKS2 binary superblock inspection ([`probe_luks2`], [`is_luks2_device`]).
//! - Pure-Rust TCG TPM 2.0 wire protocol over `/dev/tpmrm0` (SRK creation, SHA-256 PCR
//!   policy sessions, `TPM2_GetRandom`, `TPM2_Create` sealing, `TPM2_Load` + `TPM2_Unseal`).
//! - Sealed key blob persistence on `KIRI_BOOT` (`/boot/kiri/state-key.tpm2`).
//! - Keyfile fallback for headless/non-TPM2 nodes (`kiri.state_keyfile=...`).
//! - Automatic LUKS2 unlock on every boot and first-boot auto-encryption when
//!   `kiri.encrypt_state=1` is passed on the kernel command line.

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Device-mapper name created for an unlocked `KIRI_STATE` LUKS2 volume.
pub const STATE_MAPPER_NAME: &str = "kiri_state";
/// Resulting block device path for an unlocked `KIRI_STATE` LUKS2 volume.
pub const STATE_MAPPER_PATH: &str = "/dev/mapper/kiri_state";
/// Relative filename inside `/boot/kiri` storing the TPM 2.0 SRK-sealed master key blob.
pub const TPM2_SEALED_BLOB_NAME: &str = "state-key.tpm2";
/// Official LUKS on-disk magic bytes (`"LUKS\xba\xbe"`).
pub const LUKS_MAGIC: [u8; 6] = *b"LUKS\xba\xbe";

/// Parsed fields from a LUKS2 on-disk binary superblock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2Header {
    pub version: u16,
    pub hdr_size: u64,
    pub seqid: u64,
    pub label: String,
    pub csum_alg: String,
    pub uuid: String,
}

/// Sealed TPM 2.0 key envelope stored on `KIRI_BOOT` (`/boot/kiri/state-key.tpm2`).
///
/// The ciphertext is hardware-bound to the machine's TPM 2.0 Storage Primary Seed (SRK)
/// and optionally locked to a SHA-256 PCR policy (for example PCR 7 for UEFI Secure Boot).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2SealedKeyBlob {
    pub version: u32,
    pub provider: String,
    #[serde(default)]
    pub pcrs: Vec<u8>,
    pub public_hex: String,
    pub private_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub luks_uuid: Option<String>,
}

/// Runtime outcome of preparing `KIRI_STATE` during PID 1 boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateUnlockResult {
    /// Block device to mount at `/var/lib/kiri` (either `/dev/mapper/kiri_state` or raw partition).
    pub mount_device: String,
    /// `true` when `KIRI_STATE` is backed by an active LUKS2 dm-crypt mapping.
    pub encrypted: bool,
    /// Human-readable summary logged by PID 1.
    pub summary: String,
}

/// Parses a 4096-byte (or >= 208-byte) LUKS2 binary header slice.
pub fn parse_luks2_header(buf: &[u8]) -> Option<Luks2Header> {
    if buf.len() < 208 {
        return None;
    }
    if buf[0..6] != LUKS_MAGIC {
        return None;
    }
    let version = u16::from_be_bytes([buf[6], buf[7]]);
    if version != 2 {
        return None;
    }
    let hdr_size = u64::from_be_bytes(buf[8..16].try_into().ok()?);
    let seqid = u64::from_be_bytes(buf[16..24].try_into().ok()?);
    let label = read_nul_str(&buf[24..72]);
    let csum_alg = read_nul_str(&buf[72..104]);
    let uuid = read_nul_str(&buf[168..208]);
    Some(Luks2Header {
        version,
        hdr_size,
        seqid,
        label,
        csum_alg,
        uuid,
    })
}

fn read_nul_str(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

/// Probes a block device or disk image file for a valid LUKS2 binary superblock.
pub fn probe_luks2(path: &Path) -> std::io::Result<Option<Luks2Header>> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 256];
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let n = f.read(&mut buf[read_total..])?;
        if n == 0 {
            break;
        }
        read_total += n;
    }
    Ok(parse_luks2_header(&buf[..read_total]))
}

/// Returns `true` when `path` begins with a valid LUKS2 magic header.
#[allow(dead_code)]
pub fn is_luks2_device(path: &Path) -> bool {
    probe_luks2(path).ok().flatten().is_some()
}

/// Returns the preferred Linux TPM 2.0 device node (`/dev/tpmrm0` resource manager, fallback `/dev/tpm0`).
pub fn find_tpm2_device() -> Option<PathBuf> {
    for dev in ["/dev/tpmrm0", "/dev/tpm0"] {
        let p = Path::new(dev);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Returns `true` when a TPM 2.0 character device is exposed by the kernel.
pub fn tpm2_present() -> bool {
    find_tpm2_device().is_some()
}

/// Parses `kiri.tpm_pcrs=` kernel command-line parameter (e.g. `7`, `7,14`, or `none`).
/// Defaults to `[7]` (UEFI Secure Boot policy PCR) when unspecified.
pub fn parse_cmdline_pcrs(params: &BTreeMap<String, String>) -> Vec<u8> {
    match params.get("kiri.tpm_pcrs").map(|s| s.trim().to_ascii_lowercase()) {
        None => vec![7],
        Some(v) if v.is_empty() || v == "none" || v == "off" => Vec::new(),
        Some(v) => {
            let mut out = Vec::new();
            for part in v.split(',') {
                if let Ok(idx) = part.trim().parse::<u8>()
                    && idx <= 23
                    && !out.contains(&idx)
                {
                    out.push(idx);
                }
            }
            out.sort_unstable();
            out
        }
    }
}

/// Generates a 32-byte master key using OS CSPRNG XOR-mixed with TPM 2.0 hardware entropy when available.
pub fn generate_state_master_key(tpm_dev: Option<&Path>) -> Result<[u8; 32], String> {
    let rng = SystemRandom::new();
    let mut key = [0u8; 32];
    rng.fill(&mut key)
        .map_err(|_| "OS CSPRNG failure generating LUKS2 master key".to_string())?;
    if let Some(dev) = tpm_dev
        && let Ok(hw_rand) = tpm2::get_random(dev, 32)
        && hw_rand.len() == 32
    {
        for (dst, src) in key.iter_mut().zip(hw_rand.iter()) {
            *dst ^= *src;
        }
    }
    Ok(key)
}

/// Writes a [`Tpm2SealedKeyBlob`] atomically to `path`.
pub fn save_sealed_blob(path: &Path, blob: &Tpm2SealedKeyBlob) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_vec_pretty(blob).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("tpm2.tmp");
    fs::write(&tmp, &json).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(())
}

/// Loads a [`Tpm2SealedKeyBlob`] from `path`.
pub fn load_sealed_blob(path: &Path) -> Result<Tpm2SealedKeyBlob, String> {
    let raw = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

/// Prepares `state_dev` during PID 1 boot:
/// - If `state_dev` is already LUKS2, unlocks it via TPM 2.0 sealed blob (or configured keyfile)
///   and returns `/dev/mapper/kiri_state`.
/// - If `state_dev` is not yet LUKS2 and `kiri.encrypt_state=1` is requested on `/proc/cmdline`,
///   provisions a fresh LUKS2 + ext4 container, seals the master key to TPM 2.0 (or keyfile),
///   and returns `/dev/mapper/kiri_state`.
/// - Otherwise returns `state_dev` unchanged (plain ext4).
#[cfg(target_os = "linux")]
pub fn prepare_state_partition(
    state_dev: &str,
    boot_mount: &Path,
    params: &BTreeMap<String, String>,
) -> Result<StateUnlockResult, String> {
    let want_encrypt = params
        .get("kiri.encrypt_state")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let keyfile_opt = params
        .get("kiri.state_keyfile")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let blob_path = boot_mount.join(TPM2_SEALED_BLOB_NAME);
    let tpm_dev = find_tpm2_device();

    if let Ok(Some(_hdr)) = probe_luks2(Path::new(state_dev)) {
        let key = resolve_unlock_key(tpm_dev.as_deref(), &blob_path, keyfile_opt.as_deref())?;
        cryptsetup_open(state_dev, STATE_MAPPER_NAME, &key)?;
        return Ok(StateUnlockResult {
            mount_device: STATE_MAPPER_PATH.to_string(),
            encrypted: true,
            summary: format!("unlocked LUKS2 KIRI_STATE -> {STATE_MAPPER_PATH}"),
        });
    }

    if !want_encrypt {
        return Ok(StateUnlockResult {
            mount_device: state_dev.to_string(),
            encrypted: false,
            summary: format!("mounting plain KIRI_STATE {state_dev}"),
        });
    }

    if !Path::new("/sys/module/dm_crypt").exists() {
        return Err("kiri.encrypt_state=1 requested, but kernel dm_crypt module is not loaded".into());
    }

    let key = generate_state_master_key(tpm_dev.as_deref())?;
    let pcrs = parse_cmdline_pcrs(params);
    let mut sealed_via = Vec::new();

    if let Some(tpm) = tpm_dev.as_deref() {
        let (pub_bytes, priv_bytes) = tpm2::seal_secret(tpm, &key, &pcrs)?;
        let blob = Tpm2SealedKeyBlob {
            version: 1,
            provider: "tpm2-srk".into(),
            pcrs: pcrs.clone(),
            public_hex: hex_encode(&pub_bytes),
            private_hex: hex_encode(&priv_bytes),
            luks_uuid: None,
        };
        save_sealed_blob(&blob_path, &blob)?;
        sealed_via.push(format!("TPM2(pcrs={pcrs:?})"));
    }

    if let Some(kf) = keyfile_opt.as_deref() {
        write_keyfile_0600(Path::new(kf), &key)?;
        sealed_via.push(format!("keyfile({kf})"));
    }

    if sealed_via.is_empty() {
        return Err(
            "kiri.encrypt_state=1 requested, but neither /dev/tpmrm0 nor kiri.state_keyfile=<path> is available"
                .into(),
        );
    }

    cryptsetup_format_and_open(state_dev, STATE_MAPPER_NAME, &key)?;
    if let Ok(Some(hdr)) = probe_luks2(Path::new(state_dev))
        && blob_path.is_file()
        && let Ok(mut blob) = load_sealed_blob(&blob_path)
    {
        blob.luks_uuid = Some(hdr.uuid);
        let _ = save_sealed_blob(&blob_path, &blob);
    }
    format_mapper_ext4(STATE_MAPPER_PATH)?;

    Ok(StateUnlockResult {
        mount_device: STATE_MAPPER_PATH.to_string(),
        encrypted: true,
        summary: format!(
            "provisioned LUKS2 KIRI_STATE on {state_dev} sealed via {} -> {STATE_MAPPER_PATH}",
            sealed_via.join("+")
        ),
    })
}

#[cfg(target_os = "linux")]
fn resolve_unlock_key(
    tpm_dev: Option<&Path>,
    blob_path: &Path,
    keyfile_opt: Option<&str>,
) -> Result<Vec<u8>, String> {
    let mut errs = Vec::new();
    if let Some(tpm) = tpm_dev
        && blob_path.is_file()
    {
        match load_sealed_blob(blob_path).and_then(|blob| {
            let pub_bytes = hex_decode(&blob.public_hex)?;
            let priv_bytes = hex_decode(&blob.private_hex)?;
            tpm2::unseal_secret(tpm, &pub_bytes, &priv_bytes, &blob.pcrs)
        }) {
            Ok(secret) => return Ok(secret),
            Err(e) => errs.push(format!("TPM2 unseal failed: {e}")),
        }
    }
    let fallback_keyfile = keyfile_opt
        .map(PathBuf::from)
        .or_else(|| {
            let p = PathBuf::from("/boot/kiri/state.key");
            p.is_file().then_some(p)
        });
    if let Some(kf) = fallback_keyfile {
        match fs::read(&kf) {
            Ok(bytes) if !bytes.is_empty() => return Ok(bytes),
            Ok(_) => errs.push(format!("keyfile {} is empty", kf.display())),
            Err(e) => errs.push(format!("read keyfile {}: {e}", kf.display())),
        }
    }
    if errs.is_empty() {
        errs.push(format!(
            "no TPM2 sealed blob at {} and no kiri.state_keyfile configured",
            blob_path.display()
        ));
    }
    Err(errs.join("; "))
}

#[cfg(target_os = "linux")]
fn write_keyfile_0600(path: &Path, key: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("create keyfile {}: {e}", path.display()))?;
    file.write_all(key)
        .map_err(|e| format!("write keyfile {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync keyfile {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn find_cryptsetup() -> Result<PathBuf, String> {
    for p in ["/usr/sbin/cryptsetup", "/sbin/cryptsetup", "/usr/bin/cryptsetup", "/bin/cryptsetup"] {
        if Path::new(p).is_file() {
            return Ok(PathBuf::from(p));
        }
    }
    Err("cryptsetup binary not found in initramfs (required to open/format LUKS2 volumes)".into())
}

#[cfg(target_os = "linux")]
fn run_cryptsetup(args: &[&str], key_stdin: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let bin = find_cryptsetup()?;
    let mut child = Command::new(&bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(key_stdin)
            .map_err(|e| format!("pass key to cryptsetup: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait cryptsetup: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cryptsetup {:?} failed ({}): {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn cryptsetup_open(dev: &str, mapper: &str, key: &[u8]) -> Result<(), String> {
    run_cryptsetup(&["open", "--type", "luks2", "--key-file", "-", dev, mapper], key)
}

#[cfg(target_os = "linux")]
fn cryptsetup_format_and_open(dev: &str, mapper: &str, key: &[u8]) -> Result<(), String> {
    run_cryptsetup(
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--hash",
            "sha256",
            "--pbkdf",
            "pbkdf2",
            "--label",
            "KIRI_STATE",
            "--key-file",
            "-",
            dev,
        ],
        key,
    )?;
    cryptsetup_open(dev, mapper, key)
}

#[cfg(target_os = "linux")]
fn format_mapper_ext4(mapper_path: &str) -> Result<(), String> {
    use std::process::Command;
    let mkfs = ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4", "/bin/mkfs.ext4", "/usr/bin/mkfs.ext4"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| "mkfs.ext4 not found for formatting new LUKS2 KIRI_STATE volume".to_string())?;
    let out = Command::new(mkfs)
        .args(["-F", "-q", "-L", "KIRI_STATE", mapper_path])
        .output()
        .map_err(|e| format!("run {mkfs}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "mkfs.ext4 on {mapper_path} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[allow(dead_code)]
fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[allow(dead_code)]
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("odd number of hex chars".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            b => return Err(format!("non-hex byte 0x{b:02x}")),
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            b => return Err(format!("non-hex byte 0x{b:02x}")),
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Pure-Rust TCG TPM 2.0 wire-protocol client for `/dev/tpmrm0` (and `/dev/tpm0`).
///
/// Implements the minimal command set needed to seal and unseal a 32-byte LUKS2 master key
/// under an ECC NIST-P256 Storage Root Key (SRK) with optional SHA-256 PCR binding.
#[allow(dead_code)]
pub mod tpm2 {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::path::Path;

    pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
    pub const TPM_ST_SESSIONS: u16 = 0x8002;

    pub const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
    pub const TPM_CC_CREATE: u32 = 0x0000_0153;
    pub const TPM_CC_LOAD: u32 = 0x0000_0157;
    pub const TPM_CC_UNSEAL: u32 = 0x0000_015E;
    pub const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
    pub const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
    pub const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
    pub const TPM_CC_PCR_READ: u32 = 0x0000_017E;
    pub const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;
    pub const TPM_CC_POLICY_GET_DIGEST: u32 = 0x0000_0189;

    pub const TPM_RH_OWNER: u32 = 0x4000_0001;
    pub const TPM_RH_NULL: u32 = 0x4000_0007;
    pub const TPM_RS_PW: u32 = 0x4000_0009;

    pub const TPM_ALG_AES: u16 = 0x0006;
    pub const TPM_ALG_KEYEDHASH: u16 = 0x0008;
    pub const TPM_ALG_SHA256: u16 = 0x000B;
    pub const TPM_ALG_NULL: u16 = 0x0010;
    pub const TPM_ALG_ECC: u16 = 0x0023;
    pub const TPM_ALG_CFB: u16 = 0x0043;
    pub const TPM_ECC_NIST_P256: u16 = 0x0003;

    pub const TPM_SE_POLICY: u8 = 0x01;
    pub const TPM_SE_TRIAL: u8 = 0x03;

    // TPMA_OBJECT flags
    const OBJ_FIXED_TPM: u32 = 1 << 1;
    const OBJ_FIXED_PARENT: u32 = 1 << 4;
    const OBJ_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    const OBJ_USER_WITH_AUTH: u32 = 1 << 6;
    const OBJ_ADMIN_WITH_POLICY: u32 = 1 << 7;
    const OBJ_NO_DA: u32 = 1 << 10;
    const OBJ_RESTRICTED: u32 = 1 << 16;
    const OBJ_DECRYPT: u32 = 1 << 17;

    /// Sends one raw TPM 2.0 command frame to `/dev/tpmrm0` and returns the raw response frame.
    pub fn transmit(dev: &Path, cmd: &[u8]) -> Result<Vec<u8>, String> {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dev)
            .map_err(|e| format!("open TPM2 {}: {e}", dev.display()))?;
        f.write_all(cmd)
            .map_err(|e| format!("write TPM2 {}: {e}", dev.display()))?;
        let mut buf = vec![0u8; 4096];
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read TPM2 {}: {e}", dev.display()))?;
        buf.truncate(n);
        if buf.len() < 10 {
            return Err(format!("truncated TPM2 response ({} bytes)", buf.len()));
        }
        let (_, total_len, rc) = parse_response_header(&buf)?;
        if rc != 0 {
            return Err(format!("TPM2 command returned error 0x{rc:08x}"));
        }
        if total_len as usize > buf.len() {
            return Err(format!(
                "incomplete TPM2 response: header says {total_len} bytes, got {}",
                buf.len()
            ));
        }
        buf.truncate(total_len as usize);
        Ok(buf)
    }

    /// Parses the 10-byte TPM 2.0 response header `(tag, size, response_code)`.
    pub fn parse_response_header(rsp: &[u8]) -> Result<(u16, u32, u32), String> {
        if rsp.len() < 10 {
            return Err("TPM2 response shorter than 10 bytes".into());
        }
        let tag = u16::from_be_bytes([rsp[0], rsp[1]]);
        let size = u32::from_be_bytes([rsp[2], rsp[3], rsp[4], rsp[5]]);
        let rc = u32::from_be_bytes([rsp[6], rsp[7], rsp[8], rsp[9]]);
        Ok((tag, size, rc))
    }

    fn finish_cmd(tag: u16, cc: u32, body: &[u8]) -> Vec<u8> {
        let total = (10 + body.len()) as u32;
        let mut out = Vec::with_capacity(total as usize);
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(&cc.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn push_u16(buf: &mut Vec<u8>, v: u16) {
        buf.extend_from_slice(&v.to_be_bytes());
    }

    fn push_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_be_bytes());
    }

    fn push_sized_2b(buf: &mut Vec<u8>, data: &[u8]) {
        push_u16(buf, data.len() as u16);
        buf.extend_from_slice(data);
    }

    fn take_u16(buf: &[u8], off: &mut usize) -> Result<u16, String> {
        if *off + 2 > buf.len() {
            return Err("unexpected EOF reading TPM2 u16".into());
        }
        let v = u16::from_be_bytes([buf[*off], buf[*off + 1]]);
        *off += 2;
        Ok(v)
    }

    fn take_u32(buf: &[u8], off: &mut usize) -> Result<u32, String> {
        if *off + 4 > buf.len() {
            return Err("unexpected EOF reading TPM2 u32".into());
        }
        let v = u32::from_be_bytes([buf[*off], buf[*off + 1], buf[*off + 2], buf[*off + 3]]);
        *off += 4;
        Ok(v)
    }

    fn take_2b(buf: &[u8], off: &mut usize) -> Result<Vec<u8>, String> {
        let len = take_u16(buf, off)? as usize;
        if *off + len > buf.len() {
            return Err("unexpected EOF reading TPM2B".into());
        }
        let slice = buf[*off..*off + len].to_vec();
        *off += len;
        Ok(slice)
    }

    /// Appends an empty-password authorization area (`TPM_RS_PW`, empty nonce, attrs=0, empty hmac).
    fn push_pw_session_area(buf: &mut Vec<u8>, session_handle: u32) {
        let mut auth = Vec::with_capacity(13);
        push_u32(&mut auth, session_handle);
        push_u16(&mut auth, 0); // nonceCaller = empty
        auth.push(0x01); // continueSession
        push_u16(&mut auth, 0); // hmac/password = empty
        push_u32(buf, auth.len() as u32);
        buf.extend_from_slice(&auth);
    }

    /// Encodes a `TPML_PCR_SELECTION` selecting the given SHA-256 PCR indices (0..=23).
    pub fn encode_pcr_selection_sha256(pcrs: &[u8]) -> Vec<u8> {
        let mut mask = [0u8; 3];
        for &pcr in pcrs {
            if pcr < 24 {
                mask[(pcr / 8) as usize] |= 1 << (pcr % 8);
            }
        }
        let mut out = Vec::with_capacity(10);
        push_u32(&mut out, 1); // count = 1 bank
        push_u16(&mut out, TPM_ALG_SHA256);
        out.push(3); // sizeofSelect = 3 bytes (24 PCRs)
        out.extend_from_slice(&mask);
        out
    }

    /// Builds a `TPM2_GetRandom` command requesting `len` bytes of hardware entropy.
    pub fn build_get_random_cmd(len: u16) -> Vec<u8> {
        finish_cmd(TPM_ST_NO_SESSIONS, TPM_CC_GET_RANDOM, &len.to_be_bytes())
    }

    /// Parses a `TPM2_GetRandom` response frame.
    pub fn parse_get_random_rsp(rsp: &[u8]) -> Result<Vec<u8>, String> {
        let (_, _, rc) = parse_response_header(rsp)?;
        if rc != 0 {
            return Err(format!("TPM2_GetRandom failed: 0x{rc:08x}"));
        }
        let mut off = 10;
        take_2b(rsp, &mut off)
    }

    /// Requests `len` bytes from the TPM 2.0 hardware RNG.
    pub fn get_random(dev: &Path, len: u16) -> Result<Vec<u8>, String> {
        let rsp = transmit(dev, &build_get_random_cmd(len))?;
        parse_get_random_rsp(&rsp)
    }

    /// Builds a `TPM2_PCR_Read` command for the selected SHA-256 PCR indices.
    pub fn build_pcr_read_cmd(pcrs: &[u8]) -> Vec<u8> {
        finish_cmd(TPM_ST_NO_SESSIONS, TPM_CC_PCR_READ, &encode_pcr_selection_sha256(pcrs))
    }

    /// Builds a `TPM2_FlushContext` command to release a transient handle or session.
    pub fn build_flush_context_cmd(handle: u32) -> Vec<u8> {
        finish_cmd(TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT, &handle.to_be_bytes())
    }

    /// Builds a `TPM2_StartAuthSession` command (unbound, unsalted, SHA-256 policy or trial session).
    pub fn build_start_policy_session_cmd(session_type: u8, nonce: &[u8; 16]) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, TPM_RH_NULL); // tpmKey
        push_u32(&mut body, TPM_RH_NULL); // bind
        push_sized_2b(&mut body, nonce); // nonceCaller
        push_u16(&mut body, 0); // encryptedSalt
        body.push(session_type); // sessionType (TPM_SE_POLICY or TPM_SE_TRIAL)
        push_u16(&mut body, TPM_ALG_NULL); // symmetric
        push_u16(&mut body, TPM_ALG_SHA256); // authHash
        finish_cmd(TPM_ST_NO_SESSIONS, TPM_CC_START_AUTH_SESSION, &body)
    }

    /// Builds a `TPM2_PolicyPCR` command binding `session` to the live SHA-256 PCR values.
    pub fn build_policy_pcr_cmd(session: u32, pcrs: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, session);
        push_u16(&mut body, 0); // pcrDigest empty -> TPM reads current PCR values directly
        body.extend_from_slice(&encode_pcr_selection_sha256(pcrs));
        finish_cmd(TPM_ST_NO_SESSIONS, TPM_CC_POLICY_PCR, &body)
    }

    /// Builds a `TPM2_PolicyGetDigest` command returning the session's SHA-256 policy digest.
    pub fn build_policy_get_digest_cmd(session: u32) -> Vec<u8> {
        finish_cmd(TPM_ST_NO_SESSIONS, TPM_CC_POLICY_GET_DIGEST, &session.to_be_bytes())
    }

    /// Builds a `TPM2_CreatePrimary` command creating a standard ECC NIST-P256 SRK under `TPM_RH_OWNER`.
    pub fn build_create_primary_srk_cmd() -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, TPM_RH_OWNER);
        push_pw_session_area(&mut body, TPM_RS_PW);

        // inSensitive (TPM2B_SENSITIVE_CREATE): empty userAuth + empty data
        let mut sensitive = Vec::new();
        push_u16(&mut sensitive, 0);
        push_u16(&mut sensitive, 0);
        push_sized_2b(&mut body, &sensitive);

        // inPublic (TPM2B_PUBLIC): ECC P256 SRK template
        let mut pub_area = Vec::new();
        push_u16(&mut pub_area, TPM_ALG_ECC);
        push_u16(&mut pub_area, TPM_ALG_SHA256);
        let attrs = OBJ_FIXED_TPM
            | OBJ_FIXED_PARENT
            | OBJ_SENSITIVE_DATA_ORIGIN
            | OBJ_USER_WITH_AUTH
            | OBJ_NO_DA
            | OBJ_RESTRICTED
            | OBJ_DECRYPT;
        push_u32(&mut pub_area, attrs);
        push_u16(&mut pub_area, 0); // authPolicy
        // TPMS_ECC_PARMS: symmetric=AES-128-CFB, scheme=NULL, curve=NIST_P256, kdf=NULL
        push_u16(&mut pub_area, TPM_ALG_AES);
        push_u16(&mut pub_area, 128);
        push_u16(&mut pub_area, TPM_ALG_CFB);
        push_u16(&mut pub_area, TPM_ALG_NULL);
        push_u16(&mut pub_area, TPM_ECC_NIST_P256);
        push_u16(&mut pub_area, TPM_ALG_NULL);
        // unique = empty x, y
        push_u16(&mut pub_area, 0);
        push_u16(&mut pub_area, 0);
        push_sized_2b(&mut body, &pub_area);

        // outsideInfo (empty) + creationPCR (count=0)
        push_u16(&mut body, 0);
        push_u32(&mut body, 0);
        finish_cmd(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY, &body)
    }

    /// Builds a `TPM2_Create` command sealing `secret` under `parent_handle` with optional `auth_policy`.
    pub fn build_create_sealed_cmd(parent_handle: u32, secret: &[u8], auth_policy: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, parent_handle);
        push_pw_session_area(&mut body, TPM_RS_PW);

        // inSensitive: empty userAuth + secret bytes
        let mut sensitive = Vec::new();
        push_u16(&mut sensitive, 0);
        push_sized_2b(&mut sensitive, secret);
        push_sized_2b(&mut body, &sensitive);

        // inPublic: KEYEDHASH sealed data object
        let mut pub_area = Vec::new();
        push_u16(&mut pub_area, TPM_ALG_KEYEDHASH);
        push_u16(&mut pub_area, TPM_ALG_SHA256);
        let mut attrs = OBJ_FIXED_TPM | OBJ_FIXED_PARENT | OBJ_NO_DA;
        if auth_policy.is_empty() {
            attrs |= OBJ_USER_WITH_AUTH;
        } else {
            attrs |= OBJ_ADMIN_WITH_POLICY;
        }
        push_u32(&mut pub_area, attrs);
        push_sized_2b(&mut pub_area, auth_policy);
        push_u16(&mut pub_area, TPM_ALG_NULL); // keyedHash scheme = NULL (sealed data)
        push_u16(&mut pub_area, 0); // unique = empty
        push_sized_2b(&mut body, &pub_area);

        push_u16(&mut body, 0); // outsideInfo
        push_u32(&mut body, 0); // creationPCR count=0
        finish_cmd(TPM_ST_SESSIONS, TPM_CC_CREATE, &body)
    }

    /// Builds a `TPM2_Load` command loading `(in_private, in_public)` under `parent_handle`.
    pub fn build_load_cmd(parent_handle: u32, in_private: &[u8], in_public: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, parent_handle);
        push_pw_session_area(&mut body, TPM_RS_PW);
        push_sized_2b(&mut body, in_private);
        push_sized_2b(&mut body, in_public);
        finish_cmd(TPM_ST_SESSIONS, TPM_CC_LOAD, &body)
    }

    /// Builds a `TPM2_Unseal` command unsealing `item_handle` using `auth_session` (`TPM_RS_PW` or policy session).
    pub fn build_unseal_cmd(item_handle: u32, auth_session: u32) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, item_handle);
        push_pw_session_area(&mut body, auth_session);
        finish_cmd(TPM_ST_SESSIONS, TPM_CC_UNSEAL, &body)
    }

    fn flush_quietly(dev: &Path, handle: u32) {
        let _ = transmit(dev, &build_flush_context_cmd(handle));
    }

    fn create_primary_srk(dev: &Path) -> Result<u32, String> {
        let rsp = transmit(dev, &build_create_primary_srk_cmd())?;
        let mut off = 10;
        take_u32(&rsp, &mut off)
    }

    /// Generates a fresh 16-byte CSPRNG `nonceCaller` for `TPM2_StartAuthSession`.
    pub fn random_tpm_nonce() -> Result<[u8; 16], String> {
        use ring::rand::SecureRandom;
        let mut nonce = [0u8; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "CSPRNG failed generating TPM 2.0 session nonce".to_string())?;
        Ok(nonce)
    }

    fn compute_pcr_policy_digest(dev: &Path, pcrs: &[u8]) -> Result<Vec<u8>, String> {
        if pcrs.is_empty() {
            return Ok(Vec::new());
        }
        let nonce = random_tpm_nonce()?;
        let start_rsp = transmit(dev, &build_start_policy_session_cmd(TPM_SE_TRIAL, &nonce))?;
        let mut off = 10;
        let session = take_u32(&start_rsp, &mut off)?;
        let res = (|| {
            transmit(dev, &build_policy_pcr_cmd(session, pcrs))?;
            let dig_rsp = transmit(dev, &build_policy_get_digest_cmd(session))?;
            let mut doff = 10;
            take_2b(&dig_rsp, &mut doff)
        })();
        flush_quietly(dev, session);
        res
    }

    /// Seals `secret` (e.g. a 32-byte LUKS2 master key) to the TPM 2.0 SRK, optionally bound to
    /// the current SHA-256 values of `pcrs`. Returns `(public_bytes, private_bytes)`.
    pub fn seal_secret(dev: &Path, secret: &[u8], pcrs: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let policy_digest = compute_pcr_policy_digest(dev, pcrs)?;
        let srk = create_primary_srk(dev)?;
        let res = (|| {
            let rsp = transmit(dev, &build_create_sealed_cmd(srk, secret, &policy_digest))?;
            // TPM_ST_SESSIONS response: header(10) + paramSize(4) + outPrivate(2B) + outPublic(2B)
            let mut off = 10;
            let _param_size = take_u32(&rsp, &mut off)?;
            let out_private = take_2b(&rsp, &mut off)?;
            let out_public = take_2b(&rsp, &mut off)?;
            Ok((out_public, out_private))
        })();
        flush_quietly(dev, srk);
        res
    }

    /// Unseals a previously sealed secret blob from the TPM 2.0 SRK, satisfying the live
    /// SHA-256 PCR policy when `pcrs` is non-empty.
    pub fn unseal_secret(dev: &Path, public_bytes: &[u8], private_bytes: &[u8], pcrs: &[u8]) -> Result<Vec<u8>, String> {
        let srk = create_primary_srk(dev)?;
        let res = (|| {
            let load_rsp = transmit(dev, &build_load_cmd(srk, private_bytes, public_bytes))?;
            let mut off = 10;
            let item_handle = take_u32(&load_rsp, &mut off)?;
            let unseal_res = (|| {
                let (auth_session, cleanup_session) = if pcrs.is_empty() {
                    (TPM_RS_PW, None)
                } else {
                    let nonce = random_tpm_nonce()?;
                    let s_rsp = transmit(dev, &build_start_policy_session_cmd(TPM_SE_POLICY, &nonce))?;
                    let mut soff = 10;
                    let s_handle = take_u32(&s_rsp, &mut soff)?;
                    if let Err(e) = transmit(dev, &build_policy_pcr_cmd(s_handle, pcrs)) {
                        flush_quietly(dev, s_handle);
                        return Err(e);
                    }
                    (s_handle, Some(s_handle))
                };
                let rsp = transmit(dev, &build_unseal_cmd(item_handle, auth_session));
                if let Some(sh) = cleanup_session {
                    flush_quietly(dev, sh);
                }
                let rsp = rsp?;
                let mut uoff = 10;
                let _param_size = take_u32(&rsp, &mut uoff)?;
                take_2b(&rsp, &mut uoff)
            })();
            flush_quietly(dev, item_handle);
            unseal_res
        })();
        flush_quietly(dev, srk);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_luks2_superblock(label: &str, uuid: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0..6].copy_from_slice(&LUKS_MAGIC);
        buf[6..8].copy_from_slice(&2u16.to_be_bytes());
        buf[8..16].copy_from_slice(&16384u64.to_be_bytes());
        buf[16..24].copy_from_slice(&1u64.to_be_bytes());
        buf[24..24 + label.len()].copy_from_slice(label.as_bytes());
        let alg = b"sha256";
        buf[72..72 + alg.len()].copy_from_slice(alg);
        buf[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());
        buf
    }

    #[test]
    fn probes_luks2_superblock_and_rejects_plain_or_luks1() {
        let uuid = "12345678-1234-4321-abcd-0123456789ab";
        let raw = synthetic_luks2_superblock("KIRI_STATE", uuid);
        let hdr = parse_luks2_header(&raw).expect("valid LUKS2 header");
        assert_eq!(hdr.version, 2);
        assert_eq!(hdr.hdr_size, 16384);
        assert_eq!(hdr.seqid, 1);
        assert_eq!(hdr.label, "KIRI_STATE");
        assert_eq!(hdr.csum_alg, "sha256");
        assert_eq!(hdr.uuid, uuid);

        // LUKS1 rejected
        let mut luks1 = raw.clone();
        luks1[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(parse_luks2_header(&luks1).is_none());

        // Plain ext4 / zeroed buffer rejected
        assert!(parse_luks2_header(&vec![0u8; 512]).is_none());

        // File probe round-trip
        let path = std::env::temp_dir().join(format!("kiri-luks2-probe-{}.img", std::process::id()));
        fs::write(&path, &raw).unwrap();
        assert!(is_luks2_device(&path));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn sealed_blob_persistence_and_cmdline_pcr_parsing() {
        let mut params = BTreeMap::new();
        assert_eq!(parse_cmdline_pcrs(&params), vec![7]);
        params.insert("kiri.tpm_pcrs".into(), "14,7,7,99".into());
        assert_eq!(parse_cmdline_pcrs(&params), vec![7, 14]);
        params.insert("kiri.tpm_pcrs".into(), "none".into());
        assert!(parse_cmdline_pcrs(&params).is_empty());

        let dir = std::env::temp_dir().join(format!("kiri-tpm2-blob-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join(TPM2_SEALED_BLOB_NAME);
        let blob = Tpm2SealedKeyBlob {
            version: 1,
            provider: "tpm2-srk".into(),
            pcrs: vec![7],
            public_hex: "deadbeef".into(),
            private_hex: "cafebabe".into(),
            luks_uuid: Some("abc-123".into()),
        };
        save_sealed_blob(&path, &blob).unwrap();
        assert_eq!(load_sealed_blob(&path).unwrap(), blob);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tpm2_wire_frames_match_tcg_specification() {
        let cmd = tpm2::build_get_random_cmd(32);
        assert_eq!(cmd.len(), 12);
        assert_eq!(&cmd[0..2], &tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
        assert_eq!(&cmd[2..6], &12u32.to_be_bytes());
        assert_eq!(&cmd[6..10], &tpm2::TPM_CC_GET_RANDOM.to_be_bytes());
        assert_eq!(&cmd[10..12], &32u16.to_be_bytes());

        // Synthetic TPM2_GetRandom response with 4 random bytes.
        let mut rsp = Vec::new();
        rsp.extend_from_slice(&tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
        rsp.extend_from_slice(&16u32.to_be_bytes());
        rsp.extend_from_slice(&0u32.to_be_bytes());
        rsp.extend_from_slice(&4u16.to_be_bytes());
        rsp.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(tpm2::parse_get_random_rsp(&rsp).unwrap(), vec![0x11, 0x22, 0x33, 0x44]);

        // PCR 7 selection bitmask: byte 0 = 0x80 (bit 7), bytes 1..2 = 0x00.
        let sel = tpm2::encode_pcr_selection_sha256(&[7]);
        assert_eq!(sel, vec![0, 0, 0, 1, 0x00, 0x0B, 3, 0x80, 0x00, 0x00]);

        // SRK creation frame header sanity check.
        let srk_cmd = tpm2::build_create_primary_srk_cmd();
        assert_eq!(&srk_cmd[0..2], &tpm2::TPM_ST_SESSIONS.to_be_bytes());
        assert_eq!(u32::from_be_bytes(srk_cmd[2..6].try_into().unwrap()) as usize, srk_cmd.len());
        assert_eq!(&srk_cmd[6..10], &tpm2::TPM_CC_CREATE_PRIMARY.to_be_bytes());

        // Sealed create frame length matches header.
        let sealed_cmd = tpm2::build_create_sealed_cmd(0x8000_0000, &[0xaa; 32], &[0xbb; 32]);
        assert_eq!(u32::from_be_bytes(sealed_cmd[2..6].try_into().unwrap()) as usize, sealed_cmd.len());
        assert_eq!(&sealed_cmd[6..10], &tpm2::TPM_CC_CREATE.to_be_bytes());
    }

    #[test]
    fn tpm2_session_nonces_are_fresh_csprng_bytes() {
        let n1 = tpm2::random_tpm_nonce().unwrap();
        let n2 = tpm2::random_tpm_nonce().unwrap();
        assert_ne!(n1, [0u8; 16]);
        assert_ne!(n2, [0u8; 16]);
        assert_ne!(n1, n2, "consecutive TPM 2.0 session nonces must be distinct");
    }
}
