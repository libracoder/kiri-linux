//! Rootfs and A/B boot-slot integrity verification (`dm-verity` and SHA-256 slot attestation).
//!
//! Activated via kernel command line:
//! - `kiri.verity_root=<64-hex-sha256>`: expected root/slot SHA-256 digest
//! - `kiri.verity_enforce=1`: fail-closed on mismatch (halts boot instead of running tampered images)
//! - Optional `kiri.verity_data_dev=/dev/...` + `kiri.verity_hash_dev=/dev/...`:
//!   opens a read-only kernel `dm-verity` device at `/dev/mapper/kiri-root` via `veritysetup`.
//!   When block devices are omitted (standard FAT32 A/B initramfs boot), verifies the booted
//!   `/boot/kiri/kiri/slot-{a,b}` kernel + initramfs composite SHA-256 directly.

use ring::digest::{Context, SHA256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Parsed `kiri.verity_*` kernel command-line request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerityRequest {
    pub expected_root_hash: String,
    pub enforce: bool,
    pub data_dev: Option<PathBuf>,
    pub hash_dev: Option<PathBuf>,
    pub active_slot: char,
}

/// Result of running root/slot integrity verification during PID 1 boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerityOutcome {
    NotRequested,
    Verified { mode: &'static str, digest: String },
    Failed { reason: String, enforced: bool },
}

/// Parses `kiri.verity_root` and companion kernel parameters.
pub fn parse_verity_request(
    params: &BTreeMap<String, String>,
) -> Result<Option<VerityRequest>, (String, bool)> {
    let enforce = params
        .get("kiri.verity_enforce")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let Some(raw_hash) = params
        .get("kiri.verity_root")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        if enforce {
            return Err((
                "kiri.verity_enforce=1 set without kiri.verity_root=<64-hex-sha256>".to_string(),
                true,
            ));
        }
        return Ok(None);
    };

    let normalized = raw_hash.to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((
            format!("kiri.verity_root '{raw_hash}' is not a valid 64-char hex SHA-256"),
            enforce,
        ));
    }

    let data_dev = params
        .get("kiri.verity_data_dev")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let hash_dev = params
        .get("kiri.verity_hash_dev")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let active_slot = match params
        .get("kiri.slot")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("b") => 'b',
        _ => 'a',
    };

    Ok(Some(VerityRequest {
        expected_root_hash: normalized,
        enforce,
        data_dev,
        hash_dev,
        active_slot,
    }))
}

/// Computes the deterministic composite SHA-256 digest of a Kiri A/B boot slot
/// (`vmlinuz` + `initramfs.cpio.gz`).
pub fn compute_slot_digest(slot_dir: &Path) -> Result<String, String> {
    let mut ctx = Context::new(&SHA256);
    for fname in ["vmlinuz", "initramfs.cpio.gz"] {
        let p = slot_dir.join(fname);
        let mut f =
            File::open(&p).map_err(|e| format!("open slot file {}: {e}", p.display()))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("stat slot file {}: {e}", p.display()))?;
        ctx.update(fname.as_bytes());
        ctx.update(&[0u8]);
        ctx.update(&meta.len().to_le_bytes());
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("read slot file {}: {e}", p.display()))?;
            if n == 0 {
                break;
            }
            ctx.update(&buf[..n]);
        }
    }
    Ok(hex_lower(ctx.finish().as_ref()))
}

/// Computes the raw SHA-256 digest of a single file (e.g. `initramfs.cpio.gz`).
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut ctx = Context::new(&SHA256);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(hex_lower(ctx.finish().as_ref()))
}

/// Builds the exact `veritysetup` argv for block-device kernel `dm-verity` activation.
pub fn veritysetup_open_args(req: &VerityRequest) -> Result<Vec<String>, String> {
    let (Some(data), Some(hash)) = (&req.data_dev, &req.hash_dev) else {
        return Err("both kiri.verity_data_dev and kiri.verity_hash_dev are required for dm-verity".to_string());
    };
    Ok(vec![
        "open".to_string(),
        data.display().to_string(),
        "kiri-root".to_string(),
        hash.display().to_string(),
        req.expected_root_hash.clone(),
        "--readonly".to_string(),
    ])
}

/// Verifies either the kernel `dm-verity` block device (when `kiri.verity_data_dev` and
/// `kiri.verity_hash_dev` are specified) or the booted FAT32 A/B slot (`vmlinuz` + `initramfs.cpio.gz`).
pub fn verify_and_enforce(boot_dir: &Path, params: &BTreeMap<String, String>) -> VerityOutcome {
    let req = match parse_verity_request(params) {
        Ok(Some(r)) => r,
        Ok(None) => return VerityOutcome::NotRequested,
        Err((reason, enforced)) => return VerityOutcome::Failed { reason, enforced },
    };

    // Path 1: Kernel dm-verity block device mapping via `veritysetup`.
    if req.data_dev.is_some() || req.hash_dev.is_some() {
        let args = match veritysetup_open_args(&req) {
            Ok(a) => a,
            Err(reason) => {
                return VerityOutcome::Failed {
                    reason,
                    enforced: req.enforce,
                };
            }
        };
        #[cfg(target_os = "linux")]
        {
            match std::process::Command::new("veritysetup").args(&args).output() {
                Ok(out) if out.status.success() => {
                    return VerityOutcome::Verified {
                        mode: "dm-verity",
                        digest: req.expected_root_hash,
                    };
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return VerityOutcome::Failed {
                        reason: format!("veritysetup open failed ({}): {stderr}", out.status),
                        enforced: req.enforce,
                    };
                }
                Err(e) => {
                    return VerityOutcome::Failed {
                        reason: format!("veritysetup unavailable: {e}"),
                        enforced: req.enforce,
                    };
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = args;
            return VerityOutcome::Failed {
                reason: "dm-verity block mapping is only supported on Linux".to_string(),
                enforced: req.enforce,
            };
        }
    }

    // Path 2: Booted A/B slot cryptographic attestation (composite slot digest or initramfs SHA-256).
    let slot_dir = boot_dir.join("kiri").join(format!("slot-{}", req.active_slot));
    let composite = match compute_slot_digest(&slot_dir) {
        Ok(d) => d,
        Err(e) => {
            return VerityOutcome::Failed {
                reason: format!("slot-{} integrity check failed: {e}", req.active_slot),
                enforced: req.enforce,
            };
        }
    };
    if ct_eq_hex(&composite, &req.expected_root_hash) {
        return VerityOutcome::Verified {
            mode: "slot-sha256",
            digest: composite,
        };
    }
    if let Ok(initrd_sha) = sha256_file(&slot_dir.join("initramfs.cpio.gz"))
        && ct_eq_hex(&initrd_sha, &req.expected_root_hash)
    {
        return VerityOutcome::Verified {
            mode: "initramfs-sha256",
            digest: initrd_sha,
        };
    }
    VerityOutcome::Failed {
        reason: format!(
            "slot-{} digest mismatch: expected {}, got {}",
            req.active_slot, req.expected_root_hash, composite
        ),
        enforced: req.enforce,
    }
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn slot_digest_verifies_matching_and_catches_tampering() {
        let dir = std::env::temp_dir().join(format!("kiri-verity-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let slot_a = dir.join("kiri/slot-a");
        fs::create_dir_all(&slot_a).unwrap();
        fs::write(slot_a.join("vmlinuz"), b"signed-linux-kernel-bytes").unwrap();
        fs::write(slot_a.join("initramfs.cpio.gz"), b"kiri-initramfs-bytes").unwrap();

        let digest = compute_slot_digest(&slot_a).unwrap();
        assert_eq!(digest.len(), 64);

        let mut params = BTreeMap::new();
        params.insert("kiri.slot".into(), "a".into());
        params.insert("kiri.verity_root".into(), digest.clone());
        params.insert("kiri.verity_enforce".into(), "1".into());
        assert_eq!(
            verify_and_enforce(&dir, &params),
            VerityOutcome::Verified {
                mode: "slot-sha256",
                digest: digest.clone(),
            }
        );

        // Tamper 1 byte in initramfs -> must fail closed when enforced=true
        fs::write(slot_a.join("initramfs.cpio.gz"), b"kiri-initramfs-byteX").unwrap();
        match verify_and_enforce(&dir, &params) {
            VerityOutcome::Failed { reason, enforced } => {
                assert!(enforced);
                assert!(reason.contains("digest mismatch"));
            }
            other => panic!("expected Failed on tampered slot, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforce_without_root_hash_fails_closed_and_builds_veritysetup_args() {
        let mut params = BTreeMap::new();
        params.insert("kiri.verity_enforce".into(), "1".into());
        match verify_and_enforce(Path::new("/nonexistent"), &params) {
            VerityOutcome::Failed { enforced, .. } => assert!(enforced),
            other => panic!("expected fail-closed error, got {other:?}"),
        }

        let req = VerityRequest {
            expected_root_hash: "a".repeat(64),
            enforce: true,
            data_dev: Some(PathBuf::from("/dev/vda2")),
            hash_dev: Some(PathBuf::from("/dev/vda3")),
            active_slot: 'a',
        };
        let args = veritysetup_open_args(&req).unwrap();
        assert_eq!(
            args,
            vec!["open", "/dev/vda2", "kiri-root", "/dev/vda3", &"a".repeat(64), "--readonly"]
        );
    }
}
