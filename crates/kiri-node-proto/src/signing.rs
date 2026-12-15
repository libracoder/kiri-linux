//! Offline Ed25519 release bundle signing and verification (`kiri-release-v1`).
//!
//! Uses `ring::signature::Ed25519KeyPair` with zero additional dependencies.
//! Release bundles are signed offline by `kirictl release sign` over a domain-separated
//! canonical envelope binding `image`, `arch`, `sha256`, and `size_bytes`. `kiri-initd`
//! verifies the signature against pinned public keys before unpacking or flashing Slot B.

use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use thiserror::Error;

/// Domain separation prefix for Kiri Linux release signatures.
pub const RELEASE_SIGNATURE_DOMAIN: &str = "kiri-release-v1";
/// PEM envelope header for an offline Ed25519 signing key (PKCS#8 v2 DER).
pub const PRIVATE_KEY_BEGIN: &str = "-----BEGIN KIRI RELEASE SIGNING KEY-----";
/// PEM envelope footer for an offline Ed25519 signing key.
pub const PRIVATE_KEY_END: &str = "-----END KIRI RELEASE SIGNING KEY-----";
/// PEM envelope header for an Ed25519 release verification public key.
pub const PUBLIC_KEY_BEGIN: &str = "-----BEGIN KIRI RELEASE PUBLIC KEY-----";
/// PEM envelope footer for an Ed25519 release verification public key.
pub const PUBLIC_KEY_END: &str = "-----END KIRI RELEASE PUBLIC KEY-----";

/// Errors returned during Ed25519 key handling, signing, or verification.
#[derive(Debug, Error)]
pub enum SigningError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("key generation failed: {0}")]
    KeyGen(String),
    #[error("invalid signing key: {0}")]
    InvalidPrivateKey(String),
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid signature format: {0}")]
    InvalidSignature(String),
    #[error("release bundle signature verification failed: {0}")]
    VerificationFailed(String),
}

/// An offline Ed25519 release signing keypair (wraps `ring` PKCS#8 v2 DER bytes).
pub struct ReleaseKeyPair {
    pkcs8_der: Vec<u8>,
    keypair: Ed25519KeyPair,
}

impl std::fmt::Debug for ReleaseKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleaseKeyPair")
            .field("key_id", &self.key_id())
            .field("public_key", &self.public_key_string())
            .finish()
    }
}

/// Signed release metadata produced by [`ReleaseKeyPair::sign_release`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSignature {
    /// Lowercase 128-char hex Ed25519 signature (64 bytes).
    pub signature_hex: String,
    /// Short 16-char hex identifier derived from the signer's public key.
    pub key_id: String,
    /// Signer's canonical `ed25519:<64-hex>` public key string.
    pub public_key: String,
}

impl ReleaseKeyPair {
    /// Generates a fresh Ed25519 release signing keypair using the OS CSPRNG.
    pub fn generate() -> Result<Self, SigningError> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| SigningError::KeyGen("CSPRNG failure generating Ed25519 PKCS#8".into()))?;
        Self::from_pkcs8_der(doc.as_ref().to_vec())
    }

    /// Parses a PKCS#8 DER-encoded Ed25519 private key.
    pub fn from_pkcs8_der(pkcs8_der: Vec<u8>) -> Result<Self, SigningError> {
        let keypair = Ed25519KeyPair::from_pkcs8(&pkcs8_der)
            .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8_der))
            .map_err(|e| SigningError::InvalidPrivateKey(format!("rejected PKCS#8 Ed25519 key: {e}")))?;
        Ok(Self { pkcs8_der, keypair })
    }

    /// Parses a PEM-encoded Kiri release signing key.
    pub fn from_pem(pem: &str) -> Result<Self, SigningError> {
        let der = decode_pem_block(pem, PRIVATE_KEY_BEGIN, PRIVATE_KEY_END)
            .ok_or_else(|| SigningError::InvalidPrivateKey("missing KIRI RELEASE SIGNING KEY PEM envelope".into()))?;
        Self::from_pkcs8_der(der)
    }

    /// Loads a Kiri release signing key from disk.
    pub fn load_file(path: &Path) -> Result<Self, SigningError> {
        let raw = fs::read_to_string(path)?;
        Self::from_pem(&raw)
    }

    /// Serializes the private key in PEM format.
    pub fn to_private_pem(&self) -> String {
        encode_pem_block(PRIVATE_KEY_BEGIN, PRIVATE_KEY_END, &self.pkcs8_der)
    }

    /// Writes the private key to `path` with mode `0600` on Unix.
    pub fn write_private_file(&self, path: &Path) -> Result<(), SigningError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let pem = self.to_private_pem();
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(pem.as_bytes())?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            fs::write(path, pem.as_bytes())?;
        }
        Ok(())
    }

    /// Raw 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.keypair.public_key().as_ref());
        out
    }

    /// Canonical inline string form: `ed25519:<64-lowercase-hex>`.
    pub fn public_key_string(&self) -> String {
        format_public_key(&self.public_key_bytes())
    }

    /// PEM-encoded public key (carries the raw 32-byte Ed25519 public key).
    pub fn to_public_pem(&self) -> String {
        let raw = self.public_key_bytes();
        encode_pem_block(PUBLIC_KEY_BEGIN, PUBLIC_KEY_END, &raw)
    }

    /// Writes the public key file in inline `ed25519:<hex>` format with a descriptive comment.
    pub fn write_public_file(&self, path: &Path) -> Result<(), SigningError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let text = format!(
            "# Kiri Linux release signing public key (key_id={})\n{}\n",
            self.key_id(),
            self.public_key_string()
        );
        fs::write(path, text)?;
        Ok(())
    }

    /// Short deterministic 16-hex-char identifier for this signing key.
    pub fn key_id(&self) -> String {
        key_id(&self.public_key_bytes())
    }

    /// Signs a release bundle's canonical metadata envelope.
    pub fn sign_release(&self, image: &str, arch: &str, sha256: &str, size_bytes: u64) -> ReleaseSignature {
        let msg = canonical_release_payload(image, arch, sha256, size_bytes);
        let sig = self.keypair.sign(&msg);
        ReleaseSignature {
            signature_hex: hex_encode(sig.as_ref()),
            key_id: self.key_id(),
            public_key: self.public_key_string(),
        }
    }
}

/// Deterministic 16-char lowercase hex key identifier for a 32-byte Ed25519 public key.
pub fn key_id(pubkey: &[u8; 32]) -> String {
    let mut buf = Vec::with_capacity(16 + 32);
    buf.extend_from_slice(b"kiri-rel-key-v1:");
    buf.extend_from_slice(pubkey);
    let digest = ring::digest::digest(&ring::digest::SHA256, &buf);
    hex_encode(&digest.as_ref()[..8])
}

/// Formats a 32-byte Ed25519 public key as `ed25519:<64-lowercase-hex>`.
pub fn format_public_key(pubkey: &[u8; 32]) -> String {
    format!("ed25519:{}", hex_encode(pubkey))
}

/// Parses an Ed25519 public key from `ed25519:<64-hex>`, raw 64-char hex, or a
/// `KIRI RELEASE PUBLIC KEY` PEM block. Comments (`# ...`) and blank lines are ignored.
pub fn parse_public_key(input: &str) -> Result<[u8; 32], SigningError> {
    let trimmed = input.trim();
    if trimmed.contains(PUBLIC_KEY_BEGIN) {
        let raw = decode_pem_block(trimmed, PUBLIC_KEY_BEGIN, PUBLIC_KEY_END)
            .ok_or_else(|| SigningError::InvalidPublicKey("malformed PEM public key block".into()))?;
        return raw
            .try_into()
            .map_err(|_| SigningError::InvalidPublicKey("PEM public key must be 32 bytes".into()));
    }
    let line = trimmed
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| SigningError::InvalidPublicKey("empty public key".into()))?;
    let hex_str = line.strip_prefix("ed25519:").unwrap_or(line).trim();
    let bytes = hex_decode(hex_str)
        .map_err(|e| SigningError::InvalidPublicKey(format!("invalid hex in public key: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| SigningError::InvalidPublicKey("Ed25519 public key must be exactly 32 bytes (64 hex chars)".into()))
}

/// Parses one or more Ed25519 public keys from a text file (one `ed25519:<hex>` key per line,
/// or one or more PEM blocks). Blank lines and `#` comments are skipped.
pub fn parse_public_keys_text(text: &str) -> Result<Vec<[u8; 32]>, SigningError> {
    if text.contains(PUBLIC_KEY_BEGIN) {
        return Ok(vec![parse_public_key(text)?]);
    }
    let mut keys = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        keys.push(parse_public_key(t)?);
    }
    Ok(keys)
}

/// Builds the domain-separated canonical bytes signed for a release bundle.
pub fn canonical_release_payload(image: &str, arch: &str, sha256: &str, size_bytes: u64) -> Vec<u8> {
    let sha_norm = sha256.trim().to_ascii_lowercase();
    let arch_norm = normalize_arch(arch);
    format!(
        "{RELEASE_SIGNATURE_DOMAIN}\nimage={}\narch={arch_norm}\nsha256={sha_norm}\nsize_bytes={size_bytes}\n",
        image.trim()
    )
    .into_bytes()
}

/// Normalizes architecture aliases so `amd64`/`x86_64` and `arm64`/`aarch64` verify consistently.
pub fn normalize_arch(arch: &str) -> &str {
    match arch.trim() {
        "amd64" | "x86_64" => "x86_64",
        "arm64" | "aarch64" => "aarch64",
        other => other,
    }
}

/// Parses a 64-byte Ed25519 signature from `ed25519:<128-hex>` or raw 128-char hex.
pub fn parse_signature(sig_str: &str) -> Result<[u8; 64], SigningError> {
    let trimmed = sig_str.trim();
    let hex_str = trimmed.strip_prefix("ed25519:").unwrap_or(trimmed).trim();
    let bytes = hex_decode(hex_str)
        .map_err(|e| SigningError::InvalidSignature(format!("invalid hex in signature: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| SigningError::InvalidSignature("Ed25519 signature must be exactly 64 bytes (128 hex chars)".into()))
}

/// Verifies an Ed25519 release signature against a list of trusted public keys.
///
/// Returns the matching signer's `key_id` on success.
pub fn verify_release(
    trusted_pubkeys: &[[u8; 32]],
    image: &str,
    arch: &str,
    sha256: &str,
    size_bytes: u64,
    signature_hex: &str,
) -> Result<String, SigningError> {
    if trusted_pubkeys.is_empty() {
        return Err(SigningError::VerificationFailed(
            "no trusted Ed25519 release signing keys configured".into(),
        ));
    }
    let sig_bytes = parse_signature(signature_hex)?;
    let msg = canonical_release_payload(image, arch, sha256, size_bytes);
    for pk in trusted_pubkeys {
        let verifier = UnparsedPublicKey::new(&ED25519, pk);
        if verifier.verify(&msg, &sig_bytes).is_ok() {
            return Ok(key_id(pk));
        }
    }
    Err(SigningError::VerificationFailed(format!(
        "signature did not verify against any of the {} trusted release key(s)",
        trusted_pubkeys.len()
    )))
}

/// Computes the streaming SHA-256 hex digest and exact byte length of a file on disk.
pub fn hash_file_sha256(path: &Path) -> Result<(String, u64), SigningError> {
    let mut file = File::open(path)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex_encode(ctx.finish().as_ref()), total))
}

/// Streams `bundle_path` to verify its exact size and SHA-256 digest, then verifies the
/// Ed25519 release signature against `trusted_pubkeys`. Returns the matching `key_id`.
pub fn verify_release_bundle_file(
    trusted_pubkeys: &[[u8; 32]],
    bundle_path: &Path,
    image: &str,
    arch: &str,
    expected_sha256: &str,
    expected_size: u64,
    signature_hex: &str,
) -> Result<String, SigningError> {
    let (actual_sha, actual_size) = hash_file_sha256(bundle_path)?;
    let want_sha = expected_sha256.trim().to_ascii_lowercase();
    if actual_sha != want_sha {
        return Err(SigningError::VerificationFailed(format!(
            "bundle SHA-256 mismatch: expected {want_sha}, got {actual_sha}"
        )));
    }
    if expected_size > 0 && actual_size != expected_size {
        return Err(SigningError::VerificationFailed(format!(
            "bundle size mismatch: expected {expected_size} bytes, got {actual_size} bytes"
        )));
    }
    verify_release(trusted_pubkeys, image, arch, &actual_sha, actual_size, signature_hex)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd number of hex digits".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("non-hex byte 0x{b:02x}")),
    }
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { B64_TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err("base64 length must be a multiple of 4".into());
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if i < 2 {
                    return Err("invalid base64 padding".into());
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return Err("unexpected data after base64 padding".into());
                }
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err(format!("invalid base64 byte 0x{b:02x}")),
                };
            }
        }
        let n = (u32::from(vals[0]) << 18)
            | (u32::from(vals[1]) << 12)
            | (u32::from(vals[2]) << 6)
            | u32::from(vals[3]);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

fn encode_pem_block(begin: &str, end: &str, der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut out = String::new();
    out.push_str(begin);
    out.push('\n');
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(end);
    out.push('\n');
    out
}

fn decode_pem_block(pem: &str, begin: &str, end: &str) -> Option<Vec<u8>> {
    let start = pem.find(begin)? + begin.len();
    let rest = &pem[start..];
    let stop = rest.find(end)?;
    base64_decode(&rest[..stop]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_pem_roundtrip_sign_and_verify() {
        let kp = ReleaseKeyPair::generate().expect("keygen");
        let pem = kp.to_private_pem();
        let reloaded = ReleaseKeyPair::from_pem(&pem).expect("reload pem");
        assert_eq!(kp.public_key_bytes(), reloaded.public_key_bytes());
        assert_eq!(kp.key_id(), reloaded.key_id());

        let pub_str = kp.public_key_string();
        assert!(pub_str.starts_with("ed25519:"));
        assert_eq!(parse_public_key(&pub_str).unwrap(), kp.public_key_bytes());
        assert_eq!(parse_public_key(&kp.to_public_pem()).unwrap(), kp.public_key_bytes());

        let sha = "a".repeat(64);
        let sig = reloaded.sign_release("Kiri Linux 0.2.1", "x86_64", &sha, 123456);
        assert_eq!(sig.signature_hex.len(), 128);

        let matched = verify_release(
            &[kp.public_key_bytes()],
            "Kiri Linux 0.2.1",
            "amd64",
            &sha,
            123456,
            &sig.signature_hex,
        )
        .expect("verify with arch alias");
        assert_eq!(matched, kp.key_id());

        // Tampering with image, arch, sha, or size MUST fail.
        assert!(verify_release(&[kp.public_key_bytes()], "Kiri Linux 0.2.2", "x86_64", &sha, 123456, &sig.signature_hex).is_err());
        assert!(verify_release(&[kp.public_key_bytes()], "Kiri Linux 0.2.1", "aarch64", &sha, 123456, &sig.signature_hex).is_err());
        assert!(verify_release(&[kp.public_key_bytes()], "Kiri Linux 0.2.1", "x86_64", &"b".repeat(64), 123456, &sig.signature_hex).is_err());
        assert!(verify_release(&[kp.public_key_bytes()], "Kiri Linux 0.2.1", "x86_64", &sha, 123457, &sig.signature_hex).is_err());

        // Untrusted key MUST fail.
        let other = ReleaseKeyPair::generate().unwrap();
        assert!(verify_release(&[other.public_key_bytes()], "Kiri Linux 0.2.1", "x86_64", &sha, 123456, &sig.signature_hex).is_err());

        // Key rotation: multiple trusted keys verify seamlessly.
        let matched2 = verify_release(
            &[other.public_key_bytes(), kp.public_key_bytes()],
            "Kiri Linux 0.2.1",
            "x86_64",
            &sha,
            123456,
            &sig.signature_hex,
        )
        .unwrap();
        assert_eq!(matched2, kp.key_id());
    }

    #[test]
    fn verify_release_bundle_file_catches_tampered_bytes() {
        let dir = std::env::temp_dir().join(format!("kiri-sign-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("bundle.tar.gz");
        fs::write(&bundle_path, b"signed-kiri-bundle-payload").unwrap();

        let kp = ReleaseKeyPair::generate().unwrap();
        let (sha, size) = hash_file_sha256(&bundle_path).unwrap();
        let sig = kp.sign_release("Kiri Linux 0.3.0", "aarch64", &sha, size);

        let kid = verify_release_bundle_file(
            &[kp.public_key_bytes()],
            &bundle_path,
            "Kiri Linux 0.3.0",
            "arm64",
            &sha,
            size,
            &sig.signature_hex,
        )
        .expect("bundle verifies");
        assert_eq!(kid, kp.key_id());

        // Tamper with one byte of the bundle file on disk.
        fs::write(&bundle_path, b"signed-kiri-bundle-payloae").unwrap();
        assert!(verify_release_bundle_file(
            &[kp.public_key_bytes()],
            &bundle_path,
            "Kiri Linux 0.3.0",
            "aarch64",
            &sha,
            size,
            &sig.signature_hex,
        )
        .is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
