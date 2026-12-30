//! Alpine 3.21 APKINDEX RSA signature verifier and parser, `so:` dependency closure resolver,
//! `vm_files` bundler, `linux-lts` kernel & `modules.dep` topological resolver, and KVM/VFIO + GPU
//! config renderers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::signature::{
    RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};

use crate::archive::{
    ExtractedEntry, MAX_COMPRESSED_ARCHIVE_BYTES, MAX_DECOMPRESSED_BYTES, decompress_gzip,
    decompress_xz, decompress_zst, extract_from_tar_bytes, read_bounded, read_file_capped,
    split_gzip_streams, verify_apk_bytes,
};
use crate::cpio::{S_IFLNK, S_IFREG};
use crate::{
    BuildError, BuildResult, fetch_url, hex_encode, log, set_mode, sha256_bytes, sha256_file,
    validate_archive_path, verify_elf_x86_64, write_atomic,
};

pub const ALPINE_BASE: &str = "https://dl-cdn.alpinelinux.org/alpine/v3.21";
pub const USER_AGENT: &str = "kiri-imgbuild/1.0";

/// Official Alpine 3.21 x86_64 signing key (`https://alpinelinux.org/keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub`).
pub const ALPINE_KEY_X86_64_NAME: &str = "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub";
const ALPINE_KEY_X86_64_SPKI_B64: &str = "\
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAutQkua2CAig4VFSJ7v54\
ALyu/J1WB3oni7qwCZD3veURw7HxpNAj9hR+S5N/pNeZgubQvJWyaPuQDm7PTs1+\
tFGiYNfAsiibX6Rv0wci3M+z2XEVAeR9Vzg6v4qoofDyoTbovn2LztaNEjTkB+oK\
tlvpNhg1zhou0jDVYFniEXvzjckxswHVb8cT0OMTKHALyLPrPOJzVtM9C1ew2Nnc\
3848xLiApMu3NBk0JqfcS3Bo5Y2b1FRVBvdt+2gFoKZix1MnZdAEZ8xQzL/a0YS5\
Hd0wj5+EEKHfOd3A75uPa/WQmA+o0cBFfrzm69QDcSJSwGpzWrD1ScH3AK8nWvoj\
v7e9gukK/9yl1b4fQQ00vttwJPSgm9EnfPHLAtgXkRloI27H6/PuLoNvSAMQwuCD\
hQRlyGLPBETKkHeodfLoULjhDi1K2gKJTMhtbnUcAA7nEphkMhPWkBpgFdrH+5z4\
Lxy+3ek0cqcI7K68EtrffU8jtUj9LFTUC8dERaIBs7NgQ/LfDbDfGh9g6qVj1hZl\
k9aaIPTm/xsi8v3u+0qaq7KzIBc9s59JOoA8TlpOaYdVgSQhHHLBaahOuAigH+VI\
isbC9vmqsThF2QdDtQt37keuqoda2E6sL7PUvIyVXDRfwX7uMDjlzTxHTymvq2Ck\
htBqojBnThmjJQFgZXocHG8CAwEAAQ==";

/// Official Alpine 3.21 aarch64 signing key (`https://alpinelinux.org/keys/alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub`).
pub const ALPINE_KEY_AARCH64_NAME: &str = "alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub";
const ALPINE_KEY_AARCH64_SPKI_B64: &str = "\
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAyduVzi1mWm+lYo2Tqt/0\
XkCIWrDNP1QBMVPrE0/ZlU2bCGSoo2Z9FHQKz/mTyMRlhNqTfhJ5qU3U9XlyGOPJ\
piM+b91g26pnpXJ2Q2kOypSgOMOPA4cQ42PkHBEqhuzssfj9t7x47ppS94bboh46\
xLSDRff/NAbtwTpvhStV3URYkxFG++cKGGa5MPXBrxIp+iZf9GnuxVdST5PGiVGP\
ODL/b69sPJQNbJHVquqUTOh5Ry8uuD2WZuXfKf7/C0jC/ie9m2+0CttNu9tMciGM\
EyKG1/Xhk5iIWO43m4SrrT2WkFlcZ1z2JSf9Pjm4C2+HovYpihwwdM/OdP8Xmsnr\
DzVB4YvQiW+IHBjStHVuyiZWc+JsgEPJzisNY0Wyc/kNyNtqVKpX6dRhMLanLmy+\
f53cCSI05KPQAcGj6tdL+D60uKDkt+FsDa0BTAobZ31OsFVid0vCXtsbplNhW1IF\
HwsGXBTVcfXg44RLyL8Lk/2dQxDHNHzAUslJXzPxaHBLmt++2COa2EI1iWlvtznk\
Ok9WP8SOAIj+xdqoiHcC4j72BOVVgiITIJNHrbppZCq6qPR+fgXmXa+sDcGh30m6\
9Wpbr28kLMSHiENCWTdsFij+NQTd5S47H7XTROHnalYDuF1RpS+DpQidT5tUimaT\
JZDr++FjKrnnijbyNF8b98UCAwEAAQ==";

pub const KVM_MODULES_COMMON: &[&str] =
    &["kvm", "vhost_net", "vfio", "vfio_iommu_type1", "vfio_pci"];
pub const KVM_MODULES_X86: &[&str] = &["kvm_intel", "kvm_amd"];
pub const GPU_MODULES: &[&str] = &["nouveau", "amdgpu", "i915", "xe"];
pub const GPU_MODULES_AARCH64: &[&str] = &["nouveau", "amdgpu"];
pub const GPU_FIRMWARE: &[&str] = &[
    "linux-firmware-nvidia",
    "linux-firmware-amdgpu",
    "linux-firmware-i915",
    "linux-firmware-xe",
];
pub const GPU_FIRMWARE_AARCH64: &[&str] = &["linux-firmware-nvidia", "linux-firmware-amdgpu"];

/// Return the open GPU modules applicable to `arch` (`x86_64` or `aarch64`).
/// Intel `i915`/`xe` drivers do not exist for `aarch64` kernels and are not claimed there.
pub fn gpu_modules_for_arch(arch: &str) -> Vec<&'static str> {
    if arch == "x86_64" {
        GPU_MODULES.to_vec()
    } else {
        GPU_MODULES_AARCH64.to_vec()
    }
}

/// Return the open GPU firmware packages applicable to `arch`.
pub fn gpu_firmware_for_arch(arch: &str) -> Vec<&'static str> {
    if arch == "x86_64" {
        GPU_FIRMWARE.to_vec()
    } else {
        GPU_FIRMWARE_AARCH64.to_vec()
    }
}

/// Filter a list of candidate GPU drivers to only those actually present in `present_keys`.
pub fn filter_available_gpu_modules(
    candidates: &[&str],
    present_keys: &BTreeSet<String>,
) -> Vec<String> {
    candidates
        .iter()
        .filter(|&&m| present_keys.contains(&module_key(m)))
        .map(|&m| m.to_string())
        .collect()
}

/// Full Hetzner / cloud x86_64 module set (storage, NICs, framebuffer, HID, filesystems, WireGuard, CNI/netfilter, dm).
pub const HETZNER_MODULES: &[&str] = &[
    // Storage & VirtIO
    "scsi_mod",
    "sd_mod",
    "virtio_mod",
    "virtio",
    "virtio_ring",
    "virtio_pci",
    "virtio_pci_modern_dev",
    "virtio_pci_legacy_dev",
    "virtio_scsi",
    "virtio_blk",
    "nvme-core",
    "nvme",
    "libahci",
    "ahci",
    "ata_piix",
    "sr_mod",
    "isofs",
    "loop",
    // Network
    "failover",
    "net_failover",
    "virtio_net",
    "e1000",
    "e1000e",
    // Framebuffer / DRM
    "simpledrm",
    "vboxvideo",
    "bochs",
    "virtio-gpu",
    "vmwgfx",
    // Mouse & USB/HID input
    "psmouse",
    "mousedev",
    "evdev",
    "hid-generic",
    "usbhid",
    "xhci-pci",
    "ehci-pci",
    "ohci-pci",
    // Filesystems
    "fat",
    "vfat",
    "nls_cp437",
    "nls_iso8859-1",
    "nls_utf8",
    "nls_ascii",
    "nls_ucs2_utils",
    "crc16",
    "crc32c_generic",
    "mbcache",
    "jbd2",
    "ext4",
    "overlay",
    // WireGuard & Crypto
    "udp_tunnel",
    "ip6_udp_tunnel",
    "libcurve25519-generic",
    "chacha-x86_64",
    "poly1305-x86_64",
    "libchacha20poly1305",
    "wireguard",
    // Kubernetes / Flannel / CNI networking
    "vxlan",
    "llc",
    "stp",
    "bridge",
    "br_netfilter",
    "veth",
    "tun",
    // Netfilter / iptables / nftables / ipset
    "nfnetlink",
    "nf_tables",
    "nft_compat",
    "nf_defrag_ipv4",
    "nf_defrag_ipv6",
    "nf_conntrack",
    "nf_nat",
    "x_tables",
    "ip_tables",
    "ip6_tables",
    "iptable_filter",
    "iptable_nat",
    "iptable_mangle",
    "iptable_raw",
    "ip6table_filter",
    "ip6table_nat",
    "ip6table_mangle",
    "ip_set",
    "ip_set_hash_ip",
    "ip_set_hash_net",
    "xt_MASQUERADE",
    "xt_REDIRECT",
    "xt_conntrack",
    "xt_comment",
    "xt_mark",
    "xt_addrtype",
    "xt_tcpudp",
    "xt_multiport",
    "xt_statistic",
    "xt_nat",
    "xt_set",
    "xt_limit",
    "xt_owner",
    "xt_recent",
    "xt_rpfilter",
    "xt_physdev",
    // Device-mapper / LUKS / dm-verity
    "dm-mod",
    "dm-crypt",
    "dm-verity",
];

/// Parsed Alpine `APKINDEX` package record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkRecord {
    pub package: String,
    pub version: String,
    pub filename: String,
    pub sha1_digest: [u8; 20],
    pub base_url: String,
    pub requires: Vec<String>,
    pub provides: Vec<String>,
}

/// A filesystem entry (regular file or symlink) ready to pack into CPIO or materialize into rootfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsEntry {
    pub path: String,
    pub mode: u32,
    pub data: Vec<u8>,
    pub link_target: String,
}

impl FsEntry {
    pub fn is_symlink(&self) -> bool {
        (self.mode & 0o170000) == S_IFLNK
    }

    pub fn to_extracted(&self) -> ExtractedEntry {
        ExtractedEntry {
            path: self.path.clone(),
            mode: self.mode & 0o777,
            is_file: !self.is_symlink(),
            is_symlink: self.is_symlink(),
            data: self.data.clone(),
            link_target: self.link_target.clone(),
        }
    }
}

/// Extracted kernel `vmlinuz` and dependency-ordered uncompressed `.ko` modules.
#[derive(Debug, Clone)]
pub struct KernelBundle {
    pub version: String,
    pub vmlinuz: Vec<u8>,
    pub modules: Vec<(String, Vec<u8>)>,
    pub requested_modules: Vec<String>,
    pub resolved_modules: Vec<String>,
    pub builtin_modules: Vec<String>,
    pub skipped_modules: Vec<String>,
    pub notes: Vec<String>,
}

impl KernelBundle {
    /// Return the subset of `candidates` actually present (either as `.ko` or built-in).
    pub fn available_modules(&self, candidates: &[&str]) -> Vec<String> {
        let mut present: BTreeSet<String> = BTreeSet::new();
        for m in &self.resolved_modules {
            present.insert(module_key(m));
        }
        for m in &self.builtin_modules {
            present.insert(module_key(m));
        }
        filter_available_gpu_modules(candidates, &present)
    }
}

/// Userspace binaries and libraries extracted from Alpine 3.21 for Hetzner x86_64 images.
#[derive(Debug, Clone)]
pub struct AlpineUserspace {
    pub busybox: Vec<u8>,
    pub curl: Vec<u8>,
    pub extra_files: Vec<FsEntry>,
}

fn read_der_tlv(input: &[u8]) -> BuildResult<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(BuildError::msg("truncated DER TLV"));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let n_octets = (len_byte & 0x7f) as usize;
        if n_octets == 0 || n_octets > 4 || input.len() < 2 + n_octets {
            return Err(BuildError::msg("invalid DER length encoding"));
        }
        let mut val: usize = 0;
        for &b in &input[2..2 + n_octets] {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + n_octets)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| BuildError::msg("DER length overflow"))?;
    if end > input.len() {
        return Err(BuildError::msg("DER value truncated"));
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

/// Extract PKCS#1 `RSAPublicKey` DER bytes from an X.509 `SubjectPublicKeyInfo` DER blob.
pub fn spki_der_to_pkcs1_rsa(spki: &[u8]) -> BuildResult<&[u8]> {
    let (seq_tag, seq_body, trailing) = read_der_tlv(spki)?;
    if seq_tag != 0x30 || !trailing.is_empty() {
        return Err(BuildError::msg("SPKI is not a single ASN.1 SEQUENCE"));
    }
    let (alg_tag, _alg_body, rest) = read_der_tlv(seq_body)?;
    if alg_tag != 0x30 {
        return Err(BuildError::msg("SPKI missing AlgorithmIdentifier SEQUENCE"));
    }
    let (bit_tag, bit_body, rest2) = read_der_tlv(rest)?;
    if bit_tag != 0x03 || !rest2.is_empty() || bit_body.len() < 2 || bit_body[0] != 0 {
        return Err(BuildError::msg(
            "SPKI missing valid subjectPublicKey BIT STRING",
        ));
    }
    let pkcs1 = &bit_body[1..];
    let (pk_tag, _, pk_trail) = read_der_tlv(pkcs1)?;
    if pk_tag != 0x30 || !pk_trail.is_empty() {
        return Err(BuildError::msg(
            "SPKI BIT STRING does not contain PKCS#1 RSAPublicKey",
        ));
    }
    Ok(pkcs1)
}

fn pinned_alpine_key(arch: &str) -> BuildResult<(&'static str, Vec<u8>)> {
    let (name, b64) = match arch {
        "x86_64" => (ALPINE_KEY_X86_64_NAME, ALPINE_KEY_X86_64_SPKI_B64),
        "aarch64" => (ALPINE_KEY_AARCH64_NAME, ALPINE_KEY_AARCH64_SPKI_B64),
        other => {
            return Err(BuildError::msg(format!(
                "no pinned Alpine 3.21 signing key for arch '{other}'"
            )));
        }
    };
    let spki = BASE64
        .decode(b64)
        .map_err(|e| BuildError::msg(format!("decode pinned Alpine SPKI key: {e}")))?;
    let pkcs1 = spki_der_to_pkcs1_rsa(&spki)?.to_vec();
    Ok((name, pkcs1))
}

/// Verify an Alpine `APKINDEX.tar.gz` byte buffer against a pinned RSA public key (`pkcs1_der`)
/// and return the authenticated `APKINDEX` text.
pub fn verify_apkindex_with_key(
    raw: &[u8],
    expected_key_name: &str,
    pkcs1_der: &[u8],
) -> BuildResult<String> {
    let streams = split_gzip_streams(raw, MAX_DECOMPRESSED_BYTES)?;
    if streams.len() != 2 {
        return Err(BuildError::msg(format!(
            "Alpine APKINDEX.tar.gz must contain exactly 2 gzip streams (signature + index), got {}",
            streams.len()
        )));
    }

    // Parse stream 0 tar to extract the single .SIGN.RSA.* or .SIGN.RSA256.* entry.
    let mut sig_name: Option<String> = None;
    let mut sig_bytes: Option<Vec<u8>> = None;
    {
        let mut archive = tar::Archive::new(Cursor::new(&streams[0].decompressed));
        let entries = archive
            .entries()
            .map_err(|e| BuildError::io("read APKINDEX signature tar", e))?;
        for entry_res in entries {
            let mut entry =
                entry_res.map_err(|e| BuildError::io("APKINDEX signature tar entry", e))?;
            let raw_path = entry
                .path()
                .map_err(|e| BuildError::io("APKINDEX signature path", e))?
                .to_string_lossy()
                .into_owned();
            let norm = validate_archive_path(&raw_path)?;
            if norm.is_empty() {
                continue;
            }
            if !entry.header().entry_type().is_file() {
                return Err(BuildError::msg(format!(
                    "unexpected non-file entry '{norm}' in APKINDEX signature stream"
                )));
            }
            if sig_name.is_some() {
                return Err(BuildError::msg(
                    "APKINDEX signature stream contains multiple entries",
                ));
            }
            let data = read_bounded(&mut entry, 8192, "APKINDEX signature")?;
            sig_name = Some(norm);
            sig_bytes = Some(data);
        }
    }

    let sig_name = sig_name
        .ok_or_else(|| BuildError::msg("APKINDEX signature stream contains no signature entry"))?;
    let sig_bytes = sig_bytes.unwrap_or_default();

    let (alg, key_name): (&dyn ring::signature::VerificationAlgorithm, &str) =
        if let Some(k) = sig_name.strip_prefix(".SIGN.RSA256.") {
            (&RSA_PKCS1_2048_8192_SHA256, k)
        } else if let Some(k) = sig_name.strip_prefix(".SIGN.RSA.") {
            (&RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, k)
        } else {
            return Err(BuildError::msg(format!(
                "unsupported APKINDEX signature entry '{sig_name}'"
            )));
        };

    if key_name != expected_key_name {
        return Err(BuildError::msg(format!(
            "APKINDEX signed by untrusted key '{key_name}' (expected '{expected_key_name}')"
        )));
    }

    let signed_payload = &raw[streams[1].raw_start..streams[1].raw_end];
    UnparsedPublicKey::new(alg, pkcs1_der)
        .verify(signed_payload, &sig_bytes)
        .map_err(|_| {
            BuildError::msg(format!(
                "APKINDEX RSA signature verification failed for key '{key_name}'"
            ))
        })?;

    // Signature verified! Extract APKINDEX text from stream 1.
    let mut index_text: Option<String> = None;
    {
        let mut archive = tar::Archive::new(Cursor::new(&streams[1].decompressed));
        let entries = archive
            .entries()
            .map_err(|e| BuildError::io("read APKINDEX tar", e))?;
        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| BuildError::io("APKINDEX tar entry", e))?;
            let raw_path = entry
                .path()
                .map_err(|e| BuildError::io("APKINDEX tar path", e))?
                .to_string_lossy()
                .into_owned();
            let norm = validate_archive_path(&raw_path)?;
            if norm == "APKINDEX" && entry.header().entry_type().is_file() {
                let raw_txt = read_bounded(&mut entry, 64 * 1024 * 1024, "APKINDEX")?;
                index_text = Some(String::from_utf8_lossy(&raw_txt).into_owned());
                break;
            }
        }
    }

    index_text.ok_or_else(|| BuildError::msg("Alpine APKINDEX.tar.gz contains no APKINDEX entry"))
}

/// Verify an Alpine 3.21 `APKINDEX.tar.gz` byte buffer against the pinned key for `arch`.
pub fn verify_apkindex_bytes(raw: &[u8], arch: &str) -> BuildResult<String> {
    let (key_name, pkcs1_der) = pinned_alpine_key(arch)?;
    verify_apkindex_with_key(raw, key_name, &pkcs1_der)
}

/// Strip version constraint operators (`=`, `<`, `>`, `~`) from an Alpine dependency/provide token.
pub fn strip_version_spec(spec: &str) -> &str {
    spec.split(['=', '<', '>', '~']).next().unwrap_or(spec)
}

/// Parse Alpine `APKINDEX` text into a `package_name -> ApkRecord` map.
pub fn parse_apkindex(text: &str, base_url: &str) -> BTreeMap<String, ApkRecord> {
    let mut records = BTreeMap::new();
    for block in text.trim().split("\n\n") {
        let mut pkg: Option<&str> = None;
        let mut ver: Option<&str> = None;
        let mut chk: Option<&str> = None;
        let mut reqs: Vec<String> = Vec::new();
        let mut provs: Vec<String> = Vec::new();
        for line in block.lines() {
            if let Some((k, v)) = line.split_once(':') {
                match k {
                    "P" => pkg = Some(v),
                    "V" => ver = Some(v),
                    "C" => chk = Some(v),
                    "D" => reqs = v.split_whitespace().map(str::to_string).collect(),
                    "p" => provs = v.split_whitespace().map(str::to_string).collect(),
                    _ => {}
                }
            }
        }
        if let (Some(p), Some(v), Some(c)) = (pkg, ver, chk)
            && let Some(b64) = c.strip_prefix("Q1")
            && let Ok(raw) = BASE64.decode(b64)
            && raw.len() == 20
        {
            let mut sha1_digest = [0u8; 20];
            sha1_digest.copy_from_slice(&raw);
            records.insert(
                p.to_string(),
                ApkRecord {
                    package: p.to_string(),
                    version: v.to_string(),
                    filename: format!("{p}-{v}.apk"),
                    sha1_digest,
                    base_url: base_url.to_string(),
                    requires: reqs,
                    provides: provs,
                },
            );
        }
    }
    records
}

/// Download (with caching), cryptographically verify against pinned Alpine 3.21 RSA keys,
/// and parse `APKINDEX.tar.gz` for `(arch, repo)`.
pub fn load_alpine_index(
    cache: &Path,
    arch: &str,
    repo: &str,
) -> BuildResult<BTreeMap<String, ApkRecord>> {
    let base_url = format!("{ALPINE_BASE}/{repo}/{arch}/");
    let filename = if repo == "main" && arch == "x86_64" {
        "APKINDEX.tar.gz".to_string()
    } else {
        format!("{repo}-{arch}-APKINDEX.tar.gz")
    };
    let index_path = fetch_url(
        &format!("{base_url}APKINDEX.tar.gz"),
        &cache.join("alpine").join(filename),
        None,
        USER_AGENT,
    )?;

    let raw = read_file_capped(&index_path, MAX_COMPRESSED_ARCHIVE_BYTES)?;
    let text = match verify_apkindex_bytes(&raw, arch) {
        Ok(t) => t,
        Err(err) => {
            let _ = fs::remove_file(&index_path);
            return Err(err);
        }
    };
    Ok(parse_apkindex(&text, &base_url))
}

/// Fetch and fully verify (control SHA-1 + `.PKGINFO` `datahash` SHA-256 + stream structure)
/// an Alpine `.apk` package against its authenticated `APKINDEX` record.
pub fn fetch_apk(
    cache: &Path,
    index: &BTreeMap<String, ApkRecord>,
    pkg_name: &str,
) -> BuildResult<PathBuf> {
    let rec = index.get(pkg_name).ok_or_else(|| {
        BuildError::msg(format!("package '{pkg_name}' not found in Alpine APKINDEX"))
    })?;
    let base_url = if rec.base_url.is_empty() {
        format!("{ALPINE_BASE}/main/x86_64/")
    } else {
        rec.base_url.clone()
    };
    let apk_dir = if base_url.contains("/aarch64/") {
        cache.join("alpine").join("aarch64")
    } else {
        cache.join("alpine")
    };
    let dest = apk_dir.join(&rec.filename);
    let apk = fetch_url(
        &format!("{base_url}{}", rec.filename),
        &dest,
        None,
        USER_AGENT,
    )?;
    let raw = read_file_capped(&apk, MAX_COMPRESSED_ARCHIVE_BYTES)?;
    if let Err(err) = verify_apk_bytes(&raw, Some(&rec.sha1_digest), &rec.filename) {
        let _ = fs::remove_file(&apk);
        return Err(err);
    }
    Ok(apk)
}

/// Fetch, cryptographically authenticate (control SHA-1 + `datahash` SHA-256), and extract
/// matching entries from an Alpine `.apk` without a TOCTOU re-read window.
pub fn fetch_and_extract_apk<P>(
    cache: &Path,
    index: &BTreeMap<String, ApkRecord>,
    pkg_name: &str,
    predicate: P,
) -> BuildResult<BTreeMap<String, ExtractedEntry>>
where
    P: Fn(&str, bool, bool) -> bool,
{
    let rec = index.get(pkg_name).ok_or_else(|| {
        BuildError::msg(format!("package '{pkg_name}' not found in Alpine APKINDEX"))
    })?;
    let base_url = if rec.base_url.is_empty() {
        format!("{ALPINE_BASE}/main/x86_64/")
    } else {
        rec.base_url.clone()
    };
    let apk_dir = if base_url.contains("/aarch64/") {
        cache.join("alpine").join("aarch64")
    } else {
        cache.join("alpine")
    };
    let dest = apk_dir.join(&rec.filename);
    let apk = fetch_url(
        &format!("{base_url}{}", rec.filename),
        &dest,
        None,
        USER_AGENT,
    )?;
    let raw = read_file_capped(&apk, MAX_COMPRESSED_ARCHIVE_BYTES)?;
    let (_, data_tar) = match verify_apk_bytes(&raw, Some(&rec.sha1_digest), &rec.filename) {
        Ok(v) => v,
        Err(err) => {
            let _ = fs::remove_file(&apk);
            return Err(err);
        }
    };
    extract_from_tar_bytes(&data_tar, &rec.filename, predicate)
}

/// Resolve the transitive `so:` shared-library closure for `initial_packages`, preferring `main`
/// providers over `community` providers and stripping `=<>~` version specs.
pub fn resolve_so_closure(
    initial_packages: &[String],
    main_idx: &BTreeMap<String, ApkRecord>,
    community_idx: &BTreeMap<String, ApkRecord>,
) -> BuildResult<Vec<String>> {
    // Build provider table: community first, then main so main always wins on ties.
    let mut providers: BTreeMap<String, String> = BTreeMap::new();
    for source in [community_idx, main_idx] {
        for rec in source.values() {
            for prov in &rec.provides {
                if prov.starts_with("so:") {
                    let key = strip_version_spec(prov).to_string();
                    providers.insert(key, rec.package.clone());
                }
            }
        }
    }

    let lookup = |name: &str| -> Option<&ApkRecord> {
        main_idx.get(name).or_else(|| community_idx.get(name))
    };

    let mut stack: Vec<String> = initial_packages.to_vec();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut resolved: Vec<String> = Vec::new();

    while let Some(pkg) = stack.pop() {
        if !seen.insert(pkg.clone()) {
            continue;
        }
        let rec = lookup(&pkg).ok_or_else(|| {
            BuildError::msg(format!(
                "package '{pkg}' not found in Alpine main/community indexes"
            ))
        })?;
        resolved.push(pkg.clone());
        for dep in &rec.requires {
            let base_dep = strip_version_spec(dep);
            if base_dep.starts_with("so:") {
                let provider = providers.get(base_dep).ok_or_else(|| {
                    BuildError::msg(format!("cannot resolve {dep} required by {pkg}"))
                })?;
                if !seen.contains(provider) {
                    stack.push(provider.clone());
                }
            } else if base_dep == "qemu" && !seen.contains("qemu") {
                stack.push("qemu".to_string());
            }
        }
    }
    Ok(resolved)
}

/// Extracted VM runtime files plus the list of GPU firmware packages that actually contributed
/// files under `lib/firmware/`.
#[derive(Debug, Clone)]
pub struct VmRuntimeBundle {
    pub files: Vec<FsEntry>,
    pub bundled_gpu_firmware: Vec<String>,
    pub qemu_version: Option<String>,
    pub firmware_version: Option<String>,
}

/// Resolve and extract Alpine QEMU/KVM, `qemu-img`, UEFI firmware (OVMF / AAVMF + symlink),
/// and optional GPU firmware packages with their full `so:` musl library closure.
/// Every `.apk` is re-verified (control SHA-1 + `datahash` SHA-256) on read.
pub fn vm_files(
    cache: &Path,
    main_idx: &BTreeMap<String, ApkRecord>,
    arch: &str,
    with_gpu_drivers: bool,
) -> BuildResult<Vec<FsEntry>> {
    Ok(vm_files_with_meta(cache, main_idx, arch, with_gpu_drivers)?.files)
}

/// Same as [`vm_files`], also returning the exact list of GPU firmware packages whose firmware
/// files were actually extracted and bundled.
pub fn vm_files_with_meta(
    cache: &Path,
    main_idx: &BTreeMap<String, ApkRecord>,
    arch: &str,
    with_gpu_drivers: bool,
) -> BuildResult<VmRuntimeBundle> {
    let community_idx = load_alpine_index(cache, arch, "community")?;
    let mut merged = community_idx.clone();
    for (k, v) in main_idx {
        merged.insert(k.clone(), v.clone());
    }

    let emulator = format!("qemu-system-{arch}");
    let mut packages = vec![emulator.clone(), "qemu-img".to_string()];
    let (fw_pkg, firmware) = if arch == "x86_64" {
        packages.push("ovmf".to_string());
        ("ovmf", "usr/share/OVMF/OVMF_CODE.fd")
    } else {
        packages.push("aavmf".to_string());
        packages.push("qemu-hw-display-virtio-gpu".to_string());
        packages.push("qemu-hw-display-virtio-gpu-pci".to_string());
        ("aavmf", "usr/share/AAVMF/QEMU_EFI.fd")
    };
    let qemu_version = merged.get(&emulator).map(|r| r.version.clone());
    let firmware_version = merged.get(fw_pkg).map(|r| r.version.clone());
    let requested_gpu_fw: Vec<&'static str> = if with_gpu_drivers {
        gpu_firmware_for_arch(arch)
    } else {
        Vec::new()
    };
    for &fw in &requested_gpu_fw {
        if merged.contains_key(fw) {
            packages.push(fw.to_string());
        }
    }

    let resolved_pkgs = resolve_so_closure(&packages, main_idx, &community_idx)?;
    let bin_emulator = format!("usr/bin/{emulator}");
    let bin_qemu_img = "usr/bin/qemu-img";

    let mut files: BTreeMap<String, FsEntry> = BTreeMap::new();
    let mut fw_with_files: BTreeSet<String> = BTreeSet::new();
    for pkg in resolved_pkgs {
        let members = fetch_and_extract_apk(cache, &merged, &pkg, |n, is_file, is_symlink| {
            (is_file || is_symlink)
                && (n == bin_emulator
                    || n == bin_qemu_img
                    || n == firmware
                    || n.starts_with("usr/share/qemu/")
                    || n.starts_with("usr/share/OVMF/")
                    || n.starts_with("usr/share/AAVMF/")
                    || n.starts_with("usr/lib/qemu/")
                    || n.starts_with("lib/firmware/")
                    || ((n.starts_with("usr/lib/") || n.starts_with("lib/")) && n.contains(".so")))
        })?;

        let mut contributed_fw = false;
        for (name, entry) in members {
            if name.starts_with("lib/firmware/") {
                contributed_fw = true;
            }
            let mode = if entry.is_symlink {
                S_IFLNK | 0o777
            } else if (entry.mode & 0o111) != 0 {
                S_IFREG | 0o755
            } else {
                S_IFREG | 0o644
            };
            files.insert(
                name.clone(),
                FsEntry {
                    path: name,
                    mode,
                    data: entry.data,
                    link_target: entry.link_target,
                },
            );
        }
        if contributed_fw && requested_gpu_fw.contains(&pkg.as_str()) {
            fw_with_files.insert(pkg);
        }
    }

    for req in [bin_emulator.as_str(), bin_qemu_img, firmware] {
        if !files.contains_key(req) {
            return Err(BuildError::msg(format!("missing VM runtime file: {req}")));
        }
    }
    if arch == "aarch64" {
        files.insert(
            "usr/share/qemu-efi-aarch64/QEMU_EFI.fd".to_string(),
            FsEntry {
                path: "usr/share/qemu-efi-aarch64/QEMU_EFI.fd".to_string(),
                mode: S_IFLNK | 0o777,
                data: Vec::new(),
                link_target: "../AAVMF/QEMU_EFI.fd".to_string(),
            },
        );
    }

    let bundled_gpu_firmware: Vec<String> = requested_gpu_fw
        .into_iter()
        .filter(|fw| fw_with_files.contains(*fw))
        .map(str::to_string)
        .collect();

    Ok(VmRuntimeBundle {
        files: files.into_values().collect(),
        bundled_gpu_firmware,
        qemu_version,
        firmware_version,
    })
}

/// Normalize a kernel module filename or name (`crc32c-generic.ko.gz` -> `crc32c_generic`).
pub fn module_key(file_name: &str) -> String {
    let mut base = file_name.rsplit('/').next().unwrap_or(file_name);
    for suffix in [".zst", ".gz", ".xz", ".ko"] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            base = stripped;
        }
    }
    base.replace('-', "_")
}

/// Parse a `modules.dep` file into `(key -> uncompressed .ko filename, key -> dependency keys)`.
pub fn parse_modules_dep(text: &str) -> (BTreeMap<String, String>, BTreeMap<String, Vec<String>>) {
    let mut files = BTreeMap::new();
    let mut deps = BTreeMap::new();
    for line in text.lines() {
        let Some((target, needs)) = line.split_once(':') else {
            continue;
        };
        let target = target.trim();
        let key = module_key(target);
        let mut raw_name = target.rsplit('/').next().unwrap_or(target);
        for comp in [".gz", ".xz", ".zst"] {
            if let Some(stripped) = raw_name.strip_suffix(comp) {
                raw_name = stripped;
            }
        }
        files.insert(key.clone(), raw_name.to_string());
        deps.insert(key, needs.split_whitespace().map(module_key).collect());
    }
    (files, deps)
}

/// Topologically resolve `requested` modules (dependencies first), returning `(order, missing, built_in)`.
pub fn resolve_modules(
    requested: &[&str],
    files: &BTreeMap<String, String>,
    deps: &BTreeMap<String, Vec<String>>,
    builtin: &BTreeSet<String>,
) -> BuildResult<(Vec<String>, Vec<String>, Vec<String>)> {
    let mut order = Vec::new();
    let mut missing = Vec::new();
    let mut built_in = Vec::new();
    let mut seen = BTreeSet::new();

    fn visit(
        key: &str,
        files: &BTreeMap<String, String>,
        deps: &BTreeMap<String, Vec<String>>,
        builtin: &BTreeSet<String>,
        seen: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) -> BuildResult<()> {
        if !seen.insert(key.to_string()) {
            return Ok(());
        }
        if let Some(dep_list) = deps.get(key) {
            for dep in dep_list {
                if files.contains_key(dep) {
                    visit(dep, files, deps, builtin, seen, order)?;
                } else if !builtin.contains(dep) {
                    return Err(BuildError::msg(format!(
                        "kernel module {key} depends on {dep}, which is missing"
                    )));
                }
            }
        }
        order.push(key.to_string());
        Ok(())
    }

    for &name in requested {
        let key = module_key(name);
        if builtin.contains(&key) {
            built_in.push(name.to_string());
        } else if files.contains_key(&key) {
            visit(&key, files, deps, builtin, &mut seen, &mut order)?;
        } else {
            missing.push(name.to_string());
        }
    }
    Ok((order, missing, built_in))
}

/// Decompress a `.ko.{gz,xz,zst}` or pass through an uncompressed `.ko`.
pub fn decompress_ko(name: &str, data: &[u8]) -> BuildResult<Vec<u8>> {
    if name.ends_with(".gz") {
        decompress_gzip(data)
    } else if name.ends_with(".xz") {
        decompress_xz(data)
    } else if name.ends_with(".zst") {
        decompress_zst(data)
    } else {
        Ok(data.to_vec())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AlpineKernelCacheMeta {
    arch: String,
    version: String,
    apk_ctrl_sha1: String,
    vmlinuz_sha256: String,
    modules_dep_sha256: String,
    modules_builtin_sha256: String,
    ko_sha256: BTreeMap<String, String>,
}

/// Load Alpine `linux-lts` kernel and resolve Hetzner + KVM/VFIO (+ optional GPU) modules.
pub fn load_alpine_kernel(
    cache: &Path,
    index: &BTreeMap<String, ApkRecord>,
    arch: &str,
    with_gpu_drivers: bool,
) -> BuildResult<KernelBundle> {
    let mut requested: Vec<&str> = HETZNER_MODULES.to_vec();
    requested.extend_from_slice(KVM_MODULES_COMMON);
    if arch == "x86_64" {
        requested.extend_from_slice(KVM_MODULES_X86);
    }
    if with_gpu_drivers {
        requested.extend(gpu_modules_for_arch(arch));
    }
    load_alpine_kernel_for_modules(cache, index, arch, &requested, true)
}

/// Load Alpine `linux-lts` kernel and resolve an arbitrary list of requested modules.
/// All cached extracted files (`vmlinuz-lts`, `modules.dep`, `modules.builtin`, `.ko`) are bound
/// to a SHA-256 manifest tied to the verified `linux-lts` APK digest and re-verified on every hit.
pub fn load_alpine_kernel_for_modules(
    cache: &Path,
    index: &BTreeMap<String, ApkRecord>,
    arch: &str,
    requested: &[&str],
    require_vm_modules: bool,
) -> BuildResult<KernelBundle> {
    let rec = index
        .get("linux-lts")
        .ok_or_else(|| BuildError::msg("linux-lts missing from Alpine APKINDEX"))?;
    let apk_ctrl_hex = hex_encode(&rec.sha1_digest);

    let kdir = cache.join(format!("kernel-{arch}"));
    let ko_dir = kdir.join(&rec.version).join("ko");
    fs::create_dir_all(&ko_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", ko_dir.display()), e))?;

    let vmlinuz_path = kdir.join("vmlinuz-lts");
    let dep_path = kdir.join("modules.dep");
    let builtin_path = kdir.join("modules.builtin");
    let meta_path = kdir.join("cache-meta.json");

    let mut meta: Option<AlpineKernelCacheMeta> = fs::read_to_string(&meta_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    let core_cache_valid = meta.as_ref().is_some_and(|m| {
        m.arch == arch
            && m.version == rec.version
            && m.apk_ctrl_sha1 == apk_ctrl_hex
            && vmlinuz_path.is_file()
            && dep_path.is_file()
            && builtin_path.is_file()
            && sha256_file(&vmlinuz_path).ok().as_deref() == Some(m.vmlinuz_sha256.as_str())
            && sha256_file(&dep_path).ok().as_deref() == Some(m.modules_dep_sha256.as_str())
            && sha256_file(&builtin_path).ok().as_deref() == Some(m.modules_builtin_sha256.as_str())
    });

    let mut verified_apk_tar: Option<Vec<u8>> = None;
    let load_verified_apk_tar = |slot: &mut Option<Vec<u8>>| -> BuildResult<()> {
        if slot.is_none() {
            let apk = fetch_apk(cache, index, "linux-lts")?;
            let raw = read_file_capped(&apk, MAX_COMPRESSED_ARCHIVE_BYTES)?;
            let (_, data_tar) = match verify_apk_bytes(&raw, Some(&rec.sha1_digest), &rec.filename)
            {
                Ok(v) => v,
                Err(err) => {
                    let _ = fs::remove_file(&apk);
                    return Err(err);
                }
            };
            *slot = Some(data_tar);
        }
        Ok(())
    };

    let mut meta = if core_cache_valid {
        meta.take().unwrap()
    } else {
        log(&format!(
            "extracting vmlinuz-lts and module index from linux-lts {} ({arch})",
            rec.version
        ));
        load_verified_apk_tar(&mut verified_apk_tar)?;
        let data_tar = verified_apk_tar.as_deref().unwrap_or(&[]);
        let found = extract_from_tar_bytes(data_tar, &rec.filename, |n, is_file, _| {
            is_file
                && (n == "boot/vmlinuz-lts"
                    || n.ends_with("/modules.dep")
                    || n.ends_with("/modules.builtin"))
        })?;
        let vmlinuz = found
            .get("boot/vmlinuz-lts")
            .ok_or_else(|| BuildError::msg("linux-lts APK has no boot/vmlinuz-lts"))?;
        let dep_entry = found
            .iter()
            .find(|(k, _)| k.ends_with("/modules.dep"))
            .ok_or_else(|| BuildError::msg("linux-lts APK has no modules.dep"))?;
        let builtin_bytes = found
            .iter()
            .find(|(k, _)| k.ends_with("/modules.builtin"))
            .map(|(_, v)| v.data.as_slice())
            .unwrap_or(&[]);

        write_atomic(&vmlinuz_path, &vmlinuz.data)?;
        write_atomic(&dep_path, &dep_entry.1.data)?;
        write_atomic(&builtin_path, builtin_bytes)?;

        let new_meta = AlpineKernelCacheMeta {
            arch: arch.to_string(),
            version: rec.version.clone(),
            apk_ctrl_sha1: apk_ctrl_hex.clone(),
            vmlinuz_sha256: sha256_bytes(&vmlinuz.data),
            modules_dep_sha256: sha256_bytes(&dep_entry.1.data),
            modules_builtin_sha256: sha256_bytes(builtin_bytes),
            ko_sha256: BTreeMap::new(),
        };
        let body = serde_json::to_string_pretty(&new_meta)
            .map_err(|e| BuildError::json("serialize kernel cache-meta.json", e))?;
        write_atomic(&meta_path, format!("{body}\n").as_bytes())?;
        new_meta
    };

    let dep_text =
        fs::read_to_string(&dep_path).map_err(|e| BuildError::io("read modules.dep", e))?;
    let builtin_text = fs::read_to_string(&builtin_path).unwrap_or_default();
    let (files, deps) = parse_modules_dep(&dep_text);
    let builtin: BTreeSet<String> = builtin_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(module_key)
        .collect();

    let (order, missing, built_in) = resolve_modules(requested, &files, &deps, &builtin)?;

    if require_vm_modules {
        let mut required: BTreeSet<&str> = KVM_MODULES_COMMON.iter().copied().collect();
        if arch == "x86_64" {
            for &m in KVM_MODULES_X86 {
                required.insert(m);
            }
        } else {
            required.remove("kvm");
        }
        let missing_req: Vec<String> = missing
            .iter()
            .filter(|m| required.contains(m.as_str()))
            .cloned()
            .collect();
        if !missing_req.is_empty() {
            return Err(BuildError::msg(format!(
                "linux-lts lacks VM drivers: {missing_req:?}"
            )));
        }
    }

    // Verify cached .ko files against meta.ko_sha256; re-extract any missing or mismatched module.
    let needed: BTreeSet<String> = order
        .iter()
        .filter(|k| {
            let fname = &files[*k];
            let ko_path = ko_dir.join(fname);
            match meta.ko_sha256.get(fname) {
                Some(expected) if ko_path.is_file() => {
                    sha256_file(&ko_path).ok().as_deref() != Some(expected.as_str())
                }
                _ => true,
            }
        })
        .cloned()
        .collect();

    if !needed.is_empty() {
        log(&format!(
            "extracting {} kernel modules from linux-lts {} ({arch})",
            needed.len(),
            rec.version
        ));
        load_verified_apk_tar(&mut verified_apk_tar)?;
        let data_tar = verified_apk_tar.as_deref().unwrap_or(&[]);
        let extracted = extract_from_tar_bytes(data_tar, &rec.filename, |n, is_file, _| {
            if !is_file || !n.starts_with("lib/modules/") {
                return false;
            }
            let base = n.rsplit('/').next().unwrap_or(n);
            let is_ko = base.ends_with(".ko")
                || base.ends_with(".ko.gz")
                || base.ends_with(".ko.xz")
                || base.ends_with(".ko.zst");
            is_ko && needed.contains(&module_key(n))
        })?;
        for (name, entry) in extracted {
            let key = module_key(&name);
            let plain = decompress_ko(&name, &entry.data)?;
            if !plain.starts_with(b"\x7fELF") {
                return Err(BuildError::msg(format!(
                    "decompressed module {name} is not an ELF object"
                )));
            }
            let fname = &files[&key];
            write_atomic(&ko_dir.join(fname), &plain)?;
            meta.ko_sha256.insert(fname.clone(), sha256_bytes(&plain));
        }
        let body = serde_json::to_string_pretty(&meta)
            .map_err(|e| BuildError::json("serialize kernel cache-meta.json", e))?;
        write_atomic(&meta_path, format!("{body}\n").as_bytes())?;
    }

    let mut modules = Vec::with_capacity(order.len());
    for key in &order {
        let fname = &files[key];
        let ko_path = ko_dir.join(fname);
        if !ko_path.is_file() {
            return Err(BuildError::msg(format!(
                "resolved module {fname} was not extracted into {}",
                ko_dir.display()
            )));
        }
        let data = fs::read(&ko_path)
            .map_err(|e| BuildError::io(format!("read {}", ko_path.display()), e))?;
        let expected_sha = meta
            .ko_sha256
            .get(fname)
            .ok_or_else(|| BuildError::msg(format!("missing cache digest for module {fname}")))?;
        if sha256_bytes(&data) != *expected_sha {
            return Err(BuildError::msg(format!(
                "cached module {} failed SHA-256 verification",
                ko_path.display()
            )));
        }
        if !data.starts_with(b"\x7fELF") {
            return Err(BuildError::msg(format!(
                "cached module {} is not a raw ELF .ko",
                ko_path.display()
            )));
        }
        modules.push((fname.clone(), data));
    }

    let mut notes = vec![format!(
        "kernel: Alpine linux-lts {} ({arch}), {} raw .ko modules resolved",
        rec.version,
        modules.len()
    )];
    if !built_in.is_empty() {
        notes.push(format!("built-in modules: {}", built_in.join(", ")));
    }
    if !missing.is_empty() {
        notes.push(format!(
            "optional aliases not in package (skipped): {}",
            missing.join(", ")
        ));
    }

    let vmlinuz =
        fs::read(&vmlinuz_path).map_err(|e| BuildError::io("read cached vmlinuz-lts", e))?;
    Ok(KernelBundle {
        version: rec.version.clone(),
        vmlinuz,
        modules,
        requested_modules: requested.iter().map(|s| (*s).to_string()).collect(),
        resolved_modules: order,
        builtin_modules: built_in,
        skipped_modules: missing,
        notes,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct UserspaceCacheMeta {
    busybox_apk_sha1: String,
    busybox_sha256: String,
    curl_apk_sha1: String,
    curl_sha256: String,
}

/// Extract Alpine 3.21 x86_64 BusyBox, curl, musl, TLS certs, iptables, dosfstools, e2fsprogs.
pub fn ensure_alpine_userspace(
    cache: &Path,
    index: &BTreeMap<String, ApkRecord>,
) -> BuildResult<AlpineUserspace> {
    let meta_path = cache.join("userspace-x86_64-meta.json");
    let mut meta: UserspaceCacheMeta = fs::read_to_string(&meta_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mut meta_dirty = false;

    let bb_rec = index
        .get("busybox-static")
        .ok_or_else(|| BuildError::msg("busybox-static missing from Alpine APKINDEX"))?;
    let bb_apk_sha1 = hex_encode(&bb_rec.sha1_digest);
    let bb_cache = cache.join("busybox-x86_64");
    let bb_valid = bb_cache.is_file()
        && meta.busybox_apk_sha1 == bb_apk_sha1
        && sha256_file(&bb_cache).ok().as_deref() == Some(meta.busybox_sha256.as_str());
    if !bb_valid {
        let found = fetch_and_extract_apk(cache, index, "busybox-static", |n, is_file, _| {
            is_file && n == "bin/busybox.static"
        })?;
        let entry = found
            .get("bin/busybox.static")
            .ok_or_else(|| BuildError::msg("busybox-static APK missing bin/busybox.static"))?;
        write_atomic(&bb_cache, &entry.data)?;
        set_mode(&bb_cache, 0o755)?;
        meta.busybox_apk_sha1 = bb_apk_sha1;
        meta.busybox_sha256 = sha256_bytes(&entry.data);
        meta_dirty = true;
    }
    verify_elf_x86_64(&bb_cache, "busybox-static")?;

    let curl_rec = index
        .get("curl")
        .ok_or_else(|| BuildError::msg("curl missing from Alpine APKINDEX"))?;
    let curl_apk_sha1 = hex_encode(&curl_rec.sha1_digest);
    let curl_cache = cache.join("curl-x86_64");
    let curl_valid = curl_cache.is_file()
        && meta.curl_apk_sha1 == curl_apk_sha1
        && sha256_file(&curl_cache).ok().as_deref() == Some(meta.curl_sha256.as_str());
    if !curl_valid {
        let found = fetch_and_extract_apk(cache, index, "curl", |n, is_file, _| {
            is_file && (n == "usr/bin/curl" || n == "bin/curl")
        })?;
        let entry = found
            .values()
            .next()
            .ok_or_else(|| BuildError::msg("curl APK missing curl binary"))?;
        write_atomic(&curl_cache, &entry.data)?;
        set_mode(&curl_cache, 0o755)?;
        meta.curl_apk_sha1 = curl_apk_sha1;
        meta.curl_sha256 = sha256_bytes(&entry.data);
        meta_dirty = true;
    }
    verify_elf_x86_64(&curl_cache, "curl")?;

    if meta_dirty {
        let body = serde_json::to_string_pretty(&meta)
            .map_err(|e| BuildError::json("serialize userspace meta", e))?;
        write_atomic(&meta_path, format!("{body}\n").as_bytes())?;
    }

    const IPT_PKGS: &[&str] = &[
        "musl",
        "libcurl",
        "libssl3",
        "libcrypto3",
        "nghttp2-libs",
        "brotli-libs",
        "zstd-libs",
        "libidn2",
        "libunistring",
        "libpsl",
        "c-ares",
        "zlib",
        "ca-certificates-bundle",
        "libmnl",
        "libnftnl",
        "libip4tc",
        "libip6tc",
        "libxtables",
        "iptables-legacy",
        "iptables",
        "util-linux-misc",
        "dosfstools",
        "e2fsprogs",
        "e2fsprogs-libs",
        "libblkid",
        "libeconf",
        "libuuid",
        "libcom_err",
    ];

    let mut extra_map: BTreeMap<String, FsEntry> = BTreeMap::new();
    for &pkg in IPT_PKGS {
        if !index.contains_key(pkg) {
            continue;
        }
        let members =
            fetch_and_extract_apk(cache, index, pkg, |n, is_file, is_symlink| match pkg {
                "util-linux-misc" => {
                    is_file
                        && matches!(
                            n,
                            "usr/bin/ipcmk" | "usr/bin/ipcrm" | "usr/bin/ipcs" | "usr/bin/nsenter"
                        )
                }
                "dosfstools" => {
                    (is_file || is_symlink)
                        && matches!(
                            n,
                            "sbin/mkfs.fat"
                                | "sbin/mkfs.vfat"
                                | "usr/sbin/mkfs.fat"
                                | "usr/sbin/mkfs.vfat"
                        )
                }
                "e2fsprogs" => {
                    (is_file || is_symlink)
                        && matches!(
                            n,
                            "sbin/mke2fs"
                                | "sbin/mkfs.ext4"
                                | "usr/sbin/mke2fs"
                                | "usr/sbin/mkfs.ext4"
                        )
                }
                _ => {
                    (is_file || is_symlink)
                        && (n.starts_with("lib/")
                            || n.starts_with("usr/lib/")
                            || n.starts_with("etc/ssl/")
                            || n.starts_with("sbin/xtables")
                            || n.starts_with("usr/sbin/xtables")
                            || n.contains("libxt_")
                            || n.contains("libipt_")
                            || n.contains("libip6t_"))
                }
            })?;

        for (name, entry) in members {
            let mode = if entry.is_symlink {
                S_IFLNK | 0o777
            } else if (entry.mode & 0o111) != 0 || name.ends_with(".so") {
                S_IFREG | 0o755
            } else {
                S_IFREG | 0o644
            };
            extra_map.insert(
                name.clone(),
                FsEntry {
                    path: name,
                    mode,
                    data: entry.data,
                    link_target: entry.link_target,
                },
            );
        }
    }

    Ok(AlpineUserspace {
        busybox: fs::read(&bb_cache).map_err(|e| BuildError::io("read busybox cache", e))?,
        curl: fs::read(&curl_cache).map_err(|e| BuildError::io("read curl cache", e))?,
        extra_files: extra_map.into_values().collect(),
    })
}

/// Return KVM/VFIO kernel modules list for the normalized target arch (`x86_64` or `aarch64`).
pub fn kvm_modules_for_arch(arch: &str) -> Vec<&'static str> {
    if arch == "x86_64" {
        vec![
            "kvm",
            "kvm_intel",
            "kvm_amd",
            "vhost_net",
            "vfio",
            "vfio_iommu_type1",
            "vfio_pci",
        ]
    } else {
        KVM_MODULES_COMMON.to_vec()
    }
}

pub fn render_kvm_modules_conf(arch: &str) -> Vec<u8> {
    let mods = kvm_modules_for_arch(arch);
    format!(
        "# Autoload KVM virtualization and VFIO passthrough kernel modules\n{}\n",
        mods.join("\n")
    )
    .into_bytes()
}

pub fn render_kvm_modprobe_conf(arch: &str) -> Vec<u8> {
    let mut lines = vec!["# KVM and VFIO defaults for Kiri Linux nodes"];
    if arch == "x86_64" {
        lines.push("options kvm ignore_msrs=1 report_ignored_msrs=0");
    }
    lines.push("softdep vfio_pci pre: vfio vfio_iommu_type1");
    format!("{}\n", lines.join("\n")).into_bytes()
}

/// Render `/etc/modules-load.d/kiri-gpu.conf` containing ONLY actually available GPU modules.
pub fn render_gpu_modules_conf(available_modules: &[String]) -> Vec<u8> {
    let body = if available_modules.is_empty() {
        String::new()
    } else {
        format!("{}\n", available_modules.join("\n"))
    };
    format!("# Opt-in open GPU kernel modules for #observe/gpus telemetry and passthrough\n{body}")
        .into_bytes()
}

/// Render `/etc/kiri/gpu-drivers.conf` tracking both requested and actually available GPU drivers.
pub fn render_gpu_drivers_conf(
    enabled: bool,
    requested_modules: &[&str],
    available_modules: &[String],
    firmware_packages: &[&str],
) -> Vec<u8> {
    let req = if enabled {
        requested_modules.join(",")
    } else {
        String::new()
    };
    let mods = if enabled {
        available_modules.join(",")
    } else {
        String::new()
    };
    let fw = if enabled {
        firmware_packages.join(",")
    } else {
        String::new()
    };
    format!(
        "# Kiri Linux GPU driver hook metadata for #observe/gpus\n\
         enabled={}\n\
         requested_modules={req}\n\
         modules={mods}\n\
         firmware_packages={fw}\n",
        if enabled { "true" } else { "false" }
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compress_gzip_bytes;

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

    #[test]
    fn pinned_alpine_keys_decode_to_valid_pkcs1() {
        for arch in ["x86_64", "aarch64"] {
            let (name, pkcs1) = pinned_alpine_key(arch).unwrap();
            assert!(name.ends_with(".rsa.pub"));
            assert!(pkcs1.len() > 500);
            assert_eq!(pkcs1[0], 0x30);
        }
    }

    #[test]
    fn apkindex_rejects_tampered_bytes_and_wrong_stream_count() {
        let sig_tar = make_tar_bytes(&[(
            &format!(".SIGN.RSA.{ALPINE_KEY_X86_64_NAME}"),
            &[0x42u8; 512],
        )]);
        let idx_tar = make_tar_bytes(&[("APKINDEX", b"P:musl\nV:1.2.5\n")]);
        let sig_gz = compress_gzip_bytes(&sig_tar, 6, 0, None).unwrap();
        let idx_gz = compress_gzip_bytes(&idx_tar, 6, 0, None).unwrap();

        let mut fake = Vec::new();
        fake.extend_from_slice(&sig_gz);
        fake.extend_from_slice(&idx_gz);
        let err = verify_apkindex_bytes(&fake, "x86_64").unwrap_err();
        assert!(
            err.to_string()
                .contains("RSA signature verification failed")
        );

        // Wrong stream count (only 1 stream)
        let err1 = verify_apkindex_bytes(&idx_gz, "x86_64").unwrap_err();
        assert!(err1.to_string().contains("exactly 2 gzip streams"));

        // Wrong key name (aarch64 key used for x86_64)
        let wrong_key_tar = make_tar_bytes(&[(
            &format!(".SIGN.RSA.{ALPINE_KEY_AARCH64_NAME}"),
            &[0x42u8; 512],
        )]);
        let wrong_sig_gz = compress_gzip_bytes(&wrong_key_tar, 6, 0, None).unwrap();
        let mut wrong_key_apkindex = Vec::new();
        wrong_key_apkindex.extend_from_slice(&wrong_sig_gz);
        wrong_key_apkindex.extend_from_slice(&idx_gz);
        let err_key = verify_apkindex_bytes(&wrong_key_apkindex, "x86_64").unwrap_err();
        assert!(err_key.to_string().contains("untrusted key"));
    }

    #[test]
    fn apkindex_and_so_closure_prefers_main_over_community() {
        let q1 = format!("Q1{}", BASE64.encode([7u8; 20]));
        let main_text = format!(
            "P:musl\nV:1.2.5-r0\nC:{q1}\np:so:libc.musl-x86_64.so.1=1\n\n\
             P:glib\nV:2.82-r0\nC:{q1}\nD:so:libc.musl-x86_64.so.1>=1.2\np:so:libglib-2.0.so.0=2.82\n"
        );
        let comm_text = format!(
            "P:glib-alt\nV:2.82-r0\nC:{q1}\np:so:libglib-2.0.so.0=2.82\n\n\
             P:qemu-system-x86_64\nV:9.1-r0\nC:{q1}\nD:so:libglib-2.0.so.0>=2.0 qemu\n\n\
             P:qemu\nV:9.1-r0\nC:{q1}\nD:so:libc.musl-x86_64.so.1\n"
        );
        let main_idx = parse_apkindex(&main_text, "https://example/main/");
        let comm_idx = parse_apkindex(&comm_text, "https://example/community/");

        let closure =
            resolve_so_closure(&["qemu-system-x86_64".to_string()], &main_idx, &comm_idx).unwrap();
        assert!(closure.contains(&"qemu-system-x86_64".to_string()));
        assert!(closure.contains(&"qemu".to_string()));
        assert!(closure.contains(&"glib".to_string()));
        assert!(!closure.contains(&"glib-alt".to_string()));
        assert!(closure.contains(&"musl".to_string()));
    }

    #[test]
    fn modules_dep_topological_resolution() {
        let dep_txt = "\
kernel/drivers/vfio/vfio.ko.gz:\n\
kernel/drivers/vfio/vfio_iommu_type1.ko.gz: kernel/drivers/vfio/vfio.ko.gz\n\
kernel/drivers/vfio/pci/vfio-pci-core.ko.gz: kernel/drivers/vfio/vfio.ko.gz\n\
kernel/drivers/vfio/pci/vfio-pci.ko.gz: kernel/drivers/vfio/pci/vfio-pci-core.ko.gz kernel/drivers/vfio/vfio.ko.gz\n";
        let (files, deps) = parse_modules_dep(dep_txt);
        let builtin = BTreeSet::from(["kvm".to_string()]);
        let (order, missing, built_in) =
            resolve_modules(&["vfio_pci", "kvm", "nonexistent"], &files, &deps, &builtin).unwrap();
        assert_eq!(built_in, vec!["kvm"]);
        assert_eq!(missing, vec!["nonexistent"]);
        let idx_vfio = order.iter().position(|x| x == "vfio").unwrap();
        let idx_core = order.iter().position(|x| x == "vfio_pci_core").unwrap();
        let idx_pci = order.iter().position(|x| x == "vfio_pci").unwrap();
        assert!(idx_vfio < idx_core);
        assert!(idx_core < idx_pci);
    }

    #[test]
    fn gpu_modules_truthful_for_arm64() {
        let arm_mods = gpu_modules_for_arch("aarch64");
        assert_eq!(arm_mods, vec!["nouveau", "amdgpu"]);
        assert!(!arm_mods.contains(&"i915"));
        assert!(!arm_mods.contains(&"xe"));

        let present = BTreeSet::from(["nouveau".to_string(), "amdgpu".to_string()]);
        let available = filter_available_gpu_modules(GPU_MODULES, &present);
        assert_eq!(available, vec!["nouveau", "amdgpu"]);

        let conf = String::from_utf8(render_gpu_modules_conf(&available)).unwrap();
        assert!(conf.contains("nouveau"));
        assert!(conf.contains("amdgpu"));
        assert!(!conf.contains("i915"));
        assert!(!conf.contains("xe"));
    }

    #[test]
    #[ignore = "requires live internet access to dl-cdn.alpinelinux.org"]
    fn live_alpine_321_apkindex_rsa_verification() {
        let tmp = crate::TempDirGuard::new("kiri-live-alpine-").unwrap();
        for arch in ["x86_64", "aarch64"] {
            let idx = load_alpine_index(tmp.path(), arch, "main").unwrap();
            assert!(
                idx.contains_key("linux-lts"),
                "missing linux-lts for {arch}"
            );
            assert!(
                idx.contains_key("busybox-static"),
                "missing busybox-static for {arch}"
            );
            // Fetch and verify busybox-static control SHA-1 + .PKGINFO datahash SHA-256 live.
            let files = fetch_and_extract_apk(tmp.path(), &idx, "busybox-static", |n, is_f, _| {
                is_f && n == "bin/busybox.static"
            })
            .unwrap();
            assert!(files["bin/busybox.static"].data.starts_with(b"\x7fELF"));
        }
    }
}
