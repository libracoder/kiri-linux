//! Debian Bookworm OpenPGP Release signature verification, Secure Boot chain (`shim-signed`,
//! `grub-efi-{arm64,amd64}-signed`, `shim-helpers-{arm64,amd64}-signed`,
//! `linux-image-{arm64,amd64}`), per-architecture cache isolation & SHA-256 stamp verification,
//! kernel architecture header validation, mandatory KVM/VFIO validation, and monolithic GRUB UEFI
//! loader caching.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::digest::{SHA256, SHA512, digest};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA512, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use crate::alpine::{gpu_modules_for_arch, module_key, parse_modules_dep, resolve_modules};
use crate::archive::{
    MAX_COMPRESSED_ARCHIVE_BYTES, decompress_gzip, extract_deb_files, read_file_capped,
};
use crate::{BuildError, BuildResult, fetch_url, log, sha256_bytes, sha256_file, write_atomic};

pub const DEBIAN_MIRROR_BASE: &str = "https://deb.debian.org/debian/";
pub const DEBIAN_BOOKWORM_RELEASE_URL: &str =
    "https://deb.debian.org/debian/dists/bookworm/Release";
pub const DEBIAN_BOOKWORM_RELEASE_GPG_URL: &str =
    "https://deb.debian.org/debian/dists/bookworm/Release.gpg";
pub const DEBIAN_AMD64_PACKAGES_URL: &str =
    "https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.gz";
pub const PINNED_GRUB_DEB_PATH: &str =
    "pool/main/g/grub2/grub-efi-amd64-bin_2.06-13+deb12u2_amd64.deb";
pub const PINNED_GRUB_DEB_SHA256: &str =
    "c04786d9f64fbf7cd181013266a8af52b463599cc54189915d03f1459e743135";
const USER_AGENT: &str = "kiri-imgbuild/1.0";

/// Official Debian Archive Automatic Signing Key (12/bookworm) RSA-4096 signing subkey
/// from `https://ftp-master.debian.org/keys/archive-key-12.asc`.
const DEBIAN_12_ARCHIVE_SUBKEY_FP: &str = "4CB50190207B4758A3F73A796ED0E7B82643E131";
const DEBIAN_12_ARCHIVE_SUBKEY_PKCS1_B64: &str = "\
MIICCgKCAgEA5SIpEu4Q1OzxuuLRebzk3VEgbot+hz6HtLe8H6G7ZAwsyrJvJVcs\
+wwIKPiJI+sxe6HDO7fD6zfG9HNnTUcORg3FTMXTRAtOvwXru/Jlp3Kx/2DK1gW5\
UmAxEHFEaWR7cjFPQuScAiU9fgPKzk/7pB05m2Sb0fw4RTMZeSQFAamJtjM0aPsg\
gk5w1yLj0vgYz+TLOcMWdQHxB8cPukGP+bxqkYaZSO/A9Q6BW0UlHte59yUgeQkJ\
6jiX6mml15BODy5nZ6VYioQ0BnQJuPpYv7Lahb8OGWYO4UeSC9/+EqVxO1AwYgfb\
Zk1AqON6oqhVOePYkXeBDLzElD72dz9hkPddEgMIq0y+zRkHHBaChgdjcTzNGET/\
LHKq4Bf+7wFNohLg7fDm2XW2XoO/awg2NetvwVMBzB7i26jnG0mBKtiThJ1tQiiH\
YyCfbybDghq8/Qc0zdoVBr8WXpj9WQYsgKivVRN7f7129MAeSPDQtse6r2B5SK4O\
pHn6Fl35IEZMJ2KZl9MsLSxdrd1O8Xw2JLEHfJD/9NuWAmHgdLftDg4gxzZRZ5lR\
FOW8di/R8O0gpQJzqGXQind5oa15eA5XOtTbQJ5wcm1jbBSFyQTiXEyF9T2HXAQO\
wTwYHq6YAGFRC3q4WbpLIQFppqmgF5v/HIaEnlhHX5wVKb7ZnYBvALcCAwEAAQ==";

/// Official Debian Archive Automatic Signing Key (13/trixie) RSA-4096 signing subkey
/// from `https://ftp-master.debian.org/keys/archive-key-13.asc` (co-signs Bookworm Release).
const DEBIAN_13_ARCHIVE_SUBKEY_FP: &str = "B8E5F13176D2A7A75220028078DBA3BC47EF2265";
const DEBIAN_13_ARCHIVE_SUBKEY_PKCS1_B64: &str = "\
MIICCgKCAgEAsoJ1ixqCJS83HZRqKj4pS7IEkG/zzeKcPqN1CTH5ljbR7pYVZv26\
UK/rrf+Dzq6dfZMWmFNLQeb3DzwM+T6RtNJMOO3ONlztFgJ4KvmfHP1+6Q7tKaxo\
k1x51n9KyDR15+NN0jexCEhgpUok4lO5fIzoQpVMt2W1TTGBRs1WuVXwUs6fIu0A\
XAB92EvhXRNb0ECN72dd09ubN54IU+gBwpk50kXR43RKCmPPxaU05S3Psd0N4uaq\
lGMMI/azndhbcmfqbnTiFvwkF9PjxnjUxpFZLg4ggPAeL82fJycjJ6EPAHgy7G/T\
1ZMzwi/TcLQdFq2reZnAKtNKEBg9yfDijbUR7se+nyAPzNVXpo8Smwu/ZJxnwmGj\
rcjQuzWrI3CpziS7suQ5TZ515F6ZkAjun9plnrbKu6lAGWltNru7EOEC7PsyvnMM\
+RXJ4uS6NBUX7FnSFRmCY7cWWWNC4e6kc2BEr/yiIcZ6vCIpvv67Vnx6z3KvYY8p\
BUN77WShXyIYQyTIOnDYfnr/iax2/tkXBJ6ILWMch5ofRG9Ikr2De1MYvIXP8HZp\
+vpfyf70q416zc/H/ZlLePDIy6ZLLDD1R3zNpj2i6KgSDT+80t7lS2eZmmFGkSQ0\
5IO9nrPQxYPbdw8VUgsLD03rfDA0TwxBVe6tnA106h6FdCc62xXFgUMCAwEAAQ==";

/// Architecture specification for Debian Secure Boot ISO / A/B bundle / cloud image builds.
#[derive(Debug, Clone, Copy)]
pub struct ArchSpec {
    pub name: &'static str,
    pub rust_target: &'static str,
    pub alpine_arch: &'static str,
    pub deb_arch: &'static str,
    pub efi_boot_name: &'static str,
    pub shim_suffix: &'static str,
    pub grub_pkg: &'static str,
    pub grub_suffix: &'static str,
    pub grub_efi_name: &'static str,
    pub mm_pkg: &'static str,
    pub mm_suffix: &'static str,
    pub mm_efi_name: &'static str,
    pub kernel_meta_pkg: &'static str,
    pub iso_name: &'static str,
    pub out_subdir: &'static str,
    pub cache_subdir: &'static str,
    pub base_cmdline: &'static str,
    pub is_arm64: bool,
}

pub const ARCH_ARM64: ArchSpec = ArchSpec {
    name: "aarch64",
    rust_target: "aarch64-unknown-linux-musl",
    alpine_arch: "aarch64",
    deb_arch: "arm64",
    efi_boot_name: "BOOTAA64.EFI",
    shim_suffix: "shimaa64.efi.signed",
    grub_pkg: "grub-efi-arm64-signed",
    grub_suffix: "grubaa64.efi.signed",
    grub_efi_name: "grubaa64.efi",
    mm_pkg: "shim-helpers-arm64-signed",
    mm_suffix: "mmaa64.efi.signed",
    mm_efi_name: "mmaa64.efi",
    kernel_meta_pkg: "linux-image-arm64",
    iso_name: "kiri-linux-aarch64.iso",
    out_subdir: "arm64",
    cache_subdir: "aarch64-cache",
    base_cmdline: "rdinit=/init console=ttyAMA0,115200 console=tty0 net.ifnames=0",
    is_arm64: true,
};

pub const ARCH_AMD64: ArchSpec = ArchSpec {
    name: "x86_64",
    rust_target: "x86_64-unknown-linux-musl",
    alpine_arch: "x86_64",
    deb_arch: "amd64",
    efi_boot_name: "BOOTX64.EFI",
    shim_suffix: "shimx64.efi.signed",
    grub_pkg: "grub-efi-amd64-signed",
    grub_suffix: "grubx64.efi.signed",
    grub_efi_name: "grubx64.efi",
    mm_pkg: "shim-helpers-amd64-signed",
    mm_suffix: "mmx64.efi.signed",
    mm_efi_name: "mmx64.efi",
    kernel_meta_pkg: "linux-image-amd64",
    iso_name: "kiri-linux-x86_64.iso",
    out_subdir: "amd64",
    cache_subdir: "x86_64-sb-cache",
    base_cmdline: "rdinit=/init console=ttyS0,115200 console=tty0 net.ifnames=0",
    is_arm64: false,
};

pub fn arch_spec(arch: &str) -> BuildResult<ArchSpec> {
    match arch.trim().to_ascii_lowercase().as_str() {
        "arm64" | "aarch64" => Ok(ARCH_ARM64),
        "amd64" | "x86_64" => Ok(ARCH_AMD64),
        other => Err(BuildError::msg(format!(
            "unsupported --arch '{other}' (expected arm64 or amd64)"
        ))),
    }
}

pub const ISO_MODULES: &[&str] = &[
    // Storage & VirtIO / SATA / NVMe / CD-ROM
    "scsi_mod",
    "sd_mod",
    "sr_mod",
    "isofs",
    "virtio",
    "virtio_ring",
    "virtio_pci",
    "virtio_pci_modern_dev",
    "virtio_pci_legacy_dev",
    "virtio_mmio",
    "virtio_scsi",
    "virtio_blk",
    "nvme-core",
    "nvme",
    "libahci",
    "ahci",
    "ata_piix",
    "loop",
    // Networking
    "failover",
    "net_failover",
    "virtio_net",
    "e1000",
    "e1000e",
    // Display / Console
    "simpledrm",
    "virtio-gpu",
    "bochs",
    "vboxvideo",
    "vmwgfx",
    // Input
    "virtio_input",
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
    "crc16",
    "crc32c_generic",
    "mbcache",
    "jbd2",
    "ext4",
    "overlay",
    // WireGuard + container networking
    "udp_tunnel",
    "ip6_udp_tunnel",
    "wireguard",
    "vxlan",
    "llc",
    "stp",
    "bridge",
    "br_netfilter",
    "veth",
    "tun",
    "nfnetlink",
    "nf_tables",
    "nft_compat",
    "nf_defrag_ipv4",
    "nf_defrag_ipv6",
    "nf_conntrack",
    "nf_nat",
    "x_tables",
    "ip_tables",
    "iptable_filter",
    "iptable_nat",
    "xt_MASQUERADE",
    "xt_conntrack",
    "xt_comment",
    "xt_mark",
    "dm-mod",
    "dm-crypt",
    "dm-verity",
    // KVM virtualization and VFIO GPU/PCI passthrough
    "kvm",
    "kvm_intel",
    "kvm_amd",
    "vhost_net",
    "vfio",
    "vfio_iommu_type1",
    "vfio_pci",
];

pub const REQUIRED_VM_MODULES_COMMON: &[&str] =
    &["kvm", "vhost_net", "vfio", "vfio_iommu_type1", "vfio_pci"];
pub const REQUIRED_VM_MODULES_AMD64_ONE_OF: &[&str] = &["kvm_intel", "kvm_amd"];

/// Build the full list of requested kernel modules for `secure-iso` on `arch`, appending the
/// arch-supported optional GPU drivers when `with_gpu_drivers` is true.
pub fn requested_iso_modules(arch: &ArchSpec, with_gpu_drivers: bool) -> Vec<String> {
    let mut mods: Vec<String> = ISO_MODULES.iter().map(|s| (*s).to_string()).collect();
    if with_gpu_drivers {
        for gpu_mod in gpu_modules_for_arch(arch.alpine_arch) {
            mods.push(gpu_mod.to_string());
        }
    }
    mods
}

/// Result of fetching and verifying the Debian Secure Boot EFI + signed kernel chain.
#[derive(Debug, Clone)]
pub struct SecureBootChain {
    pub boot_efi: Vec<u8>,
    pub extra_efi: BTreeMap<String, Vec<u8>>,
    pub vmlinuz: Vec<u8>,
    pub modules: Vec<(String, Vec<u8>)>,
    pub kernel_package: String,
    pub kernel_version: String,
    pub shim_version: String,
    pub grub_version: String,
}

// ---------------------------------------------------------------- OpenPGP v4 RSA verification

fn openpgp_crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xB704CE;
    for &b in data {
        crc ^= (b as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

fn decode_pgp_armor_or_raw(sig_bytes: &[u8]) -> BuildResult<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(sig_bytes)
        && text.contains("-----BEGIN PGP SIGNATURE-----")
    {
        let mut in_body = false;
        let mut saw_begin = false;
        let mut b64 = String::new();
        let mut expected_crc: Option<u32> = None;

        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            if !saw_begin {
                if line.trim() == "-----BEGIN PGP SIGNATURE-----" {
                    saw_begin = true;
                }
                continue;
            }
            if !in_body {
                if line.trim().is_empty() {
                    in_body = true;
                }
                continue;
            }
            let trimmed = line.trim();
            if trimmed == "-----END PGP SIGNATURE-----" {
                break;
            }
            if let Some(crc_b64) = trimmed.strip_prefix('=') {
                let crc_bytes = BASE64
                    .decode(crc_b64)
                    .map_err(|_| BuildError::msg("invalid OpenPGP armor CRC24 encoding"))?;
                if crc_bytes.len() != 3 {
                    return Err(BuildError::msg("invalid OpenPGP armor CRC24 length"));
                }
                expected_crc = Some(
                    ((crc_bytes[0] as u32) << 16)
                        | ((crc_bytes[1] as u32) << 8)
                        | (crc_bytes[2] as u32),
                );
                continue;
            }
            if !trimmed.is_empty() {
                b64.push_str(trimmed);
            }
        }

        if b64.is_empty() {
            return Err(BuildError::msg("empty OpenPGP ASCII-armored signature"));
        }
        let decoded = BASE64
            .decode(&b64)
            .map_err(|e| BuildError::msg(format!("invalid OpenPGP signature base64: {e}")))?;
        if let Some(crc) = expected_crc
            && openpgp_crc24(&decoded) != crc
        {
            return Err(BuildError::msg("OpenPGP ASCII-armored CRC24 mismatch"));
        }
        return Ok(decoded);
    }
    Ok(sig_bytes.to_vec())
}

fn parse_pgp_packets(raw: &[u8]) -> BuildResult<Vec<(u8, &[u8])>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < raw.len() {
        let tb = raw[pos];
        pos += 1;
        if (tb & 0x80) == 0 {
            return Err(BuildError::msg("invalid OpenPGP packet header bit 7"));
        }
        let (tag, plen) = if (tb & 0x40) != 0 {
            let tag = tb & 0x3F;
            if pos >= raw.len() {
                return Err(BuildError::msg(
                    "truncated OpenPGP new-format packet length",
                ));
            }
            let b0 = raw[pos];
            pos += 1;
            let len = if b0 < 192 {
                b0 as usize
            } else if b0 < 224 {
                if pos >= raw.len() {
                    return Err(BuildError::msg("truncated OpenPGP 2-byte length"));
                }
                let b1 = raw[pos];
                pos += 1;
                (((b0 as usize) - 192) << 8) + (b1 as usize) + 192
            } else if b0 == 255 {
                if pos + 4 > raw.len() {
                    return Err(BuildError::msg("truncated OpenPGP 5-byte length"));
                }
                let v = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                v
            } else {
                return Err(BuildError::msg(
                    "unsupported partial-body OpenPGP signature packet",
                ));
            };
            (tag, len)
        } else {
            let tag = (tb >> 2) & 0x0F;
            let len = match tb & 0x03 {
                0 => {
                    if pos >= raw.len() {
                        return Err(BuildError::msg("truncated OpenPGP old 1-byte length"));
                    }
                    let v = raw[pos] as usize;
                    pos += 1;
                    v
                }
                1 => {
                    if pos + 2 > raw.len() {
                        return Err(BuildError::msg("truncated OpenPGP old 2-byte length"));
                    }
                    let v = u16::from_be_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    v
                }
                2 => {
                    if pos + 4 > raw.len() {
                        return Err(BuildError::msg("truncated OpenPGP old 4-byte length"));
                    }
                    let v = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
                    pos += 4;
                    v
                }
                _ => raw.len() - pos,
            };
            (tag, len)
        };
        let end = pos
            .checked_add(plen)
            .ok_or_else(|| BuildError::msg("OpenPGP packet length overflow"))?;
        if end > raw.len() {
            return Err(BuildError::msg("truncated OpenPGP packet body"));
        }
        out.push((tag, &raw[pos..end]));
        pos = end;
    }
    Ok(out)
}

fn parse_subpacket_issuer(subpackets: &[u8]) -> (Option<String>, Option<String>) {
    let mut pos = 0usize;
    let mut fp: Option<String> = None;
    let mut key_id: Option<String> = None;
    while pos < subpackets.len() {
        let l0 = subpackets[pos];
        pos += 1;
        let slen = if l0 < 192 {
            l0 as usize
        } else if l0 < 255 {
            if pos >= subpackets.len() {
                break;
            }
            let l1 = subpackets[pos];
            pos += 1;
            (((l0 as usize) - 192) << 8) + (l1 as usize) + 192
        } else {
            if pos + 4 > subpackets.len() {
                break;
            }
            let v = u32::from_be_bytes(subpackets[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            v
        };
        if slen == 0 || pos + slen > subpackets.len() {
            break;
        }
        let stype = subpackets[pos] & 0x7F;
        let sdata = &subpackets[pos + 1..pos + slen];
        pos += slen;
        if stype == 33 && sdata.len() == 21 && sdata[0] == 4 {
            fp = Some(crate::hex_encode(&sdata[1..]).to_ascii_uppercase());
        } else if stype == 16 && sdata.len() == 8 {
            key_id = Some(crate::hex_encode(sdata).to_ascii_uppercase());
        }
    }
    (fp, key_id)
}

fn pinned_debian_release_keys() -> BuildResult<Vec<(&'static str, Vec<u8>)>> {
    let mut out = Vec::new();
    for (fp, b64) in [
        (
            DEBIAN_12_ARCHIVE_SUBKEY_FP,
            DEBIAN_12_ARCHIVE_SUBKEY_PKCS1_B64,
        ),
        (
            DEBIAN_13_ARCHIVE_SUBKEY_FP,
            DEBIAN_13_ARCHIVE_SUBKEY_PKCS1_B64,
        ),
    ] {
        let der = BASE64
            .decode(b64)
            .map_err(|e| BuildError::msg(format!("decode pinned Debian RSA key {fp}: {e}")))?;
        out.push((fp, der));
    }
    Ok(out)
}

/// Verify an OpenPGP v4 detached RSA signature (`Release.gpg`) over `release_bytes` against
/// `pinned_keys` (`(40-char uppercase v4 fingerprint, PKCS#1 RSAPublicKey DER)`).
///
/// Supports RSA PKCS#1 v1.5 with SHA-256 (OpenPGP hash alg 8) and SHA-512 (hash alg 10).
pub fn verify_openpgp_v4_rsa_with_keys(
    release_bytes: &[u8],
    release_gpg_bytes: &[u8],
    pinned_keys: &[(&str, &[u8])],
) -> BuildResult<String> {
    let raw = decode_pgp_armor_or_raw(release_gpg_bytes)?;
    let packets = parse_pgp_packets(&raw)?;
    let mut verified_fp: Option<String> = None;

    for (tag, body) in packets {
        if tag != 2 || body.len() < 10 {
            continue;
        }
        let version = body[0];
        let sig_type = body[1];
        let pk_alg = body[2];
        let hash_alg = body[3];
        // Only binary document (0x00) OpenPGP v4 RSA (1) signatures with SHA-256 (8) or SHA-512 (10).
        if version != 4 || sig_type != 0x00 || pk_alg != 1 {
            continue;
        }
        if hash_alg != 8 && hash_alg != 10 {
            continue;
        }
        let hashed_len = u16::from_be_bytes([body[4], body[5]]) as usize;
        let hashed_end = 6usize
            .checked_add(hashed_len)
            .ok_or_else(|| BuildError::msg("OpenPGP hashed subpacket overflow"))?;
        if hashed_end + 2 > body.len() {
            return Err(BuildError::msg(
                "truncated OpenPGP signature hashed subpackets",
            ));
        }
        let hashed_subpackets = &body[6..hashed_end];
        let unhashed_len = u16::from_be_bytes([body[hashed_end], body[hashed_end + 1]]) as usize;
        let unhashed_start = hashed_end + 2;
        let unhashed_end = unhashed_start
            .checked_add(unhashed_len)
            .ok_or_else(|| BuildError::msg("OpenPGP unhashed subpacket overflow"))?;
        if unhashed_end + 4 > body.len() {
            return Err(BuildError::msg(
                "truncated OpenPGP signature unhashed subpackets",
            ));
        }
        let unhashed_subpackets = &body[unhashed_start..unhashed_end];

        let (h_fp, h_kid) = parse_subpacket_issuer(hashed_subpackets);
        let (u_fp, u_kid) = parse_subpacket_issuer(unhashed_subpackets);
        let issuer_fp = h_fp.or(u_fp);
        let issuer_kid = h_kid.or(u_kid);

        // Match against pinned RSA keys.
        let matched = pinned_keys.iter().find(|(pinned_fp, _)| {
            if let Some(fp) = &issuer_fp {
                fp.eq_ignore_ascii_case(pinned_fp)
            } else if let Some(kid) = &issuer_kid {
                pinned_fp.len() >= 16 && pinned_fp[pinned_fp.len() - 16..].eq_ignore_ascii_case(kid)
            } else {
                false
            }
        });
        let Some(&(matched_fp, pkcs1_der)) = matched else {
            continue;
        };

        let hash16 = [body[unhashed_end], body[unhashed_end + 1]];
        let mpi_pos = unhashed_end + 2;
        let mpi_bits = u16::from_be_bytes([body[mpi_pos], body[mpi_pos + 1]]) as usize;
        let mpi_bytes = mpi_bits.div_ceil(8);
        let mpi_start = mpi_pos + 2;
        if mpi_start + mpi_bytes > body.len() || mpi_bytes == 0 || mpi_bytes > 1024 {
            return Err(BuildError::msg("invalid OpenPGP RSA signature MPI length"));
        }
        let sig_raw = &body[mpi_start..mpi_start + mpi_bytes];

        // Pad MPI up to modulus byte length (4096-bit = 512 bytes, or next multiple of 128 bytes
        // for smaller RSA test keys such as 2048-bit = 256 bytes).
        let mod_len = if mpi_bytes <= 256 {
            256
        } else if mpi_bytes <= 384 {
            384
        } else {
            512
        };
        let mut sig_padded = vec![0u8; mod_len];
        if sig_raw.len() > mod_len {
            return Err(BuildError::msg(
                "OpenPGP RSA signature exceeds key modulus size",
            ));
        }
        let pad = mod_len - sig_raw.len();
        sig_padded[pad..].copy_from_slice(sig_raw);

        // RFC 4880 Section 5.2.4 v4 signature hash input:
        //   data || header[0 .. 6 + hashed_len] || 0x04 || 0xFF || u32_be(6 + hashed_len)
        let mut signed_msg = Vec::with_capacity(release_bytes.len() + hashed_end + 6);
        signed_msg.extend_from_slice(release_bytes);
        signed_msg.extend_from_slice(&body[..hashed_end]);
        signed_msg.push(0x04);
        signed_msg.push(0xFF);
        signed_msg.extend_from_slice(&(hashed_end as u32).to_be_bytes());

        let computed = if hash_alg == 8 {
            digest(&SHA256, &signed_msg)
        } else {
            digest(&SHA512, &signed_msg)
        };
        if computed.as_ref()[0..2] != hash16 {
            return Err(BuildError::msg(format!(
                "Debian Release OpenPGP signature hash prefix mismatch for key {matched_fp}"
            )));
        }

        let verify_alg: &dyn ring::signature::VerificationAlgorithm = if hash_alg == 8 {
            &RSA_PKCS1_2048_8192_SHA256
        } else {
            &RSA_PKCS1_2048_8192_SHA512
        };

        UnparsedPublicKey::new(verify_alg, pkcs1_der)
            .verify(&signed_msg, &sig_padded)
            .map_err(|_| {
                BuildError::msg(format!(
                    "Debian Release OpenPGP RSA signature verification failed for key {matched_fp}"
                ))
            })?;

        verified_fp = Some(matched_fp.to_string());
    }

    verified_fp.ok_or_else(|| {
        BuildError::msg(
            "Debian Release.gpg did not contain a valid RSA signature from any pinned Debian Bookworm key",
        )
    })
}

/// Verify a Debian Bookworm `Release` + `Release.gpg` pair against the pinned official Debian keys.
pub fn verify_debian_release_signature(
    release_bytes: &[u8],
    release_gpg_bytes: &[u8],
) -> BuildResult<String> {
    let keys = pinned_debian_release_keys()?;
    let refs: Vec<(&str, &[u8])> = keys.iter().map(|(fp, der)| (*fp, der.as_slice())).collect();
    verify_openpgp_v4_rsa_with_keys(release_bytes, release_gpg_bytes, &refs)
}

/// Parse the `SHA256:` table from an authenticated Debian `Release` file into `path -> (sha256, size)`.
pub fn parse_release_sha256(release_text: &str) -> BTreeMap<String, (String, u64)> {
    let mut map = BTreeMap::new();
    let mut in_sha256 = false;
    for line in release_text.lines() {
        if !line.starts_with(char::is_whitespace) {
            in_sha256 = line.trim() == "SHA256:";
            continue;
        }
        if !in_sha256 {
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some(hash), Some(size_str), Some(path)) = (parts.next(), parts.next(), parts.next())
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(size) = size_str.parse::<u64>()
        {
            map.insert(path.to_string(), (hash.to_ascii_lowercase(), size));
        }
    }
    map
}

// ---------------------------------------------------------------- Kernel CPU architecture validation

/// Validate that `vmlinuz` matches the expected CPU architecture (`x86_64` or `aarch64`)
/// by inspecting its PE/COFF machine field (`0x8664` vs `0xAA64`), x86 bzImage magic (`HdrS`),
/// or ARM64 `Image` magic (`ARM\x64` at offset `0x38`).
pub fn validate_kernel_arch_header(vmlinuz: &[u8], expected_arch: &str) -> BuildResult<()> {
    let expected = crate::normalize_arch(expected_arch)?;
    if vmlinuz.len() < 64 {
        return Err(BuildError::msg(format!(
            "kernel image too small ({} bytes) for {expected} header validation",
            vmlinuz.len()
        )));
    }

    // If the kernel is gzip-wrapped (some arm64 builds), inspect the inner image header.
    let owned_inner;
    let img: &[u8] = if vmlinuz.starts_with(&[0x1F, 0x8B]) {
        owned_inner = decompress_gzip(vmlinuz)?;
        &owned_inner
    } else {
        vmlinuz
    };

    let pe_machine: Option<u16> = if img.starts_with(b"MZ") && img.len() >= 0x40 {
        let pe_off = u32::from_le_bytes(img[0x3C..0x40].try_into().unwrap()) as usize;
        if pe_off.checked_add(6).is_some_and(|end| end <= img.len())
            && &img[pe_off..pe_off + 4] == b"PE\0\0"
        {
            Some(u16::from_le_bytes([img[pe_off + 4], img[pe_off + 5]]))
        } else {
            None
        }
    } else {
        None
    };

    let has_x86_hdrs = img.len() >= 0x206 && &img[0x202..0x206] == b"HdrS";
    let has_arm64_magic = img.len() >= 0x3C && &img[0x38..0x3C] == b"ARM\x64";

    match expected {
        "x86_64" => {
            if pe_machine == Some(0xAA64) || has_arm64_magic {
                return Err(BuildError::msg(
                    "kernel architecture mismatch: expected x86_64 kernel, got ARM64/aarch64 image",
                ));
            }
            if pe_machine == Some(0x8664) || has_x86_hdrs {
                return Ok(());
            }
            Err(BuildError::msg(format!(
                "kernel image is not a valid x86_64 bzImage or PE/COFF x86_64 EFI stub (pe_machine={pe_machine:?})"
            )))
        }
        "aarch64" => {
            if pe_machine == Some(0x8664) || has_x86_hdrs {
                return Err(BuildError::msg(
                    "kernel architecture mismatch: expected aarch64 kernel, got x86_64 image",
                ));
            }
            if pe_machine == Some(0xAA64) || has_arm64_magic {
                return Ok(());
            }
            Err(BuildError::msg(format!(
                "kernel image is not a valid ARM64 Image or PE/COFF aarch64 EFI stub (pe_machine={pe_machine:?})"
            )))
        }
        _ => Err(BuildError::msg(format!(
            "unsupported kernel arch '{expected}'"
        ))),
    }
}

/// Parse Debian `Packages` text into `package_name -> (field -> value)`.
pub fn parse_deb_packages(text: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for stanza in text.split("\n\n") {
        let mut fields = BTreeMap::new();
        for line in stanza.lines() {
            if !line.starts_with(char::is_whitespace)
                && let Some((k, v)) = line.split_once(':')
            {
                fields.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        if let Some(pkg) = fields.get("Package").cloned() {
            out.insert(pkg, fields);
        }
    }
    out
}

/// Parse the `\0depends=...\0` modinfo string from a raw ELF `.ko` kernel module.
pub fn extract_ko_depends(raw: &[u8]) -> Vec<String> {
    let needle = b"\0depends=";
    let mut i = 0;
    while i + needle.len() <= raw.len() {
        if &raw[i..i + needle.len()] == needle {
            let start = i + needle.len();
            if let Some(end_rel) = raw[start..].iter().position(|&b| b == 0) {
                let slice = &raw[start..start + end_rel];
                if let Ok(text) = std::str::from_utf8(slice) {
                    return text
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(module_key)
                        .collect();
                }
            }
            break;
        }
        i += 1;
    }
    Vec::new()
}

/// Validate that all mandatory KVM/VFIO kernel modules are present (either as `.ko` or built-in).
pub fn validate_required_vm_modules(
    arch_name: &str,
    is_arm64: bool,
    present_keys: &BTreeSet<String>,
    concrete_pkg: &str,
) -> BuildResult<()> {
    let mut missing_req: Vec<&str> = REQUIRED_VM_MODULES_COMMON
        .iter()
        .copied()
        .filter(|m| !present_keys.contains(&module_key(m)))
        .collect();
    if !is_arm64
        && !REQUIRED_VM_MODULES_AMD64_ONE_OF
            .iter()
            .any(|m| present_keys.contains(&module_key(m)))
    {
        missing_req.push("kvm_intel|kvm_amd");
    }
    if !missing_req.is_empty() {
        return Err(BuildError::msg(format!(
            "Secure Boot kernel ({concrete_pkg}) missing required KVM/VFIO modules for {arch_name}: {}",
            missing_req.join(", ")
        )));
    }
    Ok(())
}

/// Download and OpenPGP-authenticate Debian Bookworm `Release` + `Release.gpg`, then fetch and
/// SHA-256-verify `main/binary-{deb_arch}/Packages.gz` against the authenticated `Release` table.
pub fn fetch_authenticated_deb_stanzas(
    cache: &Path,
    deb_arch: &str,
) -> BuildResult<BTreeMap<String, BTreeMap<String, String>>> {
    let meta_dir = cache.join("debian-bookworm");
    fs::create_dir_all(&meta_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", meta_dir.display()), e))?;

    let release_path = fetch_url(
        DEBIAN_BOOKWORM_RELEASE_URL,
        &meta_dir.join("Release"),
        None,
        USER_AGENT,
    )?;
    let release_gpg_path = fetch_url(
        DEBIAN_BOOKWORM_RELEASE_GPG_URL,
        &meta_dir.join("Release.gpg"),
        None,
        USER_AGENT,
    )?;

    let release_bytes = read_file_capped(&release_path, 16 * 1024 * 1024)?;
    let release_gpg_bytes = read_file_capped(&release_gpg_path, 1024 * 1024)?;
    if let Err(err) = verify_debian_release_signature(&release_bytes, &release_gpg_bytes) {
        let _ = fs::remove_file(&release_path);
        let _ = fs::remove_file(&release_gpg_path);
        return Err(err);
    }

    let release_text = String::from_utf8_lossy(&release_bytes);
    let sha_table = parse_release_sha256(&release_text);
    let rel_key = format!("main/binary-{deb_arch}/Packages.gz");
    let (expected_sha, expected_size) = sha_table.get(&rel_key).ok_or_else(|| {
        BuildError::msg(format!(
            "authenticated Debian Bookworm Release file has no SHA256 entry for {rel_key}"
        ))
    })?;

    let url = format!("{DEBIAN_MIRROR_BASE}dists/bookworm/{rel_key}");
    let dest = meta_dir.join(format!("Packages-{deb_arch}.gz"));
    let pkgs_gz = fetch_url(&url, &dest, Some(expected_sha), USER_AGENT)?;
    let actual_size = fs::metadata(&pkgs_gz)
        .map_err(|e| BuildError::io("stat Packages.gz", e))?
        .len();
    if actual_size != *expected_size {
        let _ = fs::remove_file(&pkgs_gz);
        return Err(BuildError::msg(format!(
            "Debian Packages.gz size mismatch for {deb_arch}: expected {expected_size}, got {actual_size}"
        )));
    }
    let raw = read_file_capped(&pkgs_gz, MAX_COMPRESSED_ARCHIVE_BYTES)?;
    let txt = String::from_utf8_lossy(&decompress_gzip(&raw)?).into_owned();
    Ok(parse_deb_packages(&txt))
}

/// Extract validated `(Filename, SHA256)` provenance for `pkg_name` from an authenticated Debian
/// `Packages` map.
fn deb_pkg_provenance(
    pkgs: &BTreeMap<String, BTreeMap<String, String>>,
    pkg_name: &str,
) -> BuildResult<(String, String)> {
    let st = pkgs
        .get(pkg_name)
        .ok_or_else(|| BuildError::msg(format!("Debian package '{pkg_name}' not found")))?;
    let filename = st
        .get("Filename")
        .ok_or_else(|| BuildError::msg(format!("Debian package '{pkg_name}' missing Filename")))?;
    let sha256 = st
        .get("SHA256")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| {
            BuildError::msg(format!(
                "Debian package '{pkg_name}' missing valid 64-hex SHA256 in Packages"
            ))
        })?;
    Ok((filename.clone(), sha256))
}

fn deb_pkg_version(
    pkgs: &BTreeMap<String, BTreeMap<String, String>>,
    pkg_name: &str,
) -> BuildResult<String> {
    let st = pkgs
        .get(pkg_name)
        .ok_or_else(|| BuildError::msg(format!("Debian package '{pkg_name}' not found")))?;
    let version = st
        .get("Version")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| BuildError::msg(format!("Debian package '{pkg_name}' missing Version")))?;
    Ok(version.to_string())
}

fn resolve_concrete_kernel_pkg(
    pkgs: &BTreeMap<String, BTreeMap<String, String>>,
    arch: &ArchSpec,
) -> BuildResult<(String, String, String)> {
    let meta = pkgs.get(arch.kernel_meta_pkg).ok_or_else(|| {
        BuildError::msg(format!(
            "{} missing from Debian {} Packages.gz",
            arch.kernel_meta_pkg, arch.deb_arch
        ))
    })?;
    let depends = meta.get("Depends").ok_or_else(|| {
        BuildError::msg(format!("{} missing Depends field", arch.kernel_meta_pkg))
    })?;
    let concrete_pkg = depends
        .split(',')
        .next()
        .unwrap_or("")
        .split('(')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if concrete_pkg.is_empty() {
        return Err(BuildError::msg(format!(
            "{} has empty concrete kernel dependency",
            arch.kernel_meta_pkg
        )));
    }
    let (deb_filename, deb_sha256) = deb_pkg_provenance(pkgs, &concrete_pkg)?;
    Ok((concrete_pkg, deb_filename, deb_sha256))
}

/// Fetch and SHA-256-verify a `.deb` package from an authenticated Debian `Packages` map.
/// Requires a valid 64-hex `SHA256` field in `Packages` for every package.
fn fetch_deb(
    cache: &Path,
    pkgs: &BTreeMap<String, BTreeMap<String, String>>,
    pkg_name: &str,
) -> BuildResult<(PathBuf, String, String)> {
    let (filename, sha256) = deb_pkg_provenance(pkgs, pkg_name)?;
    let basename = Path::new(&filename)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| BuildError::msg(format!("invalid Debian Filename '{filename}'")))?;
    let dest = cache.join("secureboot").join("debs").join(basename);
    let path = fetch_url(
        &format!("{DEBIAN_MIRROR_BASE}{filename}"),
        &dest,
        Some(&sha256),
        USER_AGENT,
    )?;
    Ok((path, filename, sha256))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EfiCacheMeta {
    arch: String,
    shim_pkg: String,
    shim_deb: String,
    shim_deb_sha256: String,
    shim_sha256: String,
    grub_pkg: String,
    grub_deb: String,
    grub_deb_sha256: String,
    grub_sha256: String,
    mm_pkg: String,
    mm_deb: String,
    mm_deb_sha256: String,
    mm_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KernelCacheMeta {
    arch: String,
    concrete_pkg: String,
    deb_filename: String,
    deb_sha256: String,
    modules_requested: Vec<String>,
    vmlinuz_sha256: String,
    modules_dep_sha256: String,
    modules_builtin_sha256: String,
    ko_sha256: BTreeMap<String, String>,
}

/// Verify cached Debian Secure Boot kernel directory against its metadata stamp,
/// freshly authenticated Debian `Packages` provenance (package name, `.deb` filename, and `.deb`
/// SHA-256), architecture, requested module list, and every extracted file's SHA-256 digest.
fn is_kernel_cache_valid(
    kdir: &Path,
    arch: &ArchSpec,
    expected_requested: &[String],
    pkgs: &BTreeMap<String, BTreeMap<String, String>>,
) -> Option<KernelCacheMeta> {
    let (expected_pkg, expected_deb_filename, expected_deb_sha256) =
        resolve_concrete_kernel_pkg(pkgs, arch).ok()?;
    let meta_path = kdir.join("cache-meta.json");
    let meta: KernelCacheMeta = serde_json::from_str(&fs::read_to_string(&meta_path).ok()?).ok()?;
    if meta.arch != arch.deb_arch
        || meta.concrete_pkg != expected_pkg
        || meta.deb_filename != expected_deb_filename
        || meta.deb_sha256 != expected_deb_sha256
        || meta.modules_requested != expected_requested
    {
        return None;
    }
    let ko_dir = kdir.join("ko");
    let vmlinuz_p = kdir.join("vmlinuz");
    let dep_p = kdir.join("modules.dep");
    let builtin_p = kdir.join("modules.builtin");

    if sha256_file(&vmlinuz_p).ok().as_deref() != Some(meta.vmlinuz_sha256.as_str())
        || sha256_file(&dep_p).ok().as_deref() != Some(meta.modules_dep_sha256.as_str())
        || sha256_file(&builtin_p).ok().as_deref() != Some(meta.modules_builtin_sha256.as_str())
    {
        return None;
    }
    let dep_txt = fs::read_to_string(&dep_p).ok()?;
    let (cached_files, _) = parse_modules_dep(&dep_txt);
    for fname in cached_files.values() {
        let expected_sha = meta.ko_sha256.get(fname)?;
        let ko_p = ko_dir.join(fname);
        if sha256_file(&ko_p).ok().as_deref() != Some(expected_sha.as_str()) {
            return None;
        }
    }
    // Validate kernel binary matches expected CPU architecture header.
    let vmlinuz_bytes = fs::read(&vmlinuz_p).ok()?;
    if validate_kernel_arch_header(&vmlinuz_bytes, arch.name).is_err() {
        return None;
    }
    Some(meta)
}

fn is_efi_cache_valid(
    efi_dir: &Path,
    arch: &ArchSpec,
    pkgs: &BTreeMap<String, BTreeMap<String, String>>,
) -> bool {
    let Ok((shim_fn, shim_deb_sha)) = deb_pkg_provenance(pkgs, "shim-signed") else {
        return false;
    };
    let Ok((grub_fn, grub_deb_sha)) = deb_pkg_provenance(pkgs, arch.grub_pkg) else {
        return false;
    };
    let Ok((mm_fn, mm_deb_sha)) = deb_pkg_provenance(pkgs, arch.mm_pkg) else {
        return false;
    };
    let meta_path = efi_dir.join("efi-meta.json");
    let Ok(text) = fs::read_to_string(&meta_path) else {
        return false;
    };
    let Ok(meta) = serde_json::from_str::<EfiCacheMeta>(&text) else {
        return false;
    };
    if meta.arch != arch.deb_arch
        || meta.shim_pkg != "shim-signed"
        || meta.shim_deb != shim_fn
        || meta.shim_deb_sha256 != shim_deb_sha
        || meta.grub_pkg != arch.grub_pkg
        || meta.grub_deb != grub_fn
        || meta.grub_deb_sha256 != grub_deb_sha
        || meta.mm_pkg != arch.mm_pkg
        || meta.mm_deb != mm_fn
        || meta.mm_deb_sha256 != mm_deb_sha
    {
        return false;
    }
    let shim_p = efi_dir.join(arch.efi_boot_name);
    let grub_p = efi_dir.join(arch.grub_efi_name);
    let mm_p = efi_dir.join(arch.mm_efi_name);
    sha256_file(&shim_p).ok().as_deref() == Some(meta.shim_sha256.as_str())
        && sha256_file(&grub_p).ok().as_deref() == Some(meta.grub_sha256.as_str())
        && sha256_file(&mm_p).ok().as_deref() == Some(meta.mm_sha256.as_str())
}

/// Fetch and cache Microsoft-signed shim, Debian-signed GRUB, MokManager, and signed kernel + `.ko` modules
/// in per-architecture directories (`efi-{arch}` and `kernel-{arch}`), with full OpenPGP `Release.gpg`
/// verification, `.deb` SHA-256 verification, cache digest stamps, and kernel CPU architecture checks.
pub fn ensure_secure_boot_chain(
    cache: &Path,
    arch: &ArchSpec,
    with_gpu_drivers: bool,
) -> BuildResult<SecureBootChain> {
    let sb_dir = cache.join("secureboot");
    let efi_dir = sb_dir.join(format!("efi-{}", arch.deb_arch));
    let kdir = sb_dir.join(format!("kernel-{}", arch.deb_arch));
    let ko_dir = kdir.join("ko");
    fs::create_dir_all(&efi_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", efi_dir.display()), e))?;
    fs::create_dir_all(&ko_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", ko_dir.display()), e))?;

    let shim_p = efi_dir.join(arch.efi_boot_name);
    let grub_p = efi_dir.join(arch.grub_efi_name);
    let mm_p = efi_dir.join(arch.mm_efi_name);
    let vmlinuz_p = kdir.join("vmlinuz");
    let dep_p = kdir.join("modules.dep");
    let builtin_p = kdir.join("modules.builtin");

    let expected_requested = requested_iso_modules(arch, with_gpu_drivers);
    let requested_refs: Vec<&str> = expected_requested.iter().map(String::as_str).collect();
    let pkgs = fetch_authenticated_deb_stanzas(cache, arch.deb_arch)?;

    if !is_efi_cache_valid(&efi_dir, arch, &pkgs) {
        let (shim_deb, shim_fn, shim_deb_sha) = fetch_deb(cache, &pkgs, "shim-signed")?;
        let (grub_deb, grub_fn, grub_deb_sha) = fetch_deb(cache, &pkgs, arch.grub_pkg)?;
        let (mm_deb, mm_fn, mm_deb_sha) = fetch_deb(cache, &pkgs, arch.mm_pkg)?;

        let shim_files = extract_deb_files(&shim_deb, |n| n.ends_with(arch.shim_suffix))?;
        let grub_files = extract_deb_files(&grub_deb, |n| n.ends_with(arch.grub_suffix))?;
        let mm_files = extract_deb_files(&mm_deb, |n| n.ends_with(arch.mm_suffix))?;

        let shim_bytes = shim_files.into_values().next().ok_or_else(|| {
            BuildError::msg(format!("missing signed shim binary for {}", arch.deb_arch))
        })?;
        let grub_bytes = grub_files.into_values().next().ok_or_else(|| {
            BuildError::msg(format!("missing signed grub binary for {}", arch.deb_arch))
        })?;
        let mm_bytes = mm_files.into_values().next().ok_or_else(|| {
            BuildError::msg(format!("missing signed mm binary for {}", arch.deb_arch))
        })?;

        write_atomic(&shim_p, &shim_bytes)?;
        write_atomic(&grub_p, &grub_bytes)?;
        write_atomic(&mm_p, &mm_bytes)?;

        let efi_meta = EfiCacheMeta {
            arch: arch.deb_arch.to_string(),
            shim_pkg: "shim-signed".to_string(),
            shim_deb: shim_fn,
            shim_deb_sha256: shim_deb_sha,
            shim_sha256: sha256_bytes(&shim_bytes),
            grub_pkg: arch.grub_pkg.to_string(),
            grub_deb: grub_fn,
            grub_deb_sha256: grub_deb_sha,
            grub_sha256: sha256_bytes(&grub_bytes),
            mm_pkg: arch.mm_pkg.to_string(),
            mm_deb: mm_fn,
            mm_deb_sha256: mm_deb_sha,
            mm_sha256: sha256_bytes(&mm_bytes),
        };
        let meta_txt = serde_json::to_string_pretty(&efi_meta)
            .map_err(|e| BuildError::json("serialize efi-meta.json", e))?;
        write_atomic(
            &efi_dir.join("efi-meta.json"),
            format!("{meta_txt}\n").as_bytes(),
        )?;

        log(&format!(
            "Secure Boot ({}) EFI chain cached: shim ({} B) + {} ({} B) + {} ({} B)",
            arch.deb_arch,
            shim_bytes.len(),
            arch.grub_efi_name,
            grub_bytes.len(),
            arch.mm_efi_name,
            mm_bytes.len()
        ));
    }

    let concrete =
        if let Some(valid_meta) = is_kernel_cache_valid(&kdir, arch, &expected_requested, &pkgs) {
            valid_meta.concrete_pkg
        } else {
            let (concrete_pkg, _, _) = resolve_concrete_kernel_pkg(&pkgs, arch)?;
            log(&format!(
                "fetching Debian Secure Boot signed kernel package {concrete_pkg} ({})",
                arch.deb_arch
            ));
            let (kdeb, deb_filename, deb_sha256) = fetch_deb(cache, &pkgs, &concrete_pkg)?;

            // Clean stale .ko files before populating this arch's kernel cache.
            if ko_dir.is_dir() {
                let _ = fs::remove_dir_all(&ko_dir);
            }
            fs::create_dir_all(&ko_dir)
                .map_err(|e| BuildError::io(format!("mkdir {}", ko_dir.display()), e))?;

            let extracted = extract_deb_files(&kdeb, |norm| {
                norm.starts_with("boot/vmlinuz-")
                    || norm.ends_with("/modules.builtin")
                    || ((norm.starts_with("lib/modules/") || norm.starts_with("usr/lib/modules/"))
                        && norm.ends_with(".ko"))
            })?;

            let mut vmlinuz_bytes: Option<Vec<u8>> = None;
            let mut builtin_bytes: Vec<u8> = Vec::new();
            let mut all_ko: BTreeMap<String, (String, Vec<u8>)> = BTreeMap::new();

            for (norm, data) in extracted {
                if norm.starts_with("boot/vmlinuz-") {
                    vmlinuz_bytes = Some(data);
                } else if norm.ends_with("/modules.builtin") {
                    builtin_bytes = data;
                } else if norm.ends_with(".ko") {
                    let fname = Path::new(&norm)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&norm)
                        .to_string();
                    all_ko.insert(module_key(&norm), (fname, data));
                }
            }

            let vmlinuz_bytes = vmlinuz_bytes
                .ok_or_else(|| BuildError::msg(format!("{concrete_pkg} missing boot/vmlinuz-*")))?;
            validate_kernel_arch_header(&vmlinuz_bytes, arch.name)?;

            let builtin: BTreeSet<String> = String::from_utf8_lossy(&builtin_bytes)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(module_key)
                .collect();

            let mut dep_lines = Vec::new();
            let mut ko_sha256 = BTreeMap::new();
            let mut queue: VecDeque<String> =
                expected_requested.iter().map(|m| module_key(m)).collect();
            let mut visited: BTreeSet<String> = BTreeSet::new();

            while let Some(k) = queue.pop_front() {
                if visited.contains(&k) || builtin.contains(&k) || !all_ko.contains_key(&k) {
                    continue;
                }
                visited.insert(k.clone());
                let (fname, raw) = &all_ko[&k];
                write_atomic(&ko_dir.join(fname), raw)?;
                ko_sha256.insert(fname.clone(), sha256_bytes(raw));

                let mut dep_fnames = Vec::new();
                for dk in extract_ko_depends(raw) {
                    if let Some((dfname, _)) = all_ko.get(&dk) {
                        dep_fnames.push(dfname.clone());
                        if !visited.contains(&dk) {
                            queue.push_back(dk);
                        }
                    }
                }
                dep_lines.push(format!("{fname}: {}", dep_fnames.join(" ")));
            }

            let dep_body = format!("{}\n", dep_lines.join("\n"));
            write_atomic(&vmlinuz_p, &vmlinuz_bytes)?;
            write_atomic(&builtin_p, &builtin_bytes)?;
            write_atomic(&dep_p, dep_body.as_bytes())?;

            let kmeta = KernelCacheMeta {
                arch: arch.deb_arch.to_string(),
                concrete_pkg: concrete_pkg.clone(),
                deb_filename,
                deb_sha256,
                modules_requested: expected_requested.clone(),
                vmlinuz_sha256: sha256_bytes(&vmlinuz_bytes),
                modules_dep_sha256: sha256_bytes(dep_body.as_bytes()),
                modules_builtin_sha256: sha256_bytes(&builtin_bytes),
                ko_sha256,
            };
            let meta_txt = serde_json::to_string_pretty(&kmeta)
                .map_err(|e| BuildError::json("serialize kernel cache-meta.json", e))?;
            write_atomic(
                &kdir.join("cache-meta.json"),
                format!("{meta_txt}\n").as_bytes(),
            )?;
            concrete_pkg
        };

    let dep_txt = fs::read_to_string(&dep_p).map_err(|e| BuildError::io("read modules.dep", e))?;
    let builtin_txt = fs::read_to_string(&builtin_p).unwrap_or_default();
    let (files, deps) = parse_modules_dep(&dep_txt);
    let builtin: BTreeSet<String> = builtin_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(module_key)
        .collect();

    let (order, missing, built_in) = resolve_modules(&requested_refs, &files, &deps, &builtin)?;
    let mut modules = Vec::new();
    let mut present_keys = builtin.clone();
    for k in &order {
        let fname = &files[k];
        let p = ko_dir.join(fname);
        if p.is_file() {
            let bytes =
                fs::read(&p).map_err(|e| BuildError::io(format!("read {}", p.display()), e))?;
            modules.push((fname.clone(), bytes));
            present_keys.insert(k.clone());
        }
    }

    validate_required_vm_modules(arch.name, arch.is_arm64, &present_keys, &concrete)?;

    let vmlinuz = fs::read(&vmlinuz_p).map_err(|e| BuildError::io("read vmlinuz", e))?;
    validate_kernel_arch_header(&vmlinuz, arch.name)?;

    log(&format!(
        "Secure Boot kernel ({concrete}): {} signed .ko modules resolved, {} built-in, skipped={missing:?}",
        modules.len(),
        built_in.len()
    ));

    let mut extra_efi = BTreeMap::new();
    extra_efi.insert(
        format!("EFI/BOOT/{}", arch.grub_efi_name),
        fs::read(&grub_p).map_err(|e| BuildError::io("read grub efi", e))?,
    );
    extra_efi.insert(
        format!("EFI/BOOT/{}", arch.mm_efi_name),
        fs::read(&mm_p).map_err(|e| BuildError::io("read mm efi", e))?,
    );

    let kernel_version = deb_pkg_version(&pkgs, &concrete)?;
    let shim_version = deb_pkg_version(&pkgs, "shim-signed")?;
    let grub_version = deb_pkg_version(&pkgs, arch.grub_pkg)?;

    Ok(SecureBootChain {
        boot_efi: fs::read(&shim_p).map_err(|e| BuildError::io("read shim efi", e))?,
        extra_efi,
        vmlinuz,
        modules,
        kernel_package: concrete,
        kernel_version,
        shim_version,
        grub_version,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GrubEfiCacheMeta {
    package: String,
    deb_filename: String,
    deb_sha256: String,
    efi_sha256: String,
}

fn is_grub_efi_cache_valid(
    grub_dir: &Path,
    authenticated_pkgs: Option<&BTreeMap<String, BTreeMap<String, String>>>,
) -> Option<Vec<u8>> {
    let efi_dest = grub_dir.join("BOOTX64.EFI");
    let meta_path = grub_dir.join("bootx64-meta.json");
    let meta: GrubEfiCacheMeta =
        serde_json::from_str(&fs::read_to_string(&meta_path).ok()?).ok()?;
    if meta.package != "grub-efi-amd64-bin" {
        return None;
    }
    let provenance_ok = if let Some(pkgs) = authenticated_pkgs {
        let (expected_fn, expected_sha) = deb_pkg_provenance(pkgs, "grub-efi-amd64-bin").ok()?;
        meta.deb_filename == expected_fn && meta.deb_sha256 == expected_sha
    } else {
        meta.deb_filename == PINNED_GRUB_DEB_PATH && meta.deb_sha256 == PINNED_GRUB_DEB_SHA256
    };
    if !provenance_ok {
        return None;
    }
    let raw = fs::read(&efi_dest).ok()?;
    if !raw.starts_with(b"MZ") || sha256_bytes(&raw) != meta.efi_sha256 {
        return None;
    }
    Some(raw)
}

/// Fetch and cache monolithic Debian `grub-efi-amd64-bin` `BOOTX64.EFI` for Hetzner x86_64 builds,
/// authenticating `Packages.gz` via `Release` + `Release.gpg` on fallback and binding the cached
/// `BOOTX64.EFI` to a SHA-256 + package provenance metadata stamp.
pub fn ensure_grub_efi_cached(cache: &Path) -> BuildResult<Vec<u8>> {
    let grub_dir = cache.join("grub");
    let efi_dest = grub_dir.join("BOOTX64.EFI");
    let meta_path = grub_dir.join("bootx64-meta.json");

    if let Some(raw) = is_grub_efi_cache_valid(&grub_dir, None) {
        return Ok(raw);
    }

    let mut cached_stanzas: Option<BTreeMap<String, BTreeMap<String, String>>> = None;
    if efi_dest.is_file()
        && meta_path.is_file()
        && let Ok(stanzas) = fetch_authenticated_deb_stanzas(cache, "amd64")
    {
        if let Some(raw) = is_grub_efi_cache_valid(&grub_dir, Some(&stanzas)) {
            return Ok(raw);
        }
        cached_stanzas = Some(stanzas);
    }

    let deb_dest = grub_dir.join("grub-efi-amd64-bin.deb");
    let (deb_filename, deb_sha) = match fetch_url(
        &format!("{DEBIAN_MIRROR_BASE}{PINNED_GRUB_DEB_PATH}"),
        &deb_dest,
        Some(PINNED_GRUB_DEB_SHA256),
        USER_AGENT,
    ) {
        Ok(_) => (
            PINNED_GRUB_DEB_PATH.to_string(),
            PINNED_GRUB_DEB_SHA256.to_string(),
        ),
        Err(_) => {
            log(
                "pinned Debian grub-efi-amd64-bin moved; resolving authenticated Bookworm Packages.gz",
            );
            let stanzas = match cached_stanzas {
                Some(s) => s,
                None => fetch_authenticated_deb_stanzas(cache, "amd64")?,
            };
            let (rel_path, rel_sha) = deb_pkg_provenance(&stanzas, "grub-efi-amd64-bin")?;
            fetch_url(
                &format!("{DEBIAN_MIRROR_BASE}{rel_path}"),
                &deb_dest,
                Some(&rel_sha),
                USER_AGENT,
            )?;
            (rel_path, rel_sha)
        }
    };

    let files = extract_deb_files(&deb_dest, |norm| {
        norm.ends_with("x86_64-efi/monolithic/grubx64.efi")
    })?;
    let efi_bytes = files
        .into_values()
        .next()
        .filter(|b| b.starts_with(b"MZ"))
        .ok_or_else(|| {
            BuildError::msg(
                "failed to extract monolithic grubx64.efi PE binary from Debian package",
            )
        })?;

    let efi_sha = sha256_bytes(&efi_bytes);
    write_atomic(&efi_dest, &efi_bytes)?;
    let meta = GrubEfiCacheMeta {
        package: "grub-efi-amd64-bin".to_string(),
        deb_filename,
        deb_sha256: deb_sha,
        efi_sha256: efi_sha.clone(),
    };
    let meta_txt = serde_json::to_string_pretty(&meta)
        .map_err(|e| BuildError::json("serialize bootx64-meta.json", e))?;
    write_atomic(&meta_path, format!("{meta_txt}\n").as_bytes())?;

    log(&format!(
        "GRUB UEFI BOOTX64.EFI cached ({} bytes, sha256={}...)",
        efi_bytes.len(),
        &efi_sha[..16]
    ));
    Ok(efi_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDirGuard;

    #[test]
    fn required_vm_modules_validation_passes_and_fails() {
        let mut present: BTreeSet<String> =
            ["kvm", "vhost_net", "vfio", "vfio_iommu_type1", "vfio_pci"]
                .iter()
                .map(|s| s.to_string())
                .collect();
        // arm64 passes without kvm_intel/kvm_amd
        assert!(validate_required_vm_modules("aarch64", true, &present, "linux-image-6.1").is_ok());
        // x86_64 fails without kvm_intel or kvm_amd
        assert!(
            validate_required_vm_modules("x86_64", false, &present, "linux-image-6.1").is_err()
        );
        present.insert("kvm_amd".to_string());
        assert!(validate_required_vm_modules("x86_64", false, &present, "linux-image-6.1").is_ok());
        present.remove("vfio_pci");
        assert!(
            validate_required_vm_modules("x86_64", false, &present, "linux-image-6.1").is_err()
        );
    }

    #[test]
    fn extract_ko_depends_parses_modinfo() {
        let fake_ko = b"\x7fELF\x00name=vfio_pci\x00depends=vfio-pci-core,vfio\x00license=GPL\x00";
        assert_eq!(extract_ko_depends(fake_ko), vec!["vfio_pci_core", "vfio"]);
    }

    #[test]
    fn kernel_arch_header_validation_detects_cross_arch() {
        // Synthetic x86_64 PE/COFF EFI stub + bzImage header
        let mut x64 = vec![0u8; 0x300];
        x64[0..2].copy_from_slice(b"MZ");
        x64[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        x64[0x80..0x84].copy_from_slice(b"PE\0\0");
        x64[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        x64[0x202..0x206].copy_from_slice(b"HdrS");

        // Synthetic arm64 Image header with PE AA64 + ARMd magic
        let mut arm64 = vec![0u8; 0x100];
        arm64[0..2].copy_from_slice(b"MZ");
        arm64[0x38..0x3C].copy_from_slice(b"ARM\x64");
        arm64[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        arm64[0x80..0x84].copy_from_slice(b"PE\0\0");
        arm64[0x84..0x86].copy_from_slice(&0xAA64u16.to_le_bytes());

        assert!(validate_kernel_arch_header(&x64, "x86_64").is_ok());
        assert!(validate_kernel_arch_header(&x64, "aarch64").is_err());
        assert!(validate_kernel_arch_header(&arm64, "aarch64").is_ok());
        assert!(validate_kernel_arch_header(&arm64, "x86_64").is_err());
    }

    #[test]
    fn cross_arch_secure_boot_cache_isolation_and_stamp_invalidation() {
        let tmp = TempDirGuard::new("kiri-deb-cache-").unwrap();
        let kdir_arm = tmp.path().join("kernel-arm64");
        let kdir_amd = tmp.path().join("kernel-amd64");
        fs::create_dir_all(kdir_arm.join("ko")).unwrap();
        fs::create_dir_all(kdir_amd.join("ko")).unwrap();

        let mut arm_kern = vec![0u8; 0x100];
        arm_kern[0x38..0x3C].copy_from_slice(b"ARM\x64");
        let dep_txt = "kvm.ko: \n";
        let builtin_txt = "";
        let ko_bytes = b"\x7fELF-arm64-ko";

        fs::write(kdir_arm.join("vmlinuz"), &arm_kern).unwrap();
        fs::write(kdir_arm.join("modules.dep"), dep_txt).unwrap();
        fs::write(kdir_arm.join("modules.builtin"), builtin_txt).unwrap();
        fs::write(kdir_arm.join("ko/kvm.ko"), ko_bytes).unwrap();

        let requested = requested_iso_modules(&ARCH_ARM64, false);
        let requested_gpu = requested_iso_modules(&ARCH_ARM64, true);
        let deb_sha = "a".repeat(64);
        let deb_fn = "pool/main/l/linux/linux-image-6.1-arm64.deb".to_string();
        let arm_pkgs = parse_deb_packages(&format!(
            "Package: linux-image-arm64\nDepends: linux-image-6.1-arm64 (= 6.1.1-1)\n\n\
             Package: linux-image-6.1-arm64\nFilename: {deb_fn}\nSHA256: {deb_sha}\n"
        ));
        let amd_pkgs = parse_deb_packages(&format!(
            "Package: linux-image-amd64\nDepends: linux-image-6.1-amd64 (= 6.1.1-1)\n\n\
             Package: linux-image-6.1-amd64\nFilename: pool/main/l/linux/linux-image-6.1-amd64.deb\nSHA256: {}\n",
            "b".repeat(64)
        ));

        let mut ko_sha = BTreeMap::new();
        ko_sha.insert("kvm.ko".to_string(), sha256_bytes(ko_bytes));
        let meta = KernelCacheMeta {
            arch: "arm64".to_string(),
            concrete_pkg: "linux-image-6.1-arm64".to_string(),
            deb_filename: deb_fn,
            deb_sha256: deb_sha,
            modules_requested: requested.clone(),
            vmlinuz_sha256: sha256_bytes(&arm_kern),
            modules_dep_sha256: sha256_bytes(dep_txt.as_bytes()),
            modules_builtin_sha256: sha256_bytes(builtin_txt.as_bytes()),
            ko_sha256: ko_sha,
        };
        fs::write(
            kdir_arm.join("cache-meta.json"),
            serde_json::to_string_pretty(&meta).unwrap(),
        )
        .unwrap();

        // Valid for arm64, INVALID if inspected as amd64 or when toggling --with-gpu-drivers!
        assert!(is_kernel_cache_valid(&kdir_arm, &ARCH_ARM64, &requested, &arm_pkgs).is_some());
        assert!(is_kernel_cache_valid(&kdir_arm, &ARCH_ARM64, &requested_gpu, &arm_pkgs).is_none());
        assert!(is_kernel_cache_valid(&kdir_arm, &ARCH_AMD64, &requested, &amd_pkgs).is_none());
        assert!(is_kernel_cache_valid(&kdir_amd, &ARCH_AMD64, &requested, &amd_pkgs).is_none());

        // Tampering with package name while keeping all file hashes valid MUST reject cache hit.
        let mut wrong_pkg_meta = meta.clone();
        wrong_pkg_meta.concrete_pkg = "wrong-package-amd64".to_string();
        fs::write(
            kdir_arm.join("cache-meta.json"),
            serde_json::to_string_pretty(&wrong_pkg_meta).unwrap(),
        )
        .unwrap();
        assert!(is_kernel_cache_valid(&kdir_arm, &ARCH_ARM64, &requested, &arm_pkgs).is_none());

        // Tampering with .deb SHA-256 while keeping all file hashes valid MUST reject cache hit.
        let mut bad_deb_sha_meta = meta.clone();
        bad_deb_sha_meta.deb_sha256 = "invalid".to_string();
        fs::write(
            kdir_arm.join("cache-meta.json"),
            serde_json::to_string_pretty(&bad_deb_sha_meta).unwrap(),
        )
        .unwrap();
        assert!(is_kernel_cache_valid(&kdir_arm, &ARCH_ARM64, &requested, &arm_pkgs).is_none());

        // Restore valid meta, then tamper with a cached .ko -> invalidates the cache immediately.
        fs::write(
            kdir_arm.join("cache-meta.json"),
            serde_json::to_string_pretty(&meta).unwrap(),
        )
        .unwrap();
        fs::write(kdir_arm.join("ko/kvm.ko"), b"\x7fELF-tampered").unwrap();
        assert!(is_kernel_cache_valid(&kdir_arm, &ARCH_ARM64, &requested, &arm_pkgs).is_none());
    }

    #[test]
    fn efi_and_grub_cache_validators_reject_tampered_package_provenance() {
        let tmp = TempDirGuard::new("kiri-deb-efi-prov-").unwrap();
        let efi_dir = tmp.path().join("efi-amd64");
        let grub_dir = tmp.path().join("grub");
        fs::create_dir_all(&efi_dir).unwrap();
        fs::create_dir_all(&grub_dir).unwrap();

        let shim_bytes = b"MZ-shim-signed";
        let grub_bytes = b"MZ-grub-signed";
        let mm_bytes = b"MZ-mm-signed";
        fs::write(efi_dir.join(ARCH_AMD64.efi_boot_name), shim_bytes).unwrap();
        fs::write(efi_dir.join(ARCH_AMD64.grub_efi_name), grub_bytes).unwrap();
        fs::write(efi_dir.join(ARCH_AMD64.mm_efi_name), mm_bytes).unwrap();

        let shim_sha = "1".repeat(64);
        let grub_sha = "2".repeat(64);
        let mm_sha = "3".repeat(64);
        let grub_bin_sha = "4".repeat(64);
        let pkgs = parse_deb_packages(&format!(
            "Package: shim-signed\nFilename: pool/main/s/shim-signed/shim.deb\nSHA256: {shim_sha}\n\n\
             Package: grub-efi-amd64-signed\nFilename: pool/main/g/grub-efi-amd64-signed/grub.deb\nSHA256: {grub_sha}\n\n\
             Package: shim-helpers-amd64-signed\nFilename: pool/main/s/shim-helpers/mm.deb\nSHA256: {mm_sha}\n\n\
             Package: grub-efi-amd64-bin\nFilename: pool/main/g/grub2/grub-bin.deb\nSHA256: {grub_bin_sha}\n"
        ));

        let valid_efi = EfiCacheMeta {
            arch: "amd64".to_string(),
            shim_pkg: "shim-signed".to_string(),
            shim_deb: "pool/main/s/shim-signed/shim.deb".to_string(),
            shim_deb_sha256: shim_sha,
            shim_sha256: sha256_bytes(shim_bytes),
            grub_pkg: "grub-efi-amd64-signed".to_string(),
            grub_deb: "pool/main/g/grub-efi-amd64-signed/grub.deb".to_string(),
            grub_deb_sha256: grub_sha,
            grub_sha256: sha256_bytes(grub_bytes),
            mm_pkg: "shim-helpers-amd64-signed".to_string(),
            mm_deb: "pool/main/s/shim-helpers/mm.deb".to_string(),
            mm_deb_sha256: mm_sha,
            mm_sha256: sha256_bytes(mm_bytes),
        };
        fs::write(
            efi_dir.join("efi-meta.json"),
            serde_json::to_string_pretty(&valid_efi).unwrap(),
        )
        .unwrap();
        assert!(is_efi_cache_valid(&efi_dir, &ARCH_AMD64, &pkgs));

        // Wrong package name with intact file hashes -> rejected.
        let mut wrong_efi_pkg = valid_efi.clone();
        wrong_efi_pkg.grub_pkg = "wrong-package-amd64".to_string();
        fs::write(
            efi_dir.join("efi-meta.json"),
            serde_json::to_string_pretty(&wrong_efi_pkg).unwrap(),
        )
        .unwrap();
        assert!(!is_efi_cache_valid(&efi_dir, &ARCH_AMD64, &pkgs));

        // Invalid .deb SHA-256 with intact file hashes -> rejected.
        let mut bad_efi_sha = valid_efi;
        bad_efi_sha.shim_deb_sha256 = "invalid".to_string();
        fs::write(
            efi_dir.join("efi-meta.json"),
            serde_json::to_string_pretty(&bad_efi_sha).unwrap(),
        )
        .unwrap();
        assert!(!is_efi_cache_valid(&efi_dir, &ARCH_AMD64, &pkgs));

        // Standalone GRUB cache validator: valid against authenticated Packages, rejected on tampered provenance.
        let mono_grub = b"MZ-monolithic-grubx64";
        fs::write(grub_dir.join("BOOTX64.EFI"), mono_grub).unwrap();
        let valid_grub = GrubEfiCacheMeta {
            package: "grub-efi-amd64-bin".to_string(),
            deb_filename: "pool/main/g/grub2/grub-bin.deb".to_string(),
            deb_sha256: grub_bin_sha,
            efi_sha256: sha256_bytes(mono_grub),
        };
        fs::write(
            grub_dir.join("bootx64-meta.json"),
            serde_json::to_string_pretty(&valid_grub).unwrap(),
        )
        .unwrap();
        assert!(is_grub_efi_cache_valid(&grub_dir, Some(&pkgs)).is_some());
        assert!(is_grub_efi_cache_valid(&grub_dir, None).is_none());

        let mut wrong_grub_pkg = valid_grub.clone();
        wrong_grub_pkg.package = "wrong-package-amd64".to_string();
        fs::write(
            grub_dir.join("bootx64-meta.json"),
            serde_json::to_string_pretty(&wrong_grub_pkg).unwrap(),
        )
        .unwrap();
        assert!(is_grub_efi_cache_valid(&grub_dir, Some(&pkgs)).is_none());

        let mut bad_grub_sha = valid_grub;
        bad_grub_sha.deb_sha256 = "invalid".to_string();
        fs::write(
            grub_dir.join("bootx64-meta.json"),
            serde_json::to_string_pretty(&bad_grub_sha).unwrap(),
        )
        .unwrap();
        assert!(is_grub_efi_cache_valid(&grub_dir, Some(&pkgs)).is_none());
    }

    #[test]
    fn parse_release_sha256_and_reject_tampered_openpgp() {
        let rel = r#"Origin: Debian
Suite: stable
SHA256:
 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 12345 main/binary-amd64/Packages.gz
 fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 67890 main/binary-arm64/Packages.gz
"#;
        let tbl = parse_release_sha256(rel);
        assert_eq!(
            tbl.get("main/binary-amd64/Packages.gz"),
            Some(&(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
                12345
            ))
        );

        // Pinned keys decode cleanly
        let keys = pinned_debian_release_keys().unwrap();
        assert_eq!(keys.len(), 2);
        assert!(
            keys.iter()
                .all(|(_, der)| der.len() > 500 && der[0] == 0x30)
        );

        // Build a synthetic OpenPGP v4 RSA signature packet referencing the Debian 12 subkey
        // with forged signature bytes -> MUST be rejected!
        let mut pkt_body = vec![4u8, 0x00, 1u8, 8u8]; // v4, binary, RSA, SHA-256
        // Hashed subpacket: issuer fingerprint (type 33, len 22 = 1 type + 1 ver + 20 bytes fp)
        let mut fp_bytes = [0u8; 20];
        for i in 0..20 {
            fp_bytes[i] =
                u8::from_str_radix(&DEBIAN_12_ARCHIVE_SUBKEY_FP[i * 2..i * 2 + 2], 16).unwrap();
        }
        let mut hsp = vec![22u8, 33u8, 4u8];
        hsp.extend_from_slice(&fp_bytes);
        pkt_body.extend_from_slice(&(hsp.len() as u16).to_be_bytes());
        pkt_body.extend_from_slice(&hsp);
        pkt_body.extend_from_slice(&0u16.to_be_bytes()); // unhashed len = 0
        // Compute genuine hash16 so it reaches ring::signature verification and fails there
        let mut signed = Vec::new();
        signed.extend_from_slice(rel.as_bytes());
        signed.extend_from_slice(&pkt_body[..6 + hsp.len()]);
        signed.push(0x04);
        signed.push(0xFF);
        signed.extend_from_slice(&((6 + hsp.len()) as u32).to_be_bytes());
        let h = digest(&SHA256, &signed);
        pkt_body.extend_from_slice(&h.as_ref()[0..2]);
        // 4096-bit bogus MPI
        pkt_body.extend_from_slice(&4096u16.to_be_bytes());
        let mut bogus_sig = vec![0x55u8; 512];
        bogus_sig[0] = 0x80;
        pkt_body.extend_from_slice(&bogus_sig);

        // Wrap in old-format tag 2 2-byte length packet (0x89)
        let mut packet = vec![0x89u8];
        packet.extend_from_slice(&(pkt_body.len() as u16).to_be_bytes());
        packet.extend_from_slice(&pkt_body);

        let err = verify_debian_release_signature(rel.as_bytes(), &packet).unwrap_err();
        assert!(
            err.to_string()
                .contains("OpenPGP RSA signature verification failed")
        );
    }

    #[test]
    #[ignore = "requires live internet access to deb.debian.org"]
    fn live_debian_bookworm_release_openpgp_and_packages_verification() {
        let tmp = TempDirGuard::new("kiri-live-debian-").unwrap();
        for deb_arch in ["amd64", "arm64"] {
            let stanzas = fetch_authenticated_deb_stanzas(tmp.path(), deb_arch).unwrap();
            assert!(
                stanzas.contains_key("shim-signed"),
                "missing shim-signed for {deb_arch}"
            );
            let shim = &stanzas["shim-signed"];
            assert_eq!(shim.get("SHA256").map(String::len), Some(64));
        }
    }
}
