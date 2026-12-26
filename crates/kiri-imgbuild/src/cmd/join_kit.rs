//! `kiri-imgbuild join-kit`: strict offline arm64 + amd64 join kit generator.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::cmd::next_arg;
use crate::cpio::{CpioEntry, cpio_newc};
use crate::{BuildError, BuildResult, repo_root, set_mode, write_atomic, write_atomic_sensitive};

pub fn print_help() {
    println!(
        "Usage: kiri-imgbuild join-kit --fleet <URL> --ca-sha256 <HEX> --join-token <TOKEN>\n\n\
         Build portable arm64 + amd64 Kiri Linux join kits.\n\n\
         Required options (or corresponding environment variables):\n\
           --fleet <URL>         Fleet controller URL (alias: --fleet-url; env: KIRI_FLEET_URL)\n\
           --ca-sha256 <HEX>     CA SHA-256 fingerprint, 64 hex chars (alias: --ca-fp; env: KIRI_CA_SHA256)\n\
           --join-token <TOKEN>  Join token (env: KIRI_JOIN_TOKEN)\n\
           -h, --help            Show this help"
    );
}

/// Configuration and source paths for building a complete arm64 + amd64 join kit.
#[derive(Debug, Clone)]
pub struct JoinKitConfig {
    pub fleet_url: String,
    pub ca_sha256: String,
    pub join_token: String,
    pub repo_root: PathBuf,
    pub kiri_repo: PathBuf,
    pub out_dir: PathBuf,
    pub arm_imgbuild_override: Option<PathBuf>,
    pub amd_imgbuild_override: Option<PathBuf>,
}

fn validate_credentials(fleet_url: &str, ca_sha256: &str, join_token: &str) -> BuildResult<()> {
    if fleet_url.trim().is_empty() {
        return Err(BuildError::msg(
            "missing fleet controller URL: pass --fleet <URL> or set KIRI_FLEET_URL",
        ));
    }
    let ca = ca_sha256.trim();
    if ca.len() != 64 || !ca.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BuildError::msg(
            "missing or invalid CA SHA-256 fingerprint: pass --ca-sha256 <64-hex> or set KIRI_CA_SHA256",
        ));
    }
    if join_token.trim().is_empty() {
        return Err(BuildError::msg(
            "missing join token: pass --join-token <TOKEN> or set KIRI_JOIN_TOKEN",
        ));
    }
    if fleet_url.contains('\n') || fleet_url.contains('\r') || fleet_url.contains('\'') {
        return Err(BuildError::msg("invalid characters in --fleet URL"));
    }
    if join_token.contains('\n') || join_token.contains('\r') || join_token.contains('\'') {
        return Err(BuildError::msg("invalid characters in --join-token"));
    }
    Ok(())
}

fn pack_join_cpio(
    initd: &Path,
    kiri_bin: &Path,
    kiri_init: &Path,
    out_cpio: &Path,
) -> BuildResult<u64> {
    let initd_bytes =
        fs::read(initd).map_err(|e| BuildError::io(format!("read {}", initd.display()), e))?;
    let kiri_bytes = fs::read(kiri_bin)
        .map_err(|e| BuildError::io(format!("read {}", kiri_bin.display()), e))?;
    let kiri_init_bytes = fs::read(kiri_init)
        .map_err(|e| BuildError::io(format!("read {}", kiri_init.display()), e))?;

    let node_toml = b"schema = \"kiri.node/v1\"\n\
        [node]\n\
        hostname = \"kiri-unconfigured\"\n\
        image = \"Kiri Linux 0.2.0\"\n\
        [network.interfaces.eth0]\n\
        dhcp = true\n\
        [workloads.kubernetes]\n\
        enabled = false\n\
        [debug]\n\
        break_glass_enabled = true\n\
        max_ttl_secs = 900\n"
        .to_vec();

    let entries = vec![
        CpioEntry::dir("etc", 0o755),
        CpioEntry::dir("etc/kiri", 0o755),
        CpioEntry::dir("usr", 0o755),
        CpioEntry::dir("usr/local", 0o755),
        CpioEntry::dir("usr/local/bin", 0o755),
        CpioEntry::file("init", 0o755, initd_bytes),
        CpioEntry::file("etc/kiri/node.toml", 0o644, node_toml),
        CpioEntry::file("usr/local/bin/kiri", 0o755, kiri_bytes),
        CpioEntry::file("usr/local/bin/kiri-init", 0o755, kiri_init_bytes),
    ];

    let raw = cpio_newc(&entries)?;
    write_atomic(out_cpio, &raw)?;
    Ok(raw.len() as u64)
}

fn require_file(path: &Path, label: &str, build_hint: &str) -> BuildResult<()> {
    if !path.is_file() {
        return Err(BuildError::msg(format!(
            "missing required {label} at {} (build it first with: {build_hint})",
            path.display()
        )));
    }
    let len = fs::metadata(path)
        .map_err(|e| BuildError::io(format!("stat {}", path.display()), e))?
        .len();
    if len == 0 {
        return Err(BuildError::msg(format!(
            "required {label} at {} is empty",
            path.display()
        )));
    }
    Ok(())
}

const MACHO_MAGIC_64: u32 = 0xFEED_FACF;
const MACHO_FAT_MAGIC: u32 = 0xCAFE_BABE;
const MACHO_FAT_MAGIC_64: u32 = 0xCAFE_BABF;
const MACHO_CPU_TYPE_ARM64: u32 = 0x0100_000C;
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LSB: u8 = 1;
const ELF_MACHINE_X86_64: u16 = 62;

fn read_header_prefix(path: &Path) -> BuildResult<Vec<u8>> {
    let f = File::open(path).map_err(|e| BuildError::io(format!("open {}", path.display()), e))?;
    let mut buf = Vec::with_capacity(4096);
    f.take(4096)
        .read_to_end(&mut buf)
        .map_err(|e| BuildError::io(format!("read header of {}", path.display()), e))?;
    Ok(buf)
}

/// Return true iff `hdr` begins with a 64-bit little-endian Mach-O ARM64 header
/// (`0xFEEDFACF` + `cputype == 0x0100_000C`) or a Mach-O Universal/Fat header
/// (`0xCAFEBABE` / `0xCAFEBABF`) containing an ARM64 (`0x0100_000C`) slice.
pub(crate) fn is_macos_arm64_macho_header(hdr: &[u8]) -> bool {
    if hdr.len() < 8 {
        return false;
    }
    let magic_le = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic_le == MACHO_MAGIC_64 {
        let cputype = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        return cputype == MACHO_CPU_TYPE_ARM64;
    }
    let magic_be = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let entry_size = match magic_be {
        MACHO_FAT_MAGIC => 20usize,
        MACHO_FAT_MAGIC_64 => 32usize,
        _ => return false,
    };
    let nfat = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if nfat == 0 || nfat > 64 {
        return false;
    }
    let table_end = match nfat.checked_mul(entry_size).and_then(|n| n.checked_add(8)) {
        Some(end) if end <= hdr.len() => end,
        _ => return false,
    };
    for off in (8..table_end).step_by(entry_size) {
        let cputype = u32::from_be_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]]);
        if cputype == MACHO_CPU_TYPE_ARM64 {
            return true;
        }
    }
    false
}

/// Return true iff `hdr` begins with a 64-bit little-endian Linux x86_64 ELF header
/// (`\x7fELF`, class=2, data=1, `e_machine == 62`).
pub(crate) fn is_linux_x86_64_elf_header(hdr: &[u8]) -> bool {
    if hdr.len() < 20 {
        return false;
    }
    &hdr[0..4] == b"\x7fELF"
        && hdr[4] == ELF_CLASS_64
        && hdr[5] == ELF_DATA_LSB
        && u16::from_le_bytes([hdr[18], hdr[19]]) == ELF_MACHINE_X86_64
}

fn verify_macos_arm64_builder(path: &Path) -> BuildResult<()> {
    let hdr = read_header_prefix(path)?;
    if !is_macos_arm64_macho_header(&hdr) {
        return Err(BuildError::msg(format!(
            "arm64 macOS join-kit builder at {} is not a Mach-O 64-bit ARM64 (or Universal ARM64) binary \
             (build it with: cargo build --release --locked --target aarch64-apple-darwin --bin kiri-imgbuild)",
            path.display()
        )));
    }
    Ok(())
}

fn verify_linux_x86_64_builder(path: &Path) -> BuildResult<()> {
    let hdr = read_header_prefix(path)?;
    if !is_linux_x86_64_elf_header(&hdr) {
        return Err(BuildError::msg(format!(
            "amd64 Linux join-kit builder at {} is not an ELF 64-bit little-endian x86_64 binary \
             (build it with: cargo zigbuild --release --locked --target x86_64-unknown-linux-musl --bin kiri-imgbuild)",
            path.display()
        )));
    }
    Ok(())
}

fn resolve_arm_imgbuild(cfg: &JoinKitConfig) -> BuildResult<PathBuf> {
    if let Some(p) = &cfg.arm_imgbuild_override {
        require_file(
            p,
            "arm64 kiri-imgbuild disk builder",
            "cargo build --release --locked --target aarch64-apple-darwin --bin kiri-imgbuild",
        )?;
        verify_macos_arm64_builder(p)?;
        return Ok(p.clone());
    }
    let candidates = [
        cfg.repo_root
            .join("target/aarch64-apple-darwin/release/kiri-imgbuild"),
        cfg.repo_root.join("target/release/kiri-imgbuild"),
    ];
    for cand in &candidates {
        if cand.is_file()
            && read_header_prefix(cand)
                .map(|hdr| is_macos_arm64_macho_header(&hdr))
                .unwrap_or(false)
        {
            return Ok(cand.clone());
        }
    }
    if cfg!(all(target_os = "macos", target_arch = "aarch64"))
        && let Ok(exe) = std::env::current_exe()
        && exe.is_file()
        && read_header_prefix(&exe)
            .map(|hdr| is_macos_arm64_macho_header(&hdr))
            .unwrap_or(false)
    {
        return Ok(exe);
    }
    Err(BuildError::msg(format!(
        "missing required macOS arm64 Mach-O kiri-imgbuild disk builder (checked {}); build it first with: \
         cargo build --release --locked --target aarch64-apple-darwin --bin kiri-imgbuild",
        candidates[0].display()
    )))
}

fn resolve_amd_imgbuild(cfg: &JoinKitConfig) -> BuildResult<PathBuf> {
    if let Some(p) = &cfg.amd_imgbuild_override {
        require_file(
            p,
            "amd64 kiri-imgbuild disk builder",
            "cargo zigbuild --release --locked --target x86_64-unknown-linux-musl --bin kiri-imgbuild",
        )?;
        verify_linux_x86_64_builder(p)?;
        return Ok(p.clone());
    }
    let cand = cfg
        .repo_root
        .join("target/x86_64-unknown-linux-musl/release/kiri-imgbuild");
    require_file(
        &cand,
        "amd64 kiri-imgbuild disk builder",
        "cargo zigbuild --release --locked --target x86_64-unknown-linux-musl --bin kiri-imgbuild",
    )?;
    verify_linux_x86_64_builder(&cand)?;
    Ok(cand)
}

fn resolve_amd_kernel(cfg: &JoinKitConfig) -> BuildResult<PathBuf> {
    let primary = cfg
        .repo_root
        .join("dist/x86_64-cache/kernel-x86_64/vmlinuz-lts");
    if primary.is_file() {
        return Ok(primary);
    }
    let legacy = cfg.repo_root.join("dist/x86_64-cache/kernel/vmlinuz-lts");
    if legacy.is_file() {
        return Ok(legacy);
    }
    Err(BuildError::msg(format!(
        "missing required amd64 kernel at {} (fetch it first with: \
         kiri-imgbuild kernel-resolve --arch x86_64 --cache-dir dist/x86_64-cache --out-dir dist/x86_64-cache/kernel-x86_64)",
        primary.display()
    )))
}

fn render_join_env(fleet_url: &str, ca_sha256: &str, join_token: &str) -> String {
    format!(
        "# Kiri Linux fleet join credentials (mode 0600 - keep private)\n\
         FLEET_URL='{fleet_url}'\n\
         CA_FP='{ca_sha256}'\n\
         JOIN_TOKEN='{join_token}'\n"
    )
}

/// Build both `arm64/` and `amd64/` join kits strictly, failing if any kernel, binary, or
/// disk builder is missing, writing credentials with mode `0o600`, scripts with mode `0o700`,
/// and omitting raw join tokens from `README.md`.
pub fn build_join_kit(cfg: &JoinKitConfig) -> BuildResult<()> {
    validate_credentials(&cfg.fleet_url, &cfg.ca_sha256, &cfg.join_token)?;
    let fleet_url = cfg.fleet_url.trim();
    let ca_sha256 = cfg.ca_sha256.trim();
    let join_token = cfg.join_token.trim();

    let arm_kernel = cfg.kiri_repo.join("guest/out/Image");
    require_file(
        &arm_kernel,
        "arm64 guest kernel",
        "cd ../kiri && cargo xtask kernel --arch arm64",
    )?;
    let arm_initd = cfg
        .repo_root
        .join("target/aarch64-unknown-linux-musl/release/kiri-initd");
    require_file(
        &arm_initd,
        "arm64 kiri-initd",
        "cargo zigbuild --release --locked --target aarch64-unknown-linux-musl --bin kiri-initd",
    )?;
    let arm_kiri = cfg
        .kiri_repo
        .join("target/aarch64-unknown-linux-musl/fast/kiri");
    require_file(
        &arm_kiri,
        "arm64 kiri binary",
        "cargo zigbuild --profile fast --locked --target aarch64-unknown-linux-musl --bin kiri",
    )?;
    let arm_kiri_init = cfg
        .kiri_repo
        .join("target/aarch64-unknown-linux-musl/fast/kiri-init");
    require_file(
        &arm_kiri_init,
        "arm64 kiri-init binary",
        "cargo zigbuild --profile fast --locked --target aarch64-unknown-linux-musl --bin kiri-init",
    )?;
    let arm_imgbuild = resolve_arm_imgbuild(cfg)?;

    let amd_kernel = resolve_amd_kernel(cfg)?;
    let amd_initd = cfg
        .repo_root
        .join("target/x86_64-unknown-linux-musl/release/kiri-initd");
    require_file(
        &amd_initd,
        "amd64 kiri-initd",
        "cargo zigbuild --release --locked --target x86_64-unknown-linux-musl --bin kiri-initd",
    )?;
    let amd_kiri = cfg
        .kiri_repo
        .join("target/x86_64-unknown-linux-musl/fast/kiri");
    require_file(
        &amd_kiri,
        "amd64 kiri binary",
        "cargo zigbuild --profile fast --locked --target x86_64-unknown-linux-musl --bin kiri",
    )?;
    let amd_kiri_init = cfg
        .kiri_repo
        .join("target/x86_64-unknown-linux-musl/fast/kiri-init");
    require_file(
        &amd_kiri_init,
        "amd64 kiri-init binary",
        "cargo zigbuild --profile fast --locked --target x86_64-unknown-linux-musl --bin kiri-init",
    )?;
    let amd_imgbuild = resolve_amd_imgbuild(cfg)?;

    let arm_dir = cfg.out_dir.join("arm64");
    let amd_dir = cfg.out_dir.join("amd64");
    fs::create_dir_all(&arm_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", arm_dir.display()), e))?;
    fs::create_dir_all(&amd_dir)
        .map_err(|e| BuildError::io(format!("mkdir {}", amd_dir.display()), e))?;

    let env_body = render_join_env(fleet_url, ca_sha256, join_token);

    // 1. ARM64 kit
    let arm_kernel_dst = arm_dir.join("Image");
    fs::copy(&arm_kernel, &arm_kernel_dst)
        .map_err(|e| BuildError::io(format!("copy {}", arm_kernel.display()), e))?;
    let arm_cpio = arm_dir.join("kiri-linux-arm64.cpio");
    let arm_sz = pack_join_cpio(&arm_initd, &arm_kiri, &arm_kiri_init, &arm_cpio)?;
    let arm_builder_dst = arm_dir.join("kiri-imgbuild");
    fs::copy(&arm_imgbuild, &arm_builder_dst)
        .map_err(|e| BuildError::io(format!("copy {}", arm_imgbuild.display()), e))?;
    set_mode(&arm_builder_dst, 0o755)?;
    let arm_env = arm_dir.join("join.env");
    write_atomic_sensitive(&arm_env, env_body.as_bytes())?;

    let join_mac = arm_dir.join("join-mac.sh");
    let join_mac_body = r#"#!/usr/bin/env bash
# Boot one or more ARM64 Kiri Linux + Kiri CRI nodes on Apple Silicon
# and join them to your Kiri Fleet controller.
#
# Credentials are loaded from ./join.env (mode 0600) or via KIRI_FLEET_URL,
# KIRI_CA_SHA256, and KIRI_JOIN_TOKEN environment variables.
#
# Usage:
#   ./join-mac.sh <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
HOSTNAME="${1:?usage: $0 <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]}"
HOST_IP="${2:?usage: $0 <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]}"
WG_PORT="${3:-51820}"
RAM_MB="${4:-2048}"
CPUS="${5:-2}"
MTLS_PORT="${MTLS_PORT:-$((7443 + (WG_PORT - 51820)))}"

if [ -f "$DIR/join.env" ]; then
  # shellcheck disable=SC1091
  . "$DIR/join.env"
fi
FLEET_URL="${KIRI_FLEET_URL:-${FLEET_URL:-}}"
CA_FP="${KIRI_CA_SHA256:-${CA_FP:-}}"
JOIN_TOKEN="${KIRI_JOIN_TOKEN:-${JOIN_TOKEN:-}}"
: "${FLEET_URL:?FLEET_URL/KIRI_FLEET_URL is required (set in env or $DIR/join.env)}"
: "${CA_FP:?CA_FP/KIRI_CA_SHA256 is required (set in env or $DIR/join.env)}"
: "${JOIN_TOKEN:?JOIN_TOKEN/KIRI_JOIN_TOKEN is required (set in env or $DIR/join.env)}"
LABELS="${LABELS:-arch=arm64,host=$HOSTNAME}"

DISK="$DIR/${HOSTNAME}.img"
if [ ! -f "$DISK" ]; then
  echo "Creating 4096 MiB Kiri A/B disk at $DISK..."
  if [ -x "$DIR/kiri-imgbuild" ]; then
    "$DIR/kiri-imgbuild" ab-disk --output "$DISK" --size-mib 4096 --arch arm64 --image-tag "Kiri Linux 0.2.0"
  elif command -v kiri-imgbuild >/dev/null 2>&1; then
    kiri-imgbuild ab-disk --output "$DISK" --size-mib 4096 --arch arm64 --image-tag "Kiri Linux 0.2.0"
  else
    echo "error: kiri-imgbuild not found alongside this script or in PATH" >&2
    exit 1
  fi
fi

echo "Booting Kiri Machine $HOSTNAME (ARM64 HVF, ${RAM_MB}M RAM, ${CPUS} vCPU, wg=$HOST_IP:$WG_PORT)..."
exec qemu-system-aarch64 \
  -M virt -accel hvf -cpu host -m "${RAM_MB}M" -smp "$CPUS" \
  -rtc base=utc \
  -kernel "$DIR/Image" \
  -initrd "$DIR/kiri-linux-arm64.cpio" \
  -append "console=hvc0 rdinit=/init quiet kiri.fleet=$FLEET_URL kiri.ca_fp=$CA_FP kiri.join=$JOIN_TOKEN kiri.hostname=$HOSTNAME kiri.labels=$LABELS kiri.endpoint=$HOST_IP:$WG_PORT" \
  -nographic \
  -drive "file=$DISK,format=raw,if=virtio" \
  -netdev "user,id=net0,hostfwd=tcp:0.0.0.0:${MTLS_PORT}-:7443,hostfwd=udp:0.0.0.0:${WG_PORT}-:51820" \
  -device virtio-net-pci,netdev=net0
"#;
    write_atomic_sensitive(&join_mac, join_mac_body.as_bytes())?;
    set_mode(&join_mac, 0o700)?;

    // 2. AMD64 kit
    let amd_kernel_dst = amd_dir.join("vmlinuz-x86_64");
    fs::copy(&amd_kernel, &amd_kernel_dst)
        .map_err(|e| BuildError::io(format!("copy {}", amd_kernel.display()), e))?;
    let amd_cpio = amd_dir.join("kiri-linux-amd64.cpio");
    let amd_sz = pack_join_cpio(&amd_initd, &amd_kiri, &amd_kiri_init, &amd_cpio)?;
    let amd_builder_dst = amd_dir.join("kiri-imgbuild");
    fs::copy(&amd_imgbuild, &amd_builder_dst)
        .map_err(|e| BuildError::io(format!("copy {}", amd_imgbuild.display()), e))?;
    set_mode(&amd_builder_dst, 0o755)?;
    let amd_env = amd_dir.join("join.env");
    write_atomic_sensitive(&amd_env, env_body.as_bytes())?;

    let join_kvm = amd_dir.join("join-framework-kvm.sh");
    let join_kvm_body = r#"#!/usr/bin/env bash
# Boot one or more x86_64 Kiri Linux + Kiri CRI nodes on Linux KVM
# and join them to your Kiri Fleet controller (mixed arm64 + amd64 cluster).
#
# Credentials are loaded from ./join.env (mode 0600) or via KIRI_FLEET_URL,
# KIRI_CA_SHA256, and KIRI_JOIN_TOKEN environment variables.
#
# Usage:
#   ./join-framework-kvm.sh <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
HOSTNAME="${1:?usage: $0 <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]}"
HOST_IP="${2:?usage: $0 <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]}"
WG_PORT="${3:-51820}"
RAM_MB="${4:-4096}"
CPUS="${5:-4}"
MTLS_PORT="${MTLS_PORT:-$((7443 + (WG_PORT - 51820)))}"

if [ -f "$DIR/join.env" ]; then
  # shellcheck disable=SC1091
  . "$DIR/join.env"
fi
FLEET_URL="${KIRI_FLEET_URL:-${FLEET_URL:-}}"
CA_FP="${KIRI_CA_SHA256:-${CA_FP:-}}"
JOIN_TOKEN="${KIRI_JOIN_TOKEN:-${JOIN_TOKEN:-}}"
: "${FLEET_URL:?FLEET_URL/KIRI_FLEET_URL is required (set in env or $DIR/join.env)}"
: "${CA_FP:?CA_FP/KIRI_CA_SHA256 is required (set in env or $DIR/join.env)}"
: "${JOIN_TOKEN:?JOIN_TOKEN/KIRI_JOIN_TOKEN is required (set in env or $DIR/join.env)}"
LABELS="${LABELS:-arch=amd64,hw=framework,host=$HOSTNAME}"

DISK="$DIR/${HOSTNAME}.img"
if [ ! -f "$DISK" ]; then
  echo "Creating 8192 MiB Kiri A/B disk at $DISK..."
  if [ -x "$DIR/kiri-imgbuild" ]; then
    "$DIR/kiri-imgbuild" ab-disk --output "$DISK" --size-mib 8192 --arch x86_64 --image-tag "Kiri Linux 0.2.0"
  elif command -v kiri-imgbuild >/dev/null 2>&1; then
    kiri-imgbuild ab-disk --output "$DISK" --size-mib 8192 --arch x86_64 --image-tag "Kiri Linux 0.2.0"
  else
    echo "error: kiri-imgbuild not found alongside this script or in PATH" >&2
    exit 1
  fi
fi

ACCEL="-enable-kvm -cpu host"
[ -w /dev/kvm ] || ACCEL="-cpu max"

echo "Booting Kiri Machine $HOSTNAME (x86_64 KVM, ${RAM_MB}M RAM, ${CPUS} vCPU, wg=$HOST_IP:$WG_PORT)..."
exec qemu-system-x86_64 \
  $ACCEL -m "${RAM_MB}M" -smp "$CPUS" \
  -rtc base=utc \
  -kernel "$DIR/vmlinuz-x86_64" \
  -initrd "$DIR/kiri-linux-amd64.cpio" \
  -append "console=ttyS0 rdinit=/init quiet kiri.fleet=$FLEET_URL kiri.ca_fp=$CA_FP kiri.join=$JOIN_TOKEN kiri.hostname=$HOSTNAME kiri.labels=$LABELS kiri.endpoint=$HOST_IP:$WG_PORT" \
  -nographic \
  -drive "file=$DISK,format=raw,if=virtio" \
  -netdev "user,id=net0,hostfwd=tcp:0.0.0.0:${MTLS_PORT}-:7443,hostfwd=udp:0.0.0.0:${WG_PORT}-:51820" \
  -device virtio-net-pci,netdev=net0
"#;
    write_atomic_sensitive(&join_kvm, join_kvm_body.as_bytes())?;
    set_mode(&join_kvm, 0o700)?;

    // README omits the raw join token; credentials live solely in mode 0600 join.env files.
    let readme = cfg.out_dir.join("README.md");
    let readme_body = format!(
        "# Kiri Linux Multi-Machine Join Kit (arm64 + amd64)\n\n\
         Everything needed to join ARM64 (Apple Silicon) and x86_64 (Linux KVM / bare metal) machines\n\
         into your **Kiri Fleet** (`{}`) running **Kiri Linux 0.2.0 + Kiri CRI (`kiri://0.0.0`)**.\n\n\
         - **Fleet Controller:** `{}`\n\
         - **CA Fingerprint (`kiri.ca_fp`):** `{}`\n\
         - **Join Token (`kiri.join`):** stored in `arm64/join.env` and `amd64/join.env` (mode `0600`),\n\
           or override via `KIRI_JOIN_TOKEN=<join-token>` (mint a fresh token with `kirictl fleet token create`).\n\n\
         ## 1. Apple Silicon ARM64\n\n\
         Copy `dist/join-kit/arm64/` to the Mac (preserving `0600` permissions on `join.env`; requires `brew install qemu e2fsprogs`), then run:\n\n\
         ```bash\n\
         cd arm64\n\
         ./join-mac.sh kiri-arm64-1 <HOST_LAN_IP> 51821 4096 4\n\
         ```\n\n\
         ## 2. x86_64 Linux KVM or Bare Metal\n\n\
         Copy `dist/join-kit/amd64/` to the x86_64 host (preserving `0600` permissions on `join.env`; requires `qemu-system-x86_64` and `e2fsprogs`), then run:\n\n\
         ```bash\n\
         cd amd64\n\
         ./join-framework-kvm.sh kiri-x64-1 <HOST_LAN_IP> 51820 8192 8\n\
         ```\n\n\
         For **bare metal** boot (via GRUB/systemd-boot/UKI), boot `vmlinuz-x86_64` + `kiri-linux-amd64.cpio` with kernel command line:\n\n\
         ```text\n\
         rdinit=/init kiri.fleet={} kiri.ca_fp={} kiri.join=<join-token> kiri.hostname=kiri-x64-baremetal kiri.labels=arch=amd64 kiri.endpoint=<HOST_LAN_IP>:51820\n\
         ```\n",
        fleet_url, fleet_url, ca_sha256, fleet_url, ca_sha256,
    );
    write_atomic(&readme, readme_body.as_bytes())?;

    // Final completeness verification: every expected artifact must exist and be non-empty.
    for expected in [
        arm_kernel_dst,
        arm_cpio.clone(),
        arm_builder_dst,
        arm_env,
        join_mac,
        amd_kernel_dst,
        amd_cpio.clone(),
        amd_builder_dst,
        amd_env,
        join_kvm,
        readme.clone(),
    ] {
        let len = fs::metadata(&expected)
            .map_err(|e| BuildError::io(format!("verify kit file {}", expected.display()), e))?
            .len();
        if len == 0 {
            return Err(BuildError::msg(format!(
                "join kit completeness check failed: {} is empty",
                expected.display()
            )));
        }
    }

    println!(
        "Built arm64 join kit: {} ({arm_sz} bytes)",
        arm_cpio.display()
    );
    println!(
        "Built amd64 join kit: {} ({amd_sz} bytes)",
        amd_cpio.display()
    );
    println!("Instructions: {}", readme.display());
    Ok(())
}

pub fn run(raw_args: &[String]) -> BuildResult<()> {
    let mut fleet_url = std::env::var("KIRI_FLEET_URL").unwrap_or_default();
    let mut ca_sha256 = std::env::var("KIRI_CA_SHA256").unwrap_or_default();
    let mut join_token = std::env::var("KIRI_JOIN_TOKEN").unwrap_or_default();

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--fleet" | "--fleet-url" => {
                let flag = raw_args[i].clone();
                fleet_url = next_arg(raw_args, &mut i, &flag)?;
            }
            "--ca-sha256" | "--ca-fp" => {
                let flag = raw_args[i].clone();
                ca_sha256 = next_arg(raw_args, &mut i, &flag)?;
            }
            "--join-token" => join_token = next_arg(raw_args, &mut i, "--join-token")?,
            other => {
                return Err(BuildError::msg(format!(
                    "unknown argument for join-kit: '{other}'"
                )));
            }
        }
        i += 1;
    }

    let root = repo_root();
    let kiri_repo = root
        .parent()
        .map(|p| p.join("kiri"))
        .unwrap_or_else(|| PathBuf::from("../kiri"));
    let out_dir = root.join("dist/join-kit");

    build_join_kit(&JoinKitConfig {
        fleet_url,
        ca_sha256,
        join_token,
        repo_root: root,
        kiri_repo,
        out_dir,
        arm_imgbuild_override: None,
        amd_imgbuild_override: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDirGuard;

    fn synthetic_macho_arm64() -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[0..4].copy_from_slice(&MACHO_MAGIC_64.to_le_bytes());
        b[4..8].copy_from_slice(&MACHO_CPU_TYPE_ARM64.to_le_bytes());
        b
    }

    fn synthetic_macho_fat_arm64() -> Vec<u8> {
        let mut b = vec![0u8; 8 + 2 * 20];
        b[0..4].copy_from_slice(&MACHO_FAT_MAGIC.to_be_bytes());
        b[4..8].copy_from_slice(&2u32.to_be_bytes());
        // Slice 0: x86_64 (0x0100_0007)
        b[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
        // Slice 1: arm64 (0x0100_000C)
        b[28..32].copy_from_slice(&MACHO_CPU_TYPE_ARM64.to_be_bytes());
        b
    }

    fn synthetic_elf_x86_64() -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = ELF_CLASS_64;
        b[5] = ELF_DATA_LSB;
        b[18..20].copy_from_slice(&ELF_MACHINE_X86_64.to_le_bytes());
        b
    }

    fn synthetic_elf_aarch64() -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = ELF_CLASS_64;
        b[5] = ELF_DATA_LSB;
        b[18..20].copy_from_slice(&183u16.to_le_bytes());
        b
    }

    fn seed_complete_kit_inputs(root: &Path, kiri: &Path) {
        let write = |p: PathBuf, b: &[u8]| {
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b).unwrap();
        };
        write(kiri.join("guest/out/Image"), b"ARM64-IMAGE");
        write(
            root.join("target/aarch64-unknown-linux-musl/release/kiri-initd"),
            b"\x7fELF-arm-initd",
        );
        write(
            kiri.join("target/aarch64-unknown-linux-musl/fast/kiri"),
            b"\x7fELF-arm-kiri",
        );
        write(
            kiri.join("target/aarch64-unknown-linux-musl/fast/kiri-init"),
            b"\x7fELF-arm-kiri-init",
        );
        write(
            root.join("target/aarch64-apple-darwin/release/kiri-imgbuild"),
            &synthetic_macho_arm64(),
        );
        write(
            root.join("dist/x86_64-cache/kernel-x86_64/vmlinuz-lts"),
            b"MZ-x64-kernel",
        );
        write(
            root.join("target/x86_64-unknown-linux-musl/release/kiri-initd"),
            b"\x7fELF-amd-initd",
        );
        write(
            kiri.join("target/x86_64-unknown-linux-musl/fast/kiri"),
            b"\x7fELF-amd-kiri",
        );
        write(
            kiri.join("target/x86_64-unknown-linux-musl/fast/kiri-init"),
            b"\x7fELF-amd-kiri-init",
        );
        write(
            root.join("target/x86_64-unknown-linux-musl/release/kiri-imgbuild"),
            &synthetic_elf_x86_64(),
        );
    }

    #[test]
    fn join_kit_rejects_missing_credentials() {
        let tmp = TempDirGuard::new("kiri-jk-creds-").unwrap();
        let cfg = JoinKitConfig {
            fleet_url: String::new(),
            ca_sha256: "a".repeat(64),
            join_token: "test-token-value".to_string(),
            repo_root: tmp.path().join("repo"),
            kiri_repo: tmp.path().join("kiri"),
            out_dir: tmp.path().join("out"),
            arm_imgbuild_override: None,
            amd_imgbuild_override: None,
        };
        assert!(build_join_kit(&cfg).is_err());

        let mut cfg2 = cfg.clone();
        cfg2.fleet_url = "https://fleet.example:9443".to_string();
        cfg2.join_token = String::new();
        assert!(build_join_kit(&cfg2).is_err());

        let mut cfg3 = cfg.clone();
        cfg3.fleet_url = "https://fleet.example:9443".to_string();
        cfg3.ca_sha256 = "not-a-sha256".to_string();
        assert!(build_join_kit(&cfg3).is_err());
    }

    #[test]
    fn join_kit_rejects_missing_builders_or_kernels_and_protects_secrets() {
        let tmp = TempDirGuard::new("kiri-jk-strict-").unwrap();
        let repo = tmp.path().join("repo");
        let kiri = tmp.path().join("kiri");
        let out = tmp.path().join("out");
        seed_complete_kit_inputs(&repo, &kiri);

        let secret_token = "sample-ephemeral-join-secret";
        let cfg = JoinKitConfig {
            fleet_url: "https://fleet.example.invalid:9443".to_string(),
            ca_sha256: "0".repeat(64),
            join_token: secret_token.to_string(),
            repo_root: repo.clone(),
            kiri_repo: kiri.clone(),
            out_dir: out.clone(),
            arm_imgbuild_override: Some(
                repo.join("target/aarch64-apple-darwin/release/kiri-imgbuild"),
            ),
            amd_imgbuild_override: Some(
                repo.join("target/x86_64-unknown-linux-musl/release/kiri-imgbuild"),
            ),
        };

        // Missing amd64 disk builder must fail with clear build command hint
        fs::remove_file(repo.join("target/x86_64-unknown-linux-musl/release/kiri-imgbuild"))
            .unwrap();
        let err = build_join_kit(&cfg).unwrap_err();
        assert!(err.to_string().contains("cargo zigbuild"));
        fs::write(
            repo.join("target/x86_64-unknown-linux-musl/release/kiri-imgbuild"),
            synthetic_elf_x86_64(),
        )
        .unwrap();

        // Missing amd64 kernel must fail clearly
        fs::remove_file(repo.join("dist/x86_64-cache/kernel-x86_64/vmlinuz-lts")).unwrap();
        let err_k = build_join_kit(&cfg).unwrap_err();
        assert!(err_k.to_string().contains("amd64 kernel"));
        fs::write(
            repo.join("dist/x86_64-cache/kernel-x86_64/vmlinuz-lts"),
            b"MZ-x64-kernel",
        )
        .unwrap();

        // Complete kit succeeds; README omits token; join.env is 0600; scripts are 0700.
        build_join_kit(&cfg).unwrap();
        let readme = fs::read_to_string(out.join("README.md")).unwrap();
        assert!(!readme.contains(secret_token));
        let arm_script = fs::read_to_string(out.join("arm64/join-mac.sh")).unwrap();
        assert!(!arm_script.contains(secret_token));
        let arm_env = fs::read_to_string(out.join("arm64/join.env")).unwrap();
        assert!(arm_env.contains(secret_token));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(out.join("arm64/join.env"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(out.join("amd64/join.env"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(out.join("arm64/join-mac.sh"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(out.join("amd64/join-framework-kvm.sh"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn join_kit_validates_builder_binary_arch_trims_ca_fp_and_gives_arm_kernel_cmd() {
        let tmp = TempDirGuard::new("kiri-jk-arch-").unwrap();
        let repo = tmp.path().join("repo");
        let kiri = tmp.path().join("kiri");
        let out = tmp.path().join("out");
        seed_complete_kit_inputs(&repo, &kiri);

        let clean_fp = "a".repeat(64);
        let padded_fp = format!("  {clean_fp}  \n");
        let elf_x64 = repo.join("target/x86_64-unknown-linux-musl/release/kiri-imgbuild");
        let macho_arm = repo.join("target/aarch64-apple-darwin/release/kiri-imgbuild");
        let elf_arm = tmp.path().join("elf-aarch64");
        fs::write(&elf_arm, synthetic_elf_aarch64()).unwrap();
        let fat_arm = tmp.path().join("macho-fat-arm64");
        fs::write(&fat_arm, synthetic_macho_fat_arm64()).unwrap();

        let base_cfg = JoinKitConfig {
            fleet_url: "https://fleet.example.invalid:9443".to_string(),
            ca_sha256: padded_fp,
            join_token: "token-123".to_string(),
            repo_root: repo.clone(),
            kiri_repo: kiri.clone(),
            out_dir: out.clone(),
            arm_imgbuild_override: Some(macho_arm.clone()),
            amd_imgbuild_override: Some(elf_x64.clone()),
        };

        // 1. x86_64 Linux ELF MUST be rejected as arm64 Mac kit builder.
        let mut wrong_arm = base_cfg.clone();
        wrong_arm.arm_imgbuild_override = Some(elf_x64.clone());
        let err_arm = build_join_kit(&wrong_arm).unwrap_err();
        assert!(err_arm.to_string().contains("Mach-O 64-bit ARM64"));

        // 2. aarch64 Linux ELF MUST be rejected for both arm64 Mac kit and amd64 Linux kit.
        let mut arm_elf_for_mac = base_cfg.clone();
        arm_elf_for_mac.arm_imgbuild_override = Some(elf_arm.clone());
        assert!(build_join_kit(&arm_elf_for_mac).is_err());

        let mut arm_elf_for_amd = base_cfg.clone();
        arm_elf_for_amd.amd_imgbuild_override = Some(elf_arm);
        assert!(build_join_kit(&arm_elf_for_amd).is_err());

        // 3. Mach-O ARM64 binary MUST be rejected as amd64 Linux kit builder.
        let mut wrong_amd = base_cfg.clone();
        wrong_amd.amd_imgbuild_override = Some(macho_arm.clone());
        let err_amd = build_join_kit(&wrong_amd).unwrap_err();
        assert!(
            err_amd
                .to_string()
                .contains("ELF 64-bit little-endian x86_64")
        );

        // 4. Universal/Fat Mach-O with ARM64 slice MUST be accepted for arm64 Mac kit.
        let mut fat_cfg = base_cfg.clone();
        fat_cfg.arm_imgbuild_override = Some(fat_arm);
        build_join_kit(&fat_cfg).unwrap();

        // 5. Trimmed CA fingerprint (no leading/trailing whitespace or newline) written to join.env and README.md.
        let arm_env = fs::read_to_string(out.join("arm64/join.env")).unwrap();
        let amd_env = fs::read_to_string(out.join("amd64/join.env")).unwrap();
        let readme = fs::read_to_string(out.join("README.md")).unwrap();
        assert!(arm_env.contains(&format!("CA_FP='{clean_fp}'\n")));
        assert!(amd_env.contains(&format!("CA_FP='{clean_fp}'\n")));
        assert!(readme.contains(&format!("`{clean_fp}`")));

        // 6. Missing ARM kernel error includes exact executable build command.
        fs::remove_file(kiri.join("guest/out/Image")).unwrap();
        let err_kern = build_join_kit(&base_cfg).unwrap_err();
        assert!(
            err_kern
                .to_string()
                .contains("cd ../kiri && cargo xtask kernel --arch arm64"),
            "unexpected missing arm kernel error: {err_kern}"
        );
    }
}
