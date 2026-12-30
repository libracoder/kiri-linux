//! Legacy BIOS (SeaBIOS / `i386-pc`) GRUB 2 bootloader payload builder and pure-Rust MBR/GPT/El Torito patchers.
//!
//! Enables a single `x86_64` Kiri Linux cloud disk image (`.raw.gz`), live ISO, or disk install
//! to boot on both Legacy BIOS (SeaBIOS) and UEFI (including UEFI Secure Boot) hosts without
//! requiring root privileges, loop devices, or `grub-install`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::gpt::{MBR_SIGNATURE, PROTECTIVE_MBR_TYPE, SECTOR};
use crate::{BuildError, BuildResult, TempDirGuard, log};

/// Byte offset inside GRUB `i386-pc` `boot.img` holding the 64-bit LE starting LBA of `core.img`
/// (`GRUB_BOOT_MACHINE_KERNEL_SECTOR`).
pub const GRUB_BOOT_KERNEL_SECTOR_OFFSET: usize = 0x5C;

/// Maximum bytes of `boot.img` copied into LBA 0 so the MBR disk signature (440..446),
/// Protective MBR partition table (446..510), and boot signature (510..512) are preserved intact.
pub const MBR_BOOTSTRAP_BYTES: usize = 440;

/// Offset of the first blocklist entry inside sector 0 (`diskboot.img`) of GRUB `core.img`.
pub const GRUB_CORE_BLOCKLIST_OFFSET: usize = 500;

/// Offset of the preceding (terminator) blocklist entry inside `diskboot.img`.
pub const GRUB_CORE_BLOCKLIST_TERM_OFFSET: usize = 488;

/// Expected real-mode load segment (`0x0820`) for `core.img` sector 1+ in `diskboot.img`.
pub const GRUB_CORE_LOAD_SEGMENT: u16 = 0x0820;

/// Offset and byte size of the El Torito Boot Info Table inside `eltorito.img` (`cdboot.img`).
pub const ELTORITO_BOOT_INFO_OFFSET: usize = 8;
pub const ELTORITO_BOOT_INFO_END: usize = 64;

/// Maximum supported `core.img` size (must fit inside the 1 MiB `BIOS_BOOT` GPT partition).
pub const MAX_BIOS_CORE_BYTES: usize = 1024 * 1024;

/// Modules baked into GRUB `i386-pc` `core.img` for GPT disk boot.
const BIOS_DISK_MODULES: &[&str] = &[
    "biosdisk",
    "part_gpt",
    "part_msdos",
    "fat",
    "normal",
    "configfile",
    "linux",
    "search",
    "search_label",
    "search_fs_file",
    "serial",
    "terminal",
    "all_video",
    "echo",
    "test",
    "true",
    "halt",
    "reboot",
];

/// Modules baked into GRUB `i386-pc-eltorito` `eltorito.img` for CD-ROM / ISO boot.
const BIOS_ISO_MODULES: &[&str] = &[
    "biosdisk",
    "iso9660",
    "part_gpt",
    "part_msdos",
    "fat",
    "normal",
    "configfile",
    "linux",
    "search",
    "search_fs_file",
    "search_label",
    "serial",
    "terminal",
    "all_video",
    "echo",
    "test",
    "true",
    "halt",
    "reboot",
];

const BIOS_DISK_EARLY_CFG: &str = "\
search --no-floppy --set=root --label KIRI_BOOT\n\
set prefix=($root)/boot/grub\n\
configfile ($root)/boot/grub/grub.cfg\n";

// Straight-line rescue-parser config (GRUB `grub-mkimage -c` runs before `normal`, where `if/else`
// is unavailable). Search exclusively for `/boot/grub/i386-pc/eltorito.img`, which exists ONLY on
// the live ISO and never on an installed disk, so booting the ISO with an existing Kiri disk
// attached always boots the ISO rather than the disk.
const BIOS_ISO_EARLY_CFG: &str = "\
insmod iso9660\n\
search --no-floppy --set=root --file /boot/grub/i386-pc/eltorito.img\n\
set prefix=($root)/boot/grub\n\
configfile ($root)/boot/grub/grub.cfg\n";

/// Controls whether Legacy BIOS (`i386-pc`) boot support is included in `x86_64` outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BiosBootMode {
    /// Include BIOS boot automatically on `x86_64` when `grub-mkimage` and `i386-pc` modules exist.
    Auto,
    /// Require BIOS boot on `x86_64`; fail if `grub-mkimage` or `i386-pc` modules are missing.
    Require,
    /// Build UEFI-only outputs (no Legacy BIOS boot payloads).
    Off,
}

impl BiosBootMode {
    pub fn parse(raw: &str) -> BuildResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "require" | "required" | "on" | "true" => Ok(Self::Require),
            "off" | "none" | "false" => Ok(Self::Off),
            other => Err(BuildError::msg(format!(
                "invalid --bios-boot '{other}' (expected auto, require, or off)"
            ))),
        }
    }
}

/// Generated GRUB `i386-pc` Legacy BIOS payloads for hybrid `x86_64` disk and ISO images.
#[derive(Debug, Clone)]
pub struct BiosGrubPayloads {
    /// 512-byte GRUB `boot.img` template (unpatched, `kernel_sector == 1`).
    pub boot_img: Vec<u8>,
    /// GRUB `i386-pc` `core.img` (`diskboot.img` + embedded early config + modules).
    pub core_img: Vec<u8>,
    /// GRUB `i386-pc-eltorito` `eltorito.img` (`cdboot.img` + embedded early config + modules).
    pub eltorito_img: Vec<u8>,
    /// `grub-mkimage --version` string for release manifests.
    pub grub_version: String,
}

fn find_grub_mkimage() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in ["grub-mkimage", "grub2-mkimage"] {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn find_grub_i386_pc_dir(override_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = override_dir {
        if dir.join("boot.img").is_file() {
            return Some(dir.to_path_buf());
        }
        return None;
    }
    for cand in [
        "/usr/lib/grub/i386-pc",
        "/usr/share/grub/i386-pc",
        "/usr/local/lib/grub/i386-pc",
        "/opt/homebrew/lib/grub/i386-pc",
    ] {
        let p = Path::new(cand);
        if p.join("boot.img").is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Build GRUB `i386-pc` payloads using `grub-mkimage` (unprivileged, no root or loop mounts).
pub fn build_bios_grub_payloads(
    mode: BiosBootMode,
    arch_is_arm64: bool,
    grub_dir_override: Option<&Path>,
) -> BuildResult<Option<BiosGrubPayloads>> {
    if arch_is_arm64 {
        if mode == BiosBootMode::Require {
            return Err(BuildError::msg(
                "--bios-boot require is not supported for arm64 (ARM64 uses UEFI only)",
            ));
        }
        return Ok(None);
    }
    if mode == BiosBootMode::Off {
        return Ok(None);
    }

    let mkimage = match find_grub_mkimage() {
        Some(p) => p,
        None => {
            if mode == BiosBootMode::Require {
                return Err(BuildError::msg(
                    "grub-mkimage not found in PATH (install grub-pc-bin / grub-common for --bios-boot require)",
                ));
            }
            log("warning: grub-mkimage not found; building UEFI-only x86_64 image (install grub-pc-bin for hybrid SeaBIOS+UEFI)");
            return Ok(None);
        }
    };

    let grub_dir = match find_grub_i386_pc_dir(grub_dir_override) {
        Some(p) => p,
        None => {
            let hint = grub_dir_override
                .map(|d| format!("{} does not contain boot.img", d.display()))
                .unwrap_or_else(|| {
                    "GRUB i386-pc module directory not found (install grub-pc-bin)".to_string()
                });
            if mode == BiosBootMode::Require {
                return Err(BuildError::msg(hint));
            }
            log(&format!(
                "warning: {hint}; building UEFI-only x86_64 image"
            ));
            return Ok(None);
        }
    };

    let boot_img_path = grub_dir.join("boot.img");
    let boot_img = fs::read(&boot_img_path)
        .map_err(|e| BuildError::io(format!("read {}", boot_img_path.display()), e))?;
    validate_boot_img(&boot_img)?;

    let version_out = Command::new(&mkimage)
        .arg("--version")
        .output()
        .map_err(|e| BuildError::io("run grub-mkimage --version", e))?;
    let raw_version = String::from_utf8_lossy(&version_out.stdout)
        .lines()
        .next()
        .unwrap_or("grub-mkimage")
        .trim()
        .to_string();
    let grub_version = raw_version
        .split("(GRUB)")
        .nth(1)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&raw_version)
        .to_string();

    let tmp = TempDirGuard::new("kiri-bios-grub-")?;
    let disk_cfg = tmp.path().join("bios-disk.cfg");
    let iso_cfg = tmp.path().join("bios-iso.cfg");
    let core_path = tmp.path().join("core.img");
    let eltorito_path = tmp.path().join("eltorito.img");
    fs::write(&disk_cfg, BIOS_DISK_EARLY_CFG)
        .map_err(|e| BuildError::io("write bios-disk.cfg", e))?;
    fs::write(&iso_cfg, BIOS_ISO_EARLY_CFG)
        .map_err(|e| BuildError::io("write bios-iso.cfg", e))?;

    run_grub_mkimage(
        &mkimage,
        &grub_dir,
        "i386-pc",
        &core_path,
        &disk_cfg,
        BIOS_DISK_MODULES,
    )?;
    run_grub_mkimage(
        &mkimage,
        &grub_dir,
        "i386-pc-eltorito",
        &eltorito_path,
        &iso_cfg,
        BIOS_ISO_MODULES,
    )?;

    let core_img =
        fs::read(&core_path).map_err(|e| BuildError::io("read generated core.img", e))?;
    validate_core_img(&core_img, MAX_BIOS_CORE_BYTES as u64)?;

    let eltorito_img =
        fs::read(&eltorito_path).map_err(|e| BuildError::io("read generated eltorito.img", e))?;
    validate_eltorito_img(&eltorito_img)?;

    log(&format!(
        "Built Legacy BIOS (i386-pc) GRUB payloads ({grub_version}): core.img={} B, eltorito.img={} B",
        core_img.len(),
        eltorito_img.len()
    ));

    Ok(Some(BiosGrubPayloads {
        boot_img,
        core_img,
        eltorito_img,
        grub_version,
    }))
}

fn run_grub_mkimage(
    mkimage: &Path,
    grub_dir: &Path,
    format: &str,
    out_path: &Path,
    early_cfg: &Path,
    modules: &[&str],
) -> BuildResult<()> {
    let output = Command::new(mkimage)
        .arg("-d")
        .arg(grub_dir)
        .arg("-O")
        .arg(format)
        .arg("-o")
        .arg(out_path)
        .arg("-p")
        .arg("/boot/grub")
        .arg("-c")
        .arg(early_cfg)
        .args(modules)
        .output()
        .map_err(|e| BuildError::io(format!("spawn grub-mkimage -O {format}"), e))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(BuildError::msg(format!(
            "grub-mkimage -O {format} failed ({}): {}",
            output.status,
            stderr.trim()
        )));
    }
    Ok(())
}

/// Validate a 512-byte GRUB `i386-pc` `boot.img`.
pub fn validate_boot_img(boot_img: &[u8]) -> BuildResult<()> {
    if boot_img.len() != SECTOR as usize {
        return Err(BuildError::msg(format!(
            "GRUB boot.img must be 512 bytes, got {}",
            boot_img.len()
        )));
    }
    if boot_img[510..512] != MBR_SIGNATURE {
        return Err(BuildError::msg("GRUB boot.img is missing 0x55AA signature"));
    }
    if boot_img[0..MBR_BOOTSTRAP_BYTES].iter().all(|&b| b == 0) {
        return Err(BuildError::msg("GRUB boot.img bootstrap code is all zeros"));
    }
    Ok(())
}

/// Validate GRUB `i386-pc` `core.img` structure and `diskboot.img` blocklist before patching.
pub fn validate_core_img(core_img: &[u8], partition_bytes: u64) -> BuildResult<()> {
    if core_img.len() < 2 * (SECTOR as usize) {
        return Err(BuildError::msg(format!(
            "GRUB core.img is too small ({} bytes)",
            core_img.len()
        )));
    }
    let padded_len = core_img.len().div_ceil(SECTOR as usize) * (SECTOR as usize);
    if (padded_len as u64) > partition_bytes {
        return Err(BuildError::msg(format!(
            "GRUB core.img ({padded_len} B padded) exceeds BIOS_BOOT partition ({partition_bytes} B)"
        )));
    }
    let remaining_sectors = (padded_len / (SECTOR as usize)) - 1;
    if remaining_sectors > u16::MAX as usize {
        return Err(BuildError::msg(format!(
            "GRUB core.img sector count {remaining_sectors} exceeds u16 blocklist limit"
        )));
    }
    let count = u16::from_le_bytes(
        core_img[GRUB_CORE_BLOCKLIST_OFFSET + 8..GRUB_CORE_BLOCKLIST_OFFSET + 10]
            .try_into()
            .unwrap(),
    );
    let seg = u16::from_le_bytes(
        core_img[GRUB_CORE_BLOCKLIST_OFFSET + 10..GRUB_CORE_BLOCKLIST_OFFSET + 12]
            .try_into()
            .unwrap(),
    );
    if seg != GRUB_CORE_LOAD_SEGMENT {
        return Err(BuildError::msg(format!(
            "GRUB core.img blocklist segment mismatch: expected 0x{GRUB_CORE_LOAD_SEGMENT:04x}, got 0x{seg:04x}"
        )));
    }
    if usize::from(count) != remaining_sectors {
        return Err(BuildError::msg(format!(
            "GRUB core.img blocklist sector count mismatch: expected {remaining_sectors}, got {count}"
        )));
    }
    if core_img[GRUB_CORE_BLOCKLIST_TERM_OFFSET..GRUB_CORE_BLOCKLIST_OFFSET]
        .iter()
        .any(|&b| b != 0)
    {
        return Err(BuildError::msg(
            "GRUB core.img has non-zero preceding blocklist slot (unexpected multi-extent diskboot.img)",
        ));
    }
    Ok(())
}

/// Validate GRUB `i386-pc-eltorito` `eltorito.img` (`cdboot.img` + `core.img`).
pub fn validate_eltorito_img(eltorito_img: &[u8]) -> BuildResult<()> {
    if eltorito_img.len() < 2048 {
        return Err(BuildError::msg(format!(
            "GRUB eltorito.img is too small ({} bytes; expected >= 2048)",
            eltorito_img.len()
        )));
    }
    if u32::try_from(eltorito_img.len()).is_err() {
        return Err(BuildError::msg("GRUB eltorito.img exceeds 4 GiB"));
    }
    Ok(())
}

/// Splice GRUB `boot.img` bootstrap code (`0..440`) into an existing Protective MBR and patch
/// `GRUB_BOOT_MACHINE_KERNEL_SECTOR` (`0x5C..0x64`) to point at `core_start_lba`.
///
/// Preserves bytes `440..512` (MBR disk signature, Protective MBR `0xEE` entry, and `0x55AA`).
pub fn patch_bios_boot_mbr(
    mut protective_mbr: [u8; 512],
    boot_img: &[u8],
    core_start_lba: u64,
) -> BuildResult<[u8; 512]> {
    validate_boot_img(boot_img)?;
    if core_start_lba < 34 {
        return Err(BuildError::msg(format!(
            "BIOS_BOOT start LBA {core_start_lba} overlaps GPT header/entries (must be >= 34)"
        )));
    }
    if protective_mbr[450] != PROTECTIVE_MBR_TYPE || protective_mbr[510..512] != MBR_SIGNATURE {
        return Err(BuildError::msg(
            "target MBR is not a valid GPT Protective MBR",
        ));
    }
    protective_mbr[0..MBR_BOOTSTRAP_BYTES].copy_from_slice(&boot_img[0..MBR_BOOTSTRAP_BYTES]);
    protective_mbr[GRUB_BOOT_KERNEL_SECTOR_OFFSET..GRUB_BOOT_KERNEL_SECTOR_OFFSET + 8]
        .copy_from_slice(&core_start_lba.to_le_bytes());
    Ok(protective_mbr)
}

/// Patch GRUB `core.img` sector 0 (`diskboot.img`) blocklist start LBA to `core_start_lba + 1`
/// and pad the image to a 512-byte sector boundary.
pub fn patch_bios_core_img(
    core_img: &[u8],
    core_start_lba: u64,
    partition_bytes: u64,
) -> BuildResult<Vec<u8>> {
    if core_start_lba < 34 {
        return Err(BuildError::msg(format!(
            "BIOS_BOOT start LBA {core_start_lba} overlaps GPT header/entries (must be >= 34)"
        )));
    }
    validate_core_img(core_img, partition_bytes)?;
    let sector1_lba = core_start_lba
        .checked_add(1)
        .ok_or_else(|| BuildError::msg("BIOS_BOOT start LBA overflows u64"))?;
    let padded_len = core_img.len().div_ceil(SECTOR as usize) * (SECTOR as usize);
    let mut patched = vec![0u8; padded_len];
    patched[..core_img.len()].copy_from_slice(core_img);
    patched[GRUB_CORE_BLOCKLIST_OFFSET..GRUB_CORE_BLOCKLIST_OFFSET + 8]
        .copy_from_slice(&sector1_lba.to_le_bytes());
    Ok(patched)
}

/// Patch the 56-byte El Torito Boot Info Table (`8..64`) inside GRUB `eltorito.img`.
///
/// Format (all 32-bit little-endian):
/// - `8..12`: PVD LBA (always `16`)
/// - `12..16`: `eltorito.img` LBA in 2048-byte ISO blocks
/// - `16..20`: `eltorito.img` exact byte length
/// - `20..24`: 32-bit unsigned sum of all little-endian `u32` words from offset `64` to EOF
///   (zero-padded to a 4-byte multiple)
/// - `24..64`: reserved zeros
pub fn patch_eltorito_boot_info_table(
    eltorito_img: &[u8],
    pvd_lba: u32,
    eltorito_lba: u32,
) -> BuildResult<Vec<u8>> {
    validate_eltorito_img(eltorito_img)?;
    if eltorito_lba < 20 {
        return Err(BuildError::msg(format!(
            "invalid El Torito file LBA {eltorito_lba} (must be >= 20)"
        )));
    }
    let len_u32 = u32::try_from(eltorito_img.len())
        .map_err(|_| BuildError::msg("GRUB eltorito.img exceeds 4 GiB"))?;

    let mut out = eltorito_img.to_vec();
    let tail = &out[ELTORITO_BOOT_INFO_END..];
    let mut sum: u32 = 0;
    let (chunks, rem) = tail.as_chunks::<4>();
    for chunk in chunks {
        sum = sum.wrapping_add(u32::from_le_bytes(*chunk));
    }
    if !rem.is_empty() {
        let mut last = [0u8; 4];
        last[..rem.len()].copy_from_slice(rem);
        sum = sum.wrapping_add(u32::from_le_bytes(last));
    }

    out[ELTORITO_BOOT_INFO_OFFSET..ELTORITO_BOOT_INFO_OFFSET + 4]
        .copy_from_slice(&pvd_lba.to_le_bytes());
    out[ELTORITO_BOOT_INFO_OFFSET + 4..ELTORITO_BOOT_INFO_OFFSET + 8]
        .copy_from_slice(&eltorito_lba.to_le_bytes());
    out[ELTORITO_BOOT_INFO_OFFSET + 8..ELTORITO_BOOT_INFO_OFFSET + 12]
        .copy_from_slice(&len_u32.to_le_bytes());
    out[ELTORITO_BOOT_INFO_OFFSET + 12..ELTORITO_BOOT_INFO_OFFSET + 16]
        .copy_from_slice(&sum.to_le_bytes());
    out[ELTORITO_BOOT_INFO_OFFSET + 16..ELTORITO_BOOT_INFO_END].fill(0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpt::protective_mbr;

    pub(crate) fn synthetic_boot_img() -> Vec<u8> {
        let mut boot = vec![0u8; 512];
        boot[0] = 0xEB;
        boot[1] = 0x63;
        boot[2] = 0x90;
        boot[0x5B] = 0x80;
        boot[GRUB_BOOT_KERNEL_SECTOR_OFFSET..GRUB_BOOT_KERNEL_SECTOR_OFFSET + 8]
            .copy_from_slice(&1u64.to_le_bytes());
        boot[0x64] = 0xFF;
        boot[510..512].copy_from_slice(&MBR_SIGNATURE);
        boot
    }

    pub(crate) fn synthetic_core_img(total_sectors: usize) -> Vec<u8> {
        assert!(total_sectors >= 2);
        let mut core = vec![0x90u8; total_sectors * 512 - 17];
        core[GRUB_CORE_BLOCKLIST_TERM_OFFSET..GRUB_CORE_BLOCKLIST_OFFSET].fill(0);
        core[GRUB_CORE_BLOCKLIST_OFFSET..GRUB_CORE_BLOCKLIST_OFFSET + 8]
            .copy_from_slice(&2u64.to_le_bytes());
        core[GRUB_CORE_BLOCKLIST_OFFSET + 8..GRUB_CORE_BLOCKLIST_OFFSET + 10]
            .copy_from_slice(&((total_sectors - 1) as u16).to_le_bytes());
        core[GRUB_CORE_BLOCKLIST_OFFSET + 10..GRUB_CORE_BLOCKLIST_OFFSET + 12]
            .copy_from_slice(&GRUB_CORE_LOAD_SEGMENT.to_le_bytes());
        core
    }

    pub(crate) fn synthetic_eltorito_img() -> Vec<u8> {
        let mut img = vec![0u8; 4099];
        img[0..5].copy_from_slice(&[0xE8, 0x00, 0x00, 0xEB, 0x3B]);
        for (i, b) in img[64..].iter_mut().enumerate() {
            *b = ((i * 7 + 3) & 0xFF) as u8;
        }
        img
    }

    #[test]
    fn bios_mbr_and_core_patch_preserves_protective_mbr_and_sets_lba() {
        let pmbr = protective_mbr(3_145_728);
        let boot = synthetic_boot_img();
        let patched_mbr = patch_bios_boot_mbr(pmbr, &boot, 2048).unwrap();

        // Bootstrap code spliced into 0..440, kernel_sector patched at 0x5C..0x64
        assert_eq!(&patched_mbr[0..3], &[0xEB, 0x63, 0x90]);
        assert_eq!(
            u64::from_le_bytes(patched_mbr[0x5C..0x64].try_into().unwrap()),
            2048
        );
        assert_eq!(patched_mbr[0x64], 0xFF);
        // Protective MBR partition table (440..512) preserved byte-for-byte
        assert_eq!(&patched_mbr[440..512], &pmbr[440..512]);
        assert_eq!(patched_mbr[450], PROTECTIVE_MBR_TYPE);
        assert_eq!(&patched_mbr[510..512], &MBR_SIGNATURE);

        // core.img sector 0 blocklist patched to 2048 + 1 and padded to 512-byte boundary
        let core = synthetic_core_img(10);
        let patched_core = patch_bios_core_img(&core, 2048, 1024 * 1024).unwrap();
        assert_eq!(patched_core.len(), 10 * 512);
        assert_eq!(
            u64::from_le_bytes(patched_core[500..508].try_into().unwrap()),
            2049
        );
        assert_eq!(
            u16::from_le_bytes(patched_core[508..510].try_into().unwrap()),
            9
        );
        assert_eq!(
            u16::from_le_bytes(patched_core[510..512].try_into().unwrap()),
            GRUB_CORE_LOAD_SEGMENT
        );

        // Rejects core.img larger than BIOS_BOOT partition or LBA overlapping GPT
        assert!(patch_bios_core_img(&core, 2048, 4096).is_err());
        assert!(patch_bios_boot_mbr(pmbr, &boot, 10).is_err());
        assert!(patch_bios_core_img(&core, 10, 1024 * 1024).is_err());
    }

    #[test]
    fn eltorito_boot_info_table_patches_lba_length_and_checksum() {
        let raw = synthetic_eltorito_img();
        let patched = patch_eltorito_boot_info_table(&raw, 16, 42).unwrap();
        assert_eq!(patched.len(), raw.len());
        assert_eq!(u32::from_le_bytes(patched[8..12].try_into().unwrap()), 16);
        assert_eq!(u32::from_le_bytes(patched[12..16].try_into().unwrap()), 42);
        assert_eq!(
            u32::from_le_bytes(patched[16..20].try_into().unwrap()),
            raw.len() as u32
        );
        // Independently recompute 32-bit LE word sum of offset 64..EOF (zero-padded to 4 bytes)
        let mut padded_tail = raw[64..].to_vec();
        while !padded_tail.len().is_multiple_of(4) {
            padded_tail.push(0);
        }
        let expected_sum: u32 = padded_tail
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .fold(0u32, u32::wrapping_add);
        assert_eq!(
            u32::from_le_bytes(patched[20..24].try_into().unwrap()),
            expected_sum
        );
        assert!(patched[24..64].iter().all(|&b| b == 0));
    }

    #[test]
    fn bios_boot_mode_rejects_arm64_require_and_bad_values() {
        assert_eq!(BiosBootMode::parse("auto").unwrap(), BiosBootMode::Auto);
        assert_eq!(
            BiosBootMode::parse("require").unwrap(),
            BiosBootMode::Require
        );
        assert_eq!(BiosBootMode::parse("off").unwrap(), BiosBootMode::Off);
        assert!(BiosBootMode::parse("bogus").is_err());
        assert!(build_bios_grub_payloads(BiosBootMode::Require, true, None).is_err());
        assert!(
            build_bios_grub_payloads(BiosBootMode::Auto, true, None)
                .unwrap()
                .is_none()
        );
    }

    /// Real end-to-end SeaBIOS boot test: builds a hybrid GPT disk and a hybrid ISO 9660 image
    /// using `grub-mkimage`, boots both under `qemu-system-x86_64` (SeaBIOS, no OVMF), and
    /// verifies GRUB reads our pure-Rust FAT32 (`KIRI_BOOT`) and ISO 9660 (`boot/grub/grub.cfg`)
    /// and prints the expected serial markers.
    #[test]
    fn real_seabios_qemu_boots_hybrid_gpt_disk_and_iso() {
        use std::collections::BTreeMap;
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        use crate::fat32::write_fat32_file;
        use crate::gpt::{
            BIOS_BOOT_GUID, EFI_SYSTEM_GUID, PartitionSpec, compute_layout, mib_to_sectors,
            verify_bios_boot_disk, verify_gpt_structure, write_gpt_disk_with_mbr,
        };
        use crate::iso9660::{DEFAULT_BASE_CMDLINE, IsoOptions, build_iso_image};

        let require_test = std::env::var("KIRI_REQUIRE_SEABIOS_TEST")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let payloads = if let Ok(prebuilt) = std::env::var("KIRI_TEST_BIOS_DIR") {
            let dir = PathBuf::from(prebuilt);
            BiosGrubPayloads {
                boot_img: fs::read(dir.join("boot.img")).expect("read prebuilt boot.img"),
                core_img: fs::read(dir.join("core.img")).expect("read prebuilt core.img"),
                eltorito_img: fs::read(dir.join("eltorito.img")).expect("read prebuilt eltorito.img"),
                grub_version: "prebuilt-test".to_string(),
            }
        } else if let Some(p) = build_bios_grub_payloads(BiosBootMode::Auto, false, None).unwrap() {
            p
        } else if require_test {
            panic!("KIRI_REQUIRE_SEABIOS_TEST=1 but grub-mkimage/i386-pc is not installed");
        } else {
            eprintln!("skipping real_seabios_qemu_boots_hybrid_gpt_disk_and_iso: grub-mkimage/i386-pc not installed");
            return;
        };
        let qemu_ok = Command::new("qemu-system-x86_64")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !qemu_ok {
            if require_test {
                panic!("KIRI_REQUIRE_SEABIOS_TEST=1 but qemu-system-x86_64 is not installed");
            }
            eprintln!("skipping real_seabios_qemu_boots_hybrid_gpt_disk_and_iso: qemu-system-x86_64 not installed");
            return;
        }

        let tmp = TempDirGuard::new("kiri-seabios-e2e-").unwrap();

        let run_qemu = |log_name: &str, extra_args: &[String], marker: &str, forbidden: Option<&str>| {
            let serial_log = tmp.path().join(log_name);
            let mut cmd = Command::new("qemu-system-x86_64");
            cmd.args([
                "-machine",
                "pc",
                "-m",
                "128",
                "-display",
                "none",
                "-serial",
                &format!("file:{}", serial_log.display()),
                "-monitor",
                "none",
                "-no-reboot",
            ])
            .args(extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
            let mut child = cmd.spawn().expect("spawn qemu-system-x86_64");
            let deadline = Instant::now() + Duration::from_secs(20);
            let text = loop {
                if let Ok(raw) = fs::read_to_string(&serial_log)
                    && (raw.contains(marker)
                        || forbidden.is_some_and(|bad| raw.contains(bad)))
                {
                    let _ = child.kill();
                    let _ = child.wait();
                    break raw;
                }
                if child.try_wait().expect("try_wait qemu").is_some() {
                    break fs::read_to_string(&serial_log).unwrap_or_default();
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break fs::read_to_string(&serial_log).unwrap_or_default();
                }
                std::thread::sleep(Duration::from_millis(100));
            };
            if let Some(bad) = forbidden {
                assert!(
                    !text.contains(bad),
                    "QEMU serial output unexpectedly booted wrong target ({bad:?}):\n--- serial ---\n{text}"
                );
            }
            assert!(
                text.contains(marker),
                "QEMU serial output did not contain {marker:?}:\n--- serial ---\n{text}"
            );
        };

        // 1. Build hybrid GPT disk (1 MiB BIOS_BOOT + 36 MiB FAT32 KIRI_BOOT)
        let specs = vec![
            PartitionSpec {
                name: "BIOS_BOOT".into(),
                type_guid: BIOS_BOOT_GUID,
                ext4_label: None,
                size_mib: Some(1),
            },
            PartitionSpec {
                name: "KIRI_BOOT".into(),
                type_guid: EFI_SYSTEM_GUID,
                ext4_label: None,
                size_mib: Some(36),
            },
        ];
        let total_sectors = mib_to_sectors(40).unwrap();
        let layout = compute_layout(total_sectors, &specs, 32).unwrap();
        let bios_part = layout.partition_by_name("BIOS_BOOT").unwrap();
        let boot_part = layout.partition_by_name("KIRI_BOOT").unwrap();

        let disk_grub_cfg = b"\
serial --unit=0 --speed=115200\n\
terminal_output serial\n\
echo KIRI_SEABIOS_DISK_OK\n\
halt\n";
        let test_efi: Option<Vec<u8>> = std::env::var("KIRI_TEST_BIOS_DIR")
            .ok()
            .map(|d| PathBuf::from(d).join("BOOTX64.EFI"))
            .filter(|p| p.is_file())
            .and_then(|p| fs::read(p).ok())
            .or_else(|| {
                let mkimage = find_grub_mkimage()?;
                let efi_dir = Path::new("/usr/lib/grub/x86_64-efi");
                if !efi_dir.is_dir() {
                    return None;
                }
                // Matches real Debian signed GRUB behavior: read EFI/BOOT/grub.cfg on the
                // firmware's own boot device ($cmdpath) before falling back to KIRI_BOOT.
                let efi_cfg = tmp.path().join("test-efi-early.cfg");
                let efi_out = tmp.path().join("BOOTX64.EFI");
                fs::write(
                    &efi_cfg,
                    "configfile ($cmdpath)/grub.cfg\n",
                )
                .ok()?;
                let status = Command::new(&mkimage)
                    .args([
                        "-O",
                        "x86_64-efi",
                        "-d",
                        efi_dir.to_str()?,
                        "-c",
                        efi_cfg.to_str()?,
                        "-p",
                        "/EFI/BOOT",
                        "-o",
                        efi_out.to_str()?,
                        "part_gpt",
                        "fat",
                        "iso9660",
                        "search",
                        "search_label",
                        "search_fs_file",
                        "normal",
                        "configfile",
                        "echo",
                        "serial",
                        "terminal",
                        "halt",
                        "linux",
                    ])
                    .status()
                    .ok()?;
                status.success().then(|| fs::read(&efi_out).ok()).flatten()
            });
        let bootx64_efi: Vec<u8> = test_efi
            .clone()
            .unwrap_or_else(|| b"MZ-stub".to_vec());

        let disk_efi_forward = b"\
search --no-floppy --set=root --label KIRI_BOOT\n\
configfile ($root)/boot/grub/grub.cfg\n";
        let mut esp_files = BTreeMap::new();
        esp_files.insert("boot/grub/grub.cfg".to_string(), disk_grub_cfg.to_vec());
        esp_files.insert("EFI/BOOT/grub.cfg".to_string(), disk_efi_forward.to_vec());
        esp_files.insert("EFI/BOOT/BOOTX64.EFI".to_string(), bootx64_efi.clone());
        esp_files.insert("kiri/slot-a/vmlinuz".to_string(), b"MZ-disk-vmlinuz".to_vec());
        let esp_img = tmp.path().join("kiri_boot.fat32");
        write_fat32_file(&esp_img, boot_part.size_bytes(), &esp_files, "KIRI_BOOT", true).unwrap();

        let patched_mbr = patch_bios_boot_mbr(
            protective_mbr(layout.total_sectors),
            &payloads.boot_img,
            bios_part.first,
        )
        .unwrap();
        let patched_core =
            patch_bios_core_img(&payloads.core_img, bios_part.first, bios_part.size_bytes())
                .unwrap();
        let core_path = tmp.path().join("bios_boot.img");
        fs::write(&core_path, &patched_core).unwrap();

        let mut part_imgs = BTreeMap::new();
        part_imgs.insert("BIOS_BOOT".to_string(), core_path);
        part_imgs.insert("KIRI_BOOT".to_string(), esp_img);
        let disk_path = tmp.path().join("hybrid-disk.raw");
        write_gpt_disk_with_mbr(&disk_path, &layout, &part_imgs, false, false, Some(patched_mbr))
            .unwrap();
        verify_gpt_structure(&disk_path, &layout).unwrap();
        verify_bios_boot_disk(&disk_path, &layout).unwrap();

        run_qemu(
            "disk-serial.log",
            &[
                "-drive".into(),
                format!("file={},format=raw,if=virtio", disk_path.display()),
            ],
            "KIRI_SEABIOS_DISK_OK",
            None,
        );

        // 2. Build hybrid BIOS+UEFI ISO and boot under SeaBIOS CD-ROM
        let iso_grub_cfg = b"\
serial --unit=0 --speed=115200\n\
terminal_output serial\n\
echo KIRI_SEABIOS_ISO_OK\n\
halt\n";
        let iso_path = build_iso_image(&IsoOptions {
            out_dir: tmp.path(),
            cmdline_extra: "",
            grub_efi: &bootx64_efi,
            vmlinuz: b"MZ-vmlinuz-stub",
            initramfs_gz: b"\x1f\x8b-initramfs-stub",
            efi_name: "BOOTX64.EFI",
            iso_name: "hybrid-seabios.iso",
            base_cmdline: DEFAULT_BASE_CMDLINE,
            arm64: false,
            extra_efi_files: None,
            extra_iso_files: None,
            custom_grub_cfg: Some(iso_grub_cfg),
            bios_eltorito: Some(&payloads.eltorito_img),
            extra_inline_files: None,
        })
        .unwrap();

        run_qemu(
            "iso-serial.log",
            &[
                "-cdrom".into(),
                iso_path.display().to_string(),
                "-boot".into(),
                "d".into(),
            ],
            "KIRI_SEABIOS_ISO_OK",
            None,
        );

        // 3. Boot ISO under SeaBIOS with an existing Kiri disk ALSO attached: ISO must win
        //    (never hijacked by the disk's /kiri/slot-a/vmlinuz or KIRI_BOOT).
        run_qemu(
            "iso-with-disk-serial.log",
            &[
                "-drive".into(),
                format!("file={},format=raw,if=virtio", disk_path.display()),
                "-cdrom".into(),
                iso_path.display().to_string(),
                "-boot".into(),
                "d".into(),
            ],
            "KIRI_SEABIOS_ISO_OK",
            Some("KIRI_SEABIOS_DISK_OK"),
        );

        // 4. When a real BOOTX64.EFI and OVMF firmware are present, prove the exact same hybrid
        //    GPT disk and hybrid El Torito ISO (standalone and with a Kiri disk attached) also
        //    boot cleanly under UEFI (OVMF).
        let ovmf_code = [
            "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/OVMF/OVMF_CODE_4M.fd",
            "/usr/share/qemu/OVMF.fd",
        ]
        .iter()
        .find(|p| Path::new(p).is_file())
        .copied();
        if test_efi.is_some()
            && let Some(ovmf) = ovmf_code
        {
            run_qemu(
                "disk-ovmf-serial.log",
                &[
                    "-drive".into(),
                    format!("if=pflash,format=raw,readonly=on,file={ovmf}"),
                    "-drive".into(),
                    format!("file={},format=raw,if=virtio", disk_path.display()),
                ],
                "KIRI_SEABIOS_DISK_OK",
                None,
            );
            run_qemu(
                "iso-ovmf-serial.log",
                &[
                    "-drive".into(),
                    format!("if=pflash,format=raw,readonly=on,file={ovmf}"),
                    "-cdrom".into(),
                    iso_path.display().to_string(),
                ],
                "KIRI_SEABIOS_ISO_OK",
                None,
            );
            run_qemu(
                "iso-with-disk-ovmf-serial.log",
                &[
                    "-drive".into(),
                    format!("if=pflash,format=raw,readonly=on,file={ovmf}"),
                    "-drive".into(),
                    format!(
                        "id=hd0,file={},format=raw,if=none",
                        disk_path.display()
                    ),
                    "-device".into(),
                    "virtio-blk-pci,drive=hd0,bootindex=2".into(),
                    "-drive".into(),
                    format!(
                        "id=cd0,file={},media=cdrom,readonly=on,if=none",
                        iso_path.display()
                    ),
                    "-device".into(),
                    "ide-cd,drive=cd0,bootindex=1".into(),
                ],
                "KIRI_SEABIOS_ISO_OK",
                Some("KIRI_SEABIOS_DISK_OK"),
            );
        } else if require_test {
            panic!("KIRI_REQUIRE_SEABIOS_TEST=1 but OVMF or grub-efi-amd64-bin is not installed");
        }
    }
}
