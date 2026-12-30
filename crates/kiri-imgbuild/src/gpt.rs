//! Protective MBR, GPT primary/backup headers, partition entry arrays, CRC32, and verification.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::ext4::verify_ext4_superblock;
use crate::{
    BuildError, BuildResult, copy_full_into, copy_sparse_into, create_unique_sibling,
    le_to_guid_string, uuid_v4_le,
};

pub const SECTOR: u64 = 512;
pub const MIB: u64 = 1024 * 1024;
pub const ALIGN_SECTORS: u64 = MIB / SECTOR; // 2048 sectors = 1 MiB
pub const ENTRY_COUNT: usize = 128;
pub const ENTRY_SIZE: usize = 128;
pub const ENTRY_ARRAY_BYTES: usize = ENTRY_COUNT * ENTRY_SIZE; // 16384
pub const ENTRY_ARRAY_SECTORS: u64 = (ENTRY_ARRAY_BYTES as u64) / SECTOR; // 32
pub const FIRST_USABLE_LBA: u64 = 2 + ENTRY_ARRAY_SECTORS; // 34
pub const GPT_REVISION: u32 = 0x0001_0000;
pub const GPT_HEADER_SIZE: u32 = 92;
pub const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
pub const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];
pub const PROTECTIVE_MBR_TYPE: u8 = 0xEE;

/// BIOS boot partition GUID (`21686148-6449-6E6F-744E-656564454649`) in GPT mixed-endian layout.
pub const BIOS_BOOT_GUID: [u8; 16] = [
    0x48, 0x61, 0x68, 0x21, 0x49, 0x64, 0x6F, 0x6E, 0x74, 0x4E, 0x65, 0x65, 0x64, 0x45, 0x46, 0x49,
];

/// EFI System Partition GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EB93B`) in GPT mixed-endian layout.
pub const EFI_SYSTEM_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xB9, 0x3B,
];

/// Linux filesystem data GUID (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`) in GPT mixed-endian layout.
pub const LINUX_DATA_GUID: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

/// Partition specification used to compute a 1 MiB-aligned GPT layout.
#[derive(Debug, Clone)]
pub struct PartitionSpec {
    pub name: String,
    pub type_guid: [u8; 16],
    pub ext4_label: Option<String>,
    pub size_mib: Option<u64>,
}

/// A concrete GPT partition in a computed disk layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    pub index: usize, // 1-based (/dev/vdaN)
    pub name: String,
    pub type_guid: [u8; 16],
    pub ext4_label: Option<String>,
    pub first: u64,
    pub last: u64,
}

impl Partition {
    pub fn sectors(&self) -> u64 {
        self.last - self.first + 1
    }

    pub fn size_bytes(&self) -> u64 {
        self.sectors() * SECTOR
    }
}

/// Complete GPT disk geometry and partition table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub total_sectors: u64,
    pub first_usable: u64,
    pub last_usable: u64,
    pub partitions: Vec<Partition>,
}

impl Layout {
    pub fn partition_by_name(&self, name: &str) -> Option<&Partition> {
        self.partitions.iter().find(|p| p.name == name)
    }
}

/// Safely convert a disk or partition size in MiB into 512-byte sectors, rejecting overflow.
pub fn mib_to_sectors(mib: u64) -> BuildResult<u64> {
    if mib == 0 {
        return Err(BuildError::msg("size in MiB must be at least 1"));
    }
    let bytes = mib
        .checked_mul(MIB)
        .ok_or_else(|| BuildError::msg(format!("size {mib} MiB overflows 64-bit byte count")))?;
    let sectors = bytes / SECTOR;
    if sectors.checked_mul(SECTOR) != Some(bytes) {
        return Err(BuildError::msg(format!(
            "size {mib} MiB cannot be represented in 512-byte sectors"
        )));
    }
    Ok(sectors)
}

/// Lay out partitions on a disk of `total_sectors` 512-byte sectors with 1 MiB alignment.
pub fn compute_layout(
    total_sectors: u64,
    specs: &[PartitionSpec],
    min_remainder_mib: u64,
) -> BuildResult<Layout> {
    let total_bytes = total_sectors
        .checked_mul(SECTOR)
        .ok_or_else(|| BuildError::msg("disk total_sectors overflows 64-bit byte size"))?;
    let total_mib = total_bytes / MIB;
    if total_sectors <= FIRST_USABLE_LBA.saturating_mul(2) {
        return Err(BuildError::msg("disk size too small for GPT structures"));
    }
    let last_usable = total_sectors
        .checked_sub(FIRST_USABLE_LBA)
        .ok_or_else(|| BuildError::msg("disk size underflows GPT usable range"))?;
    let mut partitions = Vec::with_capacity(specs.len());
    let mut cursor = ALIGN_SECTORS;

    for (idx, spec) in specs.iter().enumerate() {
        let sectors = match spec.size_mib {
            Some(mib) => mib_to_sectors(mib)?,
            None => {
                if last_usable < cursor {
                    return Err(BuildError::msg(format!(
                        "disk of {total_mib} MiB leaves no room for {}",
                        spec.name
                    )));
                }
                let avail = last_usable
                    .checked_sub(cursor)
                    .and_then(|v| v.checked_add(1))
                    .ok_or_else(|| BuildError::msg("partition remainder arithmetic overflow"))?;
                let aligned = (avail / ALIGN_SECTORS) * ALIGN_SECTORS;
                let min_sectors = min_remainder_mib
                    .max(1)
                    .checked_mul(ALIGN_SECTORS)
                    .ok_or_else(|| BuildError::msg("min_remainder_mib overflows sector count"))?;
                if aligned < min_sectors {
                    return Err(BuildError::msg(format!(
                        "disk of {total_mib} MiB leaves too little room for {} (need at least {} MiB)",
                        spec.name,
                        min_remainder_mib.max(1)
                    )));
                }
                aligned
            }
        };
        let first = cursor;
        let last = first
            .checked_add(sectors)
            .and_then(|v| v.checked_sub(1))
            .ok_or_else(|| {
                BuildError::msg(format!("{} partition LBA range overflows u64", spec.name))
            })?;
        if last > last_usable {
            return Err(BuildError::msg(format!(
                "{} does not fit on a disk of {total_mib} MiB",
                spec.name
            )));
        }
        partitions.push(Partition {
            index: idx + 1,
            name: spec.name.clone(),
            type_guid: spec.type_guid,
            ext4_label: spec.ext4_label.clone(),
            first,
            last,
        });
        cursor = last
            .checked_add(1)
            .ok_or_else(|| BuildError::msg("partition cursor overflows u64"))?;
    }

    Ok(Layout {
        total_sectors,
        first_usable: FIRST_USABLE_LBA,
        last_usable,
        partitions,
    })
}

/// Build LBA 0 protective MBR with a single type-0xEE partition covering LBA 1..end.
pub fn protective_mbr(total_sectors: u64) -> [u8; 512] {
    let mut mbr = [0u8; 512];
    let size = (total_sectors.saturating_sub(1)).min(u32::MAX as u64) as u32;
    mbr[446] = 0x00;
    mbr[447..450].copy_from_slice(&[0x00, 0x02, 0x00]);
    mbr[450] = PROTECTIVE_MBR_TYPE;
    mbr[451..454].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    mbr[458..462].copy_from_slice(&size.to_le_bytes());
    mbr[510..512].copy_from_slice(&MBR_SIGNATURE);
    mbr
}

/// Build the 128-entry (16384-byte) GPT partition entry array.
pub fn entry_array(layout: &Layout) -> Vec<u8> {
    let mut raw = vec![0u8; ENTRY_ARRAY_BYTES];
    for (idx, part) in layout.partitions.iter().enumerate() {
        let base = idx * ENTRY_SIZE;
        raw[base..base + 16].copy_from_slice(&part.type_guid);
        raw[base + 16..base + 32].copy_from_slice(&uuid_v4_le());
        raw[base + 32..base + 40].copy_from_slice(&part.first.to_le_bytes());
        raw[base + 40..base + 48].copy_from_slice(&part.last.to_le_bytes());
        raw[base + 48..base + 56].copy_from_slice(&0u64.to_le_bytes());
        let mut name_pos = base + 56;
        for unit in part.name.encode_utf16().take(36) {
            raw[name_pos..name_pos + 2].copy_from_slice(&unit.to_le_bytes());
            name_pos += 2;
        }
    }
    raw
}

/// Build one 512-byte GPT header sector with CRC32 populated.
pub fn gpt_header(
    my_lba: u64,
    alt_lba: u64,
    entries_lba: u64,
    disk_guid: &[u8; 16],
    entries_crc: u32,
    layout: &Layout,
) -> [u8; 512] {
    let mut sector = [0u8; 512];
    sector[0..8].copy_from_slice(GPT_SIGNATURE);
    sector[8..12].copy_from_slice(&GPT_REVISION.to_le_bytes());
    sector[12..16].copy_from_slice(&GPT_HEADER_SIZE.to_le_bytes());
    // 16..20 header CRC32 (0 during calculation)
    // 20..24 reserved (0)
    sector[24..32].copy_from_slice(&my_lba.to_le_bytes());
    sector[32..40].copy_from_slice(&alt_lba.to_le_bytes());
    sector[40..48].copy_from_slice(&layout.first_usable.to_le_bytes());
    sector[48..56].copy_from_slice(&layout.last_usable.to_le_bytes());
    sector[56..72].copy_from_slice(disk_guid);
    sector[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    sector[80..84].copy_from_slice(&(ENTRY_COUNT as u32).to_le_bytes());
    sector[84..88].copy_from_slice(&(ENTRY_SIZE as u32).to_le_bytes());
    sector[88..92].copy_from_slice(&entries_crc.to_le_bytes());

    let crc = crc32fast::hash(&sector[0..GPT_HEADER_SIZE as usize]);
    sector[16..20].copy_from_slice(&crc.to_le_bytes());
    sector
}

/// Assemble a complete GPT disk image atomically from per-partition image files.
pub fn write_gpt_disk(
    output: &Path,
    layout: &Layout,
    partition_images: &BTreeMap<String, PathBuf>,
    sparse: bool,
) -> BuildResult<()> {
    write_gpt_disk_with_mode(output, layout, partition_images, sparse, false)
}

/// Assemble a complete GPT disk image atomically; when `sensitive` is true, creates the file
/// with mode `0o600` from the very start (for disks embedding private keys or credentials).
pub fn write_gpt_disk_with_mode(
    output: &Path,
    layout: &Layout,
    partition_images: &BTreeMap<String, PathBuf>,
    sparse: bool,
    sensitive: bool,
) -> BuildResult<()> {
    write_gpt_disk_with_mbr(output, layout, partition_images, sparse, sensitive, None)
}

/// Assemble a complete GPT disk image atomically with an optional pre-patched LBA 0 MBR
/// (for hybrid Legacy BIOS + UEFI GPT disks that splice GRUB `boot.img` into bytes `0..440`
/// while preserving the Protective MBR partition table in bytes `446..512`).
pub fn write_gpt_disk_with_mbr(
    output: &Path,
    layout: &Layout,
    partition_images: &BTreeMap<String, PathBuf>,
    sparse: bool,
    sensitive: bool,
    mbr_override: Option<[u8; 512]>,
) -> BuildResult<()> {
    let total = layout.total_sectors;
    let total_bytes = total
        .checked_mul(SECTOR)
        .ok_or_else(|| BuildError::msg("GPT disk size overflows u64"))?;
    let disk_guid = uuid_v4_le();
    let entries = entry_array(layout);
    let entries_crc = crc32fast::hash(&entries);
    let mbr = match mbr_override {
        Some(custom) => {
            if custom[450] != PROTECTIVE_MBR_TYPE || custom[510..512] != MBR_SIGNATURE {
                return Err(BuildError::msg(
                    "custom MBR override must preserve GPT Protective MBR (0xEE + 0x55AA)",
                ));
            }
            custom
        }
        None => protective_mbr(total),
    };
    let primary = gpt_header(1, total - 1, 2, &disk_guid, entries_crc, layout);
    let backup_entries_lba = total
        .checked_sub(1)
        .and_then(|v| v.checked_sub(ENTRY_ARRAY_SECTORS))
        .ok_or_else(|| BuildError::msg("GPT disk too small for backup entries"))?;
    let backup = gpt_header(
        total - 1,
        1,
        backup_entries_lba,
        &disk_guid,
        entries_crc,
        layout,
    );

    let (partial, mut f) = create_unique_sibling(output, sensitive)?;

    let res: BuildResult<()> = (|| {
        f.set_len(total_bytes)
            .map_err(|e| BuildError::io(format!("truncate {}", partial.display()), e))?;
        f.seek(SeekFrom::Start(0))
            .map_err(|e| BuildError::io("seek MBR", e))?;
        f.write_all(&mbr)
            .map_err(|e| BuildError::io("write MBR", e))?;
        f.seek(SeekFrom::Start(SECTOR))
            .map_err(|e| BuildError::io("seek primary GPT", e))?;
        f.write_all(&primary)
            .map_err(|e| BuildError::io("write primary GPT", e))?;
        f.seek(SeekFrom::Start(2 * SECTOR))
            .map_err(|e| BuildError::io("seek primary entries", e))?;
        f.write_all(&entries)
            .map_err(|e| BuildError::io("write primary entries", e))?;

        for part in &layout.partitions {
            if let Some(img_path) = partition_images.get(&part.name) {
                let offset = part
                    .first
                    .checked_mul(SECTOR)
                    .ok_or_else(|| BuildError::msg("partition offset overflows u64"))?;
                if sparse {
                    copy_sparse_into(img_path, &mut f, offset)?;
                } else {
                    copy_full_into(img_path, &mut f, offset)?;
                }
            }
        }

        let backup_entries_off = backup_entries_lba
            .checked_mul(SECTOR)
            .ok_or_else(|| BuildError::msg("backup entries offset overflows u64"))?;
        f.seek(SeekFrom::Start(backup_entries_off))
            .map_err(|e| BuildError::io("seek backup entries", e))?;
        f.write_all(&entries)
            .map_err(|e| BuildError::io("write backup entries", e))?;
        let backup_hdr_off = (total - 1)
            .checked_mul(SECTOR)
            .ok_or_else(|| BuildError::msg("backup header offset overflows u64"))?;
        f.seek(SeekFrom::Start(backup_hdr_off))
            .map_err(|e| BuildError::io("seek backup GPT", e))?;
        f.write_all(&backup)
            .map_err(|e| BuildError::io("write backup GPT", e))?;
        f.sync_all()
            .map_err(|e| BuildError::io(format!("sync {}", partial.display()), e))?;
        Ok(())
    })();
    drop(f);

    if let Err(err) = res {
        let _ = fs::remove_file(&partial);
        return Err(err);
    }

    fs::rename(&partial, output).map_err(|e| {
        let _ = fs::remove_file(&partial);
        BuildError::io(
            format!("rename {} -> {}", partial.display(), output.display()),
            e,
        )
    })
}

pub fn read_at(f: &mut File, offset: u64, len: usize) -> BuildResult<Vec<u8>> {
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| BuildError::io(format!("seek {offset}"), e))?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)
        .map_err(|e| BuildError::io(format!("short read at byte {offset} (wanted {len})"), e))?;
    Ok(buf)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHeader {
    disk_guid: [u8; 16],
    entries_crc: u32,
}

fn parse_header(
    raw: &[u8],
    my_lba: u64,
    alt_lba: u64,
    entries_lba: u64,
    layout: &Layout,
    label: &str,
) -> BuildResult<ParsedHeader> {
    if raw.len() != SECTOR as usize {
        return Err(BuildError::msg(format!(
            "{label} GPT header is not one sector"
        )));
    }
    if &raw[0..8] != GPT_SIGNATURE {
        return Err(BuildError::msg(format!(
            "{label} GPT header signature mismatch"
        )));
    }
    let revision = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let hsize = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    let crc = u32::from_le_bytes(raw[16..20].try_into().unwrap());
    let reserved = u32::from_le_bytes(raw[20..24].try_into().unwrap());
    let my = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    let alt = u64::from_le_bytes(raw[32..40].try_into().unwrap());
    let first = u64::from_le_bytes(raw[40..48].try_into().unwrap());
    let last = u64::from_le_bytes(raw[48..56].try_into().unwrap());
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&raw[56..72]);
    let elba = u64::from_le_bytes(raw[72..80].try_into().unwrap());
    let count = u32::from_le_bytes(raw[80..84].try_into().unwrap());
    let esize = u32::from_le_bytes(raw[84..88].try_into().unwrap());
    let ecrc = u32::from_le_bytes(raw[88..92].try_into().unwrap());

    if revision != GPT_REVISION || hsize != GPT_HEADER_SIZE || reserved != 0 {
        return Err(BuildError::msg(format!(
            "{label} GPT header revision/size is wrong"
        )));
    }
    let mut copy = raw[0..GPT_HEADER_SIZE as usize].to_vec();
    copy[16..20].copy_from_slice(&[0u8; 4]);
    if crc32fast::hash(&copy) != crc {
        return Err(BuildError::msg(format!(
            "{label} GPT header CRC32 mismatch"
        )));
    }
    if (my, alt, elba) != (my_lba, alt_lba, entries_lba) {
        return Err(BuildError::msg(format!(
            "{label} GPT header LBAs are MyLBA={my} AlternateLBA={alt} EntriesLBA={elba}"
        )));
    }
    if (first, last) != (layout.first_usable, layout.last_usable) {
        return Err(BuildError::msg(format!(
            "{label} GPT usable range is {first}..{last}, expected {}..{}",
            layout.first_usable, layout.last_usable
        )));
    }
    if (count as usize, esize as usize) != (ENTRY_COUNT, ENTRY_SIZE) {
        return Err(BuildError::msg(format!(
            "{label} GPT lists {count} entries of {esize} bytes"
        )));
    }
    Ok(ParsedHeader {
        disk_guid,
        entries_crc: ecrc,
    })
}

fn verify_entries(
    array: &[u8],
    expected_crc: u32,
    layout: &Layout,
    label: &str,
) -> BuildResult<()> {
    if array.len() != ENTRY_ARRAY_BYTES {
        return Err(BuildError::msg(format!(
            "{label} entry array is {} bytes",
            array.len()
        )));
    }
    if crc32fast::hash(array) != expected_crc {
        return Err(BuildError::msg(format!(
            "{label} partition entry array CRC32 mismatch"
        )));
    }

    let mut found = Vec::new();
    for i in 0..ENTRY_COUNT {
        let raw = &array[i * ENTRY_SIZE..(i + 1) * ENTRY_SIZE];
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&raw[0..16]);
        if type_guid == [0u8; 16] {
            if raw.iter().any(|&b| b != 0) {
                return Err(BuildError::msg(format!(
                    "{label} entry {} has no type but is not zero",
                    i + 1
                )));
            }
            continue;
        }
        let first = u64::from_le_bytes(raw[32..40].try_into().unwrap());
        let last = u64::from_le_bytes(raw[40..48].try_into().unwrap());
        let mut units = Vec::with_capacity(36);
        for chunk in raw[56..128].as_chunks::<2>().0 {
            let u = u16::from_le_bytes(*chunk);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        let name = String::from_utf16(&units).map_err(|_| {
            BuildError::msg(format!("{label} entry {} has invalid UTF-16 name", i + 1))
        })?;
        found.push((i + 1, type_guid, first, last, name));
    }

    if found.len() != layout.partitions.len() {
        return Err(BuildError::msg(format!(
            "{label} lists {} partitions, expected {}",
            found.len(),
            layout.partitions.len()
        )));
    }
    for ((slot, tguid, first, last, text), part) in found.iter().zip(&layout.partitions) {
        if *slot != part.index || text != &part.name || *tguid != part.type_guid {
            return Err(BuildError::msg(format!(
                "{label} entry {slot} is '{text}' type {}, expected '{}' type {}",
                le_to_guid_string(tguid),
                part.name,
                le_to_guid_string(&part.type_guid)
            )));
        }
        if (*first, *last) != (part.first, part.last) {
            return Err(BuildError::msg(format!(
                "{} spans LBA {first}..{last}, expected {}..{}",
                part.name, part.first, part.last
            )));
        }
        if !first.is_multiple_of(ALIGN_SECTORS) || !(last + 1).is_multiple_of(ALIGN_SECTORS) {
            return Err(BuildError::msg(format!(
                "{} is not 1 MiB aligned",
                part.name
            )));
        }
        if *first < layout.first_usable || *last > layout.last_usable {
            return Err(BuildError::msg(format!(
                "{} lies outside usable range",
                part.name
            )));
        }
    }
    Ok(())
}

/// Re-read a GPT disk image and check MBR, primary/backup GPT headers & entry arrays, CRC32,
/// alignment, bounds, and ext4 labels for all ext4 partitions.
pub fn verify_gpt_structure(path: &Path, layout: &Layout) -> BuildResult<Vec<String>> {
    let meta =
        fs::metadata(path).map_err(|e| BuildError::io(format!("stat {}", path.display()), e))?;
    let size = meta.len();
    if !size.is_multiple_of(SECTOR) || size < MIB {
        return Err(BuildError::msg(format!(
            "{} is not a whole-sector disk image",
            path.display()
        )));
    }
    let total = size / SECTOR;
    if total != layout.total_sectors {
        return Err(BuildError::msg(format!(
            "disk size mismatch: got {total} sectors, expected {}",
            layout.total_sectors
        )));
    }

    let mut notes = Vec::new();
    let mut f =
        File::open(path).map_err(|e| BuildError::io(format!("open {}", path.display()), e))?;

    let mbr = read_at(&mut f, 0, SECTOR as usize)?;
    if mbr[510..512] != MBR_SIGNATURE {
        return Err(BuildError::msg(
            "protective MBR signature 0x55AA is missing",
        ));
    }
    let ptype = mbr[450];
    let pstart = u32::from_le_bytes(mbr[454..458].try_into().unwrap());
    let psize = u32::from_le_bytes(mbr[458..462].try_into().unwrap());
    let expected_psize = (total - 1).min(u32::MAX as u64) as u32;
    if ptype != PROTECTIVE_MBR_TYPE || pstart != 1 || psize != expected_psize {
        return Err(BuildError::msg(
            "protective MBR does not cover the disk with a type 0xEE entry at LBA 1",
        ));
    }
    if mbr[462..510].iter().any(|&b| b != 0) {
        return Err(BuildError::msg(
            "protective MBR has extra partition entries",
        ));
    }
    notes.push("MBR: protective entry type 0xEE covers LBA 1..end".to_string());

    let primary_raw = read_at(&mut f, SECTOR, SECTOR as usize)?;
    let primary = parse_header(&primary_raw, 1, total - 1, 2, layout, "primary")?;
    let primary_entries = read_at(&mut f, 2 * SECTOR, ENTRY_ARRAY_BYTES)?;
    verify_entries(&primary_entries, primary.entries_crc, layout, "primary")?;

    let backup_entries_lba = total - 1 - ENTRY_ARRAY_SECTORS;
    let backup_raw = read_at(&mut f, (total - 1) * SECTOR, SECTOR as usize)?;
    let backup = parse_header(
        &backup_raw,
        total - 1,
        1,
        backup_entries_lba,
        layout,
        "backup",
    )?;
    let backup_entries = read_at(&mut f, backup_entries_lba * SECTOR, ENTRY_ARRAY_BYTES)?;
    verify_entries(&backup_entries, backup.entries_crc, layout, "backup")?;

    if backup_entries != primary_entries {
        return Err(BuildError::msg(
            "backup and primary partition entry arrays differ",
        ));
    }
    if backup.disk_guid != primary.disk_guid {
        return Err(BuildError::msg(
            "backup and primary GPT headers carry different disk GUIDs",
        ));
    }

    notes.push(format!(
        "GPT: primary (LBA 1) and backup (LBA {}) headers and both entry arrays pass CRC32",
        total - 1
    ));
    notes.push(format!(
        "GPT: {} partitions, 1 MiB aligned, no overlap, inside LBA {}..{}",
        layout.partitions.len(),
        layout.first_usable,
        layout.last_usable
    ));

    for part in &layout.partitions {
        if let Some(expected_label) = &part.ext4_label {
            let sb = read_at(&mut f, part.first * SECTOR + 1024, 1024)?;
            verify_ext4_superblock(&sb, expected_label, &part.name)?;
            notes.push(format!(
                "  /dev/vda{}  {:<11} label={:<11} LBA {}..{} ({} MiB) ext4 ok",
                part.index,
                part.name,
                expected_label,
                part.first,
                part.last,
                part.size_bytes() / MIB
            ));
        } else {
            notes.push(format!(
                "  /dev/vda{}  {:<11} EFI System Partition type ok, FAT32 checked below",
                part.index, part.name
            ));
        }
    }

    Ok(notes)
}

/// Verify that a hybrid Legacy BIOS + UEFI GPT disk has valid GRUB `i386-pc` MBR boot code
/// pointing at `BIOS_BOOT` and a patched `core.img` blocklist inside `BIOS_BOOT`.
pub fn verify_bios_boot_disk(path: &Path, layout: &Layout) -> BuildResult<()> {
    use crate::bios::{
        GRUB_BOOT_KERNEL_SECTOR_OFFSET, GRUB_CORE_BLOCKLIST_OFFSET,
        GRUB_CORE_BLOCKLIST_TERM_OFFSET, GRUB_CORE_LOAD_SEGMENT, MBR_BOOTSTRAP_BYTES,
    };

    let bios_part = layout
        .partition_by_name("BIOS_BOOT")
        .ok_or_else(|| BuildError::msg("hybrid BIOS disk is missing BIOS_BOOT partition"))?;
    let mut f =
        File::open(path).map_err(|e| BuildError::io(format!("open {}", path.display()), e))?;

    let mbr = read_at(&mut f, 0, SECTOR as usize)?;
    if mbr[0..MBR_BOOTSTRAP_BYTES].iter().all(|&b| b == 0) {
        return Err(BuildError::msg(
            "hybrid BIOS disk MBR bootstrap code (0..440) is empty",
        ));
    }
    let mbr_target_lba = u64::from_le_bytes(
        mbr[GRUB_BOOT_KERNEL_SECTOR_OFFSET..GRUB_BOOT_KERNEL_SECTOR_OFFSET + 8]
            .try_into()
            .unwrap(),
    );
    if mbr_target_lba != bios_part.first {
        return Err(BuildError::msg(format!(
            "MBR kernel_sector LBA {mbr_target_lba} does not match BIOS_BOOT first LBA {}",
            bios_part.first
        )));
    }

    let core_off = bios_part
        .first
        .checked_mul(SECTOR)
        .ok_or_else(|| BuildError::msg("BIOS_BOOT offset overflows u64"))?;
    let sector0 = read_at(&mut f, core_off, SECTOR as usize)?;
    let start = u64::from_le_bytes(
        sector0[GRUB_CORE_BLOCKLIST_OFFSET..GRUB_CORE_BLOCKLIST_OFFSET + 8]
            .try_into()
            .unwrap(),
    );
    let count = u16::from_le_bytes(
        sector0[GRUB_CORE_BLOCKLIST_OFFSET + 8..GRUB_CORE_BLOCKLIST_OFFSET + 10]
            .try_into()
            .unwrap(),
    );
    let seg = u16::from_le_bytes(
        sector0[GRUB_CORE_BLOCKLIST_OFFSET + 10..GRUB_CORE_BLOCKLIST_OFFSET + 12]
            .try_into()
            .unwrap(),
    );
    if start != bios_part.first + 1 {
        return Err(BuildError::msg(format!(
            "BIOS_BOOT core.img blocklist start LBA {start} != {}",
            bios_part.first + 1
        )));
    }
    if count == 0 || (u64::from(count) + 1) * SECTOR > bios_part.size_bytes() {
        return Err(BuildError::msg(format!(
            "BIOS_BOOT core.img blocklist sector count {count} is out of bounds"
        )));
    }
    if seg != GRUB_CORE_LOAD_SEGMENT {
        return Err(BuildError::msg(format!(
            "BIOS_BOOT core.img load segment 0x{seg:04x} != 0x{GRUB_CORE_LOAD_SEGMENT:04x}"
        )));
    }
    if sector0[GRUB_CORE_BLOCKLIST_TERM_OFFSET..GRUB_CORE_BLOCKLIST_OFFSET]
        .iter()
        .any(|&b| b != 0)
    {
        return Err(BuildError::msg(
            "BIOS_BOOT core.img has non-zero terminator blocklist slot",
        ));
    }
    Ok(())
}

/// Verify a Hetzner / Cloud 3-partition raw disk (BIOS_BOOT, FAT32 KIRI_BOOT, ext4 KIRI_STATE).
pub fn verify_raw_disk(path: &Path, layout: &Layout) -> BuildResult<()> {
    let meta =
        fs::metadata(path).map_err(|e| BuildError::io(format!("stat {}", path.display()), e))?;
    let expected_size = layout.total_sectors * SECTOR;
    if meta.len() != expected_size {
        return Err(BuildError::msg(format!(
            "raw disk size mismatch: got {}, expected {expected_size}",
            meta.len()
        )));
    }
    let mut f =
        File::open(path).map_err(|e| BuildError::io(format!("open {}", path.display()), e))?;
    let mbr = read_at(&mut f, 0, SECTOR as usize)?;
    if mbr[510..512] != MBR_SIGNATURE || mbr[450] != PROTECTIVE_MBR_TYPE {
        return Err(BuildError::msg("protective MBR verification failed"));
    }
    let hdr = read_at(&mut f, SECTOR, SECTOR as usize)?;
    if &hdr[0..8] != GPT_SIGNATURE {
        return Err(BuildError::msg("primary GPT header signature missing"));
    }
    let esp_part = &layout.partitions[1];
    let bpb = read_at(&mut f, esp_part.first * SECTOR, SECTOR as usize)?;
    if bpb[510..512] != MBR_SIGNATURE || &bpb[82..90] != b"FAT32   " {
        return Err(BuildError::msg(
            "KIRI_BOOT FAT32 superblock verification failed",
        ));
    }
    let state_part = &layout.partitions[2];
    let sb = read_at(&mut f, state_part.first * SECTOR + 1024, 1024)?;
    verify_ext4_superblock(&sb, "KIRI_STATE", "KIRI_STATE")?;
    Ok(())
}

/// Read the byte offset (`first_lba * 512`) of 0-based GPT partition `partition_index` from `image`.
pub fn read_partition_byte_offset(image: &Path, partition_index: usize) -> BuildResult<u64> {
    const MAX_GPT_ENTRIES: usize = 4096;
    const MAX_GPT_ENTRY_SIZE: usize = 4096;

    if partition_index >= MAX_GPT_ENTRIES {
        return Err(BuildError::msg(format!(
            "partition index {partition_index} out of range (0..{MAX_GPT_ENTRIES})"
        )));
    }
    let mut f =
        File::open(image).map_err(|e| BuildError::io(format!("open {}", image.display()), e))?;
    let file_len = f
        .metadata()
        .map_err(|e| BuildError::io(format!("stat {}", image.display()), e))?
        .len();
    if file_len < 2 * SECTOR {
        return Err(BuildError::msg(format!(
            "{} is too small to contain a GPT header",
            image.display()
        )));
    }
    let hdr = read_at(&mut f, SECTOR, SECTOR as usize)?;
    if &hdr[0..8] != GPT_SIGNATURE {
        return Err(BuildError::msg(format!(
            "{} does not have a valid GPT header",
            image.display()
        )));
    }
    let header_size = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    let stored_crc = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
    if header_size < GPT_HEADER_SIZE as usize || header_size > SECTOR as usize {
        return Err(BuildError::msg("invalid GPT header size"));
    }
    let mut copy = hdr[..header_size].to_vec();
    copy[16..20].copy_from_slice(&[0u8; 4]);
    if crc32fast::hash(&copy) != stored_crc {
        return Err(BuildError::msg("primary GPT header CRC32 mismatch"));
    }
    let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
    let entries_crc = u32::from_le_bytes(hdr[88..92].try_into().unwrap());

    if num_entries == 0 || num_entries > MAX_GPT_ENTRIES {
        return Err(BuildError::msg(format!(
            "GPT num_entries {num_entries} out of allowed bounds (1..={MAX_GPT_ENTRIES})"
        )));
    }
    if !(ENTRY_SIZE..=MAX_GPT_ENTRY_SIZE).contains(&entry_size) {
        return Err(BuildError::msg(format!(
            "GPT entry_size {entry_size} out of allowed bounds ({ENTRY_SIZE}..={MAX_GPT_ENTRY_SIZE})"
        )));
    }
    if partition_index >= num_entries {
        return Err(BuildError::msg(format!(
            "partition index {partition_index} exceeds GPT entry count {num_entries}"
        )));
    }
    let table_offset = entries_lba
        .checked_mul(SECTOR)
        .ok_or_else(|| BuildError::msg("GPT entries_lba overflows byte offset"))?;
    let table_bytes = (num_entries as u64)
        .checked_mul(entry_size as u64)
        .ok_or_else(|| BuildError::msg("GPT entry table size overflows u64"))?;
    let table_end = table_offset
        .checked_add(table_bytes)
        .ok_or_else(|| BuildError::msg("GPT entry table end overflows u64"))?;
    if table_end > file_len {
        return Err(BuildError::msg(format!(
            "GPT entry table ({table_offset}..{table_end}) exceeds image length ({file_len})"
        )));
    }

    let array = read_at(&mut f, table_offset, table_bytes as usize)?;
    if crc32fast::hash(&array) != entries_crc {
        return Err(BuildError::msg("GPT partition entry array CRC32 mismatch"));
    }
    let entry = &array[partition_index * entry_size..(partition_index + 1) * entry_size];
    if entry[0..16] == [0u8; 16] {
        return Err(BuildError::msg(format!(
            "GPT partition index {partition_index} is empty"
        )));
    }
    let first_lba = u64::from_le_bytes(entry[32..40].try_into().unwrap());
    let byte_off = first_lba
        .checked_mul(SECTOR)
        .ok_or_else(|| BuildError::msg("GPT partition first_lba overflows byte offset"))?;
    if byte_off >= file_len {
        return Err(BuildError::msg(format!(
            "GPT partition offset {byte_off} lies beyond image length ({file_len})"
        )));
    }
    Ok(byte_off)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDirGuard;

    fn sample_ab_specs() -> Vec<PartitionSpec> {
        vec![
            PartitionSpec {
                name: "KIRI_BOOT".into(),
                type_guid: LINUX_DATA_GUID,
                ext4_label: None,
                size_mib: Some(32),
            },
            PartitionSpec {
                name: "ROOT_A".into(),
                type_guid: LINUX_DATA_GUID,
                ext4_label: None,
                size_mib: Some(64),
            },
            PartitionSpec {
                name: "ROOT_B".into(),
                type_guid: LINUX_DATA_GUID,
                ext4_label: None,
                size_mib: Some(64),
            },
            PartitionSpec {
                name: "KIRI_STATE".into(),
                type_guid: LINUX_DATA_GUID,
                ext4_label: None,
                size_mib: None,
            },
        ]
    }

    #[test]
    fn ab_layout_root_a_lba_is_67584() {
        let total = 512 * MIB / SECTOR;
        let layout = compute_layout(total, &sample_ab_specs(), 1).unwrap();
        assert_eq!(layout.partitions.len(), 4);
        assert_eq!(layout.partitions[0].first, 2048);
        assert_eq!(layout.partitions[1].first, 67584);
        assert_eq!(layout.partitions[1].first * SECTOR, 34_603_008);
        assert_eq!(layout.partitions[2].first, 67584 + 64 * 2048);
    }

    #[test]
    fn gpt_roundtrip_and_offset_reader() {
        let tmp = TempDirGuard::new("kiri-gpt-test-").unwrap();
        let disk = tmp.path().join("test.img");
        let total = 256 * MIB / SECTOR;
        let layout = compute_layout(total, &sample_ab_specs(), 1).unwrap();
        write_gpt_disk(&disk, &layout, &BTreeMap::new(), true).unwrap();

        let notes = verify_gpt_structure(&disk, &layout).unwrap();
        assert!(notes.iter().any(|n| n.contains("CRC32")));
        let offset = read_partition_byte_offset(&disk, 1).unwrap();
        assert_eq!(offset, 67584 * 512);
    }

    #[test]
    fn gpt_verify_detects_corrupted_header_crc() {
        let tmp = TempDirGuard::new("kiri-gpt-corrupt-").unwrap();
        let disk = tmp.path().join("bad.img");
        let total = 256 * MIB / SECTOR;
        let layout = compute_layout(total, &sample_ab_specs(), 1).unwrap();
        write_gpt_disk(&disk, &layout, &BTreeMap::new(), true).unwrap();

        let mut f = fs::OpenOptions::new().write(true).open(&disk).unwrap();
        f.seek(SeekFrom::Start(SECTOR + 16)).unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        drop(f);

        assert!(verify_gpt_structure(&disk, &layout).is_err());
        assert!(read_partition_byte_offset(&disk, 1).is_err());
    }

    #[test]
    fn size_mib_overflow_rejected_never_wraps() {
        // 17592186044672 * 1024 * 1024 wraps modulo 2^64 to 256 MiB if unchecked!
        let err = mib_to_sectors(17_592_186_044_672).unwrap_err();
        assert!(err.to_string().contains("overflows"));
        assert!(mib_to_sectors(0).is_err());
    }

    #[test]
    fn malformed_gpt_table_bounds_rejected() {
        let tmp = TempDirGuard::new("kiri-gpt-bounds-").unwrap();
        let disk = tmp.path().join("malformed.img");
        let total = 256 * MIB / SECTOR;
        let layout = compute_layout(total, &sample_ab_specs(), 1).unwrap();
        write_gpt_disk(&disk, &layout, &BTreeMap::new(), true).unwrap();

        // Rewrite primary GPT header with huge num_entries (50000) and valid header CRC32.
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk)
            .unwrap();
        let mut hdr = read_at(&mut f, SECTOR, SECTOR as usize).unwrap();
        hdr[80..84].copy_from_slice(&50_000u32.to_le_bytes());
        hdr[16..20].copy_from_slice(&[0u8; 4]);
        let crc = crc32fast::hash(&hdr[..GPT_HEADER_SIZE as usize]);
        hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        f.seek(SeekFrom::Start(SECTOR)).unwrap();
        f.write_all(&hdr).unwrap();
        drop(f);

        let err = read_partition_byte_offset(&disk, 0).unwrap_err();
        assert!(err.to_string().contains("out of allowed bounds"));

        // Rewrite primary GPT header with entries_lba beyond file end and valid header CRC32.
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk)
            .unwrap();
        let mut hdr = read_at(&mut f, SECTOR, SECTOR as usize).unwrap();
        hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
        hdr[72..80].copy_from_slice(&(total + 100).to_le_bytes());
        hdr[16..20].copy_from_slice(&[0u8; 4]);
        let crc = crc32fast::hash(&hdr[..GPT_HEADER_SIZE as usize]);
        hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        f.seek(SeekFrom::Start(SECTOR)).unwrap();
        f.write_all(&hdr).unwrap();
        drop(f);

        let err2 = read_partition_byte_offset(&disk, 0).unwrap_err();
        assert!(err2.to_string().contains("exceeds image length"));
    }
}
