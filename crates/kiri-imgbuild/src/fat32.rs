//! Pure-Rust FAT32 (with VFAT LFN) writer/reader and FAT16 El Torito ESP image writer.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use crate::gpt::{MBR_SIGNATURE, MIB, SECTOR};
use crate::{BuildError, BuildResult, create_unique_sibling, source_date_epoch};

pub const MIN_FAT32_CLUSTERS: u32 = 65_525;

fn is_short_char(c: char) -> bool {
    matches!(
        c,
        'A'..='Z'
            | '0'..='9'
            | '!'
            | '#'
            | '$'
            | '%'
            | '&'
            | '\''
            | '('
            | ')'
            | '-'
            | '@'
            | '^'
            | '_'
            | '`'
            | '{'
            | '}'
            | '~'
    )
}

fn short_checksum(name11: &[u8; 11]) -> u8 {
    let mut total: u8 = 0;
    for &b in name11 {
        total = ((total & 1) << 7).wrapping_add(total >> 1).wrapping_add(b);
    }
    total
}

fn split_83(name: &str) -> Option<(&str, &str)> {
    if name.matches('.').count() > 1 {
        return None;
    }
    let (base, ext) = match name.split_once('.') {
        Some((b, e)) => (b, e),
        None => (name, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return None;
    }
    if base.chars().any(|c| !is_short_char(c)) || ext.chars().any(|c| !is_short_char(c)) {
        return None;
    }
    Some((base, ext))
}

fn alias_for(name: &str, taken: &BTreeSet<String>, is_dir: bool) -> BuildResult<String> {
    let upper = name.to_ascii_uppercase();
    let (base_src, ext_src) = if !is_dir {
        match upper.rsplit_once('.') {
            Some((b, e)) => (b, e),
            None => (upper.as_str(), ""),
        }
    } else {
        (upper.as_str(), "")
    };
    let mut base: String = base_src.chars().filter(|&c| is_short_char(c)).collect();
    if base.is_empty() {
        base = "FILE".to_string();
    }
    let ext: String = ext_src
        .chars()
        .filter(|&c| is_short_char(c))
        .take(3)
        .collect();
    for n in 1u32..1_000_000 {
        let tail = format!("~{n}");
        let prefix_len = 8usize.saturating_sub(tail.len());
        let prefix: String = base.chars().take(prefix_len).collect();
        let candidate = if ext.is_empty() {
            format!("{prefix}{tail}")
        } else {
            format!("{prefix}{tail}.{ext}")
        };
        if !taken.contains(&candidate) {
            return Ok(candidate);
        }
    }
    Err(BuildError::msg(format!("no free 8.3 alias for {name}")))
}

fn lfn_entries(name: &str, checksum: u8) -> Vec<[u8; 32]> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let count = (units.len() + 1).div_ceil(13);
    let mut padded = Vec::with_capacity(count * 13);
    padded.extend_from_slice(&units);
    padded.push(0);
    while padded.len() < count * 13 {
        padded.push(0xFFFF);
    }
    let mut records = Vec::with_capacity(count);
    for seq in 0..count {
        let chunk = &padded[seq * 13..(seq + 1) * 13];
        let order = ((seq + 1) as u8) | if seq == count - 1 { 0x40 } else { 0 };
        let mut rec = [0u8; 32];
        rec[0] = order;
        for i in 0..5 {
            rec[1 + i * 2..3 + i * 2].copy_from_slice(&chunk[i].to_le_bytes());
        }
        rec[11] = 0x0F;
        rec[12] = 0;
        rec[13] = checksum;
        for i in 0..6 {
            rec[14 + i * 2..16 + i * 2].copy_from_slice(&chunk[5 + i].to_le_bytes());
        }
        rec[26..28].copy_from_slice(&0u16.to_le_bytes());
        for i in 0..2 {
            rec[28 + i * 2..30 + i * 2].copy_from_slice(&chunk[11 + i].to_le_bytes());
        }
        records.push(rec);
    }
    records.reverse();
    records
}

fn dir_record(name11: &[u8; 11], attr: u8, cluster: u32, size: u32, stamp: (u16, u16)) -> [u8; 32] {
    let (date, time) = stamp;
    let mut rec = [0u8; 32];
    rec[0..11].copy_from_slice(name11);
    rec[11] = attr;
    rec[14..16].copy_from_slice(&time.to_le_bytes());
    rec[16..18].copy_from_slice(&date.to_le_bytes());
    rec[18..20].copy_from_slice(&date.to_le_bytes());
    rec[20..22].copy_from_slice(&(((cluster >> 16) & 0xFFFF) as u16).to_le_bytes());
    rec[22..24].copy_from_slice(&time.to_le_bytes());
    rec[24..26].copy_from_slice(&date.to_le_bytes());
    rec[26..28].copy_from_slice(&((cluster & 0xFFFF) as u16).to_le_bytes());
    rec[28..32].copy_from_slice(&size.to_le_bytes());
    rec
}

/// Convert Unix epoch seconds to UTC `(year, month 1..=12, day 1..=31, hour, min, sec)`.
fn utc_ymdhms(epoch_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (epoch_secs / 86_400) as i64;
    let rem = (epoch_secs % 86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32, hour, min, sec)
}

fn fat_timestamp() -> (u16, u16) {
    let (year, month, day, hour, min, sec) = utc_ymdhms(source_date_epoch());
    let y = year.clamp(1980, 2107) as u16;
    let date = ((y - 1980) << 9) | ((month as u16) << 5) | (day as u16);
    let time = ((hour as u16) << 11) | ((min as u16) << 5) | ((sec as u16) / 2);
    (date, time)
}

struct FatNode {
    name: String,
    is_dir: bool,
    data: Vec<u8>,
    children: BTreeMap<String, usize>,
    short: String,
    cluster: u32,
    run: Vec<u32>,
    parent: Option<usize>,
}

fn fat_insert(nodes: &mut Vec<FatNode>, path: &str, data: Vec<u8>) -> BuildResult<()> {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return Err(BuildError::msg("empty FAT32 file path"));
    }
    let mut cur = 0usize;
    for &part in &parts[..parts.len() - 1] {
        let next = if let Some(&idx) = nodes[cur].children.get(part) {
            idx
        } else {
            let idx = nodes.len();
            nodes.push(FatNode {
                name: part.to_string(),
                is_dir: true,
                data: Vec::new(),
                children: BTreeMap::new(),
                short: String::new(),
                cluster: 0,
                run: Vec::new(),
                parent: Some(cur),
            });
            nodes[cur].children.insert(part.to_string(), idx);
            idx
        };
        cur = next;
    }
    let leaf = parts[parts.len() - 1];
    if nodes[cur].children.contains_key(leaf) {
        return Err(BuildError::msg(format!("duplicate FAT32 entry {path}")));
    }
    let idx = nodes.len();
    nodes.push(FatNode {
        name: leaf.to_string(),
        is_dir: false,
        data,
        children: BTreeMap::new(),
        short: String::new(),
        cluster: 0,
        run: Vec::new(),
        parent: Some(cur),
    });
    nodes[cur].children.insert(leaf.to_string(), idx);
    Ok(())
}

fn exact_short(node: &FatNode) -> Option<String> {
    if !node.is_dir {
        let (base, ext) = split_83(&node.name)?;
        return Some(if ext.is_empty() {
            base.to_string()
        } else {
            format!("{base}.{ext}")
        });
    }
    if !node.name.is_empty() && node.name.len() <= 8 && node.name.chars().all(is_short_char) {
        return Some(node.name.clone());
    }
    None
}

fn assign_shorts(nodes: &mut [FatNode], dir_idx: usize) -> BuildResult<()> {
    let child_indices: Vec<usize> = nodes[dir_idx].children.values().copied().collect();
    let mut taken = BTreeSet::new();
    for idx in &child_indices {
        let short = match exact_short(&nodes[*idx]) {
            Some(s) => s,
            None => alias_for(&nodes[*idx].name, &taken, nodes[*idx].is_dir)?,
        };
        taken.insert(short.clone());
        nodes[*idx].short = short;
    }
    for idx in child_indices {
        if nodes[idx].is_dir {
            assign_shorts(nodes, idx)?;
        }
    }
    Ok(())
}

fn short11(short: &str) -> [u8; 11] {
    let (base, ext) = match short.split_once('.') {
        Some((b, e)) => (b, e),
        None => (short, ""),
    };
    let mut out = [b' '; 11];
    for (i, b) in base.bytes().take(8).enumerate() {
        out[i] = b;
    }
    for (i, b) in ext.bytes().take(3).enumerate() {
        out[8 + i] = b;
    }
    out
}

fn label11(label: &str) -> [u8; 11] {
    let mut out = [b' '; 11];
    for (i, b) in label.bytes().take(11).enumerate() {
        out[i] = b;
    }
    out
}

fn dir_bytes(
    nodes: &[FatNode],
    dir_idx: usize,
    parent_cluster: Option<u32>,
    stamp: (u16, u16),
    volume_label: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::new();
    if parent_cluster.is_none()
        && let Some(lbl) = volume_label
    {
        out.extend_from_slice(&dir_record(&label11(lbl), 0x08, 0, 0, stamp));
    }
    if let Some(pclus) = parent_cluster {
        let dot = label11(".");
        let dotdot = label11("..");
        out.extend_from_slice(&dir_record(&dot, 0x10, nodes[dir_idx].cluster, 0, stamp));
        out.extend_from_slice(&dir_record(&dotdot, 0x10, pclus, 0, stamp));
    }
    for &cidx in nodes[dir_idx].children.values() {
        let child = &nodes[cidx];
        let n11 = short11(&child.short);
        if child.name != child.short {
            let csum = short_checksum(&n11);
            for rec in lfn_entries(&child.name, csum) {
                out.extend_from_slice(&rec);
            }
        }
        if child.is_dir {
            out.extend_from_slice(&dir_record(&n11, 0x10, child.cluster, 0, stamp));
        } else {
            out.extend_from_slice(&dir_record(
                &n11,
                0x20,
                child.cluster,
                child.data.len() as u32,
                stamp,
            ));
        }
    }
    out
}

fn boot_sector(
    total_sectors: u32,
    spc: u8,
    reserved: u16,
    fat_sectors: u32,
    label: &str,
) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    s[3..11].copy_from_slice(b"KIRIBOOT");
    s[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    s[13] = spc;
    s[14..16].copy_from_slice(&reserved.to_le_bytes());
    s[16] = 2; // NumFATs
    s[17..19].copy_from_slice(&0u16.to_le_bytes());
    s[19..21].copy_from_slice(&0u16.to_le_bytes());
    s[21] = 0xF8;
    s[22..24].copy_from_slice(&0u16.to_le_bytes());
    s[24..26].copy_from_slice(&63u16.to_le_bytes());
    s[26..28].copy_from_slice(&255u16.to_le_bytes());
    s[28..32].copy_from_slice(&0u32.to_le_bytes());
    s[32..36].copy_from_slice(&total_sectors.to_le_bytes());
    s[36..40].copy_from_slice(&fat_sectors.to_le_bytes());
    s[40..42].copy_from_slice(&0u16.to_le_bytes());
    s[42..44].copy_from_slice(&0u16.to_le_bytes());
    s[44..48].copy_from_slice(&2u32.to_le_bytes()); // RootClus
    s[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo
    s[50..52].copy_from_slice(&6u16.to_le_bytes()); // BkBootSec
    s[64] = 0x80;
    s[65] = 0;
    s[66] = 0x29;
    s[67..71].copy_from_slice(&0x4B49_5249u32.to_le_bytes());
    s[71..82].copy_from_slice(&label11(label));
    s[82..90].copy_from_slice(b"FAT32   ");
    s[510..512].copy_from_slice(&MBR_SIGNATURE);
    s
}

fn fsinfo_sector(free: u32, next_free: u32) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    s[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    s[488..492].copy_from_slice(&free.to_le_bytes());
    s[492..496].copy_from_slice(&next_free.to_le_bytes());
    s[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());
    s
}

struct PreparedFat32 {
    total_sectors: u32,
    spc: u8,
    reserved: u16,
    fat_sectors: u32,
    clusters: u32,
    cluster_bytes: usize,
    data_start: u64,
    next_cluster: u32,
    fat: Vec<u32>,
    nodes: Vec<FatNode>,
    dir_order: Vec<usize>,
    file_indices: Vec<usize>,
    stamp: (u16, u16),
}

fn prepare_fat32(
    size_bytes: u64,
    files: &BTreeMap<String, Vec<u8>>,
    label: &str,
    write_vol_label_entry: bool,
) -> BuildResult<PreparedFat32> {
    let total_sectors = u32::try_from(size_bytes / SECTOR).map_err(|_| {
        BuildError::msg(format!(
            "FAT32 volume size ({size_bytes} bytes) exceeds 32-bit sector limit"
        ))
    })?;
    let spc: u8 = if total_sectors >= 532_480 { 8 } else { 1 };
    let reserved: u16 = 32;
    let mut fat_sectors: u32 = 1;
    let clusters: u32;
    loop {
        let overhead = u32::from(reserved)
            .checked_add(
                fat_sectors
                    .checked_mul(2)
                    .ok_or_else(|| BuildError::msg("FAT32 FAT size overflow"))?,
            )
            .ok_or_else(|| BuildError::msg("FAT32 overhead overflow"))?;
        let rem = total_sectors
            .checked_sub(overhead)
            .ok_or_else(|| BuildError::msg("FAT32 volume too small"))?;
        let c = rem / u32::from(spc);
        let needed = c
            .checked_add(2)
            .and_then(|v| v.checked_mul(4))
            .ok_or_else(|| BuildError::msg("FAT32 cluster table overflow"))?
            .div_ceil(SECTOR as u32);
        if needed <= fat_sectors {
            clusters = c;
            break;
        }
        fat_sectors = needed;
    }
    if clusters < MIN_FAT32_CLUSTERS {
        return Err(BuildError::msg(format!(
            "FAT32 volume of {} MiB has too few clusters ({clusters})",
            size_bytes / MIB
        )));
    }
    let cluster_bytes = usize::try_from(u64::from(spc) * SECTOR)
        .map_err(|_| BuildError::msg("FAT32 cluster size overflow"))?;
    let data_start = (u64::from(reserved)
        .checked_add(
            u64::from(fat_sectors)
                .checked_mul(2)
                .ok_or_else(|| BuildError::msg("FAT32 data_start overflow"))?,
        )
        .ok_or_else(|| BuildError::msg("FAT32 data_start overflow"))?)
    .checked_mul(SECTOR)
    .ok_or_else(|| BuildError::msg("FAT32 data_start byte overflow"))?;

    let mut nodes = vec![FatNode {
        name: String::new(),
        is_dir: true,
        data: Vec::new(),
        children: BTreeMap::new(),
        short: String::new(),
        cluster: 0,
        run: Vec::new(),
        parent: None,
    }];
    for (path, data) in files {
        fat_insert(&mut nodes, path, data.clone())?;
    }
    assign_shorts(&mut nodes, 0)?;

    let mut dir_order = vec![0usize];
    let mut pos = 0;
    while pos < dir_order.len() {
        let d = dir_order[pos];
        pos += 1;
        let child_dirs: Vec<usize> = nodes[d]
            .children
            .values()
            .copied()
            .filter(|&c| nodes[c].is_dir)
            .collect();
        dir_order.extend(child_dirs);
    }
    let mut file_indices = Vec::new();
    for &d in &dir_order {
        for &c in nodes[d].children.values() {
            if !nodes[c].is_dir {
                file_indices.push(c);
            }
        }
    }

    let mut fat = vec![0u32; (fat_sectors as usize) * (SECTOR as usize) / 4];
    fat[0] = 0x0FFF_FFF8;
    fat[1] = 0x0FFF_FFFF;
    let mut next_cluster: u32 = 3;

    let mut allocate = |count: u32| -> BuildResult<Vec<u32>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let end = next_cluster
            .checked_add(count)
            .ok_or_else(|| BuildError::msg("FAT32 cluster allocation overflow"))?;
        let max_cluster = clusters
            .checked_add(1)
            .ok_or_else(|| BuildError::msg("FAT32 cluster count overflow"))?;
        if end - 1 > max_cluster {
            return Err(BuildError::msg(format!(
                "FAT32 volume {label} ({} MiB) out of space",
                size_bytes / MIB
            )));
        }
        let run: Vec<u32> = (next_cluster..end).collect();
        next_cluster = end;
        Ok(run)
    };

    let stamp = fat_timestamp();
    for &d in &dir_order {
        let vol_lbl = if d == 0 && write_vol_label_entry {
            Some(label)
        } else {
            None
        };
        let parent_clus = if d == 0 { None } else { Some(0) };
        let sz = dir_bytes(&nodes, d, parent_clus, stamp, vol_lbl).len();
        let count = (sz.div_ceil(cluster_bytes)).max(1) as u32;
        let mut run = if d == 0 {
            let mut r = vec![2u32];
            r.extend(allocate(count - 1)?);
            r
        } else {
            allocate(count)?
        };
        for pair in run.windows(2) {
            fat[pair[0] as usize] = pair[1];
        }
        if let Some(&last) = run.last() {
            fat[last as usize] = 0x0FFF_FFFF;
        }
        nodes[d].cluster = run[0];
        nodes[d].run = std::mem::take(&mut run);
    }

    for &fidx in &file_indices {
        let len = nodes[fidx].data.len();
        if u32::try_from(len).is_err() {
            return Err(BuildError::msg(format!(
                "FAT32 file '{}' exceeds 4 GiB limit",
                nodes[fidx].name
            )));
        }
        let count = if len == 0 {
            0
        } else {
            u32::try_from(len.div_ceil(cluster_bytes))
                .map_err(|_| BuildError::msg("FAT32 file cluster count overflow"))?
        };
        let run = allocate(count)?;
        for pair in run.windows(2) {
            fat[pair[0] as usize] = pair[1];
        }
        if let Some(&last) = run.last() {
            fat[last as usize] = 0x0FFF_FFFF;
        }
        nodes[fidx].cluster = run.first().copied().unwrap_or(0);
        nodes[fidx].run = run;
    }

    Ok(PreparedFat32 {
        total_sectors,
        spc,
        reserved,
        fat_sectors,
        clusters,
        cluster_bytes,
        data_start,
        next_cluster,
        fat,
        nodes,
        dir_order,
        file_indices,
        stamp,
    })
}

/// Write a FAT32 filesystem image directly to a sparse file on disk atomically.
pub fn write_fat32_file(
    dest: &Path,
    size_bytes: u64,
    files: &BTreeMap<String, Vec<u8>>,
    label: &str,
    write_vol_label_entry: bool,
) -> BuildResult<()> {
    write_fat32_file_with_mode(dest, size_bytes, files, label, write_vol_label_entry, false)
}

/// Write a FAT32 filesystem image atomically; uses mode `0o600` when `sensitive` is true.
pub fn write_fat32_file_with_mode(
    dest: &Path,
    size_bytes: u64,
    files: &BTreeMap<String, Vec<u8>>,
    label: &str,
    write_vol_label_entry: bool,
    sensitive: bool,
) -> BuildResult<()> {
    let prep = prepare_fat32(size_bytes, files, label, write_vol_label_entry)?;
    let (partial, mut f) = create_unique_sibling(dest, sensitive)?;

    let res: BuildResult<()> = (|| {
        f.set_len(size_bytes)
            .map_err(|e| BuildError::io(format!("truncate {}", partial.display()), e))?;

        let boot = boot_sector(
            prep.total_sectors,
            prep.spc,
            prep.reserved,
            prep.fat_sectors,
            label,
        );
        let fsinfo = fsinfo_sector(
            prep.clusters.saturating_sub(prep.next_cluster - 2),
            prep.next_cluster,
        );

        f.seek(SeekFrom::Start(0))
            .map_err(|e| BuildError::io("seek FAT32 boot", e))?;
        f.write_all(&boot)
            .map_err(|e| BuildError::io("write FAT32 boot", e))?;
        f.seek(SeekFrom::Start(SECTOR))
            .map_err(|e| BuildError::io("seek FAT32 fsinfo", e))?;
        f.write_all(&fsinfo)
            .map_err(|e| BuildError::io("write FAT32 fsinfo", e))?;
        f.seek(SeekFrom::Start(6 * SECTOR))
            .map_err(|e| BuildError::io("seek FAT32 backup boot", e))?;
        f.write_all(&boot)
            .map_err(|e| BuildError::io("write FAT32 backup boot", e))?;
        f.seek(SeekFrom::Start(7 * SECTOR))
            .map_err(|e| BuildError::io("seek FAT32 backup fsinfo", e))?;
        f.write_all(&fsinfo)
            .map_err(|e| BuildError::io("write FAT32 backup fsinfo", e))?;

        let mut fat_bytes = Vec::with_capacity(prep.fat.len() * 4);
        for &entry in &prep.fat {
            fat_bytes.extend_from_slice(&entry.to_le_bytes());
        }
        for copy in 0u64..2 {
            let off = (u64::from(prep.reserved) + copy * u64::from(prep.fat_sectors)) * SECTOR;
            f.seek(SeekFrom::Start(off))
                .map_err(|e| BuildError::io("seek FAT table", e))?;
            f.write_all(&fat_bytes)
                .map_err(|e| BuildError::io("write FAT table", e))?;
        }

        let write_run = |f: &mut File, run: &[u32], payload: &[u8]| -> BuildResult<()> {
            if run.is_empty() || payload.is_empty() {
                return Ok(());
            }
            // Check if contiguous for single fast write.
            let contiguous = run.windows(2).all(|w| w[1] == w[0] + 1);
            if contiguous {
                let start = prep.data_start + u64::from(run[0] - 2) * (prep.cluster_bytes as u64);
                f.seek(SeekFrom::Start(start))
                    .map_err(|e| BuildError::io("seek FAT32 data", e))?;
                f.write_all(payload)
                    .map_err(|e| BuildError::io("write FAT32 data", e))?;
            } else {
                for (i, &c) in run.iter().enumerate() {
                    let s = i * prep.cluster_bytes;
                    if s >= payload.len() {
                        break;
                    }
                    let e = (s + prep.cluster_bytes).min(payload.len());
                    let start = prep.data_start + u64::from(c - 2) * (prep.cluster_bytes as u64);
                    f.seek(SeekFrom::Start(start))
                        .map_err(|err| BuildError::io("seek FAT32 cluster", err))?;
                    f.write_all(&payload[s..e])
                        .map_err(|err| BuildError::io("write FAT32 cluster", err))?;
                }
            }
            Ok(())
        };

        for &d in &prep.dir_order {
            let parent_cluster = if d == 0 {
                None
            } else {
                let pidx = prep.nodes[d].parent.unwrap_or(0);
                Some(if pidx == 0 {
                    0
                } else {
                    prep.nodes[pidx].cluster
                })
            };
            let vol_lbl = if d == 0 && write_vol_label_entry {
                Some(label)
            } else {
                None
            };
            let bytes = dir_bytes(&prep.nodes, d, parent_cluster, prep.stamp, vol_lbl);
            write_run(&mut f, &prep.nodes[d].run, &bytes)?;
        }
        for &fidx in &prep.file_indices {
            write_run(&mut f, &prep.nodes[fidx].run, &prep.nodes[fidx].data)?;
        }

        f.sync_all()
            .map_err(|e| BuildError::io(format!("sync {}", partial.display()), e))?;
        Ok(())
    })();
    drop(f);

    if let Err(err) = res {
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

/// Build a FAT32 volume in memory (convenient for tests and ThinkPad ESP).
pub fn make_fat32_bytes(
    size_bytes: u64,
    files: &BTreeMap<String, Vec<u8>>,
    label: &str,
    write_vol_label_entry: bool,
) -> BuildResult<Vec<u8>> {
    let prep = prepare_fat32(size_bytes, files, label, write_vol_label_entry)?;
    let mut buf = vec![0u8; size_bytes as usize];

    let boot = boot_sector(
        prep.total_sectors,
        prep.spc,
        prep.reserved,
        prep.fat_sectors,
        label,
    );
    let fsinfo = fsinfo_sector(
        prep.clusters.saturating_sub(prep.next_cluster - 2),
        prep.next_cluster,
    );
    buf[0..512].copy_from_slice(&boot);
    buf[512..1024].copy_from_slice(&fsinfo);
    buf[6 * 512..7 * 512].copy_from_slice(&boot);
    buf[7 * 512..8 * 512].copy_from_slice(&fsinfo);

    let mut fat_bytes = Vec::with_capacity(prep.fat.len() * 4);
    for &entry in &prep.fat {
        fat_bytes.extend_from_slice(&entry.to_le_bytes());
    }
    for copy in 0..2 {
        let start =
            ((prep.reserved as usize) + copy * (prep.fat_sectors as usize)) * (SECTOR as usize);
        buf[start..start + fat_bytes.len()].copy_from_slice(&fat_bytes);
    }

    let write_run = |buf: &mut [u8], run: &[u32], payload: &[u8]| {
        for (i, &c) in run.iter().enumerate() {
            let s = i * prep.cluster_bytes;
            if s >= payload.len() {
                break;
            }
            let e = (s + prep.cluster_bytes).min(payload.len());
            let off = (prep.data_start as usize) + ((c - 2) as usize) * prep.cluster_bytes;
            buf[off..off + (e - s)].copy_from_slice(&payload[s..e]);
        }
    };

    for &d in &prep.dir_order {
        let parent_cluster = if d == 0 {
            None
        } else {
            let pidx = prep.nodes[d].parent.unwrap_or(0);
            Some(if pidx == 0 {
                0
            } else {
                prep.nodes[pidx].cluster
            })
        };
        let vol_lbl = if d == 0 && write_vol_label_entry {
            Some(label)
        } else {
            None
        };
        let bytes = dir_bytes(&prep.nodes, d, parent_cluster, prep.stamp, vol_lbl);
        write_run(&mut buf, &prep.nodes[d].run, &bytes);
    }
    for &fidx in &prep.file_indices {
        write_run(&mut buf, &prep.nodes[fidx].run, &prep.nodes[fidx].data);
    }

    Ok(buf)
}

/// Parsed FAT32 BPB metadata returned by [`Fat32Reader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fat32Boot {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved: u16,
    pub fats: u8,
    pub fat_sectors: u32,
    pub total_sectors: u32,
    pub root_cluster: u32,
    pub clusters: u32,
}

/// Pure-Rust FAT32 + VFAT LFN reader used for `--verify` readback and unit testing.
#[derive(Debug)]
pub struct Fat32Reader<'a> {
    vol: &'a [u8],
    pub boot: Fat32Boot,
    data_start: usize,
    fat: Vec<u32>,
}

impl<'a> Fat32Reader<'a> {
    pub fn new(vol: &'a [u8]) -> BuildResult<Self> {
        if vol.len() < 8 * (SECTOR as usize) {
            return Err(BuildError::msg("FAT32 volume too small"));
        }
        let s = &vol[0..512];
        if s[510..512] != MBR_SIGNATURE {
            return Err(BuildError::msg("ESP boot sector lacks 0x55AA"));
        }
        if &s[82..90] != b"FAT32   " {
            return Err(BuildError::msg("ESP boot sector is not FAT32"));
        }
        let bps = u16::from_le_bytes([s[11], s[12]]);
        let spc = s[13];
        let reserved = u16::from_le_bytes([s[14], s[15]]);
        let fats = s[16];
        let rootent = u16::from_le_bytes([s[17], s[18]]);
        let total = u32::from_le_bytes(s[32..36].try_into().unwrap());
        let fat_sectors = u32::from_le_bytes(s[36..40].try_into().unwrap());
        let root = u32::from_le_bytes(s[44..48].try_into().unwrap());
        let fsinfo = u16::from_le_bytes([s[48], s[49]]);
        let backup = u16::from_le_bytes([s[50], s[51]]);

        if bps != SECTOR as u16
            || rootent != 0
            || fats < 1
            || spc == 0
            || !spc.is_power_of_two()
            || fat_sectors == 0
            || root < 2
            || reserved < 7
        {
            return Err(BuildError::msg("ESP BPB is not a valid FAT32 layout"));
        }
        let total_fat_sectors = u32::from(fats)
            .checked_mul(fat_sectors)
            .ok_or_else(|| BuildError::msg("ESP FAT32 FAT size overflow"))?;
        let data_start_sectors = u32::from(reserved)
            .checked_add(total_fat_sectors)
            .ok_or_else(|| BuildError::msg("ESP FAT32 data start overflow"))?;
        let data_sectors = total
            .checked_sub(data_start_sectors)
            .ok_or_else(|| BuildError::msg("ESP FAT32 total_sectors smaller than header + FATs"))?;
        let data_start = (data_start_sectors as usize)
            .checked_mul(512)
            .ok_or_else(|| BuildError::msg("ESP FAT32 data_start byte offset overflow"))?;
        let total_bytes = (total as usize)
            .checked_mul(512)
            .ok_or_else(|| BuildError::msg("ESP FAT32 total byte size overflow"))?;
        if total_bytes > vol.len() || data_start > vol.len() {
            return Err(BuildError::msg(
                "ESP FAT32 geometry extends beyond volume length",
            ));
        }
        let clusters = data_sectors / u32::from(spc);
        if !(MIN_FAT32_CLUSTERS..=0x0FFF_FFF5).contains(&clusters) {
            return Err(BuildError::msg(format!(
                "ESP has {clusters} clusters, which is not a valid FAT32 cluster count"
            )));
        }
        let max_cluster = u64::from(clusters) + 2;
        let fat_entries = (u64::from(fat_sectors) * u64::from(bps)) / 4;
        if fat_entries < max_cluster {
            return Err(BuildError::msg(format!(
                "ESP FAT32 FAT holds {fat_entries} entries, fewer than required {max_cluster}"
            )));
        }
        let cluster_bytes = (spc as usize) * 512;
        let data_end = (clusters as usize)
            .checked_mul(cluster_bytes)
            .and_then(|n| data_start.checked_add(n))
            .ok_or_else(|| BuildError::msg("ESP FAT32 data region size overflow"))?;
        if data_end > vol.len() {
            return Err(BuildError::msg(
                "ESP FAT32 data region extends beyond image length",
            ));
        }
        if u64::from(root) < 2 || u64::from(root) >= max_cluster {
            return Err(BuildError::msg(format!(
                "ESP FAT32 root cluster {root} is out of bounds (expected 2..{max_cluster})"
            )));
        }
        if fsinfo != 1 || backup != 6 {
            return Err(BuildError::msg(
                "ESP FSInfo or backup boot sector location is wrong",
            ));
        }
        if vol[6 * 512..7 * 512] != vol[0..512] {
            return Err(BuildError::msg(
                "ESP backup boot sector differs from primary",
            ));
        }
        let fat1_start = (reserved as usize)
            .checked_mul(512)
            .ok_or_else(|| BuildError::msg("ESP FAT1 offset overflow"))?;
        let fat_len = (fat_sectors as usize)
            .checked_mul(512)
            .ok_or_else(|| BuildError::msg("ESP FAT length overflow"))?;
        let fat1_end = fat1_start
            .checked_add(fat_len)
            .ok_or_else(|| BuildError::msg("ESP FAT1 end overflow"))?;
        if fat1_end > vol.len() {
            return Err(BuildError::msg("ESP FAT1 extends beyond volume length"));
        }
        let fat1 = &vol[fat1_start..fat1_end];
        if fats >= 2 {
            let fat2_end = fat1_end
                .checked_add(fat_len)
                .ok_or_else(|| BuildError::msg("ESP FAT2 end overflow"))?;
            if fat2_end > vol.len() {
                return Err(BuildError::msg("ESP FAT2 extends beyond volume length"));
            }
            let fat2 = &vol[fat1_end..fat2_end];
            if fat1 != fat2 {
                return Err(BuildError::msg("ESP FAT copies differ"));
            }
        }
        let mut fat = Vec::with_capacity(fat1.len() / 4);
        for chunk in fat1.as_chunks::<4>().0 {
            fat.push(u32::from_le_bytes(*chunk));
        }
        if fat.len() < 2 || (fat[0] & 0x0FFF_FFFF) != 0x0FFF_FFF8 {
            return Err(BuildError::msg("ESP FAT[0] media marker is wrong"));
        }
        let fs_sig = u32::from_le_bytes(vol[512..516].try_into().unwrap());
        if fs_sig != 0x4161_5252 {
            return Err(BuildError::msg("ESP FSInfo lead signature is wrong"));
        }
        Ok(Self {
            vol,
            boot: Fat32Boot {
                bytes_per_sector: bps,
                sectors_per_cluster: spc,
                reserved,
                fats,
                fat_sectors,
                total_sectors: total,
                root_cluster: root,
                clusters,
            },
            data_start,
            fat,
        })
    }

    fn cluster_bytes(&self, cluster: u32) -> BuildResult<&[u8]> {
        let max_valid = self.boot.clusters.saturating_add(2);
        if cluster < 2 || cluster >= max_valid {
            return Err(BuildError::msg(format!(
                "FAT32 cluster {cluster} out of valid range (2..{max_valid})"
            )));
        }
        let size = (self.boot.sectors_per_cluster as usize) * 512;
        let offset = ((cluster - 2) as usize)
            .checked_mul(size)
            .and_then(|n| self.data_start.checked_add(n))
            .ok_or_else(|| BuildError::msg("FAT32 cluster byte offset overflow"))?;
        let end = offset
            .checked_add(size)
            .ok_or_else(|| BuildError::msg("FAT32 cluster end offset overflow"))?;
        if end > self.vol.len() {
            return Err(BuildError::msg(format!(
                "FAT32 cluster {cluster} ({offset}..{end}) lies outside volume ({})",
                self.vol.len()
            )));
        }
        Ok(&self.vol[offset..end])
    }

    fn chain(&self, first: u32) -> BuildResult<Vec<u32>> {
        let max_cluster = u64::from(self.boot.clusters) + 2;
        if u64::from(first) < 2 || u64::from(first) >= max_cluster {
            return Err(BuildError::msg(format!(
                "FAT32 invalid starting cluster {first:#x} (expected 2..{max_cluster:#x})"
            )));
        }
        let mut run = Vec::new();
        let mut visited = std::collections::BTreeSet::new();
        let mut cluster = first;
        loop {
            if u64::from(cluster) < 2
                || u64::from(cluster) >= max_cluster
                || (cluster as usize) >= self.fat.len()
            {
                return Err(BuildError::msg(format!(
                    "FAT32 cluster chain index {cluster:#x} out of bounds (expected 2..{max_cluster:#x})"
                )));
            }
            if !visited.insert(cluster) {
                return Err(BuildError::msg(format!(
                    "FAT32 cluster chain loops at cluster {cluster}"
                )));
            }
            run.push(cluster);
            let next = self.fat[cluster as usize] & 0x0FFF_FFFF;
            if (0x0FFF_FFF8..=0x0FFF_FFFF).contains(&next) {
                break;
            }
            if next == 0x0FFF_FFF7 {
                return Err(BuildError::msg(format!(
                    "FAT32 cluster chain encountered bad cluster marker at cluster {cluster}"
                )));
            }
            if u64::from(next) < 2 || u64::from(next) >= max_cluster {
                return Err(BuildError::msg(format!(
                    "FAT32 cluster chain next entry {next:#x} at cluster {cluster} is invalid"
                )));
            }
            cluster = next;
        }
        Ok(run)
    }

    fn entries(&self, first: u32) -> BuildResult<Vec<(String, u8, u32, u32)>> {
        let mut raw = Vec::new();
        for c in self.chain(first)? {
            raw.extend_from_slice(self.cluster_bytes(c)?);
        }
        let mut found = Vec::new();
        let mut lfn: BTreeMap<u8, Vec<u16>> = BTreeMap::new();
        for rec in raw.as_chunks::<32>().0 {
            if rec[0] == 0 {
                break;
            }
            if rec[0] == 0xE5 {
                lfn.clear();
                continue;
            }
            let attr = rec[11];
            if attr == 0x0F {
                let order = rec[0] & 0x1F;
                let mut units = Vec::with_capacity(13);
                for i in 0..5 {
                    units.push(u16::from_le_bytes([rec[1 + i * 2], rec[2 + i * 2]]));
                }
                for i in 0..6 {
                    units.push(u16::from_le_bytes([rec[14 + i * 2], rec[15 + i * 2]]));
                }
                for i in 0..2 {
                    units.push(u16::from_le_bytes([rec[28 + i * 2], rec[29 + i * 2]]));
                }
                lfn.insert(order, units);
                continue;
            }
            if (attr & 0x08) != 0 {
                // Volume label entry.
                lfn.clear();
                continue;
            }
            let name = if !lfn.is_empty() {
                let mut all_units = Vec::new();
                for units in lfn.values() {
                    for &u in units {
                        if u == 0 || u == 0xFFFF {
                            break;
                        }
                        all_units.push(u);
                    }
                }
                String::from_utf16_lossy(&all_units)
            } else {
                let base = String::from_utf8_lossy(&rec[0..8]).trim_end().to_string();
                let ext = String::from_utf8_lossy(&rec[8..11]).trim_end().to_string();
                if ext.is_empty() {
                    base
                } else {
                    format!("{base}.{ext}")
                }
            };
            lfn.clear();
            let hi = u16::from_le_bytes([rec[20], rec[21]]) as u32;
            let lo = u16::from_le_bytes([rec[26], rec[27]]) as u32;
            let cluster = (hi << 16) | lo;
            let size = u32::from_le_bytes(rec[28..32].try_into().unwrap());
            found.push((name, attr, cluster, size));
        }
        Ok(found)
    }

    pub fn read(&self, path: &str) -> BuildResult<Vec<u8>> {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return Err(BuildError::msg("empty ESP path"));
        }
        let mut node_cluster = self.boot.root_cluster;
        for (depth, &part) in parts.iter().enumerate() {
            let entries = self.entries(node_cluster)?;
            let matched = entries
                .into_iter()
                .find(|(n, _, _, _)| n.eq_ignore_ascii_case(part) && n != "." && n != "..")
                .ok_or_else(|| BuildError::msg(format!("ESP has no {path} (missing {part})")))?;
            let (_name, attr, cluster, size) = matched;
            let is_last = depth + 1 == parts.len();
            if !is_last && (attr & 0x10) == 0 {
                return Err(BuildError::msg(format!(
                    "ESP path {path}: {part} is not a directory"
                )));
            }
            if is_last {
                if (attr & 0x10) != 0 {
                    return Err(BuildError::msg(format!("ESP path {path} is a directory")));
                }
                if size == 0 {
                    return Ok(Vec::new());
                }
                let mut data = Vec::new();
                for c in self.chain(cluster)? {
                    data.extend_from_slice(self.cluster_bytes(c)?);
                }
                if data.len() < size as usize {
                    return Err(BuildError::msg(format!(
                        "FAT32 file {path} cluster chain ended prematurely: got {} bytes, expected at least {size}",
                        data.len()
                    )));
                }
                data.truncate(size as usize);
                return Ok(data);
            }
            node_cluster = cluster;
        }
        Err(BuildError::msg("empty path"))
    }
}

/// Build a spec-compliant FAT16 EFI System Partition image for El Torito `efiboot.img`.
pub fn build_fat16_efi_img(
    files: &BTreeMap<String, Vec<u8>>,
    size_mib: u64,
) -> BuildResult<Vec<u8>> {
    let bps: usize = 512;
    let spc: usize = 2;
    let cluster_bytes = bps * spc;
    let reserved: usize = 1;
    let num_fats: usize = 2;
    let root_entries: usize = 512;
    let root_sectors = (root_entries * 32) / bps;
    let total_sectors = (size_mib as usize) * 2048;
    let fat_sectors: usize = 32;
    let data_start = reserved + num_fats * fat_sectors + root_sectors;
    let max_clusters = (total_sectors - data_start) / spc;
    if !(4085..65525).contains(&max_clusters) {
        return Err(BuildError::msg(format!(
            "FAT16 cluster count out of range: {max_clusters}"
        )));
    }

    let mut img = vec![0u8; total_sectors * bps];
    img[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    img[3..11].copy_from_slice(b"KIRIISO ");
    img[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
    img[13] = spc as u8;
    img[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
    img[16] = num_fats as u8;
    img[17..19].copy_from_slice(&(root_entries as u16).to_le_bytes());
    let tot16: u16 = if total_sectors < 65536 {
        total_sectors as u16
    } else {
        0
    };
    img[19..21].copy_from_slice(&tot16.to_le_bytes());
    img[21] = 0xF8;
    img[22..24].copy_from_slice(&(fat_sectors as u16).to_le_bytes());
    img[24..26].copy_from_slice(&32u16.to_le_bytes());
    img[26..28].copy_from_slice(&64u16.to_le_bytes());
    img[28..32].copy_from_slice(&0u32.to_le_bytes());
    let tot32: u32 = if total_sectors < 65536 {
        0
    } else {
        total_sectors as u32
    };
    img[32..36].copy_from_slice(&tot32.to_le_bytes());
    img[36] = 0x80;
    img[38] = 0x29;
    img[39..43].copy_from_slice(&0x4B49_5249u32.to_le_bytes());
    img[43..54].copy_from_slice(b"KIRI_EFI   ");
    img[54..62].copy_from_slice(b"FAT16   ");
    img[510..512].copy_from_slice(&MBR_SIGNATURE);

    let mut fat = vec![0u16; fat_sectors * bps / 2];
    fat[0] = 0xFFF8;
    fat[1] = 0xFFFF;
    let mut next_cluster: usize = 2;

    enum TreeEntry {
        Dir(BTreeMap<String, TreeEntry>),
        File(Vec<u8>),
    }

    let mut root: BTreeMap<String, TreeEntry> = BTreeMap::new();
    for (rel, data) in files {
        let parts: Vec<&str> = rel
            .trim_matches('/')
            .split('/')
            .filter(|p| !p.is_empty())
            .collect();
        if parts.is_empty() {
            continue;
        }
        let mut cur = &mut root;
        for &d in &parts[..parts.len() - 1] {
            let entry = cur
                .entry(d.to_string())
                .or_insert_with(|| TreeEntry::Dir(BTreeMap::new()));
            match entry {
                TreeEntry::Dir(map) => cur = map,
                TreeEntry::File(_) => {
                    return Err(BuildError::msg(format!("FAT16 path conflict at {rel}")));
                }
            }
        }
        cur.insert(
            parts[parts.len() - 1].to_string(),
            TreeEntry::File(data.clone()),
        );
    }

    fn fat16_short_name(name: &str) -> [u8; 11] {
        let (stem, ext) = match name.rsplit_once('.') {
            Some((s, e)) => (s, e),
            None => (name, ""),
        };
        let mut out = [b' '; 11];
        for (i, b) in stem.to_ascii_uppercase().bytes().take(8).enumerate() {
            out[i] = b;
        }
        for (i, b) in ext.to_ascii_uppercase().bytes().take(3).enumerate() {
            out[8 + i] = b;
        }
        out
    }

    fn make_entry(name83: [u8; 11], attr: u8, cluster: u16, size: u32) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0..11].copy_from_slice(&name83);
        e[11] = attr;
        e[26..28].copy_from_slice(&cluster.to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        e
    }

    struct Fat16Ctx<'a> {
        img: &'a mut [u8],
        fat: &'a mut [u16],
        next_cluster: &'a mut usize,
        max_clusters: usize,
        cluster_bytes: usize,
        data_start: usize,
        bps: usize,
        spc: usize,
        reserved: usize,
        num_fats: usize,
        fat_sectors: usize,
    }

    impl Fat16Ctx<'_> {
        fn alloc_chain(&mut self, data: &[u8]) -> BuildResult<u16> {
            let n_cl = data.len().div_ceil(self.cluster_bytes).max(1);
            let start = *self.next_cluster;
            if start + n_cl >= self.max_clusters + 2 {
                return Err(BuildError::msg("FAT16 efiboot.img out of space"));
            }
            for i in 0..n_cl {
                let c = start + i;
                self.fat[c] = if i + 1 < n_cl { (c + 1) as u16 } else { 0xFFFF };
                let off = (self.data_start + (c - 2) * self.spc) * self.bps;
                let s = i * self.cluster_bytes;
                if s < data.len() {
                    let e = (s + self.cluster_bytes).min(data.len());
                    self.img[off..off + (e - s)].copy_from_slice(&data[s..e]);
                }
            }
            *self.next_cluster += n_cl;
            Ok(start as u16)
        }

        fn write_dir(
            &mut self,
            node: &BTreeMap<String, TreeEntry>,
            parent_cluster: u16,
            is_root: bool,
        ) -> BuildResult<u16> {
            let mut entries = Vec::new();
            let my_cluster = if is_root {
                0
            } else {
                let c = self.alloc_chain(&vec![0u8; self.cluster_bytes])?;
                entries.extend_from_slice(&make_entry(*b".          ", 0x10, c, 0));
                entries.extend_from_slice(&make_entry(*b"..         ", 0x10, parent_cluster, 0));
                c
            };
            for (name, val) in node {
                match val {
                    TreeEntry::Dir(sub) => {
                        let sub_cl = self.write_dir(sub, my_cluster, false)?;
                        entries.extend_from_slice(&make_entry(
                            fat16_short_name(name),
                            0x10,
                            sub_cl,
                            0,
                        ));
                    }
                    TreeEntry::File(data) => {
                        let f_cl = if data.is_empty() {
                            0
                        } else {
                            self.alloc_chain(data)?
                        };
                        entries.extend_from_slice(&make_entry(
                            fat16_short_name(name),
                            0x20,
                            f_cl,
                            data.len() as u32,
                        ));
                    }
                }
            }
            if is_root {
                let root_off = (self.reserved + self.num_fats * self.fat_sectors) * self.bps;
                self.img[root_off..root_off + entries.len()].copy_from_slice(&entries);
            } else {
                if entries.len() > self.cluster_bytes {
                    return Err(BuildError::msg("FAT16 directory exceeds 1 cluster"));
                }
                let off = (self.data_start + ((my_cluster as usize) - 2) * self.spc) * self.bps;
                self.img[off..off + entries.len()].copy_from_slice(&entries);
            }
            Ok(my_cluster)
        }
    }

    let mut ctx = Fat16Ctx {
        img: &mut img,
        fat: &mut fat,
        next_cluster: &mut next_cluster,
        max_clusters,
        cluster_bytes,
        data_start,
        bps,
        spc,
        reserved,
        num_fats,
        fat_sectors,
    };
    ctx.write_dir(&root, 0, true)?;

    let mut fat_bytes = Vec::with_capacity(fat.len() * 2);
    for &entry in &fat {
        fat_bytes.extend_from_slice(&entry.to_le_bytes());
    }
    for fi in 0..num_fats {
        let foff = (reserved + fi * fat_sectors) * bps;
        img[foff..foff + fat_bytes.len()].copy_from_slice(&fat_bytes);
    }
    Ok(img)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fat32_write_and_read_with_vfat_lfn() {
        let mut files = BTreeMap::new();
        files.insert("EFI/BOOT/BOOTX64.EFI".to_string(), b"MZ-efi-stub".to_vec());
        files.insert(
            "boot/limine/limine.conf".to_string(),
            b"timeout: 2\n".to_vec(),
        );
        files.insert(
            "kiri/slot-a/initramfs.cpio.gz".to_string(),
            vec![0xAB; 4096],
        );

        let vol = make_fat32_bytes(40 * MIB, &files, "KIRI_BOOT", true).unwrap();
        let reader = Fat32Reader::new(&vol).unwrap();
        assert_eq!(reader.read("EFI/BOOT/BOOTX64.EFI").unwrap(), b"MZ-efi-stub");
        assert_eq!(
            reader.read("boot/limine/limine.conf").unwrap(),
            b"timeout: 2\n"
        );
        assert_eq!(
            reader.read("kiri/slot-a/initramfs.cpio.gz").unwrap(),
            vec![0xAB; 4096]
        );
        assert!(reader.read("does/not/exist").is_err());
    }

    #[test]
    fn fat16_efi_img_has_valid_bpb_and_signature() {
        let mut files = BTreeMap::new();
        files.insert("EFI/BOOT/BOOTAA64.EFI".to_string(), b"MZ-shim".to_vec());
        files.insert("EFI/BOOT/grub.cfg".to_string(), b"set timeout=2\n".to_vec());
        let img = build_fat16_efi_img(&files, 8).unwrap();
        assert_eq!(img.len(), 8 * 1024 * 1024);
        assert_eq!(&img[54..62], b"FAT16   ");
        assert_eq!(&img[510..512], &[0x55, 0xAA]);
    }

    #[test]
    fn malformed_fat32_bpb_rejected_without_panic() {
        let mut files = BTreeMap::new();
        files.insert("test.txt".to_string(), b"hello".to_vec());
        let good = make_fat32_bytes(40 * MIB, &files, "TEST", false).unwrap();

        let mutate_boot = |patch: &dyn Fn(&mut [u8])| -> Vec<u8> {
            let mut bad = good.clone();
            patch(&mut bad[0..512]);
            let copy = bad[0..512].to_vec();
            bad[6 * 512..7 * 512].copy_from_slice(&copy);
            bad
        };

        // Non-power-of-two sectors_per_cluster
        let bad_spc = mutate_boot(&|b| b[13] = 3);
        assert!(Fat32Reader::new(&bad_spc).is_err());

        // Zero num_fats
        let bad_fats = mutate_boot(&|b| b[16] = 0);
        assert!(Fat32Reader::new(&bad_fats).is_err());

        // Zero fat_sz32
        let bad_fatsz = mutate_boot(&|b| b[36..40].copy_from_slice(&0u32.to_le_bytes()));
        assert!(Fat32Reader::new(&bad_fatsz).is_err());

        // root_clus < 2
        let bad_root = mutate_boot(&|b| b[44..48].copy_from_slice(&1u32.to_le_bytes()));
        assert!(Fat32Reader::new(&bad_root).is_err());

        // total_sectors larger than volume buffer
        let bad_total = mutate_boot(&|b| b[32..36].copy_from_slice(&u32::MAX.to_le_bytes()));
        assert!(Fat32Reader::new(&bad_total).is_err());

        // Out-of-bounds FAT chain cluster index in FAT table
        let mut bad_chain = good.clone();
        let fat1_off = 32 * 512;
        let fat_sz = u32::from_le_bytes(bad_chain[36..40].try_into().unwrap()) as usize * 512;
        // Cluster 2 (root dir) points to out-of-bounds cluster 0x0500_0000
        bad_chain[fat1_off + 8..fat1_off + 12].copy_from_slice(&0x0500_0000u32.to_le_bytes());
        bad_chain[fat1_off + fat_sz + 8..fat1_off + fat_sz + 12]
            .copy_from_slice(&0x0500_0000u32.to_le_bytes());
        let reader = Fat32Reader::new(&bad_chain).unwrap();
        assert!(reader.read("test.txt").is_err());
    }

    #[test]
    fn fat32_rejects_undersized_fat_and_invalid_or_truncated_file_chains() {
        let mut files = BTreeMap::new();
        files.insert("payload.bin".to_string(), vec![0x42u8; 1024]);
        let good = make_fat32_bytes(40 * MIB, &files, "TEST", false).unwrap();

        // 1. A 1-sector FAT with matching FAT1 & FAT2 copies cannot address 65k+ clusters -> must fail Fat32Reader::new.
        let mut one_sec_fat = good.clone();
        one_sec_fat[36..40].copy_from_slice(&1u32.to_le_bytes());
        let boot_copy = one_sec_fat[0..512].to_vec();
        one_sec_fat[6 * 512..7 * 512].copy_from_slice(&boot_copy);
        let fat1_off = 32 * 512;
        let fat1_sector = one_sec_fat[fat1_off..fat1_off + 512].to_vec();
        // Make FAT2 match FAT1 immediately after the 1-sector FAT1.
        one_sec_fat[fat1_off + 512..fat1_off + 1024].copy_from_slice(&fat1_sector);
        assert!(
            Fat32Reader::new(&one_sec_fat).is_err(),
            "1-sector FAT with matching copies must fail Fat32Reader::new"
        );

        // Locate payload.bin directory entry in root directory cluster.
        let reader = Fat32Reader::new(&good).unwrap();
        let root_off = reader.data_start;
        let cluster_size = usize::from(reader.boot.sectors_per_cluster) * 512;
        let mut entry_offset = None;
        for off in (root_off..root_off + cluster_size).step_by(32) {
            let rec = &good[off..off + 32];
            if rec[0] == 0 {
                break;
            }
            if rec[11] != 0x0F
                && (rec[11] & 0x18) == 0
                && u32::from_le_bytes(rec[28..32].try_into().unwrap()) == 1024
            {
                entry_offset = Some(off);
                break;
            }
        }
        let ent_off = entry_offset.expect("locate PAYLOAD directory entry");
        let orig_hi = u16::from_le_bytes([good[ent_off + 20], good[ent_off + 21]]) as u32;
        let orig_lo = u16::from_le_bytes([good[ent_off + 26], good[ent_off + 27]]) as u32;
        let orig_cluster = (orig_hi << 16) | orig_lo;

        // 2. Starting clusters 0, 1, 0x0FFF_FFF7 (bad), and 0xFFFF_FFFF on a 1,024-byte file all return Err.
        for bad_start in [0u32, 1u32, 0x0FFF_FFF7u32, 0xFFFF_FFFFu32] {
            let mut img = good.clone();
            let hi = ((bad_start >> 16) & 0xFFFF) as u16;
            let lo = (bad_start & 0xFFFF) as u16;
            img[ent_off + 20..ent_off + 22].copy_from_slice(&hi.to_le_bytes());
            img[ent_off + 26..ent_off + 28].copy_from_slice(&lo.to_le_bytes());
            let r = Fat32Reader::new(&img).unwrap();
            assert!(
                r.read("payload.bin").is_err(),
                "non-empty file with starting cluster {bad_start:#x} must fail"
            );
        }

        // 3. Chain terminating prematurely before file_size bytes returns Err.
        let mut truncated = good.clone();
        let fat_sz_bytes = u32::from_le_bytes(truncated[36..40].try_into().unwrap()) as usize * 512;
        let cl_off = (orig_cluster as usize) * 4;
        // Force EOC on the first cluster while declaring size = 1024 (> 1 cluster of 512 B).
        truncated[fat1_off + cl_off..fat1_off + cl_off + 4]
            .copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        truncated[fat1_off + fat_sz_bytes + cl_off..fat1_off + fat_sz_bytes + cl_off + 4]
            .copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        let r_trunc = Fat32Reader::new(&truncated).unwrap();
        assert!(
            r_trunc.read("payload.bin").is_err(),
            "chain shorter than file_size must fail"
        );

        // 4. Free (0), reserved (1), bad (0x0FFF_FFF7), and cyclic next-cluster entries all fail.
        for bad_next in [0u32, 1u32, 0x0FFF_FFF7u32, orig_cluster] {
            let mut img = good.clone();
            img[fat1_off + cl_off..fat1_off + cl_off + 4].copy_from_slice(&bad_next.to_le_bytes());
            img[fat1_off + fat_sz_bytes + cl_off..fat1_off + fat_sz_bytes + cl_off + 4]
                .copy_from_slice(&bad_next.to_le_bytes());
            let r = Fat32Reader::new(&img).unwrap();
            assert!(
                r.read("payload.bin").is_err(),
                "invalid next-cluster entry {bad_next:#x} must fail"
            );
        }
    }
}
