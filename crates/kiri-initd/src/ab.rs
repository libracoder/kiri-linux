//! A/B immutable root slot manager with watchdog rollback (Pillar 3).
//!
//! Slots are discovered by GPT partition label (`KIRI_BOOT` mounted at `/boot/kiri`, optional
//! `ROOT_A`/`KIRI_ROOT_A` and `ROOT_B`/`KIRI_ROOT_B` raw root partitions, and `KIRI_STATE`). The
//! metadata in `boot.json` says which slot is active, which one was last confirmed good, and how
//! many boots the active slot has had without a confirmation.
//!
//! A trial upgrade stages the new image into the standby slot and makes it active with
//! `trial_active = true`. Every boot of a trial counts one attempt. When the attempt budget is spent
//! before the node confirms the trial, `on_boot` falls back to the committed slot on its own, so a
//! broken image cannot keep the node down.
//!
//! The manager is pure logic plus file I/O, so it builds and tests on every platform. Only the
//! PID 1 pieces (mounting root slots, writing block devices, rebooting) touch Linux system calls.

use kiri_node_proto::Slot;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

/// Name of the metadata file inside the boot directory.
pub const BOOT_JSON: &str = "boot.json";
/// Where the active root slot is mounted read-only while the node runs.
pub const ROOT_SLOT_MOUNT: &str = "/run/kiri/root-slot";
/// One line naming the OS build baked into the running initramfs, e.g. `Kiri Linux 0.2.1`.
pub const OS_VERSION_FILE: &str = "/etc/kiri/os-version";

/// Persistent A/B state, stored as `boot.json` in the boot partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootMeta {
    pub active_slot: Slot,
    pub committed_slot: Slot,
    pub trial_active: bool,
    pub boot_attempts: u32,
    pub max_attempts: u32,
    pub slot_a_image: String,
    pub slot_b_image: String,
    pub slot_a_sha256: String,
    pub slot_b_sha256: String,
}

impl BootMeta {
    fn fresh(default_image: &str) -> Self {
        Self {
            active_slot: Slot::A,
            committed_slot: Slot::A,
            trial_active: false,
            boot_attempts: 0,
            max_attempts: 1,
            slot_a_image: default_image.to_string(),
            slot_b_image: String::new(),
            slot_a_sha256: String::new(),
            slot_b_sha256: String::new(),
        }
    }
}

/// Record written next to `boot.json` when an upgrade is staged, so the staged image can be
/// identified after a reboot even if `boot.json` is later replaced.
#[derive(Debug, Serialize)]
struct StagedRecord {
    slot: Slot,
    oci_ref: String,
    sha256: String,
    bytes: u64,
}

#[derive(Debug)]
pub struct AbManager {
    boot_dir: PathBuf,
    meta: BootMeta,
    root_slot_mounted: bool,
    rolled_back_on_boot: bool,
}

impl AbManager {
    /// Loads `<boot_dir>/boot.json`, or creates a committed Slot A record when none exists or the
    /// file cannot be parsed. A new or repaired record is persisted atomically before returning.
    pub fn load_or_init(boot_dir: PathBuf, default_image: &str) -> Self {
        if let Err(e) = fs::create_dir_all(&boot_dir) {
            eprintln!("ab: cannot create {}: {e}", boot_dir.display());
        }
        let path = boot_dir.join(BOOT_JSON);
        let meta = match fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<BootMeta>(&bytes) {
                Ok(meta) => meta,
                Err(e) => {
                    eprintln!("ab: {} is unreadable ({e}), reinitialising to slot A", path.display());
                    let meta = BootMeta::fresh(default_image);
                    persist_or_log(&boot_dir, &meta);
                    meta
                }
            },
            Err(_) => {
                let meta = BootMeta::fresh(default_image);
                persist_or_log(&boot_dir, &meta);
                meta
            }
        };
        Self { boot_dir, meta, root_slot_mounted: false, rolled_back_on_boot: false }
    }

    /// Runs the watchdog for this boot, then mounts the active root slot read-only (PID 1 only).
    ///
    /// Returns `true` when the trial was rolled back by this call. An unconfirmed trial counts one
    /// attempt per boot. Once the budget is spent, the committed slot becomes active again.
    ///
    /// Under PID 1 the booted slot is read from `kiri.slot=` in `/proc/cmdline` and the running OS
    /// version from `/etc/kiri/os-version`, so the recorded image is what really booted.
    pub fn on_boot(&mut self) -> bool {
        let (booted, os_version) = if platform::is_pid1() {
            let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
            (parse_booted_slot(&cmdline), read_os_version(Path::new(OS_VERSION_FILE)))
        } else {
            (None, None)
        };
        self.on_boot_with(booted, os_version.as_deref())
    }

    /// The watchdog and slot reconciliation behind [`AbManager::on_boot`], with the booted slot
    /// (`kiri.slot=`) and the running OS version passed in, so it can be tested off PID 1.
    pub fn on_boot_with(&mut self, booted_slot: Option<Slot>, os_version: Option<&str>) -> bool {
        self.rolled_back_on_boot = false;
        if self.meta.trial_active
            && let Some(booted) = booted_slot
            && booted != self.meta.active_slot
        {
            // GRUB fell back to the other entry: the trial kernel never reached PID 1.
            let mut next = self.meta.clone();
            next.active_slot = booted;
            next.trial_active = false;
            next.boot_attempts = 0;
            self.commit_lossy(next);
            self.rolled_back_on_boot = true;
            eprintln!("ab: firmware booted slot {booted:?} instead of trial slot -> trial abandoned, slot {booted:?} active");
            self.sync_boot_loader(booted);
        } else if self.meta.trial_active {
            if self.meta.boot_attempts >= self.meta.max_attempts {
                let target = self.meta.committed_slot;
                let mut next = self.meta.clone();
                next.active_slot = target;
                next.trial_active = false;
                next.boot_attempts = 0;
                self.commit_lossy(next);
                self.rolled_back_on_boot = true;
                eprintln!("ab: trial boot exceeded max attempts -> rolled back to slot {target:?}");
                self.sync_boot_loader(target);
            } else {
                let mut next = self.meta.clone();
                next.boot_attempts += 1;
                eprintln!(
                    "ab: trial boot attempt {}/{} on slot {:?}",
                    next.boot_attempts, next.max_attempts, next.active_slot
                );
                self.commit_lossy(next);
            }
        } else if let Some(booted) = booted_slot
            && booted != self.meta.active_slot
        {
            // Someone picked the other entry by hand: record the truth, keep the committed slot.
            eprintln!("ab: booted slot {booted:?} but boot.json says {:?}; recording the booted slot as active", self.meta.active_slot);
            let mut next = self.meta.clone();
            next.active_slot = booted;
            self.commit_lossy(next);
        }

        if let (Some(booted), Some(version)) = (booted_slot, os_version.map(str::trim))
            && booted == self.meta.active_slot
            && !version.is_empty()
            && self.active_image() != version
        {
            let mut next = self.meta.clone();
            match booted {
                Slot::A => next.slot_a_image = version.to_string(),
                Slot::B => next.slot_b_image = version.to_string(),
            }
            eprintln!("ab: slot {booted:?} is running {version} (from {OS_VERSION_FILE})");
            self.commit_lossy(next);
        }
        self.mount_active_root();
        self.rolled_back_on_boot
    }

    /// Directory that holds `boot.json` and, on UEFI disks, the slot files and `grub.cfg`.
    pub fn boot_dir(&self) -> &Path {
        &self.boot_dir
    }

    /// Records the real SHA-256 of the release bundle flashed into `slot`.
    pub fn record_bundle_digest(&mut self, slot: Slot, sha256: &str) -> Result<(), String> {
        let mut next = self.meta.clone();
        match slot {
            Slot::A => next.slot_a_sha256 = sha256.to_ascii_lowercase(),
            Slot::B => next.slot_b_sha256 = sha256.to_ascii_lowercase(),
        }
        self.store(next)
    }

    /// Points the boot loader at `active` (fallback: the other slot) when this boot directory has
    /// a GRUB or systemd-boot layout. Errors are logged: the metadata change already happened.
    fn sync_boot_loader(&self, active: Slot) {
        if !boot_loader_present(&self.boot_dir) {
            return;
        }
        match write_grub_slot_config(&self.boot_dir, active, active.other(), "") {
            Ok(()) => eprintln!("ab: boot loader now defaults to slot {active:?}"),
            Err(e) => eprintln!("ab: could not point boot loader at slot {active:?}: {e}"),
        }
    }

    pub fn active_slot(&self) -> Slot {
        self.meta.active_slot
    }

    pub fn active_image(&self) -> &str {
        match self.meta.active_slot {
            Slot::A => &self.meta.slot_a_image,
            Slot::B => &self.meta.slot_b_image,
        }
    }

    pub fn is_trial(&self) -> bool {
        self.meta.trial_active
    }

    pub fn is_root_slot_mounted(&self) -> bool {
        self.root_slot_mounted
    }

    pub fn rolled_back_on_boot(&self) -> bool {
        self.rolled_back_on_boot
    }

    pub fn meta(&self) -> &BootMeta {
        &self.meta
    }

    /// Block device that holds the root image for `slot`, discovered strictly by GPT partition
    /// label (`ROOT_A`/`KIRI_ROOT_A` and `ROOT_B`/`KIRI_ROOT_B`). Returns `None` on 3-partition
    /// cloud/installer layouts (`BIOS_BOOT` + `KIRI_BOOT` + `KIRI_STATE`) or when no matching
    /// label exists, so raw writes can never target the wrong partition number.
    pub fn resolve_slot_device(slot: Slot) -> Option<String> {
        let disks = crate::hw::discover_gpt_partitions();
        match slot {
            Slot::A => disks.root_a,
            Slot::B => disks.root_b,
        }
    }

    /// Validates whether a raw rootfs write for `slot` has a positively discovered target device.
    /// Outside PID 1 (`is_pid1 == false`), ALWAYS returns `Ok(None)` so unit tests and non-PID-1
    /// callers can never overwrite a physical root partition even if `KIRI_ROOT_*` labels exist on
    /// the host. Under PID 1 (`is_pid1 == true`), a missing `ROOT_*` / `KIRI_ROOT_*` partition
    /// fails closed so we never write raw image bytes to a guessed partition number.
    fn resolve_slot_device_for_write(
        discovered: Option<String>,
        is_pid1: bool,
        slot: Slot,
    ) -> Result<Option<String>, String> {
        if !is_pid1 {
            return Ok(None);
        }
        match discovered {
            Some(dev) => Ok(Some(dev)),
            None => {
                let letter = slot_letter(slot).to_ascii_uppercase();
                Err(format!(
                    "cannot write root image for slot {letter}: no ROOT_{letter} or KIRI_ROOT_{letter} GPT partition found"
                ))
            }
        }
    }

    /// Stages a new root image in the standby slot and starts a trial boot on it.
    ///
    /// With `rootfs_image_bytes`, the image is written to the standby partition on Linux only when
    /// running as PID 1 and a matching `ROOT_*` / `KIRI_ROOT_*` GPT partition is positively
    /// discovered; under PID 1 a missing partition returns an error rather than writing to a
    /// guessed partition number. Outside PID 1, only metadata is staged. Without bytes, only the
    /// metadata changes and the digest covers the staged descriptor `kiri-slot:{slot}:{oci_ref}`.
    /// Returns the target slot and the SHA-256 in hex.
    pub fn stage_upgrade(&mut self, oci_ref: &str, rootfs_image_bytes: Option<&[u8]>) -> Result<(Slot, String), String> {
        let target = self.meta.active_slot.other();
        let (sha256, bytes_len) = match rootfs_image_bytes {
            Some(bytes) => (sha256_hex(bytes), bytes.len() as u64),
            None => (sha256_hex(format!("kiri-slot:{target:?}:{oci_ref}").as_bytes()), 0),
        };

        if let Some(bytes) = rootfs_image_bytes {
            let is_pid1 = platform::is_pid1();
            let discovered = if is_pid1 { Self::resolve_slot_device(target) } else { None };
            if let Some(dev) = Self::resolve_slot_device_for_write(discovered, is_pid1, target)? {
                if Path::new(&dev).exists() {
                    platform::write_slot_device(&dev, bytes)?;
                } else {
                    return Err(format!("discovered root slot device {dev} does not exist"));
                }
            }
        }

        let record = StagedRecord { slot: target, oci_ref: oci_ref.to_string(), sha256: sha256.clone(), bytes: bytes_len };
        let record_json = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
        write_atomic(&self.boot_dir.join(format!("staged-{target:?}.json")), &record_json)?;

        let mut next = self.meta.clone();
        next.active_slot = target;
        next.trial_active = true;
        next.boot_attempts = 0;
        match target {
            Slot::A => {
                next.slot_a_image = oci_ref.to_string();
                next.slot_a_sha256 = sha256.clone();
            }
            Slot::B => {
                next.slot_b_image = oci_ref.to_string();
                next.slot_b_sha256 = sha256.clone();
            }
        }
        self.store(next)?;
        Ok((target, sha256))
    }

    /// Commits the active slot as the known-good slot and ends the trial.
    pub fn confirm(&mut self) -> Result<Slot, String> {
        let mut next = self.meta.clone();
        next.committed_slot = next.active_slot;
        next.trial_active = false;
        next.boot_attempts = 0;
        self.store(next)?;
        Ok(self.meta.active_slot)
    }

    /// Switches back to the committed slot, or to the standby slot when the active slot is already
    /// committed. Returns the new active slot and its image reference.
    pub fn rollback(&mut self) -> Result<(Slot, String), String> {
        let target = if self.meta.committed_slot != self.meta.active_slot {
            self.meta.committed_slot
        } else {
            self.meta.active_slot.other()
        };
        let mut next = self.meta.clone();
        next.active_slot = target;
        next.trial_active = false;
        next.boot_attempts = 0;
        self.store(next)?;
        self.sync_boot_loader(target);
        self.remount_active_root();
        Ok((target, self.active_image().to_string()))
    }

    /// Reboots the machine about 250 ms from now so an in-flight response can flush first.
    /// Does nothing unless this process is PID 1.
    pub fn trigger_reboot() {
        platform::reboot_later();
    }

    /// Persists `next` and only then makes it the in-memory state.
    fn store(&mut self, next: BootMeta) -> Result<(), String> {
        persist(&self.boot_dir, &next)?;
        self.meta = next;
        Ok(())
    }

    /// Like `store`, but keeps the in-memory state even when the write fails. The watchdog must
    /// still act for the boot that is running, so the failure is logged rather than returned.
    fn commit_lossy(&mut self, next: BootMeta) {
        persist_or_log(&self.boot_dir, &next);
        self.meta = next;
    }

    fn mount_active_root(&mut self) {
        self.root_slot_mounted = false;
        let slot = self.meta.active_slot;
        let Some(dev) = Self::resolve_slot_device(slot) else {
            return;
        };
        match platform::mount_root_slot(&dev, ROOT_SLOT_MOUNT) {
            Ok(true) => {
                self.root_slot_mounted = true;
                eprintln!("ab: root slot {slot:?} ({dev}) mounted read-only at {ROOT_SLOT_MOUNT}");
            }
            Ok(false) => {}
            Err(e) => eprintln!("ab: root slot {slot:?} ({dev}) not mounted: {e}"),
        }
    }

    fn remount_active_root(&mut self) {
        platform::unmount_root_slot(ROOT_SLOT_MOUNT);
        self.mount_active_root();
    }
}

fn persist(boot_dir: &Path, meta: &BootMeta) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(meta).map_err(|e| e.to_string())?;
    write_atomic(&boot_dir.join(BOOT_JSON), &json)
}

fn persist_or_log(boot_dir: &Path, meta: &BootMeta) {
    if let Err(e) = persist(boot_dir, meta) {
        eprintln!("ab: failed to persist boot metadata: {e}");
    }
}

/// Writes `path.tmp`, syncs it, then renames it over `path`, so a reader never sees a torn file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;

    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp = PathBuf::from(tmp_name);

    let mut file = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    file.write_all(bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    file.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        // Best effort: some filesystems refuse fsync on directories.
        let _ = dir.sync_all();
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------
// Release bundles on KIRI_BOOT: `<boot>/kiri/slot-<a|b>/{vmlinuz|Image, initramfs.cpio.gz}`
// ---------------------------------------------------------------------------------------------

/// Files a release bundle may carry. Anything else is skipped with a log line.
const BUNDLE_ALLOWED_FILES: &[&str] = &["vmlinuz", "Image", "initramfs.cpio.gz", "os-version", "manifest.json"];
/// Kernel file names, in the order the boot loader prefers them.
const KERNEL_FILES: &[&str] = &["vmlinuz", "Image"];
const INITRAMFS_FILE: &str = "initramfs.cpio.gz";
/// Largest single file accepted from a bundle (a k3s-carrying initramfs is well under this).
const BUNDLE_MAX_FILE_BYTES: u64 = 1 << 30;
/// Largest total unpacked size accepted from a bundle.
const BUNDLE_MAX_TOTAL_BYTES: u64 = 2 << 30;
/// Kernel arguments that only make sense for one boot, or that the slot switch rewrites itself.
const STALE_CMDLINE_PREFIXES: &[&str] = &[
    "kiri.slot=",
    "BOOT_IMAGE=",
    "initrd=",
    "kiri.install=",
    "kiri.install_url=",
    "kiri.install_sha256=",
    "kiri.install_force=",
    "kiri.install_reboot=",
];
/// Kernel UEFI GRUB looks for, relative to the ESP root.
pub const GRUB_EFI_CFG: &str = "EFI/BOOT/grub.cfg";
/// BIOS or distro GRUB config, relative to the boot partition root.
pub const GRUB_BIOS_CFG: &str = "boot/grub/grub.cfg";

/// Lower-case letter used in paths and on the kernel command line (`kiri.slot=a`).
pub fn slot_letter(slot: Slot) -> &'static str {
    match slot {
        Slot::A => "a",
        Slot::B => "b",
    }
}

/// Directory that holds the kernel and initramfs of `slot` under `boot_dir`.
pub fn slot_dir(boot_dir: &Path, slot: Slot) -> PathBuf {
    boot_dir.join("kiri").join(format!("slot-{}", slot_letter(slot)))
}

/// Reads `kiri.slot=a|b` from a kernel command line. The last occurrence wins, like the kernel.
pub fn parse_booted_slot(cmdline: &str) -> Option<Slot> {
    let mut found = None;
    for tok in cmdline.split_whitespace() {
        if let Some(v) = tok.strip_prefix("kiri.slot=") {
            found = match v.trim_matches('"').to_ascii_lowercase().as_str() {
                "a" => Some(Slot::A),
                "b" => Some(Slot::B),
                _ => found,
            };
        }
    }
    found
}

/// The first non-empty line of an `os-version` file, trimmed.
pub fn read_os_version(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    text.lines().map(str::trim).find(|l| !l.is_empty()).map(str::to_string)
}

/// Default kernel file name for the architecture this binary was built for.
fn default_kernel_name() -> &'static str {
    if cfg!(target_arch = "aarch64") { "Image" } else { "vmlinuz" }
}

/// What [`install_bundle_to_slot`] put on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleInstallReport {
    pub slot: Slot,
    pub slot_dir: PathBuf,
    /// `vmlinuz` or `Image`.
    pub kernel: String,
    /// Lower-case hex SHA-256 of the compressed bundle.
    pub sha256: String,
    pub bundle_bytes: u64,
    /// File names written into the slot, sorted.
    pub files: Vec<String>,
    /// First line of the bundle's `os-version`, when it has one.
    pub os_version: Option<String>,
}

/// Streams `path` through SHA-256. Returns the lower-case hex digest and the byte count.
pub fn file_sha256_hex(path: &Path) -> Result<(String, u64), String> {
    use std::io::Read;
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
        total += n as u64;
    }
    let hex = ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Ok((hex, total))
}

/// Checks that `path` hashes to `expected_sha256` (64 hex digits, any case). Used for release
/// bundles and for dm-verity root hash files. Returns the digest on a match.
pub fn verify_file_sha256(path: &Path, expected_sha256: &str) -> Result<String, String> {
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("expected SHA-256 must be 64 hex digits (got {expected_sha256:?})"));
    }
    let (actual, _) = file_sha256_hex(path)?;
    if actual != expected {
        return Err(format!("SHA-256 mismatch for {}: expected {expected}, got {actual}", path.display()));
    }
    Ok(actual)
}

/// Reduces a tar entry path to one plain file name. Rejects absolute paths, `..`, and nested
/// paths. `./` prefixes are allowed. Returns `Ok(None)` for the archive root (`./`).
fn bundle_entry_name(path: &Path) -> Result<Option<String>, String> {
    use std::path::Component;
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("bundle entry {} escapes the slot directory", path.display()));
            }
        }
    }
    match parts.len() {
        0 => Ok(None),
        1 => Ok(parts.pop()),
        _ => Err(format!("bundle entry {} is nested; bundles must be flat", path.display())),
    }
}

/// Verifies a release bundle (`.tar.gz`) and unpacks it into `target_slot` on the boot partition.
///
/// 1. The compressed file must hash to `expected_sha256`, or nothing on disk is touched.
/// 2. Entries are unpacked into `<boot>/kiri/slot-<x>.new/`. Only flat regular files are
///    accepted: absolute paths, `..`, nested paths, links and device nodes fail the install.
/// 3. A kernel (`vmlinuz` or `Image`) and `initramfs.cpio.gz` must be present and non-empty.
/// 4. The old slot is moved to `.old`, `.new` takes its place, `.old` is removed, and the
///    directory is synced.
pub fn install_bundle_to_slot(
    boot_dir: &Path,
    target_slot: Slot,
    bundle_tar_gz: &Path,
    expected_sha256: &str,
) -> Result<BundleInstallReport, String> {
    let sha256 = verify_file_sha256(bundle_tar_gz, expected_sha256)?;
    let bundle_bytes = fs::metadata(bundle_tar_gz).map(|m| m.len()).unwrap_or(0);

    let kiri_dir = boot_dir.join("kiri");
    fs::create_dir_all(&kiri_dir).map_err(|e| format!("create {}: {e}", kiri_dir.display()))?;
    let final_dir = slot_dir(boot_dir, target_slot);
    let letter = slot_letter(target_slot);
    let new_dir = kiri_dir.join(format!("slot-{letter}.new"));
    let old_dir = kiri_dir.join(format!("slot-{letter}.old"));
    let _ = fs::remove_dir_all(&new_dir);
    fs::create_dir_all(&new_dir).map_err(|e| format!("create {}: {e}", new_dir.display()))?;

    let files = match unpack_bundle(bundle_tar_gz, &new_dir) {
        Ok(files) => files,
        Err(e) => {
            let _ = fs::remove_dir_all(&new_dir);
            return Err(e);
        }
    };

    let kernel = KERNEL_FILES.iter().find(|k| non_empty_file(&new_dir.join(k))).map(|k| (*k).to_string());
    let Some(kernel) = kernel else {
        let _ = fs::remove_dir_all(&new_dir);
        return Err("bundle has no non-empty kernel (vmlinuz or Image)".into());
    };
    if !non_empty_file(&new_dir.join(INITRAMFS_FILE)) {
        let _ = fs::remove_dir_all(&new_dir);
        return Err(format!("bundle has no non-empty {INITRAMFS_FILE}"));
    }
    let os_version = read_os_version(&new_dir.join("os-version"));
    sync_dir(&new_dir);

    // Swap: slot -> slot.old, slot.new -> slot, drop slot.old.
    let _ = fs::remove_dir_all(&old_dir);
    let had_old = final_dir.exists();
    if had_old {
        fs::rename(&final_dir, &old_dir).map_err(|e| {
            let _ = fs::remove_dir_all(&new_dir);
            format!("move {} aside: {e}", final_dir.display())
        })?;
    }
    if let Err(e) = fs::rename(&new_dir, &final_dir) {
        if had_old {
            let _ = fs::rename(&old_dir, &final_dir);
        }
        let _ = fs::remove_dir_all(&new_dir);
        return Err(format!("activate {}: {e}", final_dir.display()));
    }
    let _ = fs::remove_dir_all(&old_dir);
    sync_dir(&kiri_dir);

    Ok(BundleInstallReport { slot: target_slot, slot_dir: final_dir, kernel, sha256, bundle_bytes, files, os_version })
}

fn non_empty_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file() && m.len() > 0)
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        // Best effort: vfat and some other filesystems refuse fsync on directories.
        let _ = d.sync_all();
    }
}

/// Unpacks the flat, allow-listed regular files of `bundle` into `dest`. Returns their names.
fn unpack_bundle(bundle: &Path, dest: &Path) -> Result<Vec<String>, String> {
    use std::io::Read;
    use tar::EntryType;

    let file = File::open(bundle).map_err(|e| format!("open {}: {e}", bundle.display()))?;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file));
    let entries = archive.entries().map_err(|e| format!("read bundle: {e}"))?;
    let mut written = Vec::new();
    let mut total = 0u64;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("read bundle entry: {e}"))?;
        let path = entry.path().map_err(|e| format!("bundle entry path: {e}"))?.into_owned();
        let kind = entry.header().entry_type();
        let name = bundle_entry_name(&path)?;
        match kind {
            EntryType::XGlobalHeader | EntryType::XHeader | EntryType::GNULongName | EntryType::GNULongLink => continue,
            EntryType::Directory if name.is_none() => continue,
            EntryType::Regular | EntryType::Continuous => {}
            other => return Err(format!("bundle entry {} has type {other:?}; only regular files are allowed", path.display())),
        }
        let Some(name) = name else {
            return Err("bundle has a regular file with an empty name".into());
        };
        if !BUNDLE_ALLOWED_FILES.contains(&name.as_str()) {
            eprintln!("ab: skipping unexpected bundle file {name:?}");
            continue;
        }
        let size = entry.header().size().map_err(|e| format!("bundle entry {name} size: {e}"))?;
        if size > BUNDLE_MAX_FILE_BYTES {
            return Err(format!("bundle file {name} is {size} bytes, over the {BUNDLE_MAX_FILE_BYTES} byte limit"));
        }
        let out_path = dest.join(&name);
        let mut out = File::create(&out_path).map_err(|e| format!("create {}: {e}", out_path.display()))?;
        let copied = std::io::copy(&mut (&mut entry).take(BUNDLE_MAX_FILE_BYTES + 1), &mut out)
            .map_err(|e| format!("unpack {name}: {e}"))?;
        if copied > BUNDLE_MAX_FILE_BYTES {
            return Err(format!("bundle file {name} is over the {BUNDLE_MAX_FILE_BYTES} byte limit"));
        }
        total += copied;
        if total > BUNDLE_MAX_TOTAL_BYTES {
            return Err(format!("bundle unpacks to more than {BUNDLE_MAX_TOTAL_BYTES} bytes"));
        }
        out.sync_all().map_err(|e| format!("sync {}: {e}", out_path.display()))?;
        if !written.contains(&name) {
            written.push(name);
        }
    }
    written.sort();
    Ok(written)
}

// ---------------------------------------------------------------------------------------------
// GRUB 2 (and systemd-boot) slot switching
// ---------------------------------------------------------------------------------------------

/// True when `boot_dir` carries a GRUB or systemd-boot layout that should follow slot changes.
pub fn boot_loader_present(boot_dir: &Path) -> bool {
    boot_dir.join(GRUB_EFI_CFG).is_file() || boot_dir.join(GRUB_BIOS_CFG).is_file() || boot_dir.join("loader").is_dir()
}

/// Drops one-boot and slot arguments from a kernel command line, and any token that GRUB would
/// expand or that could break out of the `linux` line (quotes, `$`, `;`, braces, backslashes).
pub fn sanitize_kernel_cmdline(raw: &str) -> String {
    raw.split_whitespace()
        .filter(|tok| !STALE_CMDLINE_PREFIXES.iter().any(|p| tok.starts_with(p)))
        .filter(|tok| {
            let safe = !tok.chars().any(|c| matches!(c, '"' | '\'' | '$' | ';' | '{' | '}' | '\\' | '`') || c.is_control());
            if !safe {
                eprintln!("ab: dropping kernel argument {tok:?}: not safe inside grub.cfg");
            }
            safe
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Kernel arguments from the first `linux` line of an existing grub.cfg, without the kernel path.
fn grub_cfg_kernel_args(boot_dir: &Path) -> Option<String> {
    for rel in [GRUB_EFI_CFG, GRUB_BIOS_CFG] {
        if let Ok(text) = fs::read_to_string(boot_dir.join(rel))
            && let Some(line) = text.lines().map(str::trim).find(|l| l.starts_with("linux ") || l.starts_with("linux\t"))
        {
            let args: Vec<&str> = line.split_whitespace().skip(2).collect();
            return Some(args.join(" "));
        }
    }
    None
}

/// The arguments every slot entry should carry: `extra_cmdline` when given, else the running
/// kernel's `/proc/cmdline` under PID 1, else whatever the current grub.cfg passes.
fn resolve_base_cmdline(boot_dir: &Path, extra_cmdline: &str) -> String {
    if !extra_cmdline.trim().is_empty() {
        return sanitize_kernel_cmdline(extra_cmdline);
    }
    if platform::is_pid1()
        && let Ok(raw) = fs::read_to_string("/proc/cmdline")
        && !raw.trim().is_empty()
    {
        return sanitize_kernel_cmdline(&raw);
    }
    sanitize_kernel_cmdline(&grub_cfg_kernel_args(boot_dir).unwrap_or_default())
}

/// Kernel file name present in the slot directory, or the architecture default.
fn slot_kernel_name(boot_dir: &Path, slot: Slot) -> &'static str {
    let dir = slot_dir(boot_dir, slot);
    KERNEL_FILES.iter().copied().find(|k| non_empty_file(&dir.join(k))).unwrap_or(default_kernel_name())
}

fn slot_kernel_args(base: &str, slot: Slot) -> String {
    if base.is_empty() {
        format!("kiri.slot={}", slot_letter(slot))
    } else {
        format!("{base} kiri.slot={}", slot_letter(slot))
    }
}

/// Renders the GRUB 2 config: entry 0 boots `active_slot`, entry 1 (also the GRUB `fallback`)
/// boots `fallback_slot`. Serial and VGA consoles are both enabled.
pub fn render_grub_slot_config(boot_dir: &Path, active_slot: Slot, fallback_slot: Slot, base_cmdline: &str) -> String {
    let mut out = String::from(
        "# Generated by kiri-initd. Rewritten on every A/B slot switch; do not edit.\n\
         set timeout=2\n\
         set default=\"0\"\n\
         set fallback=\"1\"\n\
         serial --unit=0 --speed=115200\n\
         terminal_input serial console\n\
         terminal_output serial console\n",
    );
    for (slot, role) in [(active_slot, "active"), (fallback_slot, "fallback")] {
        let l = slot_letter(slot);
        let kernel = slot_kernel_name(boot_dir, slot);
        out.push_str(&format!(
            "\nmenuentry \"Kiri Linux slot {} ({role})\" --id kiri-slot-{l} {{\n    linux /kiri/slot-{l}/{kernel} {}\n    initrd /kiri/slot-{l}/{INITRAMFS_FILE}\n}}\n",
            l.to_ascii_uppercase(),
            slot_kernel_args(base_cmdline, slot),
        ));
    }
    out
}

/// Makes `active_slot` the default boot entry and `fallback_slot` the second one.
///
/// Writes `EFI/BOOT/grub.cfg` and `boot/grub/grub.cfg` under `boot_dir` (each one whose parent
/// exists, or both when neither does), atomically. Kernel arguments come from `extra_cmdline`
/// when given, else `/proc/cmdline` (PID 1), else the current grub.cfg, with stale `kiri.slot=`,
/// `BOOT_IMAGE=` and installer arguments removed. When `loader/` exists, systemd-boot entries
/// and `loader/loader.conf` are written too.
pub fn write_grub_slot_config(boot_dir: &Path, active_slot: Slot, fallback_slot: Slot, extra_cmdline: &str) -> Result<(), String> {
    let base = resolve_base_cmdline(boot_dir, extra_cmdline);
    let cfg = render_grub_slot_config(boot_dir, active_slot, fallback_slot, &base);

    let candidates = [boot_dir.join(GRUB_EFI_CFG), boot_dir.join(GRUB_BIOS_CFG)];
    let mut targets: Vec<&PathBuf> = candidates.iter().filter(|p| p.parent().is_some_and(Path::is_dir)).collect();
    if targets.is_empty() {
        for p in &candidates {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
        }
        targets = candidates.iter().collect();
    }
    for path in targets {
        write_atomic(path, cfg.as_bytes())?;
    }

    let loader = boot_dir.join("loader");
    if loader.is_dir() {
        let entries = loader.join("entries");
        fs::create_dir_all(&entries).map_err(|e| format!("create {}: {e}", entries.display()))?;
        for slot in [Slot::A, Slot::B] {
            let l = slot_letter(slot);
            let entry = format!(
                "title Kiri Linux slot {}\nlinux /kiri/slot-{l}/{}\ninitrd /kiri/slot-{l}/{INITRAMFS_FILE}\noptions {}\n",
                l.to_ascii_uppercase(),
                slot_kernel_name(boot_dir, slot),
                slot_kernel_args(&base, slot),
            );
            write_atomic(&entries.join(format!("kiri-slot-{l}.conf")), entry.as_bytes())?;
        }
        let conf = format!("default kiri-slot-{}.conf\ntimeout 2\nconsole-mode keep\n", slot_letter(active_slot));
        write_atomic(&loader.join("loader.conf"), conf.as_bytes())?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Bare-metal / cloud installer (`kiri.install=/dev/sdX`)
// ---------------------------------------------------------------------------------------------
#[cfg_attr(not(target_os = "linux"), allow(unused_imports))]
pub use installer::*;

/// The disk installer. Only PID 1 on Linux calls it, so it is dead code on other hosts outside tests.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod installer {
    use super::*;

    const SECTOR: u64 = 512;
    const GPT_ENTRIES: u64 = 128;
    const GPT_ENTRY_SIZE: u64 = 128;
    /// Sectors used by the partition entry array (128 entries x 128 bytes).
    const GPT_ENTRY_SECTORS: u64 = GPT_ENTRIES * GPT_ENTRY_SIZE / SECTOR;
    const MIB_SECTORS: u64 = 1024 * 1024 / SECTOR;
    /// Size of the `BIOS_BOOT` partition for GRUB `i386-pc` `core.img` (Legacy BIOS / SeaBIOS).
    pub const INSTALL_BIOS_BOOT_BYTES: u64 = 1 << 20;
    /// Size of the `KIRI_BOOT` EFI system partition: two slots, a staging bundle and a `.new` copy.
    pub const INSTALL_BOOT_BYTES: u64 = 2 << 30;
    /// Smallest disk the installer accepts.
    pub const INSTALL_MIN_DISK_BYTES: u64 = 4 << 30;
    /// BIOS boot partition type GUID (used by GRUB `i386-pc` on GPT disks).
    pub const GPT_TYPE_BIOS_BOOT: &str = "21686148-6449-6E6F-744E-656564454649";
    /// EFI System Partition type GUID.
    pub const GPT_TYPE_ESP: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
    /// Linux filesystem data type GUID.
    pub const GPT_TYPE_LINUX: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
    /// Relative directory under `KIRI_BOOT` holding GRUB `i386-pc` `boot.img` and `core.img`.
    pub const BIOS_GRUB_DIR: &str = "boot/grub/i386-pc";
    /// Where the installer mounts the new boot partition while it fills it.
    const INSTALL_BOOT_MOUNT: &str = "/run/kiri/install-boot";

    /// One GPT partition entry.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct GptPartition {
        pub name: String,
        pub type_guid: String,
        pub first_lba: u64,
        pub last_lba: u64,
    }

    /// Accepts whole disks only: `/dev/sd[a-z]+`, `/dev/vd[a-z]+`, `/dev/xvd[a-z]+`, `/dev/nvme<N>n<M>`.
    /// Partitions (`/dev/sda1`, `/dev/nvme0n1p2`) and anything else are refused.
    pub fn validate_install_target(dev: &str) -> Result<(), String> {
        let name = dev.strip_prefix("/dev/").ok_or_else(|| format!("install target {dev:?} must be under /dev/"))?;
        let letters = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase());
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let ok = if let Some(rest) = name.strip_prefix("nvme") {
            rest.split_once('n').is_some_and(|(ctrl, ns)| digits(ctrl) && digits(ns))
        } else if let Some(rest) = name.strip_prefix("xvd") {
            letters(rest)
        } else if let Some(rest) = name.strip_prefix("sd").or_else(|| name.strip_prefix("vd")) {
            letters(rest)
        } else {
            false
        };
        if ok {
            Ok(())
        } else {
            Err(format!("install target {dev:?} is not a whole disk (/dev/sdX, /dev/vdX, /dev/xvdX or /dev/nvmeXnY)"))
        }
    }

    /// Device node of partition `n` on `disk`: `/dev/sda` -> `/dev/sda1`, `/dev/nvme0n1` -> `/dev/nvme0n1p1`.
    pub fn partition_device(disk: &str, n: u32) -> String {
        if disk.ends_with(|c: char| c.is_ascii_digit()) { format!("{disk}p{n}") } else { format!("{disk}{n}") }
    }

    /// The installer layout: `BIOS_BOOT` (1 MiB for Legacy BIOS GRUB `core.img`), `KIRI_BOOT`
    /// (EFI system partition, FAT32), then `KIRI_STATE` (ext4) over the rest of the disk, 1 MiB aligned.
    pub fn plan_install_layout(disk_bytes: u64) -> Result<Vec<GptPartition>, String> {
        if disk_bytes < INSTALL_MIN_DISK_BYTES {
            return Err(format!("disk is {disk_bytes} bytes; the installer needs at least {INSTALL_MIN_DISK_BYTES}"));
        }
        let total = disk_bytes / SECTOR;
        let last_usable = total - 1 - GPT_ENTRY_SECTORS - 1;
        let bios_first = MIB_SECTORS;
        let bios_last = bios_first + INSTALL_BIOS_BOOT_BYTES / SECTOR - 1;
        let boot_first = bios_last + 1;
        let boot_last = boot_first + INSTALL_BOOT_BYTES / SECTOR - 1;
        let state_first = boot_last + 1;
        let state_last = ((last_usable + 1) / MIB_SECTORS) * MIB_SECTORS - 1;
        Ok(vec![
            GptPartition { name: "BIOS_BOOT".into(), type_guid: GPT_TYPE_BIOS_BOOT.into(), first_lba: bios_first, last_lba: bios_last },
            GptPartition { name: crate::hw::LABEL_BOOT.into(), type_guid: GPT_TYPE_ESP.into(), first_lba: boot_first, last_lba: boot_last },
            GptPartition { name: crate::hw::LABEL_STATE.into(), type_guid: GPT_TYPE_LINUX.into(), first_lba: state_first, last_lba: state_last },
        ])
    }

    /// Returns true on architectures that support Legacy BIOS (`i386-pc`) boot (`x86_64`).
    pub fn host_supports_bios_boot() -> bool {
        cfg!(target_arch = "x86_64")
    }

    /// Returns true when the running host is an `x86_64` system booted in Legacy BIOS (SeaBIOS)
    /// mode (i.e. `/sys/firmware/efi` is absent), meaning installed disks MUST have BIOS GRUB.
    pub fn host_requires_bios_boot() -> bool {
        cfg!(target_arch = "x86_64") && !Path::new("/sys/firmware/efi").exists()
    }

    /// Validates `boot.img`, `core.img`, and the target `BIOS_BOOT` byte extent BEFORE wiping or
    /// writing any disk sectors. Returns `(bios_boot_byte_offset, padded_core_len)`.
    pub fn validate_bios_grub_payloads(
        bios_boot_first_lba: u64,
        bios_boot_bytes: u64,
        boot_img: &[u8],
        core_img: &[u8],
    ) -> Result<(u64, usize), String> {
        if bios_boot_first_lba < 2 + GPT_ENTRY_SECTORS {
            return Err(format!("BIOS_BOOT LBA {bios_boot_first_lba} overlaps GPT"));
        }
        let bios_offset = bios_boot_first_lba
            .checked_mul(SECTOR)
            .ok_or_else(|| "BIOS_BOOT byte offset overflows u64".to_string())?;
        bios_boot_first_lba
            .checked_add(1)
            .ok_or_else(|| "BIOS_BOOT LBA overflows u64".to_string())?;
        if boot_img.len() != SECTOR as usize || boot_img[510..512] != [0x55, 0xAA] {
            return Err("invalid GRUB i386-pc boot.img (expected 512 bytes with 0x55AA)".into());
        }
        if boot_img[0..440].iter().all(|&b| b == 0) {
            return Err("invalid GRUB i386-pc boot.img (bootstrap code is empty)".into());
        }
        if core_img.len() < 2 * (SECTOR as usize) {
            return Err(format!("GRUB core.img too small ({} bytes)", core_img.len()));
        }
        let padded_len = core_img
            .len()
            .checked_next_multiple_of(SECTOR as usize)
            .ok_or_else(|| "GRUB core.img padded length overflows usize".to_string())?;
        if (padded_len as u64) > bios_boot_bytes {
            return Err(format!("GRUB core.img ({padded_len} B) exceeds BIOS_BOOT partition ({bios_boot_bytes} B)"));
        }
        bios_offset
            .checked_add(padded_len as u64)
            .ok_or_else(|| "BIOS_BOOT write extent overflows u64".to_string())?;
        let remaining_sectors = (padded_len / (SECTOR as usize)) - 1;
        if remaining_sectors > u16::MAX as usize {
            return Err(format!("GRUB core.img sector count {remaining_sectors} exceeds u16 limit"));
        }
        let count = u16::from_le_bytes(core_img[508..510].try_into().unwrap_or_default());
        let seg = u16::from_le_bytes(core_img[510..512].try_into().unwrap_or_default());
        if seg != 0x0820 || usize::from(count) != remaining_sectors {
            return Err(format!(
                "GRUB core.img blocklist mismatch (count={count}, expected {remaining_sectors}; seg=0x{seg:04x}, expected 0x0820)"
            ));
        }
        if core_img[488..500].iter().any(|&b| b != 0) {
            return Err("GRUB core.img has non-zero terminator blocklist slot".into());
        }
        Ok((bios_offset, padded_len))
    }

    /// Validated `(boot.img, core.img)` GRUB `i386-pc` payload pair for Legacy BIOS disk installs.
    pub type BiosGrubPair = (Vec<u8>, Vec<u8>);

    /// Reads and validates the `boot.img` + `core.img` payload pair from `source_boot_dir` BEFORE
    /// touching the target disk. Distinguishes genuinely absent files (`ErrorKind::NotFound`) from
    /// real I/O errors, rejects partial pairs, and fails closed when `require_bios` is true.
    pub fn load_and_validate_bios_grub(
        source_boot_dir: &Path,
        bios_boot_first_lba: u64,
        bios_boot_bytes: u64,
        require_bios: bool,
    ) -> Result<Option<BiosGrubPair>, String> {
        let read_candidates = |rels: &[&str]| -> Result<Option<Vec<u8>>, String> {
            for rel in rels {
                let p = source_boot_dir.join(rel);
                match fs::read(&p) {
                    Ok(bytes) => return Ok(Some(bytes)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(format!("read {}: {e}", p.display())),
                }
            }
            Ok(None)
        };
        let boot = read_candidates(&[
            "boot/grub/i386-pc/boot.img",
            "boot/grub/i386_pc/boot.img",
            "BOOT/GRUB/I386_PC/BOOT.IMG",
        ])?;
        let core = read_candidates(&[
            "boot/grub/i386-pc/core.img",
            "boot/grub/i386_pc/core.img",
            "BOOT/GRUB/I386_PC/CORE.IMG",
        ])?;
        match (boot, core) {
            (Some(boot_img), Some(core_img)) => {
                validate_bios_grub_payloads(bios_boot_first_lba, bios_boot_bytes, &boot_img, &core_img)?;
                Ok(Some((boot_img, core_img)))
            }
            (Some(_), None) => Err(format!(
                "incomplete Legacy BIOS GRUB payloads in {}: found boot.img without core.img",
                source_boot_dir.display()
            )),
            (None, Some(_)) => Err(format!(
                "incomplete Legacy BIOS GRUB payloads in {}: found core.img without boot.img",
                source_boot_dir.display()
            )),
            (None, None) if require_bios => Err(format!(
                "Legacy BIOS (SeaBIOS) host requires {BIOS_GRUB_DIR}/{{boot.img,core.img}} in {} to make the installed disk bootable",
                source_boot_dir.display()
            )),
            (None, None) => Ok(None),
        }
    }

    /// Patches GRUB `i386-pc` `boot.img` into LBA 0 (`0..440`, preserving the Protective MBR
    /// partition table at `440..512`) and writes `core.img` into the `BIOS_BOOT` partition with
    /// its `diskboot.img` sector-0 blocklist pointing at `bios_boot_first_lba + 1`.
    pub fn install_bios_grub_to_disk<F: std::io::Read + std::io::Write + std::io::Seek>(
        dev: &mut F,
        bios_boot_first_lba: u64,
        bios_boot_bytes: u64,
        boot_img: &[u8],
        core_img: &[u8],
    ) -> Result<(), String> {
        use std::io::SeekFrom;
        let (bios_offset, padded_len) =
            validate_bios_grub_payloads(bios_boot_first_lba, bios_boot_bytes, boot_img, core_img)?;

        let mut mbr = [0u8; SECTOR as usize];
        dev.seek(SeekFrom::Start(0)).map_err(|e| format!("seek MBR: {e}"))?;
        dev.read_exact(&mut mbr).map_err(|e| format!("read MBR: {e}"))?;
        if mbr[450] != 0xEE || mbr[510..512] != [0x55, 0xAA] {
            return Err("target disk does not have a valid GPT Protective MBR at LBA 0".into());
        }
        mbr[0..440].copy_from_slice(&boot_img[0..440]);
        mbr[0x5C..0x64].copy_from_slice(&bios_boot_first_lba.to_le_bytes());

        let sector1_lba = bios_boot_first_lba + 1;
        let mut patched_core = vec![0u8; padded_len];
        patched_core[..core_img.len()].copy_from_slice(core_img);
        patched_core[500..508].copy_from_slice(&sector1_lba.to_le_bytes());

        dev.seek(SeekFrom::Start(0)).map_err(|e| format!("seek MBR write: {e}"))?;
        dev.write_all(&mbr).map_err(|e| format!("write BIOS MBR: {e}"))?;
        dev.seek(SeekFrom::Start(bios_offset)).map_err(|e| format!("seek BIOS_BOOT: {e}"))?;
        dev.write_all(&patched_core).map_err(|e| format!("write BIOS_BOOT core.img: {e}"))?;
        dev.flush().map_err(|e| format!("flush BIOS GRUB: {e}"))
    }

    /// Encodes a textual GUID in GPT's mixed-endian byte order.
    pub fn guid_to_bytes(guid: &str) -> Result<[u8; 16], String> {
        let hex: String = guid.chars().filter(|c| *c != '-').collect();
        if hex.len() != 32 || guid.len() != 36 {
            return Err(format!("bad GUID {guid:?}"));
        }
        let mut raw = [0u8; 16];
        for (i, byte) in raw.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| format!("bad GUID {guid:?}"))?;
        }
        raw[0..4].reverse();
        raw[4..6].reverse();
        raw[6..8].reverse();
        Ok(raw)
    }

    pub(super) fn guid_from_bytes(raw: &[u8]) -> String {
        let mut b = [0u8; 16];
        b.copy_from_slice(&raw[..16]);
        b[0..4].reverse();
        b[4..6].reverse();
        b[6..8].reverse();
        let h: String = b.iter().map(|x| format!("{x:02X}")).collect();
        format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
    }

    fn random_guid() -> Result<[u8; 16], String> {
        use ring::rand::SecureRandom;
        let mut g = [0u8; 16];
        ring::rand::SystemRandom::new().fill(&mut g).map_err(|_| "CSPRNG failed generating a GUID".to_string())?;
        g[7] = (g[7] & 0x0f) | 0x40; // version 4 (byte 7 holds the high byte of field 3 in mixed endian)
        g[8] = (g[8] & 0x3f) | 0x80; // RFC 4122 variant
        Ok(g)
    }

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = flate2::Crc::new();
        crc.update(bytes);
        crc.sum()
    }

    fn gpt_header(current: u64, backup: u64, entries_lba: u64, total: u64, disk_guid: &[u8; 16], entries_crc: u32) -> Vec<u8> {
        let mut h = vec![0u8; SECTOR as usize];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&current.to_le_bytes());
        h[32..40].copy_from_slice(&backup.to_le_bytes());
        h[40..48].copy_from_slice(&(2 + GPT_ENTRY_SECTORS).to_le_bytes());
        h[48..56].copy_from_slice(&(total - 2 - GPT_ENTRY_SECTORS).to_le_bytes());
        h[56..72].copy_from_slice(disk_guid);
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&(GPT_ENTRIES as u32).to_le_bytes());
        h[84..88].copy_from_slice(&(GPT_ENTRY_SIZE as u32).to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = crc32(&h[0..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    }

    /// Writes a protective MBR plus primary and backup GPT holding `parts` to a disk (or disk image)
    /// of `disk_bytes`. Partition GUIDs and the disk GUID are random.
    pub fn write_gpt<F: std::io::Write + std::io::Seek>(dev: &mut F, disk_bytes: u64, parts: &[GptPartition]) -> Result<(), String> {
        use std::io::SeekFrom;
        let total = disk_bytes / SECTOR;
        if total < 2 * (GPT_ENTRY_SECTORS + 2) || parts.len() as u64 > GPT_ENTRIES {
            return Err("disk too small or too many partitions for GPT".into());
        }
        let last = total - 1;

        let mut entries = vec![0u8; (GPT_ENTRIES * GPT_ENTRY_SIZE) as usize];
        for (i, p) in parts.iter().enumerate() {
            if p.first_lba < 2 + GPT_ENTRY_SECTORS || p.last_lba > last - 1 - GPT_ENTRY_SECTORS || p.first_lba > p.last_lba {
                return Err(format!("partition {} ({}..{}) is outside the usable area", p.name, p.first_lba, p.last_lba));
            }
            let e = &mut entries[i * GPT_ENTRY_SIZE as usize..(i + 1) * GPT_ENTRY_SIZE as usize];
            e[0..16].copy_from_slice(&guid_to_bytes(&p.type_guid)?);
            e[16..32].copy_from_slice(&random_guid()?);
            e[32..40].copy_from_slice(&p.first_lba.to_le_bytes());
            e[40..48].copy_from_slice(&p.last_lba.to_le_bytes());
            let name: Vec<u16> = p.name.encode_utf16().take(36).collect();
            for (j, unit) in name.iter().enumerate() {
                e[56 + j * 2..58 + j * 2].copy_from_slice(&unit.to_le_bytes());
            }
        }
        let entries_crc = crc32(&entries);
        let disk_guid = random_guid()?;

        let mut mbr = vec![0u8; SECTOR as usize];
        let pe = &mut mbr[446..462];
        pe[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
        pe[4] = 0xEE;
        pe[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
        pe[8..12].copy_from_slice(&1u32.to_le_bytes());
        pe[12..16].copy_from_slice(&(u32::try_from(total - 1).unwrap_or(u32::MAX)).to_le_bytes());
        mbr[510] = 0x55;
        mbr[511] = 0xAA;

        let backup_entries_lba = last - GPT_ENTRY_SECTORS;
        let primary = gpt_header(1, last, 2, total, &disk_guid, entries_crc);
        let backup = gpt_header(last, 1, backup_entries_lba, total, &disk_guid, entries_crc);

        let mut put = |lba: u64, bytes: &[u8]| -> Result<(), String> {
            dev.seek(SeekFrom::Start(lba * SECTOR)).map_err(|e| format!("seek LBA {lba}: {e}"))?;
            dev.write_all(bytes).map_err(|e| format!("write LBA {lba}: {e}"))
        };
        put(0, &mbr)?;
        put(1, &primary)?;
        put(2, &entries)?;
        put(backup_entries_lba, &entries)?;
        put(last, &backup)?;
        dev.flush().map_err(|e| format!("flush GPT: {e}"))
    }

    /// Reads and checks the primary GPT (header and entry CRCs). Returns the used entries.
    pub fn read_gpt<F: std::io::Read + std::io::Seek>(dev: &mut F) -> Result<Vec<GptPartition>, String> {
        use std::io::SeekFrom;
        let mut hdr = vec![0u8; SECTOR as usize];
        dev.seek(SeekFrom::Start(SECTOR)).map_err(|e| e.to_string())?;
        dev.read_exact(&mut hdr).map_err(|e| format!("read GPT header: {e}"))?;
        if &hdr[0..8] != b"EFI PART" {
            return Err("no GPT signature at LBA 1".into());
        }
        let stored = u32::from_le_bytes(hdr[16..20].try_into().unwrap_or_default());
        let mut check = hdr[0..92].to_vec();
        check[16..20].fill(0);
        if crc32(&check) != stored {
            return Err("GPT header CRC mismatch".into());
        }
        let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap_or_default());
        let mut entries = vec![0u8; (GPT_ENTRIES * GPT_ENTRY_SIZE) as usize];
        dev.seek(SeekFrom::Start(entries_lba * SECTOR)).map_err(|e| e.to_string())?;
        dev.read_exact(&mut entries).map_err(|e| format!("read GPT entries: {e}"))?;
        if crc32(&entries) != u32::from_le_bytes(hdr[88..92].try_into().unwrap_or_default()) {
            return Err("GPT entry array CRC mismatch".into());
        }
        let mut out = Vec::new();
        for e in entries.chunks(GPT_ENTRY_SIZE as usize) {
            if e[0..16].iter().all(|b| *b == 0) {
                continue;
            }
            let units: Vec<u16> = e[56..128].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
            out.push(GptPartition {
                name: String::from_utf16_lossy(&units),
                type_guid: guid_from_bytes(&e[0..16]),
                first_lba: u64::from_le_bytes(e[32..40].try_into().unwrap_or_default()),
                last_lba: u64::from_le_bytes(e[40..48].try_into().unwrap_or_default()),
            });
        }
        Ok(out)
    }

    /// Resolved kernel and initramfs source paths for one boot slot (supports both canonical
    /// `kiri/slot-{a,b}` Rock Ridge / FAT32 trees and ISO 9660 Level 1 fallback filenames).
    #[derive(Debug, Clone)]
    pub struct ResolvedSlotSource {
        pub kernel_src: PathBuf,
        pub kernel_name: &'static str,
        pub initrd_src: PathBuf,
        pub dir: PathBuf,
    }

    fn resolve_single_slot(source_boot_dir: &Path, slot: Slot) -> Option<ResolvedSlotSource> {
        let letter = slot_letter(slot);
        let upper = letter.to_ascii_uppercase();
        let dir_candidates = [
            source_boot_dir.join("kiri").join(format!("slot-{letter}")),
            source_boot_dir.join("kiri").join(format!("slot_{letter}")),
            source_boot_dir.join("KIRI").join(format!("SLOT_{upper}")),
        ];
        let kernel_candidates: [(&str, &str); 4] = [
            ("vmlinuz", "vmlinuz"),
            ("VMLINUZ", "vmlinuz"),
            ("Image", "Image"),
            ("IMAGE", "Image"),
        ];
        let initrd_candidates = [INITRAMFS_FILE, "initramf.gz", "INITRAMF.GZ"];

        for dir in dir_candidates {
            if !dir.is_dir() {
                continue;
            }
            let Some((kernel_src, kernel_name)) = kernel_candidates.iter().find_map(|(src_name, dst_name)| {
                let p = dir.join(src_name);
                non_empty_file(&p).then_some((p, *dst_name))
            }) else {
                continue;
            };
            let Some(initrd_src) = initrd_candidates.iter().find_map(|name| {
                let p = dir.join(name);
                non_empty_file(&p).then_some(p)
            }) else {
                continue;
            };
            return Some(ResolvedSlotSource { kernel_src, kernel_name, initrd_src, dir });
        }
        None
    }

    /// Resolves bootable Slot A and Slot B sources from `source_boot_dir` (duplicating whichever
    /// slot is present if only one exists). Called both before wiping a target disk and during
    /// `stage_boot_tree` so ISO 9660 and canonical sources stay strictly in sync.
    pub fn resolve_bootable_slots(source_boot_dir: &Path) -> Result<(ResolvedSlotSource, ResolvedSlotSource), String> {
        let a = resolve_single_slot(source_boot_dir, Slot::A);
        let b = resolve_single_slot(source_boot_dir, Slot::B);
        match (a, b) {
            (Some(sa), Some(sb)) => Ok((sa, sb)),
            (Some(sa), None) => Ok((sa.clone(), sa)),
            (None, Some(sb)) => Ok((sb.clone(), sb)),
            (None, None) => Err(format!(
                "{} has no bootable kiri/slot-a or kiri/slot-b (kernel + initramfs); pass kiri.install_url= and kiri.install_sha256=",
                source_boot_dir.display()
            )),
        }
    }

    /// Returns true when `source_boot_dir` contains at least one bootable slot (kernel + initramfs).
    pub fn source_has_bootable_slot(source_boot_dir: &Path) -> bool {
        resolve_bootable_slots(source_boot_dir).is_ok()
    }

    fn copy_file_synced(src: &Path, dst: &Path) -> Result<(), String> {
        fs::copy(src, dst).map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
        if let Ok(f) = File::open(dst) {
            let _ = f.sync_all();
        }
        Ok(())
    }

    fn stage_resolved_slot(src: &ResolvedSlotSource, to: &Path, copied: &mut Vec<String>, label: &str) -> Result<(), String> {
        fs::create_dir_all(to).map_err(|e| format!("create {}: {e}", to.display()))?;
        copy_file_synced(&src.kernel_src, &to.join(src.kernel_name))?;
        copied.push(format!("{label}/{}", src.kernel_name));
        copy_file_synced(&src.initrd_src, &to.join(INITRAMFS_FILE))?;
        copied.push(format!("{label}/{INITRAMFS_FILE}"));
        // Copy optional flat companions (os-version, manifest.json) when present alongside canonical names.
        for extra in ["os-version", "manifest.json"] {
            let p = src.dir.join(extra);
            if non_empty_file(&p) {
                copy_file_synced(&p, &to.join(extra))?;
                copied.push(format!("{label}/{extra}"));
            }
        }
        sync_dir(to);
        Ok(())
    }

    /// Copies the boot tree of a running node (`source_boot_dir`) onto a freshly formatted boot
    /// partition (`dest_boot_dir`): `kiri/slot-a` (and `slot-b`, or a copy of `slot-a` as the
    /// fallback), the `EFI/BOOT` loader binaries, Legacy BIOS GRUB templates when present, then a
    /// fresh grub.cfg with slot A as default. Returns the relative paths copied.
    pub fn stage_boot_tree(source_boot_dir: &Path, dest_boot_dir: &Path, cmdline: &str) -> Result<Vec<String>, String> {
        let mut copied = Vec::new();
        let (from_a, from_b) = resolve_bootable_slots(source_boot_dir)?;
        for (from, slot) in [(from_a, Slot::A), (from_b, Slot::B)] {
            let to = slot_dir(dest_boot_dir, slot);
            stage_resolved_slot(&from, &to, &mut copied, &format!("kiri/slot-{}", slot_letter(slot)))?;
        }
        let efi_src = [source_boot_dir.join("EFI/BOOT"), source_boot_dir.join("efi/boot")]
            .into_iter()
            .find(|p| p.is_dir());
        if let Some(efi_src) = efi_src {
            copy_flat_dir(&efi_src, &dest_boot_dir.join("EFI/BOOT"), &mut copied, "EFI/BOOT")?;
        }
        copy_bios_grub_files(source_boot_dir, &dest_boot_dir.join(BIOS_GRUB_DIR), &mut copied)?;
        if !dest_boot_dir.join("EFI/BOOT").read_dir().is_ok_and(|mut d| d.any(|e| e.is_ok_and(|e| e.file_name().to_string_lossy().to_ascii_uppercase().ends_with(".EFI")))) {
            eprintln!("ab: install: no EFI/BOOT/*.EFI loader in {}; UEFI firmware will not find a boot loader", source_boot_dir.display());
        }
        write_grub_slot_config(dest_boot_dir, Slot::A, Slot::B, cmdline)?;
        copied.sort();
        Ok(copied)
    }

    /// Copies only `boot.img` and `core.img` (never `eltorito.img`) when present under `source_boot_dir`
    /// (checking Rock Ridge `boot/grub/i386-pc` and ISO 9660 fallback paths).
    fn copy_bios_grub_files(source_boot_dir: &Path, to: &Path, copied: &mut Vec<String>) -> Result<(), String> {
        let mut created = false;
        let pairs: [(&str, [&str; 3]); 2] = [
            (
                "boot.img",
                [
                    "boot/grub/i386-pc/boot.img",
                    "boot/grub/i386_pc/boot.img",
                    "BOOT/GRUB/I386_PC/BOOT.IMG",
                ],
            ),
            (
                "core.img",
                [
                    "boot/grub/i386-pc/core.img",
                    "boot/grub/i386_pc/core.img",
                    "BOOT/GRUB/I386_PC/CORE.IMG",
                ],
            ),
        ];
        for (name, rels) in pairs {
            let Some(src) = rels
                .iter()
                .map(|r| source_boot_dir.join(r))
                .find(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file()))
            else {
                continue;
            };
            if !created {
                fs::create_dir_all(to).map_err(|e| format!("create {}: {e}", to.display()))?;
                created = true;
            }
            let dst = to.join(name);
            fs::copy(&src, &dst).map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
            if let Ok(f) = File::open(&dst) {
                let _ = f.sync_all();
            }
            copied.push(format!("{BIOS_GRUB_DIR}/{name}"));
        }
        if created {
            sync_dir(to);
        }
        Ok(())
    }

    /// Copies the regular files of `from` (not subdirectories, not links, not grub.cfg) into `to`.
    fn copy_flat_dir(from: &Path, to: &Path, copied: &mut Vec<String>, label: &str) -> Result<(), String> {
        fs::create_dir_all(to).map_err(|e| format!("create {}: {e}", to.display()))?;
        let entries = fs::read_dir(from).map_err(|e| format!("read {}: {e}", from.display()))?;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "grub.cfg" || !entry.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            let dst = to.join(&name);
            fs::copy(entry.path(), &dst).map_err(|e| format!("copy {} -> {}: {e}", entry.path().display(), dst.display()))?;
            if let Ok(f) = File::open(&dst) {
                let _ = f.sync_all();
            }
            copied.push(format!("{label}/{name}"));
        }
        sync_dir(to);
        Ok(())
    }

    /// What the installer should do.
    #[derive(Debug, Clone)]
    pub struct InstallOptions {
        /// Whole disk to wipe, e.g. `/dev/sda`.
        pub target: String,
        /// Boot tree of the running system to copy slots and the EFI loader from (`/boot/kiri`).
        pub source_boot_dir: PathBuf,
        /// A downloaded release bundle and its expected SHA-256, used instead of the running slots.
        pub bundle: Option<(PathBuf, String)>,
        /// Kernel arguments for the installed system (installer arguments are stripped).
        pub cmdline: String,
        /// Install even when the target disk has mounted partitions.
        pub force: bool,
    }

    /// Result of a disk install.
    #[derive(Debug, Clone)]
    pub struct InstallReport {
        pub target: String,
        pub partitions: Vec<GptPartition>,
        pub boot_files: Vec<String>,
    }

    /// Lines of `/proc/mounts` whose source is a partition of `disk`.
    pub fn mounted_partitions_of(disk: &str, proc_mounts: &str) -> Vec<String> {
        proc_mounts
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .filter(|src| *src == disk || src.strip_prefix(disk).is_some_and(|rest| rest.trim_start_matches('p').bytes().all(|b| b.is_ascii_digit()) && !rest.is_empty()))
            .map(str::to_string)
            .collect()
    }

    /// Installs Kiri Linux onto a whole disk: GPT with `KIRI_BOOT` (FAT32 ESP) and `KIRI_STATE`
    /// (ext4), the slot files (from the running `/boot/kiri` or a verified bundle) and a GRUB config
    /// with slot A as default and slot B as fallback. Linux PID 1 only; `mkfs.vfat` and `mkfs.ext4`
    /// must be on the image.
    pub fn install_to_disk(opts: &InstallOptions) -> Result<InstallReport, String> {
        use std::io::Seek;
        validate_install_target(&opts.target)?;
        if !Path::new(&opts.target).exists() {
            return Err(format!("install target {} does not exist", opts.target));
        }
        let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
        let busy = mounted_partitions_of(&opts.target, &mounts);
        if !busy.is_empty() && !opts.force {
            return Err(format!(
                "{} has mounted partitions ({}); it is probably already installed. Add kiri.install_force=1 to wipe it",
                opts.target,
                busy.join(", ")
            ));
        }
        // Check filesystem formatters, bootable source media, and Legacy BIOS payloads BEFORE
        // touching the target disk so we never wipe a disk when tools, kernels, or required
        // SeaBIOS payloads are missing/corrupt.
        platform::require_tool("mkfs.vfat")?;
        platform::require_tool("mkfs.ext4")?;
        if opts.bundle.is_none() {
            resolve_bootable_slots(&opts.source_boot_dir)?;
        }
        let mut dev = fs::OpenOptions::new().read(true).write(true).open(&opts.target).map_err(|e| format!("open {}: {e}", opts.target))?;
        let disk_bytes = dev.seek(std::io::SeekFrom::End(0)).map_err(|e| format!("size {}: {e}", opts.target))?;
        let parts = plan_install_layout(disk_bytes)?;
        let bios_part = &parts[0];
        let bios_bytes = (bios_part.last_lba - bios_part.first_lba + 1) * SECTOR;
        let bios_payloads = if host_supports_bios_boot() {
            let loaded = load_and_validate_bios_grub(
                &opts.source_boot_dir,
                bios_part.first_lba,
                bios_bytes,
                host_requires_bios_boot(),
            )?;
            if loaded.is_none() {
                eprintln!(
                    "ab: install: warning: no {BIOS_GRUB_DIR}/{{boot.img,core.img}} in {}; installed disk will be UEFI-only",
                    opts.source_boot_dir.display()
                );
            }
            loaded
        } else {
            None
        };
        eprintln!("ab: install: [1/6] writing GPT to {}", opts.target);
        write_gpt(&mut dev, disk_bytes, &parts)?;
        if let Some((boot_img, core_img)) = &bios_payloads {
            install_bios_grub_to_disk(&mut dev, bios_part.first_lba, bios_bytes, boot_img, core_img)?;
            eprintln!("ab: install: wrote Legacy BIOS GRUB (i386-pc) to MBR and BIOS_BOOT");
        }
        dev.sync_all().map_err(|e| format!("sync {}: {e}", opts.target))?;
        let written = read_gpt(&mut dev)?;
        if written != parts {
            return Err(format!("GPT read back from {} does not match what was written", opts.target));
        }
        drop(dev);

        eprintln!("ab: install: [2/6] re-reading the partition table");
        platform::reread_partition_table(&opts.target)?;
        let boot_part = partition_device(&opts.target, 2);
        let state_part = partition_device(&opts.target, 3);
        platform::wait_for_node(&boot_part)?;
        platform::wait_for_node(&state_part)?;

        eprintln!("ab: install: [3/6] formatting {boot_part} (vfat KIRI_BOOT) and {state_part} (ext4 KIRI_STATE)");
        platform::run_tool("mkfs.vfat", &["-F", "32", "-n", crate::hw::LABEL_BOOT, &boot_part])?;
        platform::run_tool("mkfs.ext4", &["-F", "-q", "-L", crate::hw::LABEL_STATE, &state_part])?;

        eprintln!("ab: install: [4/6] mounting {boot_part} at {INSTALL_BOOT_MOUNT}");
        platform::mount_vfat(&boot_part, INSTALL_BOOT_MOUNT)?;
        let dest = Path::new(INSTALL_BOOT_MOUNT);
        let result = (|| -> Result<Vec<String>, String> {
            eprintln!("ab: install: [5/6] copying slot files");
            let mut files = if let Some((bundle, sha)) = &opts.bundle {
                let report = install_bundle_to_slot(dest, Slot::A, bundle, sha)?;
                let mut files = Vec::new();
                copy_flat_dir(&report.slot_dir, &slot_dir(dest, Slot::B), &mut files, "kiri/slot-b")?;
                files.extend(report.files.iter().map(|f| format!("kiri/slot-a/{f}")));
                let efi_src = opts.source_boot_dir.join("EFI/BOOT");
                if efi_src.is_dir() {
                    copy_flat_dir(&efi_src, &dest.join("EFI/BOOT"), &mut files, "EFI/BOOT")?;
                }
                copy_bios_grub_files(&opts.source_boot_dir, &dest.join(BIOS_GRUB_DIR), &mut files)?;
                write_grub_slot_config(dest, Slot::A, Slot::B, &opts.cmdline)?;
                files
            } else {
                stage_boot_tree(&opts.source_boot_dir, dest, &opts.cmdline)?
            };
            eprintln!("ab: install: [6/6] writing boot.json (slot A committed)");
            let image = read_os_version(&slot_dir(dest, Slot::A).join("os-version")).unwrap_or_else(|| "Kiri Linux".into());
            let _ = AbManager::load_or_init(dest.to_path_buf(), &image);
            files.push(BOOT_JSON.into());
            files.sort();
            Ok(files)
        })();
        platform::sync_all();
        platform::unmount_root_slot(INSTALL_BOOT_MOUNT);
        let boot_files = result?;
        eprintln!("ab: install: done. {} is ready; remove the install media and reboot", opts.target);
        Ok(InstallReport { target: opts.target.clone(), partitions: parts, boot_files })
    }
}

/// Returns true only when `path` begins with an ext2/3/4 superblock (`0xEF53` at offset 1080).
/// Used to skip unformatted `KIRI_ROOT_A`/`KIRI_ROOT_B` partitions created by the interactive
/// installer without triggering a kernel `EXT4-fs: VFS: Can't find ext4 filesystem` error.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn has_ext4_superblock(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 2048];
    if f.read_exact(&mut buf).is_err() {
        return false;
    }
    buf[1024 + 56] == 0x53 && buf[1024 + 57] == 0xEF
}

#[cfg(target_os = "linux")]
mod platform {
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io::{self, Seek, SeekFrom, Write};
    use std::path::Path;
    use std::ptr;
    use std::time::Duration;

    /// Read-only, no device nodes, no setuid binaries: the root slot is never writable at runtime.
    const ROOT_MOUNT_FLAGS: libc::c_ulong = libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID;

    pub fn is_pid1() -> bool {
        std::process::id() == 1
    }

    /// Asks the kernel to re-read the partition table of `disk` (BLKRRPART).
    pub fn reread_partition_table(disk: &str) -> Result<(), String> {
        use std::os::unix::io::AsRawFd;
        const BLKRRPART: libc::c_ulong = 0x125F;
        let file = fs::File::open(disk).map_err(|e| format!("open {disk}: {e}"))?;
        // SAFETY: `file` is an open block device descriptor; BLKRRPART takes no argument.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), BLKRRPART as _) };
        if rc != 0 {
            return Err(format!("BLKRRPART on {disk}: {}", io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Waits up to 10 s for a device node to appear (devtmpfs creates it after BLKRRPART).
    pub fn wait_for_node(dev: &str) -> Result<(), String> {
        for _ in 0..100 {
            if Path::new(dev).exists() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(format!("{dev} did not appear after re-reading the partition table"))
    }

    const TOOL_DIRS: &[&str] = &["/sbin", "/usr/sbin", "/bin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin", "/var/lib/kiri/bin"];

    /// Verifies a helper such as `mkfs.vfat` exists before any destructive disk operation.
    pub fn require_tool(tool: &str) -> Result<std::path::PathBuf, String> {
        TOOL_DIRS
            .iter()
            .map(|d| Path::new(d).join(tool))
            .find(|p| p.is_file())
            .ok_or_else(|| format!("{tool} is not on this image (looked in {})", TOOL_DIRS.join(", ")))
    }

    /// Runs a helper such as `mkfs.vfat` from the usual system directories.
    pub fn run_tool(tool: &str, args: &[&str]) -> Result<(), String> {
        let path = require_tool(tool)?;
        let out = std::process::Command::new(&path).args(args).output().map_err(|e| format!("run {}: {e}", path.display()))?;
        if !out.status.success() {
            return Err(format!("{tool} {} failed ({}): {}", args.join(" "), out.status, String::from_utf8_lossy(&out.stderr).trim()));
        }
        Ok(())
    }

    /// Mounts a FAT32 partition read-write at `target`.
    pub fn mount_vfat(dev: &str, target: &str) -> Result<(), String> {
        fs::create_dir_all(target).map_err(|e| format!("create {target}: {e}"))?;
        let c_src = c_string(dev)?;
        let c_tgt = c_string(target)?;
        let c_fs = c_string("vfat")?;
        let c_opts = c_string("flush")?;
        let flags = libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC;
        // SAFETY: valid NUL-terminated strings for mount(2); data is a NUL-terminated option string.
        let rc = unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), flags, c_opts.as_ptr().cast()) };
        if rc != 0 {
            return Err(format!("mount {dev} (vfat) at {target}: {}", io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Flushes every filesystem.
    pub fn sync_all() {
        // SAFETY: sync(2) takes no arguments.
        unsafe { libc::sync() };
    }

    fn c_string(s: &str) -> Result<CString, String> {
        CString::new(s).map_err(|e| format!("path {s:?} contains NUL: {e}"))
    }

    /// Mounts `dev` read-only at `target` when running as PID 1 and the device exists. Returns
    /// `Ok(true)` once `etc/kiri-release` is readable from the mounted slot, `Ok(false)` when there
    /// is nothing to do.
    pub fn mount_root_slot(dev: &str, target: &str) -> Result<bool, String> {
        if !is_pid1() || !Path::new(dev).exists() {
            return Ok(false);
        }
        if !super::has_ext4_superblock(Path::new(dev)) {
            eprintln!("ab: skipping unformatted root slot {dev} (no ext4 superblock)");
            return Ok(false);
        }
        fs::create_dir_all(target).map_err(|e| format!("create {target}: {e}"))?;
        let c_src = c_string(dev)?;
        let c_tgt = c_string(target)?;
        let c_fs = c_string("ext4")?;
        // SAFETY: all three arguments are valid NUL-terminated strings; no data pointer is passed.
        let rc = unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), ROOT_MOUNT_FLAGS, ptr::null()) };
        if rc != 0 {
            return Err(format!("mount {dev} read-only: {}", io::Error::last_os_error()));
        }
        if let Err(e) = fs::read(Path::new(target).join("etc/kiri-release")) {
            unmount_root_slot(target);
            return Err(format!("{dev} has no readable etc/kiri-release: {e}"));
        }
        Ok(true)
    }

    /// Lazily detaches whatever is mounted at `target`. Does nothing unless running as PID 1.
    pub fn unmount_root_slot(target: &str) {
        if !is_pid1() {
            return;
        }
        let Ok(c_tgt) = c_string(target) else { return };
        // SAFETY: `c_tgt` is a valid NUL-terminated path; MNT_DETACH only detaches the mount point.
        // A target that is not mounted returns EINVAL, which is ignored.
        let _ = unsafe { libc::umount2(c_tgt.as_ptr(), libc::MNT_DETACH) };
    }

    /// Writes `bytes` to the start of the block device `dev` and syncs it (PID 1 only). Refuses an
    /// image larger than the device so a write can never run past the end of the partition.
    pub fn write_slot_device(dev: &str, bytes: &[u8]) -> Result<(), String> {
        if !is_pid1() {
            return Ok(());
        }
        let mut file = OpenOptions::new().write(true).open(dev).map_err(|e| format!("open {dev}: {e}"))?;
        let capacity = file.seek(SeekFrom::End(0)).map_err(|e| format!("size {dev}: {e}"))?;
        if bytes.len() as u64 > capacity {
            return Err(format!("image is {} bytes but {dev} holds only {capacity}", bytes.len()));
        }
        file.seek(SeekFrom::Start(0)).map_err(|e| format!("seek {dev}: {e}"))?;
        file.write_all(bytes).map_err(|e| format!("write {dev}: {e}"))?;
        file.sync_all().map_err(|e| format!("sync {dev}: {e}"))?;
        Ok(())
    }

    /// Syncs filesystems and restarts the machine after 250 ms. Does nothing unless PID 1.
    pub fn reboot_later() {
        if !is_pid1() {
            return;
        }
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(250));
            // SAFETY: sync(2) takes no arguments and has no memory-safety preconditions.
            unsafe { libc::sync() };
            // SAFETY: LINUX_REBOOT_CMD_RESTART is a valid reboot(2) command, and this process is PID 1.
            let _ = unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_RESTART) };
        });
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    pub fn is_pid1() -> bool {
        false
    }

    pub fn reread_partition_table(_disk: &str) -> Result<(), String> {
        Err("partition tables can only be re-read on Linux".into())
    }

    pub fn wait_for_node(_dev: &str) -> Result<(), String> {
        Err("device nodes are only available on Linux".into())
    }

    pub fn require_tool(tool: &str) -> Result<std::path::PathBuf, String> {
        Err(format!("{tool} can only run on Linux"))
    }

    pub fn run_tool(tool: &str, _args: &[&str]) -> Result<(), String> {
        Err(format!("{tool} can only run on Linux"))
    }

    pub fn mount_vfat(_dev: &str, _target: &str) -> Result<(), String> {
        Err("mounting needs Linux".into())
    }

    pub fn sync_all() {}

    pub fn mount_root_slot(_dev: &str, _target: &str) -> Result<bool, String> {
        Ok(false)
    }

    pub fn unmount_root_slot(_target: &str) {}

    pub fn write_slot_device(_dev: &str, _bytes: &[u8]) -> Result<(), String> {
        Ok(())
    }

    pub fn reboot_later() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const IMAGE_A: &str = "ghcr.io/kiri/linux:0.1.0";
    const IMAGE_B: &str = "ghcr.io/kiri/linux:0.2.0";

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Fresh, empty directory unique to this test run, so tests never share `boot.json`.
    fn fresh_dir(name: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("kiri-ab-{name}-{}-{nanos}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn fresh_init_creates_committed_slot_a_and_persists_atomically() {
        let dir = fresh_dir("init");
        let mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);

        assert_eq!(mgr.active_slot(), Slot::A);
        assert_eq!(mgr.meta().committed_slot, Slot::A);
        assert!(!mgr.is_trial());
        assert_eq!(mgr.active_image(), IMAGE_A);
        assert_eq!(mgr.meta().max_attempts, 1);

        assert!(dir.join(BOOT_JSON).is_file(), "boot.json must be written on first init");
        assert!(!dir.join("boot.json.tmp").exists(), "no temp file may be left behind");
        let on_disk: BootMeta = serde_json::from_slice(&fs::read(dir.join(BOOT_JSON)).unwrap()).unwrap();
        assert_eq!(&on_disk, mgr.meta());

        let reloaded = AbManager::load_or_init(dir.clone(), "ignored-default");
        assert_eq!(reloaded.meta(), mgr.meta(), "existing boot.json wins over the default image");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stage_upgrade_switches_to_slot_b_with_digest_then_confirm_commits_it() {
        let dir = fresh_dir("stage-confirm");
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);

        let payload = b"rootfs image bytes";
        let (target, sha) = mgr.stage_upgrade(IMAGE_B, Some(payload)).expect("stage should succeed");
        assert_eq!(target, Slot::B);
        assert_eq!(sha, sha256_hex(payload));
        assert_eq!(sha.len(), 64);
        assert_eq!(mgr.active_slot(), Slot::B);
        assert!(mgr.is_trial());
        assert_eq!(mgr.meta().boot_attempts, 0);
        assert_eq!(mgr.meta().slot_b_image, IMAGE_B);
        assert_eq!(mgr.meta().slot_b_sha256, sha);
        assert_eq!(mgr.meta().committed_slot, Slot::A, "staging alone must not commit");
        assert!(dir.join("staged-B.json").is_file());

        let reloaded = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert_eq!(reloaded.active_slot(), Slot::B);
        assert!(reloaded.is_trial());

        let mut mgr = reloaded;
        assert_eq!(mgr.confirm().expect("confirm should succeed"), Slot::B);
        assert_eq!(mgr.meta().committed_slot, Slot::B);
        assert!(!mgr.is_trial());
        assert_eq!(mgr.meta().boot_attempts, 0);
        let reloaded = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert_eq!(reloaded.meta().committed_slot, Slot::B);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stage_without_bytes_digests_the_descriptor() {
        let dir = fresh_dir("descriptor");
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        let (target, sha) = mgr.stage_upgrade(IMAGE_B, None).unwrap();
        assert_eq!(target, Slot::B);
        assert_eq!(sha, sha256_hex(format!("kiri-slot:B:{IMAGE_B}").as_bytes()));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn unconfirmed_trial_rolls_back_to_committed_slot_on_second_boot() {
        let dir = fresh_dir("watchdog");
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        mgr.stage_upgrade(IMAGE_B, Some(b"new")).unwrap();

        // Boot 1: the trial starts and counts one attempt. It is not rolled back yet.
        let mut boot1 = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert!(!boot1.on_boot());
        assert_eq!(boot1.meta().boot_attempts, 1);
        assert_eq!(boot1.active_slot(), Slot::B);
        assert!(boot1.is_trial());

        // Boot 2, from the persisted state, without a confirm: the watchdog rolls back.
        let mut boot2 = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert_eq!(boot2.meta().boot_attempts, 1);
        assert!(boot2.on_boot(), "second unconfirmed boot must roll back");
        assert!(boot2.rolled_back_on_boot());
        assert_eq!(boot2.active_slot(), Slot::A);
        assert_eq!(boot2.active_image(), IMAGE_A);
        assert!(!boot2.is_trial());
        assert_eq!(boot2.meta().boot_attempts, 0);

        // The rollback is persisted, and the next boot is quiet.
        let mut boot3 = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert_eq!(boot3.active_slot(), Slot::A);
        assert!(!boot3.on_boot());
        assert!(!boot3.rolled_back_on_boot());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn confirm_before_second_boot_prevents_rollback() {
        let dir = fresh_dir("confirmed");
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        mgr.stage_upgrade(IMAGE_B, Some(b"new")).unwrap();

        let mut boot1 = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert!(!boot1.on_boot());
        boot1.confirm().unwrap();

        let mut boot2 = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert!(!boot2.on_boot());
        assert_eq!(boot2.active_slot(), Slot::B);
        assert_eq!(boot2.meta().committed_slot, Slot::B);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rollback_flips_back_to_committed_slot_and_clears_trial() {
        let dir = fresh_dir("rollback");
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        mgr.stage_upgrade(IMAGE_B, Some(b"new")).unwrap();
        assert_eq!(mgr.active_slot(), Slot::B);

        let (slot, image) = mgr.rollback().expect("rollback should succeed");
        assert_eq!(slot, Slot::A);
        assert_eq!(image, IMAGE_A);
        assert_eq!(mgr.active_slot(), Slot::A);
        assert!(!mgr.is_trial());
        assert_eq!(mgr.meta().boot_attempts, 0);

        let reloaded = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert_eq!(reloaded.active_slot(), Slot::A);
        assert!(!reloaded.is_trial());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rollback_when_active_is_committed_moves_to_standby_slot() {
        let dir = fresh_dir("rollback-standby");
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        mgr.stage_upgrade(IMAGE_B, Some(b"b")).unwrap();
        mgr.confirm().unwrap();
        // Staging A again makes A active on trial while B stays committed.
        mgr.stage_upgrade("ghcr.io/kiri/linux:0.3.0", Some(b"a")).unwrap();
        assert_eq!(mgr.active_slot(), Slot::A);
        assert_eq!(mgr.meta().committed_slot, Slot::B);

        let (slot, _) = mgr.rollback().unwrap();
        assert_eq!(slot, Slot::B, "rollback goes to the committed slot");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rollback_with_no_trial_and_committed_active_switches_to_standby() {
        let dir = fresh_dir("rollback-fresh");
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        let (slot, _) = mgr.rollback().unwrap();
        assert_eq!(slot, Slot::B, "with A committed and active, the standby slot is the target");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_boot_json_is_replaced_with_a_committed_default() {
        let dir = fresh_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(BOOT_JSON), b"{ not json").unwrap();
        let mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert_eq!(mgr.active_slot(), Slot::A);
        assert_eq!(mgr.meta().committed_slot, Slot::A);
        let reloaded: BootMeta = serde_json::from_slice(&fs::read(dir.join(BOOT_JSON)).unwrap()).unwrap();
        assert_eq!(&reloaded, mgr.meta());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stage_boot_tree_supports_iso9660_fallback_names_and_bios_files() {
        let root = fresh_dir("iso9660-stage");
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("KIRI/SLOT_A")).unwrap();
        fs::create_dir_all(src.join("BOOT/GRUB/I386_PC")).unwrap();
        fs::create_dir_all(src.join("EFI/BOOT")).unwrap();

        // Kernel without initramfs must fail pre-wipe validation.
        fs::write(src.join("KIRI/SLOT_A/VMLINUZ"), b"kernel-bytes").unwrap();
        assert!(!source_has_bootable_slot(&src));
        assert!(resolve_bootable_slots(&src).is_err());

        // Adding ISO 9660 Level 1 INITRAMF.GZ + BIOS payloads stages to canonical paths.
        fs::write(src.join("KIRI/SLOT_A/INITRAMF.GZ"), b"initrd-bytes").unwrap();
        fs::write(src.join("BOOT/GRUB/I386_PC/BOOT.IMG"), b"boot-img").unwrap();
        fs::write(src.join("BOOT/GRUB/I386_PC/CORE.IMG"), b"core-img").unwrap();
        fs::write(src.join("EFI/BOOT/BOOTX64.EFI"), b"efi-bytes").unwrap();
        assert!(source_has_bootable_slot(&src));

        let copied = stage_boot_tree(&src, &dst, "rdinit=/init console=ttyS0,115200").unwrap();
        assert!(dst.join("kiri/slot-a/vmlinuz").is_file());
        assert!(dst.join("kiri/slot-a/initramfs.cpio.gz").is_file());
        assert!(dst.join("kiri/slot-b/vmlinuz").is_file());
        assert!(dst.join("kiri/slot-b/initramfs.cpio.gz").is_file());
        assert!(dst.join("boot/grub/i386-pc/boot.img").is_file());
        assert!(dst.join("boot/grub/i386-pc/core.img").is_file());
        assert!(copied.iter().any(|p| p == "boot/grub/i386-pc/core.img"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn ext4_superblock_check_skips_unformatted_root_slots() {
        let dir = fresh_dir("ext4-sb");
        fs::create_dir_all(&dir).unwrap();

        let empty = dir.join("unformatted.img");
        fs::write(&empty, vec![0u8; 4096]).unwrap();
        assert!(!has_ext4_superblock(&empty));

        let short = dir.join("short.img");
        fs::write(&short, b"too short").unwrap();
        assert!(!has_ext4_superblock(&short));

        let mut ext4 = vec![0u8; 4096];
        ext4[1024 + 56] = 0x53;
        ext4[1024 + 57] = 0xEF;
        let formatted = dir.join("ext4.img");
        fs::write(&formatted, &ext4).unwrap();
        assert!(has_ext4_superblock(&formatted));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn slot_devices_refuse_raw_write_without_discovered_gpt_label() {
        // Under PID 1, a missing ROOT_*/KIRI_ROOT_* label MUST fail closed rather than falling
        // back to hardcoded /dev/vda2 or /dev/vda3 (which now overlap KIRI_BOOT / KIRI_STATE).
        let err = AbManager::resolve_slot_device_for_write(None, true, Slot::B).unwrap_err();
        assert!(err.contains("ROOT_B") && err.contains("KIRI_ROOT_B"), "{err}");
        let err_a = AbManager::resolve_slot_device_for_write(None, true, Slot::A).unwrap_err();
        assert!(err_a.contains("ROOT_A") && err_a.contains("KIRI_ROOT_A"), "{err_a}");

        // Outside PID 1, ALWAYS returns Ok(None) even when a host partition was discovered, so
        // unit tests running on a Linux host can never overwrite a physical root slot.
        assert_eq!(AbManager::resolve_slot_device_for_write(None, false, Slot::B).unwrap(), None);
        assert_eq!(
            AbManager::resolve_slot_device_for_write(Some("/dev/vda4".into()), false, Slot::B).unwrap(),
            None
        );

        // Under PID 1 with a positively discovered GPT label, passes the exact device through.
        assert_eq!(
            AbManager::resolve_slot_device_for_write(Some("/dev/vda4".into()), true, Slot::B).unwrap(),
            Some("/dev/vda4".into())
        );
    }

    #[test]
    fn bios_grub_loader_validates_fail_closed_before_disk_wipe() {
        let dir = fresh_dir("bios-loader");
        fs::create_dir_all(&dir).unwrap();

        // Missing on SeaBIOS (require_bios=true) fails; optional (require_bios=false) returns Ok(None).
        assert!(load_and_validate_bios_grub(&dir, 2048, 1 << 20, true).is_err());
        assert_eq!(load_and_validate_bios_grub(&dir, 2048, 1 << 20, false).unwrap(), None);

        // Partial pair (boot.img without core.img) fails even when optional.
        let bios_dir = dir.join(BIOS_GRUB_DIR);
        fs::create_dir_all(&bios_dir).unwrap();
        let mut boot_img = [0u8; 512];
        boot_img[0] = 0xEB;
        boot_img[510] = 0x55;
        boot_img[511] = 0xAA;
        fs::write(bios_dir.join("boot.img"), boot_img).unwrap();
        assert!(load_and_validate_bios_grub(&dir, 2048, 1 << 20, false).is_err());

        // Non-NotFound I/O error (core.img is a directory) fails.
        fs::create_dir_all(bios_dir.join("core.img")).unwrap();
        assert!(load_and_validate_bios_grub(&dir, 2048, 1 << 20, false).is_err());
        fs::remove_dir_all(bios_dir.join("core.img")).unwrap();

        // Corrupt core.img (bad blocklist) fails.
        fs::write(bios_dir.join("core.img"), vec![0u8; 2048]).unwrap();
        assert!(load_and_validate_bios_grub(&dir, 2048, 1 << 20, false).is_err());

        // Valid pair succeeds and overflowed LBA fails before any write.
        let mut core_img = vec![0u8; 2048];
        core_img[508..510].copy_from_slice(&3u16.to_le_bytes());
        core_img[510..512].copy_from_slice(&0x0820u16.to_le_bytes());
        fs::write(bios_dir.join("core.img"), &core_img).unwrap();
        let (b, c) = load_and_validate_bios_grub(&dir, 2048, 1 << 20, true).unwrap().unwrap();
        assert_eq!(b.len(), 512);
        assert_eq!(c.len(), 2048);
        assert!(validate_bios_grub_payloads(u64::MAX / 512 + 1, 1 << 20, &b, &c).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn sha256_hex_matches_the_standard_test_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn boot_without_trial_does_not_touch_attempts() {
        let dir = fresh_dir("no-trial");
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert!(!mgr.on_boot());
        assert_eq!(mgr.meta().boot_attempts, 0);
        assert!(!mgr.is_root_slot_mounted(), "root slot is only mounted under PID 1 on Linux");
        let _ = fs::remove_dir_all(dir);
    }

    // --- release bundles, GRUB and installer -----------------------------------------------

    /// Builds a `.tar.gz` from `(raw tar path, contents)` pairs. Paths are written into the header
    /// as given, so tests can build hostile archives that `tar::Builder::append_data` would refuse.
    fn make_bundle(dir: &Path, entries: &[(&str, &[u8])]) -> (PathBuf, String) {
        let path = dir.join("bundle.tar.gz");
        let gz = flate2::write::GzEncoder::new(File::create(&path).unwrap(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(gz);
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            {
                let raw = &mut header.as_old_mut().name;
                raw.fill(0);
                raw[..name.len()].copy_from_slice(name.as_bytes());
            }
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
        let (sha, _) = file_sha256_hex(&path).unwrap();
        (path, sha)
    }

    fn good_bundle(dir: &Path) -> (PathBuf, String) {
        make_bundle(
            dir,
            &[("./vmlinuz", b"kernel-0.2.1"), ("./initramfs.cpio.gz", b"initramfs-0.2.1"), ("./os-version", b"Kiri Linux 0.2.1\n")],
        )
    }

    #[test]
    fn install_bundle_verifies_sha_and_swaps_slot_b_atomically() {
        let dir = fresh_dir("bundle-ok");
        fs::create_dir_all(&dir).unwrap();
        let boot = dir.join("boot");
        let old_b = slot_dir(&boot, Slot::B);
        fs::create_dir_all(&old_b).unwrap();
        fs::write(old_b.join("vmlinuz"), b"old-kernel").unwrap();
        fs::write(old_b.join("stale-file"), b"x").unwrap();

        let (bundle, sha) = good_bundle(&dir);
        let report = install_bundle_to_slot(&boot, Slot::B, &bundle, &sha.to_ascii_uppercase()).expect("install");
        assert_eq!(report.slot, Slot::B);
        assert_eq!(report.kernel, "vmlinuz");
        assert_eq!(report.sha256, sha);
        assert_eq!(report.files, vec!["initramfs.cpio.gz", "os-version", "vmlinuz"]);
        assert_eq!(report.os_version.as_deref(), Some("Kiri Linux 0.2.1"));
        assert_eq!(fs::read(old_b.join("vmlinuz")).unwrap(), b"kernel-0.2.1");
        assert_eq!(fs::read(old_b.join("initramfs.cpio.gz")).unwrap(), b"initramfs-0.2.1");
        assert!(!old_b.join("stale-file").exists(), "the old slot is replaced, not merged");
        assert!(!boot.join("kiri/slot-b.new").exists());
        assert!(!boot.join("kiri/slot-b.old").exists());
        assert!(!slot_dir(&boot, Slot::A).exists(), "only the target slot is touched");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn install_bundle_rejects_wrong_sha_and_leaves_slot_untouched() {
        let dir = fresh_dir("bundle-badsha");
        fs::create_dir_all(&dir).unwrap();
        let boot = dir.join("boot");
        let b = slot_dir(&boot, Slot::B);
        fs::create_dir_all(&b).unwrap();
        fs::write(b.join("vmlinuz"), b"old-kernel").unwrap();
        let (bundle, _) = good_bundle(&dir);
        let wrong = "0".repeat(64);
        let err = install_bundle_to_slot(&boot, Slot::B, &bundle, &wrong).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert_eq!(fs::read(b.join("vmlinuz")).unwrap(), b"old-kernel");
        assert!(!boot.join("kiri/slot-b.new").exists());
        assert!(install_bundle_to_slot(&boot, Slot::B, &bundle, "not-hex").unwrap_err().contains("64 hex"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn install_bundle_rejects_path_traversal_absolute_and_nested_entries() {
        for (case, hostile) in [("dotdot", "../evil"), ("abs", "/etc/evil"), ("nested", "sub/vmlinuz")] {
            let dir = fresh_dir(&format!("bundle-{case}"));
            fs::create_dir_all(&dir).unwrap();
            let boot = dir.join("boot");
            let (bundle, sha) = make_bundle(&dir, &[("vmlinuz", b"k"), ("initramfs.cpio.gz", b"i"), (hostile, b"pwned")]);
            let err = install_bundle_to_slot(&boot, Slot::A, &bundle, &sha).unwrap_err();
            assert!(err.contains("escapes") || err.contains("nested"), "{case}: {err}");
            assert!(!dir.join("evil").exists() && !boot.join("kiri/evil").exists());
            assert!(!slot_dir(&boot, Slot::A).exists(), "{case}: nothing may be activated");
            assert!(!boot.join("kiri/slot-a.new").exists(), "{case}: the .new dir is cleaned up");
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn install_bundle_rejects_symlinks_and_missing_kernel() {
        let dir = fresh_dir("bundle-link");
        fs::create_dir_all(&dir).unwrap();
        let boot = dir.join("boot");
        let path = dir.join("link.tar.gz");
        {
            let gz = flate2::write::GzEncoder::new(File::create(&path).unwrap(), flate2::Compression::fast());
            let mut builder = tar::Builder::new(gz);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            builder.append_link(&mut h, "vmlinuz", "/etc/shadow").unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let (sha, _) = file_sha256_hex(&path).unwrap();
        assert!(install_bundle_to_slot(&boot, Slot::A, &path, &sha).unwrap_err().contains("only regular files"));

        let (bundle, sha) = make_bundle(&dir, &[("initramfs.cpio.gz", b"i"), ("vmlinuz", b"")]);
        assert!(install_bundle_to_slot(&boot, Slot::A, &bundle, &sha).unwrap_err().contains("kernel"));
        let (bundle, sha) = make_bundle(&dir, &[("Image", b"arm64")]);
        assert!(install_bundle_to_slot(&boot, Slot::A, &bundle, &sha).unwrap_err().contains("initramfs"));
        let (bundle, sha) = make_bundle(&dir, &[("Image", b"arm64"), ("initramfs.cpio.gz", b"i"), ("._Image", b"junk")]);
        let report = install_bundle_to_slot(&boot, Slot::A, &bundle, &sha).unwrap();
        assert_eq!(report.kernel, "Image");
        assert!(!slot_dir(&boot, Slot::A).join("._Image").exists(), "unknown files are skipped");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn grub_config_defaults_to_new_slot_and_keeps_fleet_args() {
        let dir = fresh_dir("grub");
        fs::create_dir_all(dir.join("EFI/BOOT")).unwrap();
        let cmdline = "BOOT_IMAGE=/kiri/slot-a/vmlinuz console=ttyS0,115200 kiri.slot=a kiri.join=kjt_abc kiri.ca_fp=abcd1234 kiri.fleet=https://10.0.2.2:8443 kiri.install=/dev/sda evil=$(x)";
        write_grub_slot_config(&dir, Slot::B, Slot::A, cmdline).unwrap();
        let efi = fs::read_to_string(dir.join(GRUB_EFI_CFG)).unwrap();
        assert!(!dir.join(GRUB_BIOS_CFG).exists(), "only the existing loader dir is written");
        assert!(efi.contains("set timeout=2"));
        assert!(efi.contains("set default=\"0\""));
        assert!(efi.contains("serial --unit=0 --speed=115200"));
        assert!(efi.contains("terminal_input serial console"));
        assert!(efi.contains("terminal_output serial console"));
        let b_at = efi.find("linux /kiri/slot-b/").expect("slot b entry");
        let a_at = efi.find("linux /kiri/slot-a/").expect("slot a entry");
        assert!(b_at < a_at, "slot B is entry 0");
        let linux_lines: Vec<&str> = efi.lines().filter(|l| l.trim_start().starts_with("linux ")).collect();
        assert_eq!(linux_lines.len(), 2);
        assert!(linux_lines[0].ends_with("kiri.slot=b"), "{}", linux_lines[0]);
        assert!(linux_lines[1].ends_with("kiri.slot=a"), "{}", linux_lines[1]);
        for line in &linux_lines {
            assert!(line.contains("kiri.join=kjt_abc") && line.contains("kiri.ca_fp=abcd1234") && line.contains("console=ttyS0,115200"));
            assert_eq!(line.matches("kiri.slot=").count(), 1, "stale kiri.slot= removed: {line}");
            assert!(!line.contains("BOOT_IMAGE=") && !line.contains("kiri.install=") && !line.contains("$("));
        }
        assert!(efi.contains("initrd /kiri/slot-b/initramfs.cpio.gz"));
        assert!(!dir.join("EFI/BOOT/grub.cfg.tmp").exists());

        // Re-render with no explicit args: the arguments carry over from the current grub.cfg.
        write_grub_slot_config(&dir, Slot::A, Slot::B, "").unwrap();
        let again = fs::read_to_string(dir.join(GRUB_EFI_CFG)).unwrap();
        let first = again.lines().find(|l| l.trim_start().starts_with("linux ")).unwrap();
        assert!(first.contains("/kiri/slot-a/") && first.contains("kiri.join=kjt_abc") && first.ends_with("kiri.slot=a"));
        assert_eq!(first.matches("kiri.slot=").count(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn grub_config_creates_both_paths_and_systemd_boot_entries() {
        let dir = fresh_dir("grub-fresh");
        fs::create_dir_all(dir.join("loader")).unwrap();
        fs::create_dir_all(slot_dir(&dir, Slot::A)).unwrap();
        fs::write(slot_dir(&dir, Slot::A).join("Image"), b"arm64").unwrap();
        write_grub_slot_config(&dir, Slot::A, Slot::B, "console=ttyAMA0").unwrap();
        let efi = fs::read_to_string(dir.join(GRUB_EFI_CFG)).unwrap();
        assert_eq!(efi, fs::read_to_string(dir.join(GRUB_BIOS_CFG)).unwrap());
        assert!(efi.contains("linux /kiri/slot-a/Image console=ttyAMA0 kiri.slot=a"));
        assert!(fs::read_to_string(dir.join("loader/loader.conf")).unwrap().starts_with("default kiri-slot-a.conf"));
        let entry_b = fs::read_to_string(dir.join("loader/entries/kiri-slot-b.conf")).unwrap();
        assert!(entry_b.contains("options console=ttyAMA0 kiri.slot=b"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rollback_rewrites_grub_back_to_committed_slot_a() {
        let dir = fresh_dir("rollback-grub");
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        mgr.stage_upgrade(IMAGE_B, None).unwrap();
        fs::create_dir_all(dir.join("EFI/BOOT")).unwrap();
        write_grub_slot_config(&dir, Slot::B, Slot::A, "kiri.join=kjt_x kiri.slot=a").unwrap();
        let first = |cfg: &str| cfg.lines().find(|l| l.trim_start().starts_with("linux ")).unwrap().to_string();
        assert!(first(&fs::read_to_string(dir.join(GRUB_EFI_CFG)).unwrap()).ends_with("kiri.slot=b"));

        let (slot, _) = mgr.rollback().unwrap();
        assert_eq!(slot, Slot::A);
        let line = first(&fs::read_to_string(dir.join(GRUB_EFI_CFG)).unwrap());
        assert!(line.contains("/kiri/slot-a/") && line.ends_with("kiri.slot=a") && line.contains("kiri.join=kjt_x"), "{line}");

        // The boot watchdog rollback rewrites GRUB the same way.
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        mgr.stage_upgrade(IMAGE_B, None).unwrap();
        write_grub_slot_config(&dir, Slot::B, Slot::A, "").unwrap();
        let mut boot1 = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert!(!boot1.on_boot_with(Some(Slot::B), None));
        let mut boot2 = AbManager::load_or_init(dir.clone(), IMAGE_A);
        assert!(boot2.on_boot_with(Some(Slot::B), None));
        assert_eq!(boot2.active_slot(), Slot::A);
        assert!(first(&fs::read_to_string(dir.join(GRUB_EFI_CFG)).unwrap()).ends_with("kiri.slot=a"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rollback_without_boot_loader_does_not_create_grub_files() {
        let dir = fresh_dir("rollback-nogrub");
        let mut mgr = AbManager::load_or_init(dir.clone(), IMAGE_A);
        mgr.stage_upgrade(IMAGE_B, None).unwrap();
        mgr.rollback().unwrap();
        assert!(!dir.join("EFI").exists() && !dir.join("boot").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn booted_trial_slot_keeps_trial_and_records_real_os_version() {
        let dir = fresh_dir("os-version");
        let mut mgr = AbManager::load_or_init(dir.clone(), "Kiri Linux 0.2.0");
        mgr.stage_upgrade("Kiri Linux 0.2.1", None).unwrap();
        let mut boot = AbManager::load_or_init(dir.clone(), "ignored");
        assert!(!boot.on_boot_with(Some(Slot::B), Some("Kiri Linux 0.2.1-rc2\n")));
        assert!(boot.is_trial());
        assert_eq!(boot.active_slot(), Slot::B);
        assert_eq!(boot.meta().boot_attempts, 1);
        assert_eq!(boot.active_image(), "Kiri Linux 0.2.1-rc2");
        assert_eq!(AbManager::load_or_init(dir.clone(), "x").active_image(), "Kiri Linux 0.2.1-rc2");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn grub_fallback_to_committed_slot_abandons_the_trial() {
        let dir = fresh_dir("grub-fellback");
        let mut mgr = AbManager::load_or_init(dir.clone(), "Kiri Linux 0.2.0");
        mgr.stage_upgrade("Kiri Linux 0.2.1", None).unwrap();
        let mut boot = AbManager::load_or_init(dir.clone(), "x");
        assert!(boot.on_boot_with(Some(Slot::A), Some("Kiri Linux 0.2.0")));
        assert_eq!(boot.active_slot(), Slot::A);
        assert!(!boot.is_trial());
        assert_eq!(boot.active_image(), "Kiri Linux 0.2.0");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn booted_slot_parses_last_kiri_slot_argument() {
        assert_eq!(parse_booted_slot("console=ttyS0 kiri.slot=a"), Some(Slot::A));
        assert_eq!(parse_booted_slot("kiri.slot=a kiri.slot=B"), Some(Slot::B));
        assert_eq!(parse_booted_slot("kiri.slot=c"), None);
        assert_eq!(parse_booted_slot(""), None);
    }

    #[test]
    fn verify_file_sha256_matches_and_mismatches() {
        let dir = fresh_dir("verify");
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("root.hash");
        fs::write(&f, b"abc").unwrap();
        let good = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        assert_eq!(verify_file_sha256(&f, good).unwrap(), good.to_ascii_lowercase());
        assert!(verify_file_sha256(&f, &"f".repeat(64)).unwrap_err().contains("mismatch"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn install_targets_must_be_whole_disks() {
        for ok in ["/dev/sda", "/dev/sdab", "/dev/vda", "/dev/xvdb", "/dev/nvme0n1", "/dev/nvme12n3"] {
            assert!(validate_install_target(ok).is_ok(), "{ok}");
        }
        for bad in ["/dev/sda1", "/dev/nvme0n1p1", "/dev/nvme0", "/dev/mmcblk0", "sda", "/dev/../dev/sda", "/dev/sd", "/tmp/disk.img", "/dev/loop0"] {
            assert!(validate_install_target(bad).is_err(), "{bad}");
        }
        assert_eq!(partition_device("/dev/sda", 1), "/dev/sda1");
        assert_eq!(partition_device("/dev/nvme0n1", 2), "/dev/nvme0n1p2");
    }

    #[test]
    fn mounted_partitions_are_detected_per_disk() {
        let mounts = "/dev/sda1 /boot/kiri vfat rw 0 0\n/dev/sdb2 /var/lib/kiri ext4 rw 0 0\n/dev/nvme0n1p2 /x ext4 rw 0 0\nproc /proc proc rw 0 0\n";
        assert_eq!(mounted_partitions_of("/dev/sda", mounts), vec!["/dev/sda1"]);
        assert_eq!(mounted_partitions_of("/dev/nvme0n1", mounts), vec!["/dev/nvme0n1p2"]);
        assert!(mounted_partitions_of("/dev/sdc", mounts).is_empty());
    }

    #[test]
    fn gpt_layout_round_trips_on_a_file_backed_disk() {
        let dir = fresh_dir("gpt");
        fs::create_dir_all(&dir).unwrap();
        let img = dir.join("disk.img");
        let size: u64 = 8 << 30;
        let mut f = fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&img).unwrap();
        f.set_len(size).unwrap();
        assert!(plan_install_layout(1 << 30).is_err(), "tiny disks are refused");
        let parts = plan_install_layout(size).unwrap();
        assert_eq!(parts[0].name, "BIOS_BOOT");
        assert_eq!(parts[0].type_guid, GPT_TYPE_BIOS_BOOT);
        assert_eq!(parts[0].first_lba, 2048);
        assert_eq!((parts[0].last_lba - parts[0].first_lba + 1) * 512, INSTALL_BIOS_BOOT_BYTES);
        assert_eq!(parts[1].name, "KIRI_BOOT");
        assert_eq!(parts[1].type_guid, GPT_TYPE_ESP);
        assert_eq!(parts[1].first_lba, 4096);
        assert_eq!((parts[1].last_lba - parts[1].first_lba + 1) * 512, INSTALL_BOOT_BYTES);
        assert_eq!(parts[2].name, "KIRI_STATE");
        assert_eq!(parts[2].first_lba % 2048, 0);
        assert!(parts[2].last_lba < size / 512 - 33);
        write_gpt(&mut f, size, &parts).unwrap();
        assert_eq!(read_gpt(&mut f).unwrap(), parts);

        // Verify Legacy BIOS GRUB install patches MBR 0..440 + 0x5C and BIOS_BOOT core.img blocklist
        let mut boot_img = vec![0u8; 512];
        boot_img[0..3].copy_from_slice(&[0xEB, 0x63, 0x90]);
        boot_img[0x5C..0x64].copy_from_slice(&1u64.to_le_bytes());
        boot_img[510..512].copy_from_slice(&[0x55, 0xAA]);
        let mut core_img = vec![0x90u8; 6 * 512 - 11];
        core_img[488..500].fill(0);
        core_img[500..508].copy_from_slice(&2u64.to_le_bytes());
        core_img[508..510].copy_from_slice(&5u16.to_le_bytes());
        core_img[510..512].copy_from_slice(&0x0820u16.to_le_bytes());
        install_bios_grub_to_disk(&mut f, parts[0].first_lba, INSTALL_BIOS_BOOT_BYTES, &boot_img, &core_img).unwrap();
        // GPT must remain intact after BIOS MBR install
        assert_eq!(read_gpt(&mut f).unwrap(), parts);

        use std::io::{Read, Seek, SeekFrom};
        let mut mbr = [0u8; 512];
        f.seek(SeekFrom::Start(0)).unwrap();
        f.read_exact(&mut mbr).unwrap();
        assert_eq!(&mbr[0..3], &[0xEB, 0x63, 0x90]);
        assert_eq!(u64::from_le_bytes(mbr[0x5C..0x64].try_into().unwrap()), 2048);
        assert_eq!((mbr[450], mbr[510], mbr[511]), (0xEE, 0x55, 0xAA));
        let mut core_hdr = [0u8; 512];
        f.seek(SeekFrom::Start(2048 * 512)).unwrap();
        f.read_exact(&mut core_hdr).unwrap();
        assert_eq!(u64::from_le_bytes(core_hdr[500..508].try_into().unwrap()), 2049);
        assert_eq!(u16::from_le_bytes(core_hdr[508..510].try_into().unwrap()), 5);
        assert_eq!(u16::from_le_bytes(core_hdr[510..512].try_into().unwrap()), 0x0820);
        let mut backup = [0u8; 8];
        f.seek(SeekFrom::Start(size - 512)).unwrap();
        f.read_exact(&mut backup).unwrap();
        assert_eq!(&backup, b"EFI PART");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn guid_encoding_is_mixed_endian() {
        let b = guid_to_bytes(GPT_TYPE_ESP).unwrap();
        assert_eq!(&b[..4], &[0x28, 0x73, 0x2A, 0xC1]);
        assert_eq!(&b[8..], &[0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]);
        assert_eq!(installer::guid_from_bytes(&b), GPT_TYPE_ESP);
        assert!(guid_to_bytes("nope").is_err());
    }

    #[test]
    fn stage_boot_tree_copies_slots_efi_and_writes_grub() {
        let dir = fresh_dir("stage-tree");
        let src = dir.join("src");
        let dst = dir.join("dst");
        let a = slot_dir(&src, Slot::A);
        fs::create_dir_all(&a).unwrap();
        fs::write(a.join("vmlinuz"), b"k").unwrap();
        fs::write(a.join("initramfs.cpio.gz"), b"i").unwrap();
        fs::write(a.join("os-version"), b"Kiri Linux 0.2.1\n").unwrap();
        fs::create_dir_all(src.join("EFI/BOOT")).unwrap();
        fs::write(src.join("EFI/BOOT/BOOTX64.EFI"), b"grub-efi").unwrap();
        fs::write(src.join("EFI/BOOT/grub.cfg"), b"old config").unwrap();
        fs::create_dir_all(src.join(BIOS_GRUB_DIR)).unwrap();
        fs::write(src.join(BIOS_GRUB_DIR).join("boot.img"), b"boot").unwrap();
        fs::write(src.join(BIOS_GRUB_DIR).join("core.img"), b"core").unwrap();

        let copied = stage_boot_tree(&src, &dst, "console=ttyS0 kiri.install=/dev/sda kiri.join=kjt_1").unwrap();
        assert!(copied.contains(&"EFI/BOOT/BOOTX64.EFI".to_string()));
        assert!(copied.contains(&"boot/grub/i386-pc/boot.img".to_string()));
        assert!(copied.contains(&"boot/grub/i386-pc/core.img".to_string()));
        assert!(copied.contains(&"kiri/slot-a/vmlinuz".to_string()));
        assert!(copied.contains(&"kiri/slot-b/vmlinuz".to_string()), "slot A doubles as the fallback");
        assert_eq!(fs::read(slot_dir(&dst, Slot::B).join("initramfs.cpio.gz")).unwrap(), b"i");
        let grub = fs::read_to_string(dst.join(GRUB_EFI_CFG)).unwrap();
        let bios_grub = fs::read_to_string(dst.join(GRUB_BIOS_CFG)).unwrap();
        assert_eq!(grub, bios_grub, "both UEFI and BIOS grub.cfg must be written");
        assert!(grub.contains("linux /kiri/slot-a/vmlinuz console=ttyS0 kiri.join=kjt_1 kiri.slot=a"));
        assert!(!grub.contains("kiri.install="), "the installed system must not reinstall itself");
        assert!(!grub.contains("old config"));

        assert!(stage_boot_tree(&dir.join("empty"), &dir.join("dst2"), "").unwrap_err().contains("kiri.install_url"));
        let _ = fs::remove_dir_all(dir);
    }
}
