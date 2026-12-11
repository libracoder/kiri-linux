//! A/B immutable root slot manager with watchdog rollback (Pillar 3).
//!
//! The disk has two read-only root slots, `ROOT_A` (`/dev/vda2`) and `ROOT_B` (`/dev/vda3`), and a
//! small `KIRI_BOOT` partition (`/dev/vda1`, mounted at `/boot/kiri`) that holds `boot.json`. The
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
    pub fn on_boot(&mut self) -> bool {
        self.rolled_back_on_boot = false;
        if self.meta.trial_active {
            if self.meta.boot_attempts >= self.meta.max_attempts {
                let target = self.meta.committed_slot;
                let mut next = self.meta.clone();
                next.active_slot = target;
                next.trial_active = false;
                next.boot_attempts = 0;
                self.commit_lossy(next);
                self.rolled_back_on_boot = true;
                eprintln!("ab: trial boot exceeded max attempts -> rolled back to slot {target:?}");
            } else {
                let mut next = self.meta.clone();
                next.boot_attempts += 1;
                eprintln!(
                    "ab: trial boot attempt {}/{} on slot {:?}",
                    next.boot_attempts, next.max_attempts, next.active_slot
                );
                self.commit_lossy(next);
            }
        }
        self.mount_active_root();
        self.rolled_back_on_boot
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

    /// Block device that holds the root image for `slot`, discovered by GPT partition label
    /// (`ROOT_A` / `ROOT_B`) so both 4-partition virtio disks and 5-partition NVMe/SATA/USB UEFI
    /// disks resolve cleanly, falling back to `/dev/vda2` and `/dev/vda3` if sysfs has no labels.
    pub fn resolve_slot_device(slot: Slot) -> String {
        let disks = crate::hw::discover_gpt_partitions();
        match slot {
            Slot::A => disks.root_a.unwrap_or_else(|| Self::slot_device(Slot::A).to_string()),
            Slot::B => disks.root_b.unwrap_or_else(|| Self::slot_device(Slot::B).to_string()),
        }
    }

    /// Default virtio block device that holds the root image for `slot`.
    pub fn slot_device(slot: Slot) -> &'static str {
        match slot {
            Slot::A => "/dev/vda2",
            Slot::B => "/dev/vda3",
        }
    }

    /// Stages a new root image in the standby slot and starts a trial boot on it.
    ///
    /// With `rootfs_image_bytes`, the image is written to the standby partition on Linux when that
    /// partition exists. Without bytes, only the metadata changes and the digest covers the staged
    /// descriptor `kiri-slot:{slot}:{oci_ref}`. Returns the target slot and the SHA-256 in hex.
    pub fn stage_upgrade(&mut self, oci_ref: &str, rootfs_image_bytes: Option<&[u8]>) -> Result<(Slot, String), String> {
        let target = self.meta.active_slot.other();
        let (sha256, bytes_len) = match rootfs_image_bytes {
            Some(bytes) => (sha256_hex(bytes), bytes.len() as u64),
            None => (sha256_hex(format!("kiri-slot:{target:?}:{oci_ref}").as_bytes()), 0),
        };

        if let Some(bytes) = rootfs_image_bytes {
            let dev = Self::resolve_slot_device(target);
            if Path::new(&dev).exists() {
                platform::write_slot_device(&dev, bytes)?;
            } else {
                eprintln!("ab: {dev} not present, staging metadata only");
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
        let dev = Self::resolve_slot_device(slot);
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

    fn is_pid1() -> bool {
        std::process::id() == 1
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

    /// Writes `bytes` to the start of the block device `dev` and syncs it. Refuses an image larger
    /// than the device so a write can never run past the end of the partition.
    pub fn write_slot_device(dev: &str, bytes: &[u8]) -> Result<(), String> {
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
    fn slot_devices_match_the_gpt_layout() {
        assert_eq!(AbManager::slot_device(Slot::A), "/dev/vda2");
        assert_eq!(AbManager::slot_device(Slot::B), "/dev/vda3");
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
}
