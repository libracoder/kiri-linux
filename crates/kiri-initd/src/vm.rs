//! KVM virtual machines the fleet controller runs on this node.
//!
//! Everything about one VM lives in `<store_root>/vms/<vm_id>/`: `meta.json`, `disk.qcow2`, an
//! optional cloud-init `seed.iso`, the `qmp.sock`, `vnc.sock` and `serial.sock` Unix sockets,
//! `qemu.pid`, `serial.log` and one JSON file per snapshot in `snapshots/`. Downloaded cloud images
//! and ISOs are in `<store_root>/vm-images/`, backups in `<store_root>/vm-backups/<vm_id>/`.
//!
//! [`VmManager`] validates commands and keeps that state. [`VmRuntime`] is the layer that touches
//! processes and disk images: [`QemuVmRuntime`] drives QEMU, and the tests use a fake one.
//!
//! What the controller expects (`kiri-fleetd/src/commands.rs`): a completed `create`, `start` or
//! `reboot` means the VM is running, a completed `stop`, `clone` or `backup-restore` means it is
//! off, and so is a template that was created. A VM whose `create` or `clone` failed is dropped by
//! the controller without another command, so nothing of it may stay here.

use crate::fleet::write_atomic_text;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

/// How long a guest gets to shut down by itself before it is forced off.
pub const STOP_GRACE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(200);
const TERM_WAIT: Duration = Duration::from_secs(15);
const KILL_WAIT: Duration = Duration::from_secs(5);
const QMP_TIMEOUT: Duration = Duration::from_secs(10);
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(60);
/// Snapshots write the guest's memory to disk, and deleting one can rewrite a lot of metadata.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const QMP_MAX_LINE: u64 = 1 << 20;
const TOOL_MAX_OUTPUT: u64 = 8 << 20;
const EVENT_LOG_MAX_BYTES: u64 = 4 << 20;
/// Downloads and copies of whole disks. The controller gives up on a command after an hour.
const COPY_TIMEOUT: Duration = Duration::from_secs(45 * 60);
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
/// Largest cloud image or ISO a VM may bring.
const IMAGE_MAX_BYTES: u64 = 64 * GIB;
const USER_DATA_MAX_BYTES: usize = 32 * 1024;
const SSH_KEY_MAX_BYTES: usize = 8 * 1024;
const URL_MAX_BYTES: usize = 2048;
/// The name QEMU knows the VM's own disk by.
const DISK_ID: &str = "disk0";
/// Searched after `PATH`, which PID 1 may not have.
const TOOL_DIRS: &[&str] = &[
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/var/lib/kiri/bin",
];
/// UEFI firmware for arm64 guests, which have no built-in BIOS.
const ARM_FIRMWARE: &[&str] = &[
    "/usr/share/AAVMF/AAVMF_CODE.fd",
    "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
    "/usr/share/edk2/aarch64/QEMU_EFI.fd",
    "/usr/share/qemu/edk2-aarch64-code.fd",
];

/// UEFI firmware for x86 guests: images that hold code and variables, which is what `-bios` takes.
const X86_FIRMWARE: &[&str] = &[
    "/usr/share/OVMF/OVMF.fd",
    "/usr/share/ovmf/OVMF.fd",
    "/usr/share/qemu/OVMF.fd",
    "/usr/share/edk2/ovmf/OVMF.stateless.fd",
    "/usr/share/edk2/x64/OVMF.4m.fd",
    "/usr/share/ovmf/x64/OVMF.fd",
];

/// The VM a command is about. Mirrors `VmCommandSpec` in `kiri-fleetd/src/commands.rs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmCommandSpec {
    pub vm_id: String,
    pub name: String,
    pub guest_os: String,
    pub vcpus: u32,
    pub memory_mb: u64,
    pub disk_gb: u64,
    #[serde(default)]
    pub ip_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_name: Option<String>,
    /// Cloud image (qcow2 or raw) the disk starts from. Used by `create` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    /// ISO in the VM's CD-ROM drive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso_url: Option<String>,
    /// For cloud-init. Used by `create` only, like `cloud_init_user_data`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_init_user_data: Option<String>,
    /// Host bridge the network card is on. Without one the VM is behind NAT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_bridge: Option<String>,
    /// UEFI instead of BIOS. The default is UEFI on arm64, which has nothing else, and BIOS on x86.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uefi: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_pci_bdf: Option<String>,
    /// A template never runs, so clones can share its disk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_template: bool,
    /// The VM a `clone` copies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_vm_id: Option<String>,
    /// Copy the whole disk instead of layering on the source's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub full_clone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
    /// Checksum a backup must have before it is restored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_sha256: Option<String>,
}

impl VmCommandSpec {
    /// The VM itself, without what one command was about.
    fn without_command(self) -> Self {
        Self {
            snapshot_id: None,
            snapshot_name: None,
            source_vm_id: None,
            full_clone: false,
            backup_id: None,
            backup_sha256: None,
            ..self
        }
    }

    /// These settings replaced by the controller's current ones, except what only `create` is told.
    fn updated_by(&self, new: &Self) -> Self {
        Self {
            image_url: self.image_url.clone(),
            ssh_public_key: self.ssh_public_key.clone(),
            cloud_init_user_data: self.cloud_init_user_data.clone(),
            ..new.clone().without_command()
        }
    }

    /// Whether a running VM has to be started again to get from one to the other.
    fn same_hardware(&self, other: &Self) -> bool {
        self.vcpus == other.vcpus
            && self.memory_mb == other.memory_mb
            && self.iso_url == other.iso_url
            && self.network_bridge == other.network_bridge
            && self.uefi == other.uefi
            && self.gpu_pci_bdf == other.gpu_pci_bdf
    }
}

/// Whether a VM's QEMU process is alive. The controller compares this with what it shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VmLiveState {
    pub vm_id: String,
    pub running: bool,
}

/// What a finished command reports back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandOutcome {
    pub detail: String,
    pub ip_address: Option<String>,
    pub size_mb: Option<u64>,
    /// Checksum of a backup.
    pub sha256: Option<String>,
}

impl CommandOutcome {
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            ..Self::default()
        }
    }
}

/// `meta.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VmMeta {
    #[serde(flatten)]
    spec: VmCommandSpec,
    /// Whether the VM is meant to be on, so it comes back after the node restarts.
    desired_running: bool,
    created_at: u64,
    /// The template whose disk this VM's disk is layered on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linked_to: Option<String>,
    /// The hardware was changed while the VM was running, so a reset is not enough to apply it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    restart_needed: bool,
}

/// `snapshots/<snapshot_id>.json`.
#[derive(Debug, Serialize, Deserialize)]
struct SnapshotMeta {
    id: String,
    name: String,
    created_at: u64,
    size_mb: Option<u64>,
    /// Taken while the VM was running, so it holds the memory too.
    with_memory: bool,
}

/// The files of one VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmPaths {
    pub dir: PathBuf,
}

impl VmPaths {
    fn meta(&self) -> PathBuf {
        self.dir.join("meta.json")
    }
    fn disk(&self) -> PathBuf {
        self.dir.join("disk.qcow2")
    }
    fn seed(&self) -> PathBuf {
        self.dir.join("seed.iso")
    }
    fn qmp(&self) -> PathBuf {
        self.dir.join("qmp.sock")
    }
    fn vnc(&self) -> PathBuf {
        self.dir.join("vnc.sock")
    }
    fn serial(&self) -> PathBuf {
        self.dir.join("serial.sock")
    }
    fn pid(&self) -> PathBuf {
        self.dir.join("qemu.pid")
    }
    fn snapshot(&self, id: &str) -> PathBuf {
        self.dir.join("snapshots").join(format!("{id}.json"))
    }
}

/// IDs become directory names and QEMU arguments, so only letters, digits, `_` and `-` pass. The
/// first must be a letter: `qemu-img` would take a number for the index of another snapshot.
pub fn validate_slug(what: &str, id: &str) -> Result<(), String> {
    let safe = id.len() <= 64
        && id.starts_with(|c: char| c.is_ascii_alphabetic())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if safe {
        Ok(())
    } else {
        Err(format!("{what} {id:?} is not a valid ID."))
    }
}

/// The same limits as the controller.
fn validate_size(spec: &VmCommandSpec) -> Result<(), String> {
    if !(1..=128).contains(&spec.vcpus) {
        return Err(format!("{} vCPUs is outside 1 to 128.", spec.vcpus));
    }
    if !(256..=524_288).contains(&spec.memory_mb) {
        return Err(format!(
            "{} MB of memory is outside 256 to 524288.",
            spec.memory_mb
        ));
    }
    if !(4..=16_384).contains(&spec.disk_gb) {
        return Err(format!("A {} GB disk is outside 4 to 16384.", spec.disk_gb));
    }
    Ok(())
}

/// Checks what goes into QEMU's arguments, into files and out on the network. The controller has
/// the same rules, but the node does not rely on that.
fn validate_options(spec: &VmCommandSpec) -> Result<(), String> {
    if let Some(ip) = configured_ip(spec)
        && kiri_node_config::vm_address_cidr(&ip).is_none()
    {
        return Err("Invalid VM IP address or subnet prefix.".into());
    }
    for url in [&spec.image_url, &spec.iso_url].into_iter().flatten() {
        url_host(url)?;
    }
    if let Some(key) = &spec.ssh_public_key
        && (key.trim().is_empty()
            || key.len() > SSH_KEY_MAX_BYTES
            || key.chars().any(char::is_control))
    {
        return Err("The SSH public key must be a single line.".into());
    }
    if let Some(data) = &spec.cloud_init_user_data
        && data.len() > USER_DATA_MAX_BYTES
    {
        return Err("The cloud-init user data is larger than 32 KiB.".into());
    }
    if let Some(name) = &spec.network_bridge
        && !is_interface_name(name)
    {
        return Err(format!("{name:?} is not a network interface name."));
    }
    if let Some(bdf) = &spec.gpu_pci_bdf
        && !is_pci_address(bdf)
    {
        return Err(format!("{bdf:?} is not a PCI address like 0000:01:00.0."));
    }
    Ok(())
}

fn is_interface_name(name: &str) -> bool {
    name.len() <= 15
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// `domain:bus:device.function` in lowercase hex, as in `/sys/bus/pci/devices`.
fn is_pci_address(bdf: &str) -> bool {
    let hex = |s: &str| {
        s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            .then(|| u32::from_str_radix(s, 16).ok())
            .flatten()
    };
    bdf.len() == 12
        && bdf.is_ascii()
        && (&bdf[4..5], &bdf[7..8], &bdf[10..11]) == (":", ":", ".")
        && hex(&bdf[..4]).is_some()
        && hex(&bdf[5..7]).is_some()
        && hex(&bdf[8..10]).is_some_and(|device| device < 32)
        && hex(&bdf[11..]).is_some_and(|function| function < 8)
}

/// The host in an `http` or `https` address. Errors name only this, because the rest of an address
/// may hold a signature.
fn url_host(url: &str) -> Result<&str, String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or("An image address must start with https:// or http://.")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let odd = |c: char| c.is_whitespace() || c.is_control() || c == '\\';
    if host.is_empty() || host.contains('@') || url.len() > URL_MAX_BYTES || url.contains(odd) {
        return Err("The image address is not a valid URL.".into());
    }
    Ok(host)
}

/// The primitives a hypervisor offers. Every method blocks until the work is done or has failed.
pub trait VmRuntime: Send + Sync {
    /// Whether this node can run VMs at all, with what to do about it when it cannot.
    fn preflight(&self) -> Result<(), String>;
    /// Whether this node has the firmware, bridge and GPU the VM asks for.
    fn check_hardware(&self, spec: &VmCommandSpec) -> Result<(), String>;
    /// Creates the VM's disk, empty or on top of a cloud image.
    fn create_disk(&self, vm: &VmPaths, disk_gb: u64, base: Option<&Path>) -> Result<(), String>;
    fn grow_disk(&self, vm: &VmPaths, disk_gb: u64, running: bool) -> Result<(), String>;
    /// Gives `vm` the disk of `source`: a copy, or a layer on top of it that needs it from then on.
    fn clone_disk(&self, source: &VmPaths, vm: &VmPaths, full: bool) -> Result<(), String>;
    /// Writes the disk as it is at this moment to `dest`, compressed and complete in itself.
    fn export_disk(&self, vm: &VmPaths, dest: &Path, running: bool) -> Result<(), String>;
    /// Turns an exported disk into one a VM can use, at least `disk_gb` large.
    fn import_disk(&self, backup: &Path, dest: &Path, disk_gb: u64) -> Result<(), String>;
    /// Starts the VM and returns how it runs, such as `KVM`.
    fn launch(
        &self,
        vm: &VmPaths,
        spec: &VmCommandSpec,
        iso: Option<&Path>,
    ) -> Result<String, String>;
    fn is_running(&self, vm: &VmPaths) -> bool;
    /// Presses the power button. The guest decides what to do with it.
    fn press_power(&self, vm: &VmPaths) -> Result<(), String>;
    fn reset(&self, vm: &VmPaths) -> Result<(), String>;
    /// Ends the VM without asking the guest. `Ok` only once it is gone.
    fn terminate(&self, vm: &VmPaths) -> Result<(), String>;
    fn has_snapshot(&self, vm: &VmPaths, id: &str) -> Result<bool, String>;
    fn take_snapshot(&self, vm: &VmPaths, id: &str, running: bool) -> Result<(), String>;
    fn drop_snapshot(&self, vm: &VmPaths, id: &str, running: bool) -> Result<(), String>;
    /// Measured size of a snapshot: the disk data it holds plus saved memory.
    fn snapshot_size_mb(&self, vm: &VmPaths, id: &str) -> Result<u64, String>;
}

/// Runs VM commands and keeps the state under `<store_root>/vms`. Calls for one VM must not
/// overlap; calls for different VMs may.
pub struct VmManager {
    vms_dir: PathBuf,
    images_dir: PathBuf,
    backups_dir: PathBuf,
    event_log: PathBuf,
    runtime: Box<dyn VmRuntime>,
    stop_grace: Duration,
    /// One lock per image, so two VMs that want the same one download it once.
    downloads: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
}

impl std::fmt::Debug for VmManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmManager")
            .field("vms_dir", &self.vms_dir)
            .finish_non_exhaustive()
    }
}

impl VmManager {
    pub fn new(store_root: &Path, runtime: Box<dyn VmRuntime>, stop_grace: Duration) -> Self {
        Self {
            vms_dir: store_root.join("vms"),
            images_dir: store_root.join("vm-images"),
            backups_dir: store_root.join("vm-backups"),
            event_log: store_root.join("logs/hypervisor.log"),
            runtime,
            stop_grace,
            downloads: Mutex::default(),
        }
    }

    /// Runs one controller command. `Ok` means it is done and was checked.
    pub fn execute(&self, action: &str, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        validate_slug("VM", &spec.vm_id)?;
        let result = match action {
            "create" => self.create(spec),
            "start" => self.start(spec),
            "stop" => self.stop(&spec.vm_id),
            "reboot" => self.reboot(spec),
            "delete" => self.delete(&spec.vm_id),
            "snapshot" | "snapshot-create" | "snapshot_create" => self.snapshot_create(spec),
            "snapshot-delete" | "snapshot_delete" => self.snapshot_delete(spec),
            "resize" => self.resize(spec),
            "clone" => self.clone_vm(spec),
            "backup" => self.backup(spec),
            "backup-restore" => self.backup_restore(spec),
            "backup-delete" => self.backup_delete(spec),
            other => Err(format!(
                "This node's agent does not support the VM action '{other}'."
            )),
        };
        let line = match &result {
            Ok(done) => format!("{action} completed. {}", done.detail),
            Err(why) => format!("{action} failed. {why}"),
        };
        self.log_event(&spec.vm_id, &line);
        result
    }

    fn paths(&self, vm_id: &str) -> VmPaths {
        VmPaths {
            dir: self.vms_dir.join(vm_id),
        }
    }

    /// The VM's files and metadata, or an error when it was never created here.
    fn load(&self, vm_id: &str) -> Result<(VmPaths, VmMeta), String> {
        let vm = self.paths(vm_id);
        let raw = match fs::read_to_string(vm.meta()) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!("There is no VM {vm_id} on this node."));
            }
            Err(e) => return Err(format!("read {}: {e}", vm.meta().display())),
        };
        let meta =
            serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", vm.meta().display()))?;
        Ok((vm, meta))
    }

    fn save(&self, vm: &VmPaths, meta: &VmMeta) -> Result<(), String> {
        let text = serde_json::to_string_pretty(meta).map_err(|e| e.to_string())?;
        write_atomic_text(&vm.meta(), &text, true)
    }

    fn create(&self, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        validate_size(spec)?;
        validate_options(spec)?;
        self.new_vm(spec, |vm| self.build(vm, spec))
    }

    /// Runs `build` for a VM that does not exist yet, and removes what is left of it on failure.
    fn new_vm(
        &self,
        spec: &VmCommandSpec,
        build: impl FnOnce(&VmPaths) -> Result<CommandOutcome, String>,
    ) -> Result<CommandOutcome, String> {
        let vm = self.paths(&spec.vm_id);
        if vm.meta().exists() {
            return Err(format!("VM {} already exists on this node.", spec.vm_id));
        }
        self.runtime.preflight()?;
        self.runtime.check_hardware(spec)?;
        // Without `meta.json` this can only be the rest of a create that never finished.
        remove_dir(&vm.dir)?;
        let built = private_dir(&vm.dir.join("snapshots")).and_then(|()| build(&vm));
        if built.is_err() {
            self.discard(&spec.vm_id)?;
        }
        built
    }

    fn build(&self, vm: &VmPaths, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        let deadline = Instant::now() + COPY_TIMEOUT;
        let base = spec
            .image_url
            .as_deref()
            .map(|url| self.fetch(url, Media::Disk, deadline))
            .transpose()?;
        self.runtime
            .create_disk(vm, spec.disk_gb, base.as_deref())?;
        write_seed(vm, spec)?;
        let iso = self.iso(spec, deadline)?;
        let meta = VmMeta {
            spec: spec.clone().without_command(),
            desired_running: !spec.is_template,
            created_at: crate::now_epoch_secs(),
            linked_to: None,
            restart_needed: false,
        };
        self.save(vm, &meta)?;
        if spec.is_template {
            return Ok(CommandOutcome::new(
                "The template is ready. It stays off; clone it to get a VM.",
            ));
        }
        let how = self.runtime.launch(vm, spec, iso.as_deref())?;
        let mut done = running_outcome(&how, spec);
        if base.is_none() {
            done.detail.push_str(if iso.is_some() {
                " Its disk is empty, so it starts from the ISO."
            } else {
                " Its disk is empty: no operating system was installed."
            });
        }
        Ok(done)
    }

    /// The ISO for the CD-ROM drive, downloaded if this node does not have it.
    fn iso(&self, spec: &VmCommandSpec, deadline: Instant) -> Result<Option<PathBuf>, String> {
        spec.iso_url
            .as_deref()
            .map(|url| self.fetch(url, Media::Iso, deadline))
            .transpose()
    }

    /// The local copy of an image. It is downloaded once and never replaced, because VM disks are
    /// layered on it.
    fn fetch(&self, url: &str, media: Media, deadline: Instant) -> Result<PathBuf, String> {
        let host = url_host(url)?;
        let hash = kiri_node_proto::fleet::sha256_hex(url.as_bytes());
        let file = format!("{hash}.{}", media.extension());
        let gate = {
            let mut downloads = self
                .downloads
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Arc::clone(downloads.entry(file.clone()).or_default())
        };
        let _only_one = gate.lock().unwrap_or_else(PoisonError::into_inner);
        let dest = self.images_dir.join(&file);
        if dest.is_file() {
            return Ok(dest);
        }
        private_dir(&self.images_dir)?;
        let part = self.images_dir.join(format!("{file}.part"));
        let got = download(url, &part, deadline)
            .and_then(|()| media.check(&part))
            .and_then(|()| fs::rename(&part, &dest).map_err(|e| e.to_string()));
        if let Err(why) = got {
            let _ = fs::remove_file(&part);
            return Err(format!("The image from {host} cannot be used: {why}"));
        }
        Ok(dest)
    }

    fn start(&self, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        validate_size(spec)?;
        validate_options(spec)?;
        let (vm, mut meta) = self.load(&spec.vm_id)?;
        if meta.spec.is_template {
            return Err("It is a template, which cannot run. Clone it instead.".into());
        }
        if self.runtime.is_running(&vm) {
            self.set_desired(&vm, &mut meta, true)?;
            return Ok(CommandOutcome {
                ip_address: configured_ip(spec),
                ..CommandOutcome::new("It was already running.")
            });
        }
        // CPU, memory and address may have changed on the controller since the last start.
        meta.spec = VmCommandSpec {
            disk_gb: meta.spec.disk_gb,
            is_template: false,
            ..meta.spec.updated_by(spec)
        };
        let iso = self.iso(&meta.spec, Instant::now() + COPY_TIMEOUT)?;
        let how = self.runtime.launch(&vm, &meta.spec, iso.as_deref())?;
        meta.desired_running = true;
        meta.restart_needed = false;
        self.save(&vm, &meta)?;
        Ok(running_outcome(&how, spec))
    }

    fn set_desired(&self, vm: &VmPaths, meta: &mut VmMeta, running: bool) -> Result<(), String> {
        if meta.desired_running != running {
            meta.desired_running = running;
            self.save(vm, meta)?;
        }
        Ok(())
    }

    fn stop(&self, vm_id: &str) -> Result<CommandOutcome, String> {
        let (vm, mut meta) = self.load(vm_id)?;
        if !self.runtime.is_running(&vm) {
            self.set_desired(&vm, &mut meta, false)?;
            return Ok(CommandOutcome::new("It was already off."));
        }
        let detail = self.power_down(&vm)?;
        self.set_desired(&vm, &mut meta, false)?;
        Ok(CommandOutcome::new(detail))
    }

    /// Asks the guest to shut down, and turns the VM off if it does not. Returns how it went.
    fn power_down(&self, vm: &VmPaths) -> Result<String, String> {
        Ok(match self.runtime.press_power(vm) {
            Ok(()) if self.wait_until_off(vm, self.stop_grace) => {
                "The guest shut down.".to_string()
            }
            Ok(()) => {
                self.runtime.terminate(vm)?;
                format!(
                    "The guest did not shut down within {} seconds, so it was forced off.",
                    self.stop_grace.as_secs()
                )
            }
            Err(why) => {
                self.runtime.terminate(vm)?;
                format!("It was forced off, because the guest could not be asked: {why}")
            }
        })
    }

    fn wait_until_off(&self, vm: &VmPaths, limit: Duration) -> bool {
        wait_for(limit, || !self.runtime.is_running(vm))
    }

    fn reboot(&self, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        let (vm, meta) = self.load(&spec.vm_id)?;
        if !self.runtime.is_running(&vm) {
            let mut done = self.start(spec)?;
            done.detail = format!("It was off, so it was started. {}", done.detail);
            return Ok(done);
        }
        if meta.restart_needed {
            let off = self.power_down(&vm)?;
            let mut done = self.start(spec)?;
            done.detail = format!(
                "{off} It was started with its new hardware. {}",
                done.detail
            );
            return Ok(done);
        }
        if let Err(why) = self.runtime.reset(&vm) {
            self.runtime.terminate(&vm)?;
            let mut done = self.start(spec)?;
            done.detail = format!(
                "It could not be reset ({why}), so it was stopped and started. {}",
                done.detail
            );
            return Ok(done);
        }
        if !self.runtime.is_running(&vm) {
            return Err("The VM ended while it was being reset.".into());
        }
        Ok(CommandOutcome {
            ip_address: configured_ip(spec),
            ..CommandOutcome::new("The VM was reset.")
        })
    }

    fn delete(&self, vm_id: &str) -> Result<CommandOutcome, String> {
        if !self.paths(vm_id).dir.exists() {
            return Ok(CommandOutcome::new("There was nothing left of it."));
        }
        self.no_linked_clones(vm_id)?;
        self.discard(vm_id)?;
        // Only when no backup is left in it.
        let _ = fs::remove_dir(self.backups_dir.join(vm_id));
        Ok(CommandOutcome::new(
            "The VM, its disk and its snapshots were removed.",
        ))
    }

    /// Ends the VM if it runs and removes all its files.
    pub fn discard(&self, vm_id: &str) -> Result<(), String> {
        validate_slug("VM", vm_id)?;
        let vm = self.paths(vm_id);
        if self.runtime.is_running(&vm) {
            self.runtime.terminate(&vm)?;
        }
        remove_dir(&vm.dir)
    }

    fn snapshot_create(&self, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        let id = snapshot_id(spec)?;
        let (vm, _) = self.load(&spec.vm_id)?;
        let running = self.runtime.is_running(&vm);
        if !self.runtime.has_snapshot(&vm, id)? {
            self.runtime.take_snapshot(&vm, id, running)?;
            if !self.runtime.has_snapshot(&vm, id)? {
                return Err("The disk image does not list the snapshot after taking it.".into());
            }
        }
        // The snapshot exists whatever happens to the paperwork below.
        let mut detail = if running {
            "Taken while running, with memory.".to_string()
        } else {
            "Taken while off, disk only.".to_string()
        };
        let size_mb = match self.runtime.snapshot_size_mb(&vm, id) {
            Ok(mb) => Some(mb),
            Err(why) => {
                detail.push_str(&format!(" Its size could not be measured: {why}"));
                None
            }
        };
        let meta = SnapshotMeta {
            id: id.to_string(),
            name: spec.snapshot_name.clone().unwrap_or_default(),
            created_at: crate::now_epoch_secs(),
            size_mb,
            with_memory: running,
        };
        if let Err(why) = serde_json::to_string_pretty(&meta)
            .map_err(|e| e.to_string())
            .and_then(|text| write_atomic_text(&vm.snapshot(id), &text, true))
        {
            self.log_event(
                &spec.vm_id,
                &format!("could not save details of snapshot {id}: {why}"),
            );
        }
        Ok(CommandOutcome {
            detail,
            size_mb,
            ..CommandOutcome::default()
        })
    }

    fn snapshot_delete(&self, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        let id = snapshot_id(spec)?;
        let (vm, _) = self.load(&spec.vm_id)?;
        let existed = self.runtime.has_snapshot(&vm, id)?;
        if existed {
            self.runtime
                .drop_snapshot(&vm, id, self.runtime.is_running(&vm))?;
            if self.runtime.has_snapshot(&vm, id)? {
                return Err("The disk image still lists the snapshot after deleting it.".into());
            }
        }
        let _ = fs::remove_file(vm.snapshot(id));
        Ok(CommandOutcome::new(if existed {
            "The snapshot was removed from the disk image."
        } else {
            "The disk image no longer had this snapshot."
        }))
    }

    /// Refuses when other VMs read from this VM's disk, which must then stay as it is.
    fn no_linked_clones(&self, vm_id: &str) -> Result<(), String> {
        let clones: Vec<String> = self
            .all()
            .into_iter()
            .filter(|(_, meta)| meta.linked_to.as_deref() == Some(vm_id))
            .map(|(_, meta)| meta.spec.vm_id)
            .collect();
        if clones.is_empty() {
            return Ok(());
        }
        Err(format!(
            "Linked clones still use its disk: {}.",
            clones.join(", ")
        ))
    }

    /// Changes the hardware. The disk grows at once; the rest needs the VM to start again.
    fn resize(&self, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        validate_size(spec)?;
        validate_options(spec)?;
        let (vm, mut meta) = self.load(&spec.vm_id)?;
        let running = self.runtime.is_running(&vm);
        if spec.disk_gb < meta.spec.disk_gb {
            return Err(format!(
                "The disk is {} GB and cannot be made smaller.",
                meta.spec.disk_gb
            ));
        }
        if spec.is_template && running {
            return Err("Turn the VM off before making it a template.".into());
        }
        if meta.spec.is_template && !spec.is_template {
            self.no_linked_clones(&spec.vm_id)?;
        }
        self.runtime.check_hardware(spec)?;
        self.iso(spec, Instant::now() + COPY_TIMEOUT)?;

        let mut detail = String::new();
        if spec.disk_gb > meta.spec.disk_gb {
            self.runtime.grow_disk(&vm, spec.disk_gb, running)?;
            detail = format!(
                "The disk is now {} GB. The guest has to extend its file system. ",
                spec.disk_gb
            );
        }
        let new = meta.spec.updated_by(spec);
        let changed = !meta.spec.same_hardware(&new);
        meta.spec = new;
        meta.restart_needed |= running && changed;
        meta.desired_running &= !spec.is_template;
        self.save(&vm, &meta)?;
        if meta.restart_needed {
            detail.push_str("The new hardware is used after the next reboot.");
        } else if changed {
            detail.push_str("The new hardware is used at the next start.");
        }
        Ok(CommandOutcome::new(detail.trim_end()))
    }

    /// Creates a VM from the disk and cloud-init settings of another one. It stays off.
    fn clone_vm(&self, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        validate_size(spec)?;
        validate_options(spec)?;
        let source_id = spec
            .source_vm_id
            .as_deref()
            .ok_or("The command names no VM to clone.")?;
        validate_slug("VM", source_id)?;
        let (source, from) = self.load(source_id)?;
        if self.runtime.is_running(&source) {
            return Err("The VM to clone is running. Turn it off first.".into());
        }
        if !spec.full_clone && !from.spec.is_template {
            return Err("Only a template can have linked clones. Make a full clone.".into());
        }
        self.new_vm(spec, |vm| {
            self.runtime.clone_disk(&source, vm, spec.full_clone)?;
            let meta = VmMeta {
                spec: VmCommandSpec {
                    disk_gb: from.spec.disk_gb,
                    is_template: false,
                    ..from.spec.updated_by(spec)
                },
                desired_running: false,
                created_at: crate::now_epoch_secs(),
                linked_to: (!spec.full_clone).then(|| source_id.to_string()),
                restart_needed: false,
            };
            // With an instance ID of its own, so cloud-init sets the clone up as a new machine.
            write_seed(vm, &meta.spec)?;
            self.save(vm, &meta)?;
            Ok(CommandOutcome::new(if spec.full_clone {
                "The disk was copied. The clone is off."
            } else {
                "The clone shares the disk of its template and is off."
            }))
        })
    }

    fn backup_file(&self, spec: &VmCommandSpec) -> Result<PathBuf, String> {
        let id = spec
            .backup_id
            .as_deref()
            .ok_or("The command names no backup.")?;
        validate_slug("Backup", id)?;
        Ok(self
            .backups_dir
            .join(&spec.vm_id)
            .join(format!("{id}.qcow2")))
    }

    fn backup(&self, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        let dest = self.backup_file(spec)?;
        let (vm, _) = self.load(&spec.vm_id)?;
        if dest.exists() {
            return Err("This backup already exists.".into());
        }
        private_dir(&self.backups_dir.join(&spec.vm_id))?;
        let part = dest.with_extension("part");
        let _ = fs::remove_file(&part);
        let running = self.runtime.is_running(&vm);
        let measured = self
            .runtime
            .export_disk(&vm, &part, running)
            .and_then(|()| {
                let seen = checksum(&part)?;
                fs::rename(&part, &dest).map_err(|e| format!("rename {}: {e}", part.display()))?;
                Ok(seen)
            });
        let (bytes, sha256) = measured.inspect_err(|_| {
            let _ = fs::remove_file(&part);
        })?;
        Ok(CommandOutcome {
            detail: if running {
                "Taken while running: it holds the disk as if the power had been cut.".into()
            } else {
                "Taken while off.".into()
            },
            size_mb: Some(bytes.div_ceil(MIB)),
            sha256: Some(sha256),
            ip_address: None,
        })
    }

    /// Puts a backup in place of the disk. The VM keeps running until the new disk is ready, and is
    /// off afterwards.
    fn backup_restore(&self, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        let backup = self.backup_file(spec)?;
        let (vm, mut meta) = self.load(&spec.vm_id)?;
        if !backup.is_file() {
            return Err("This node does not have that backup.".into());
        }
        self.no_linked_clones(&spec.vm_id)?;
        if let Some(expected) = &spec.backup_sha256
            && !checksum(&backup)?.1.eq_ignore_ascii_case(expected)
        {
            return Err("The backup is damaged: its checksum does not match.".into());
        }
        let fresh = vm.dir.join("restore.qcow2");
        let _ = fs::remove_file(&fresh);
        let replaced = self
            .runtime
            .import_disk(&backup, &fresh, meta.spec.disk_gb)
            .and_then(|()| sync_file(&fresh))
            .and_then(|()| {
                if self.runtime.is_running(&vm) {
                    // What it would still write is thrown away anyway.
                    self.runtime.terminate(&vm)?;
                }
                fs::rename(&fresh, vm.disk()).map_err(|e| format!("replace the disk: {e}"))
            });
        if replaced.is_err() {
            let _ = fs::remove_file(&fresh);
        }
        replaced?;
        meta.linked_to = None;
        meta.desired_running = false;
        meta.restart_needed = false;
        self.save(&vm, &meta)?;
        remove_dir(&vm.dir.join("snapshots"))?;
        private_dir(&vm.dir.join("snapshots"))?;
        Ok(CommandOutcome::new(
            "The disk was replaced by the backup, and its snapshots are gone. The VM is off.",
        ))
    }

    fn backup_delete(&self, spec: &VmCommandSpec) -> Result<CommandOutcome, String> {
        let file = self.backup_file(spec)?;
        let _ = fs::remove_file(file.with_extension("part"));
        match fs::remove_file(&file) {
            Ok(()) => Ok(CommandOutcome::new("The backup was removed.")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(CommandOutcome::new("This node no longer had that backup."))
            }
            Err(e) => Err(format!("remove {}: {e}", file.display())),
        }
    }

    /// Which of this node's VMs are running, by their QEMU processes.
    pub fn live_states(&self) -> Vec<VmLiveState> {
        self.all()
            .into_iter()
            .map(|(vm, meta)| VmLiveState {
                running: self.runtime.is_running(&vm),
                vm_id: meta.spec.vm_id,
            })
            .collect()
    }

    fn all(&self) -> Vec<(VmPaths, VmMeta)> {
        let ids = fs::read_dir(&self.vms_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok());
        ids.filter(|id| validate_slug("VM", id).is_ok())
            .filter_map(|id| self.load(&id).ok())
            .collect()
    }

    /// VMs that should be on but are not, as after a restart of the node.
    pub fn to_resume(&self) -> Vec<VmCommandSpec> {
        self.all()
            .into_iter()
            .filter(|(vm, meta)| meta.desired_running && !self.runtime.is_running(vm))
            .map(|(_, meta)| meta.spec)
            .collect()
    }

    /// Shuts down every running VM before the node goes down. They start again with the node.
    pub fn shutdown_all(&self, limit: Duration) {
        let mut on: Vec<VmPaths> = self
            .all()
            .into_iter()
            .map(|(vm, _)| vm)
            .filter(|vm| self.runtime.is_running(vm))
            .collect();
        for vm in &on {
            let _ = self.runtime.press_power(vm);
        }
        wait_for(limit, || {
            on.retain(|vm| self.runtime.is_running(vm));
            on.is_empty()
        });
        for vm in &on {
            if let Err(why) = self.runtime.terminate(vm) {
                eprintln!("vm: {why}");
            }
        }
    }

    /// Adds a line to the `hypervisor` log, which is sent to the controller.
    fn log_event(&self, vm_id: &str, message: &str) {
        let write = || -> std::io::Result<()> {
            if let Some(dir) = self.event_log.parent() {
                fs::create_dir_all(dir)?;
            }
            if fs::metadata(&self.event_log).is_ok_and(|m| m.len() > EVENT_LOG_MAX_BYTES) {
                fs::rename(&self.event_log, self.event_log.with_extension("log.1"))?;
            }
            let mut log = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.event_log)?;
            let message = message.replace(['\n', '\r'], " ");
            log.write_all(format!("{vm_id}: {}\n", message.trim_end()).as_bytes())
        };
        if let Err(e) = write() {
            eprintln!("vm: {vm_id}: {message} (hypervisor log: {e})");
        }
    }
}

fn snapshot_id(spec: &VmCommandSpec) -> Result<&str, String> {
    let id = spec
        .snapshot_id
        .as_deref()
        .ok_or("The command names no snapshot.")?;
    validate_slug("Snapshot", id)?;
    Ok(id)
}

fn configured_ip(spec: &VmCommandSpec) -> Option<String> {
    Some(spec.ip_address.trim().to_string()).filter(|ip| !ip.is_empty())
}

fn running_outcome(how: &str, spec: &VmCommandSpec) -> CommandOutcome {
    let ip_address = configured_ip(spec);
    let mut detail = format!("Running with {how}.");
    if let Some(ip) = &ip_address {
        detail.push_str(&format!(
            " The node does not set {ip} for it: configure that in the guest."
        ));
    }
    CommandOutcome {
        detail,
        ip_address,
        ..CommandOutcome::default()
    }
}

/// Creates a directory only root can look into.
fn private_dir(dir: &Path) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("create {}: {e}", dir.display()))
}

fn remove_dir(dir: &Path) -> Result<(), String> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("remove {}: {e}", dir.display()))
        }
        _ => Ok(()),
    }
}

/// Checks `done` until it is true or `limit` has passed.
fn wait_for(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    loop {
        if done() {
            return true;
        }
        if start.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(POLL.min(limit));
    }
}

// -------------------------------------------------------------------------
// Images, backups and the cloud-init disk
// -------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Media {
    Disk,
    Iso,
}

impl Media {
    fn extension(self) -> &'static str {
        match self {
            Self::Disk => "img",
            Self::Iso => "iso",
        }
    }

    fn check(self, file: &Path) -> Result<(), String> {
        match self {
            Self::Disk => image_info(file).map(|_| ()),
            Self::Iso if is_iso(file)? => Ok(()),
            Self::Iso => Err("it is not an ISO image.".into()),
        }
    }
}

/// Saves `url` to `dest`, up to [`IMAGE_MAX_BYTES`].
fn download(url: &str, dest: &Path, deadline: Instant) -> Result<(), String> {
    let agent = ureq::AgentBuilder::new()
        // A redirect must not leave TLS either.
        .https_only(url.starts_with("https://"))
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .build();
    let resp = agent.get(url).call().map_err(|e| match e {
        ureq::Error::Status(code, _) => format!("the server answered {code}."),
        ureq::Error::Transport(t) => format!("{}: {}.", t.kind(), t.message().unwrap_or("failed")),
    })?;
    let announced = resp
        .header("Content-Length")
        .and_then(|n| n.parse::<u64>().ok());
    let too_large = || format!("it is larger than {} GB.", IMAGE_MAX_BYTES / GIB);
    if announced.is_some_and(|n| n > IMAGE_MAX_BYTES) {
        return Err(too_large());
    }
    let mut out = fs::File::create(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
    let mut body = resp.into_reader();
    let mut buf = vec![0; 1 << 20];
    let mut total = 0;
    loop {
        let n = body
            .read(&mut buf)
            .map_err(|e| format!("the download broke off: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > IMAGE_MAX_BYTES {
            return Err(too_large());
        }
        if Instant::now() >= deadline {
            return Err("the download took too long.".into());
        }
        out.write_all(&buf[..n])
            .map_err(|e| format!("write {}: {e}", dest.display()))?;
    }
    if announced.is_some_and(|n| n != total) {
        return Err("the download broke off.".into());
    }
    out.sync_all()
        .map_err(|e| format!("sync {}: {e}", dest.display()))
}

/// Up to `len` bytes of a file from `offset`.
fn read_at(file: &Path, offset: u64, len: u64) -> Result<Vec<u8>, String> {
    let read = || -> std::io::Result<Vec<u8>> {
        let mut f = fs::File::open(file)?;
        f.seek(SeekFrom::Start(offset))?;
        let mut out = Vec::new();
        f.take(len).read_to_end(&mut out)?;
        Ok(out)
    };
    read().map_err(|e| format!("read {}: {e}", file.display()))
}

fn is_iso(file: &Path) -> Result<bool, String> {
    Ok(read_at(file, 16 * SECTOR as u64 + 1, 5)? == b"CD001")
}

/// Format and virtual size of a disk image, read from its own bytes. QEMU is always told the
/// format, and an image that names other files is refused: those would be files of this node.
fn image_info(file: &Path) -> Result<(&'static str, u64), String> {
    let head = read_at(file, 0, 512)?;
    let number = |at: usize| {
        head.get(at..at + 8)
            .map(|b| u64::from_be_bytes(b.try_into().expect("8 bytes")))
            .ok_or("it is cut off.")
    };
    if head.starts_with(b"QFI\xfb") {
        let version = number(0)? as u32;
        if !matches!(version, 2 | 3) {
            return Err(format!("qcow2 version {version} is not supported."));
        }
        const EXTERNAL_DATA_FILE: u64 = 1 << 2;
        if number(8)? != 0 || (version == 3 && number(72)? & EXTERNAL_DATA_FILE != 0) {
            return Err("it needs another file. Use an image that is complete in itself.".into());
        }
        return Ok(("qcow2", number(24)?));
    }
    let other = [
        (&b"KDMV"[..], "VMDK"),
        (b"vhdxfile", "VHDX"),
        (b"\x1f\x8b", "gzip"),
        (b"\xfd7zXZ", "xz"),
        (b"\x28\xb5\x2f\xfd", "zstd"),
        (b"BZh", "bzip2"),
        (b"PK\x03\x04", "zip"),
        (b"<", "HTML or XML"),
    ];
    if let Some((_, kind)) = other.iter().find(|(magic, _)| head.starts_with(magic)) {
        return Err(format!("it is a {kind} file, not a qcow2 or raw image."));
    }
    if is_iso(file)? {
        return Err("it is an ISO. Attach it as the VM's ISO instead.".into());
    }
    let size = fs::metadata(file).map_err(|e| e.to_string())?.len();
    if size < MIB {
        return Err("it is too small for a disk image.".into());
    }
    Ok(("raw", size))
}

/// Size in bytes and SHA-256 of a file.
fn checksum(file: &Path) -> Result<(u64, String), String> {
    let read = || -> std::io::Result<(u64, String)> {
        let mut f = fs::File::open(file)?;
        f.sync_all()?;
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buf = vec![0; 1 << 20];
        let mut total = 0;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            hash.update(&buf[..n]);
        }
        let hash = hash.finish();
        let hex = hash.as_ref().iter().map(|b| format!("{b:02x}"));
        Ok((total, hex.collect()))
    };
    read().map_err(|e| format!("read {}: {e}", file.display()))
}

fn sync_file(file: &Path) -> Result<(), String> {
    fs::File::open(file)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("sync {}: {e}", file.display()))
}

/// Writes the VM's cloud-init disk when it has settings for one.
fn write_seed(vm: &VmPaths, spec: &VmCommandSpec) -> Result<(), String> {
    let network = if let Some(ip) = configured_ip(spec) {
        let cidr = kiri_node_config::vm_address_cidr(&ip).ok_or("Invalid VM IP address or subnet prefix.")?;
        // The single virtio NIC may use predictable (en*) or legacy (eth*) naming.
        Some(format!(
            "version: 2
ethernets:
  virtio:
    match:
      name: 'e[nt]*'
    dhcp4: false
    dhcp6: false
    addresses:
      - '{cidr}'
"
        ))
    } else {
        None
    };
    if spec.ssh_public_key.is_none() && spec.cloud_init_user_data.is_none() && network.is_none() {
        return Ok(());
    }
    let (meta_data, user_data) = cloud_init_files(spec);
    let iso = seed_iso(meta_data.as_bytes(), user_data.as_bytes(), network.as_deref());
    fs::write(vm.seed(), iso).map_err(|e| format!("write {}: {e}", vm.seed().display()))
}

/// The `meta-data` and `user-data` of cloud-init's `NoCloud` source.
fn cloud_init_files(spec: &VmCommandSpec) -> (String, String) {
    // A JSON string is also a YAML string, whatever is in it.
    let quote = |s: &str| Value::from(s).to_string();
    let mut meta_data = format!(
        "instance-id: {}\nlocal-hostname: {}\n",
        quote(&spec.vm_id),
        quote(&host_name(spec))
    );
    let key = spec.ssh_public_key.as_deref().map(|k| quote(k.trim()));
    if let Some(key) = &key {
        // Works next to any user data.
        meta_data.push_str(&format!("public-keys:\n  - {key}\n"));
    }
    let user_data = match (&spec.cloud_init_user_data, &key) {
        (Some(data), _) if has_cloud_init_header(data) => data.clone(),
        (Some(data), _) => format!("#cloud-config\n{data}"),
        (None, Some(key)) => format!("#cloud-config\nssh_authorized_keys:\n  - {key}\n"),
        (None, None) => "#cloud-config\n".into(),
    };
    (meta_data, user_data)
}

/// cloud-init ignores user data that does not say what it is.
fn has_cloud_init_header(data: &str) -> bool {
    [
        "#cloud-config",
        "#cloud-boothook",
        "#include",
        "#part-handler",
        "#!",
        "## template:",
        "Content-Type:",
        "MIME-Version:",
    ]
    .iter()
    .any(|h| data.starts_with(h))
}

/// The VM's name as a host name.
fn host_name(spec: &VmCommandSpec) -> String {
    let clean = |name: &str| {
        let safe: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .take(63)
            .collect();
        safe.trim_matches('-').to_ascii_lowercase()
    };
    let name = clean(&spec.name);
    if name.is_empty() {
        clean(&spec.vm_id)
    } else {
        name
    }
}

const SECTOR: usize = 2048;

/// An ISO 9660 image labelled `CIDATA` with the NoCloud files. The real file names are
/// in Rock Ridge entries; plain ISO 9660 has them in capitals, which Linux shows in lowercase.
fn seed_iso(meta_data: &[u8], user_data: &[u8], network: Option<&str>) -> Vec<u8> {
    const PATH_TABLE_LE: u32 = 18;
    const PATH_TABLE_BE: u32 = 19;
    const ROOT: u32 = 20;
    const FIRST_FILE: u32 = 21;
    const DIR: u32 = 0o040_555;
    const FILE: u32 = 0o100_444;
    let sectors = |len: usize| len.div_ceil(SECTOR) as u32;
    let mut files = vec![(&b"META-DATA.;1"[..], "meta-data", meta_data)];
    if let Some(network) = network {
        files.push((b"NETWORK-CONFIG.;1", "network-config", network.as_bytes()));
    }
    files.push((b"USER-DATA.;1", "user-data", user_data));
    let mut end = FIRST_FILE;

    let mut root = Vec::new();
    // Rock Ridge is announced in the first record of the root directory.
    let mut announce = b"SP\x07\x01\xbe\xef\x00".to_vec();
    announce.extend(b"ER\x12\x01\x0a\x00\x00\x01RRIP_1991A");
    announce.extend(rock_ridge_mode(DIR));
    root.extend(directory_record(b"\0", ROOT, SECTOR, true, &announce));
    root.extend(directory_record(
        b"\x01",
        ROOT,
        SECTOR,
        true,
        &rock_ridge_mode(DIR),
    ));
    for &(iso_name, name, data) in &files {
        let mut extra = vec![b'N', b'M', 5 + name.len() as u8, 1, 0];
        extra.extend(name.as_bytes());
        extra.extend(rock_ridge_mode(FILE));
        root.extend(directory_record(iso_name, end, data.len(), false, &extra));
        end += sectors(data.len());
    }

    let mut volume = vec![0; SECTOR];
    let mut put = |at: usize, bytes: &[u8]| volume[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"\x01CD001\x01");
    put(8, &[b' '; 64]);
    put(40, b"CIDATA");
    put(80, &both_endian(end));
    for at in [120, 124] {
        put(at, &[1, 0, 0, 1]);
    }
    put(128, &[0x00, 0x08, 0x08, 0x00]); // 2048
    put(132, &both_endian(10));
    put(140, &PATH_TABLE_LE.to_le_bytes());
    put(148, &PATH_TABLE_BE.to_be_bytes());
    put(156, &directory_record(b"\0", ROOT, SECTOR, true, &[]));
    put(190, &[b' '; 623]);
    for at in [813, 830, 847, 864] {
        put(at, &[b'0'; 16]); // no date
    }
    put(881, &[1]);

    let mut iso = vec![0; 16 * SECTOR];
    let mut add = |part: &[u8]| {
        iso.extend_from_slice(part);
        iso.resize(iso.len().next_multiple_of(SECTOR), 0);
    };
    add(&volume);
    add(b"\xffCD001\x01");
    // Path tables: only the root directory, which is its own parent.
    add(&[&[1, 0][..], &ROOT.to_le_bytes(), &[1, 0, 0, 0]].concat());
    add(&[&[1, 0][..], &ROOT.to_be_bytes(), &[0, 1, 0, 0]].concat());
    add(&root);
    for (_, _, data) in files {
        add(data);
    }
    iso
}

/// ISO 9660 stores numbers in both byte orders.
fn both_endian(n: u32) -> [u8; 8] {
    let mut out = [0; 8];
    out[..4].copy_from_slice(&n.to_le_bytes());
    out[4..].copy_from_slice(&n.to_be_bytes());
    out
}

fn directory_record(name: &[u8], at: u32, len: usize, dir: bool, extra: &[u8]) -> Vec<u8> {
    let mut rec = vec![0, 0];
    rec.extend(both_endian(at));
    rec.extend(both_endian(len as u32));
    rec.extend([126, 1, 1, 0, 0, 0, 0]); // 2026-01-01
    rec.extend([if dir { 2 } else { 0 }, 0, 0, 1, 0, 0, 1, name.len() as u8]);
    rec.extend(name);
    rec.resize(rec.len().next_multiple_of(2), 0);
    rec.extend(extra);
    rec.resize(rec.len().next_multiple_of(2), 0);
    rec[0] = rec.len() as u8;
    rec
}

/// Rock Ridge `PX`: mode, link count, owner and group.
fn rock_ridge_mode(mode: u32) -> Vec<u8> {
    let mut px = b"PX\x24\x01".to_vec();
    for n in [mode, 1, 0, 0] {
        px.extend(both_endian(n));
    }
    px
}

// -------------------------------------------------------------------------
// Running host tools
// -------------------------------------------------------------------------

#[derive(Debug)]
pub struct ToolOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a command to its end and collects its output. As PID 1 the zombie reaper may take the exit
/// status first, so that is asked for it.
pub fn run_tool(cmd: &mut Command, timeout: Duration) -> Result<ToolOutput, String> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("start {program}: {e}"))?;
    #[cfg(target_os = "linux")]
    let reaped = crate::pid1::register_supervised_pid(child.id() as libc::pid_t);
    let stdout = collect(child.stdout.take());
    let stderr = collect(child.stderr.take());

    let start = Instant::now();
    let waited: Result<ExitStatus, String> = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!(
                    "{program} timed out after {} seconds",
                    timeout.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            #[cfg(target_os = "linux")]
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => {
                use std::os::unix::process::ExitStatusExt;
                break reaped
                    .recv_timeout(Duration::from_secs(2))
                    .map(ExitStatus::from_raw)
                    .map_err(|_| format!("{program}: its exit status was lost"));
            }
            Err(e) => break Err(format!("wait for {program}: {e}")),
        }
    };
    #[cfg(target_os = "linux")]
    crate::pid1::unregister_supervised_pid(child.id() as libc::pid_t);

    let status = waited?;
    // A process left behind may keep the pipes open, so this does not wait for their end.
    let text = |rx: mpsc::Receiver<Vec<u8>>| {
        let bytes = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
        String::from_utf8_lossy(&bytes).trim().to_string()
    };
    Ok(ToolOutput {
        success: status.success(),
        stdout: text(stdout),
        stderr: text(stderr),
    })
}

fn collect(pipe: Option<impl Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.by_ref().take(TOOL_MAX_OUTPUT).read_to_end(&mut out);
            let _ = std::io::copy(&mut pipe, &mut std::io::sink());
        }
        let _ = tx.send(out);
    });
    rx
}

// -------------------------------------------------------------------------
// QEMU
// -------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Accel {
    Kvm,
    /// Software emulation. Slow, so only on request.
    Tcg,
}

/// Runs VMs with the host's `qemu-system-*` and `qemu-img`.
#[derive(Debug, Clone)]
pub struct QemuVmRuntime {
    tool_dirs: Vec<PathBuf>,
    kvm: PathBuf,
    sys: PathBuf,
    allow_tcg: bool,
}

impl QemuVmRuntime {
    pub fn from_env() -> Self {
        let path = std::env::var_os("PATH").unwrap_or_default();
        Self {
            tool_dirs: std::env::split_paths(&path)
                .filter(|p| p.is_absolute())
                .chain(TOOL_DIRS.iter().map(PathBuf::from))
                .collect(),
            kvm: PathBuf::from("/dev/kvm"),
            sys: PathBuf::from("/sys"),
            allow_tcg: std::env::var("KIRI_VM_ALLOW_TCG").is_ok_and(|v| v.trim() == "1"),
        }
    }

    fn tool(&self, name: &str) -> Result<PathBuf, String> {
        self.tool_dirs
            .iter()
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
            .ok_or_else(|| {
                format!(
                    "{name} is not installed on this node. Add QEMU to the node image to run VMs."
                )
            })
    }

    fn emulator(&self) -> Result<PathBuf, String> {
        match std::env::consts::ARCH {
            arch @ ("x86_64" | "aarch64") => self.tool(&format!("qemu-system-{arch}")),
            other => Err(format!(
                "This node cannot run VMs: {other} is not supported."
            )),
        }
    }

    fn accel(&self) -> Result<Accel, String> {
        let kvm = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.kvm);
        match kvm {
            Ok(_) => Ok(Accel::Kvm),
            Err(_) if self.allow_tcg => Ok(Accel::Tcg),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(format!(
                "{} is missing. Turn on virtualization (VT-x, AMD-V or nested virtualization) for this node, or set KIRI_VM_ALLOW_TCG=1 to run VMs slowly without it.",
                self.kvm.display()
            )),
            Err(e) => Err(format!("{} cannot be used: {e}", self.kvm.display())),
        }
    }

    /// The firmware file to start with, or `None` for QEMU's own BIOS. UEFI settings live in the
    /// guest's memory only, so a guest needs the default boot path on its disk, as cloud images do.
    fn firmware(&self, emulator: &Path, uefi: Option<bool>) -> Result<Option<PathBuf>, String> {
        let arm = std::env::consts::ARCH == "aarch64";
        match uefi {
            Some(false) if arm => return Err("arm64 VMs cannot start without UEFI.".into()),
            Some(true) => {}
            _ if arm => {}
            _ => return Ok(None),
        }
        let bundled = emulator
            .parent()
            .and_then(Path::parent)
            .filter(|_| arm)
            .map(|prefix| prefix.join("share/qemu/edk2-aarch64-code.fd"));
        let (known, package) = if arm {
            (
                ARM_FIRMWARE,
                "arm64 VMs is not installed on this node. Add AAVMF (qemu-efi-aarch64)",
            )
        } else {
            (X86_FIRMWARE, "VMs is not installed on this node. Add OVMF")
        };
        known
            .iter()
            .map(PathBuf::from)
            .chain(bundled)
            .find(|p| p.is_file())
            .map(Some)
            .ok_or_else(|| format!("UEFI firmware for {package} to the node image."))
    }

    fn check_bridge(&self, name: &str) -> Result<(), String> {
        if self
            .sys
            .join("class/net")
            .join(name)
            .join("bridge")
            .is_dir()
        {
            return Ok(());
        }
        Err(format!("This node has no network bridge named {name}."))
    }

    /// Whether the GPU can be handed to a VM. With `claim`, a GPU no driver uses is given to
    /// `vfio-pci`. One that another driver holds is left alone: the node may be using it.
    fn check_gpu(&self, bdf: &str, claim: bool) -> Result<(), String> {
        const VFIO: &str = "vfio-pci";
        let device = self.sys.join("bus/pci/devices").join(bdf);
        let class = fs::read_to_string(device.join("class"))
            .map_err(|_| format!("This node has no PCI device {bdf}."))?;
        // Display controllers and processing accelerators.
        if !["0x03", "0x12"].iter().any(|c| class.starts_with(c)) {
            return Err(format!("The PCI device {bdf} is not a GPU."));
        }
        if !device.join("iommu_group").exists() {
            return Err(format!(
                "The GPU {bdf} cannot be given to a VM: turn on the IOMMU (VT-d or AMD-Vi) of this node."
            ));
        }
        let driver = || {
            let link = fs::read_link(device.join("driver")).ok()?;
            Some(link.file_name()?.to_string_lossy().into_owned())
        };
        match driver() {
            Some(d) if d == VFIO => return Ok(()),
            Some(d) => {
                return Err(format!(
                    "The GPU {bdf} is in use by the node's {d} driver. Bind it to {VFIO} first."
                ));
            }
            None if !claim => return Ok(()),
            None => {}
        }
        let bound = fs::write(device.join("driver_override"), VFIO)
            .and_then(|()| fs::write(self.sys.join("bus/pci/drivers_probe"), bdf));
        match (bound, driver()) {
            (Ok(()), Some(d)) if d == VFIO => Ok(()),
            (Err(e), _) => Err(format!("The GPU {bdf} could not be bound to {VFIO}: {e}")),
            _ => Err(format!(
                "The GPU {bdf} could not be bound to {VFIO}. Is that driver in the node's kernel?"
            )),
        }
    }

    /// Sends one command to the VM's QEMU.
    fn qmp(&self, vm: &VmPaths, command: &str, arguments: Value) -> Result<Value, String> {
        Qmp::connect(&vm.qmp(), QMP_TIMEOUT)?.execute(command, arguments)
    }

    /// Copies the disk of a running VM as it is now, while the guest goes on writing. `qemu-img`
    /// cannot do that: it would read the image while it changes.
    fn export_live(&self, vm: &VmPaths, dest: &Path) -> Result<(), String> {
        // The size is at byte 24 of a qcow2 file. The disk may be layered on an image, so the
        // rules of `image_info` do not fit.
        let size: [u8; 8] = read_at(&vm.disk(), 24, 8)?
            .try_into()
            .map_err(|_| "Its disk is cut off.")?;
        let size = u64::from_be_bytes(size);
        let target = dest.to_string_lossy();
        let args = ["create", "-f", "qcow2", &target, &size.to_string()];
        self.qemu_img(&args, LAUNCH_TIMEOUT)?;
        // Names inside QEMU are at most 31 characters long.
        let hash = kiri_node_proto::fleet::sha256_hex(target.as_bytes());
        let name = format!("backup-{}", &hash[..20]);
        let file = json!({ "driver": "file", "filename": target });
        self.qmp(
            vm,
            "blockdev-add",
            json!({ "driver": "qcow2", "node-name": name, "file": file }),
        )?;
        let job = json!({
            "job-id": name, "device": DISK_ID, "target": name, "sync": "full",
            "compress": true, "auto-dismiss": false,
        });
        let copied = self
            .qmp(vm, "blockdev-backup", job)
            .and_then(|_| self.finish_job(vm, &name));
        let closed = self.qmp(vm, "blockdev-del", json!({ "node-name": name }));
        copied.and(closed.map(|_| ()))
    }

    /// Waits for a QEMU job to end, and cancels it when it takes too long.
    fn finish_job(&self, vm: &VmPaths, id: &str) -> Result<(), String> {
        let start = Instant::now();
        let mut cancelled = false;
        loop {
            let jobs = self.qmp(vm, "query-jobs", Value::Null)?;
            let job = jobs
                .as_array()
                .and_then(|all| all.iter().find(|j| j["id"] == id))
                .ok_or("QEMU lost track of the copy.")?;
            if job["status"] == "concluded" {
                let error = job["error"].as_str().map(str::to_string);
                self.qmp(vm, "job-dismiss", json!({ "id": id }))?;
                return match error {
                    _ if cancelled => Err("Copying the disk took too long.".into()),
                    Some(why) => Err(format!("Copying the disk failed: {why}")),
                    None => Ok(()),
                };
            }
            if !cancelled && start.elapsed() > COPY_TIMEOUT {
                self.qmp(vm, "job-cancel", json!({ "id": id }))?;
                cancelled = true;
            }
            std::thread::sleep(POLL);
        }
    }

    fn qemu_img(&self, args: &[&str], timeout: Duration) -> Result<String, String> {
        let out = run_tool(Command::new(self.tool("qemu-img")?).args(args), timeout)?;
        if out.success {
            Ok(out.stdout)
        } else {
            Err(format!(
                "qemu-img {} failed: {}",
                args.first().unwrap_or(&""),
                out.stderr
            ))
        }
    }

    /// What `qemu-img info` says about the snapshots, also while the VM is running.
    fn snapshots(&self, vm: &VmPaths) -> Result<Vec<Value>, String> {
        let disk = vm.disk();
        let args = [
            "info",
            "-U",
            "-f",
            "qcow2",
            "--output=json",
            &disk.to_string_lossy(),
        ];
        let info: Value = serde_json::from_str(&self.qemu_img(&args, QMP_TIMEOUT)?)
            .map_err(|e| format!("qemu-img info: {e}"))?;
        Ok(info["snapshots"].as_array().cloned().unwrap_or_default())
    }

    /// The PID of this VM's QEMU. A PID file left from before a restart may name another process,
    /// so the process must have been started with this VM's QMP socket.
    fn pid_of(&self, vm: &VmPaths) -> Option<i32> {
        let pid: i32 = fs::read_to_string(vm.pid()).ok()?.trim().parse().ok()?;
        let ours = pid > 1 && command_line(pid)?.contains(&*vm.qmp().to_string_lossy());
        ours.then_some(pid)
    }
}

impl VmRuntime for QemuVmRuntime {
    fn preflight(&self) -> Result<(), String> {
        self.tool("qemu-img")?;
        self.firmware(&self.emulator()?, None)?;
        self.accel().map(|_| ())
    }

    fn check_hardware(&self, spec: &VmCommandSpec) -> Result<(), String> {
        self.firmware(&self.emulator()?, spec.uefi)?;
        if let Some(bridge) = &spec.network_bridge {
            self.check_bridge(bridge)?;
        }
        if let Some(bdf) = &spec.gpu_pci_bdf {
            self.check_gpu(bdf, false)?;
        }
        Ok(())
    }

    fn create_disk(&self, vm: &VmPaths, disk_gb: u64, base: Option<&Path>) -> Result<(), String> {
        let disk = vm.disk();
        let disk = disk.to_string_lossy();
        let size = format!("{disk_gb}G");
        let Some(base) = base else {
            let args = ["create", "-f", "qcow2", &disk, &size];
            return self.qemu_img(&args, LAUNCH_TIMEOUT).map(|_| ());
        };
        let (format, bytes) = image_info(base).map_err(|e| format!("The image is bad: {e}"))?;
        if bytes > disk_gb * GIB {
            return Err(format!(
                "The image needs a disk of at least {} GB.",
                bytes.div_ceil(GIB)
            ));
        }
        let base = base.to_string_lossy();
        let args = [
            "create", "-f", "qcow2", "-b", &base, "-F", format, &disk, &size,
        ];
        self.qemu_img(&args, LAUNCH_TIMEOUT).map(|_| ())
    }

    fn grow_disk(&self, vm: &VmPaths, disk_gb: u64, running: bool) -> Result<(), String> {
        if running {
            let size = json!({ "device": DISK_ID, "size": disk_gb * GIB });
            return self.qmp(vm, "block_resize", size).map(|_| ());
        }
        let disk = vm.disk();
        let size = format!("{disk_gb}G");
        let args = ["resize", "-f", "qcow2", &disk.to_string_lossy(), &size];
        self.qemu_img(&args, LAUNCH_TIMEOUT).map(|_| ())
    }

    fn clone_disk(&self, source: &VmPaths, vm: &VmPaths, full: bool) -> Result<(), String> {
        let (source, disk) = (source.disk(), vm.disk());
        let (source, disk) = (source.to_string_lossy(), disk.to_string_lossy());
        if full {
            let args = ["convert", "-f", "qcow2", "-O", "qcow2", &source, &disk];
            return self.qemu_img(&args, COPY_TIMEOUT).map(|_| ());
        }
        let args = ["create", "-f", "qcow2", "-b", &source, "-F", "qcow2", &disk];
        self.qemu_img(&args, LAUNCH_TIMEOUT).map(|_| ())
    }

    fn export_disk(&self, vm: &VmPaths, dest: &Path, running: bool) -> Result<(), String> {
        if running {
            return self.export_live(vm, dest);
        }
        let disk = vm.disk();
        let (disk, dest) = (disk.to_string_lossy(), dest.to_string_lossy());
        let args = ["convert", "-f", "qcow2", "-O", "qcow2", "-c", &disk, &dest];
        self.qemu_img(&args, COPY_TIMEOUT).map(|_| ())
    }

    fn import_disk(&self, backup: &Path, dest: &Path, disk_gb: u64) -> Result<(), String> {
        let (_, bytes) = image_info(backup).map_err(|e| format!("The backup is bad: {e}"))?;
        let (backup, dest) = (backup.to_string_lossy(), dest.to_string_lossy());
        let args = ["convert", "-f", "qcow2", "-O", "qcow2", &backup, &dest];
        self.qemu_img(&args, COPY_TIMEOUT)?;
        // The VM's disk may have grown since.
        if bytes < disk_gb * GIB {
            let args = ["resize", "-f", "qcow2", &dest, &format!("{disk_gb}G")];
            self.qemu_img(&args, LAUNCH_TIMEOUT)?;
        }
        Ok(())
    }

    fn launch(
        &self,
        vm: &VmPaths,
        spec: &VmCommandSpec,
        iso: Option<&Path>,
    ) -> Result<String, String> {
        let emulator = self.emulator()?;
        let accel = self.accel()?;
        self.check_hardware(spec)?;
        let firmware = self.firmware(&emulator, spec.uefi)?;
        if !vm.disk().is_file() {
            return Err(format!("Its disk {} is missing.", vm.disk().display()));
        }
        if let Some(bdf) = &spec.gpu_pci_bdf {
            self.check_gpu(bdf, true)?;
        }
        let machine = Machine {
            accel,
            arm: std::env::consts::ARCH == "aarch64",
            firmware: firmware.as_deref(),
            seed: vm.seed().is_file(),
            iso,
        };
        let args = qemu_args(&machine, vm, spec);
        let out = run_tool(Command::new(&emulator).args(&args), LAUNCH_TIMEOUT)?;
        if !out.success {
            return Err(format!("QEMU did not start: {}", out.stderr));
        }
        if let Some(bridge) = &spec.network_bridge
            && let Err(why) = join_bridge(&spec.vm_id, bridge)
        {
            let _ = self.terminate(vm);
            return Err(format!("The VM could not be put on {bridge}: {why}"));
        }
        let status = Qmp::connect(&vm.qmp(), QMP_TIMEOUT)
            .and_then(|mut qmp| qmp.execute("query-status", Value::Null));
        match status {
            Ok(s) if s["running"] == true && self.is_running(vm) => Ok(match accel {
                Accel::Kvm => "KVM".into(),
                Accel::Tcg => "software emulation (slow)".into(),
            }),
            other => {
                let _ = self.terminate(vm);
                Err(match other {
                    Ok(s) => format!("QEMU started, but the VM is not running: {s}"),
                    Err(why) => format!("QEMU started, but does not answer: {why}"),
                })
            }
        }
    }

    fn is_running(&self, vm: &VmPaths) -> bool {
        self.pid_of(vm).is_some()
    }

    fn press_power(&self, vm: &VmPaths) -> Result<(), String> {
        Qmp::connect(&vm.qmp(), QMP_TIMEOUT)?
            .execute("system_powerdown", Value::Null)
            .map(|_| ())
    }

    fn reset(&self, vm: &VmPaths) -> Result<(), String> {
        Qmp::connect(&vm.qmp(), QMP_TIMEOUT)?
            .execute("system_reset", Value::Null)
            .map(|_| ())
    }

    fn terminate(&self, vm: &VmPaths) -> Result<(), String> {
        for (force, wait) in [(false, TERM_WAIT), (true, KILL_WAIT)] {
            let Some(pid) = self.pid_of(vm) else {
                return Ok(());
            };
            signal(pid, force);
            if wait_for(wait, || !self.is_running(vm)) {
                return Ok(());
            }
        }
        Err(format!(
            "QEMU for {} did not end, even when killed.",
            vm.dir.display()
        ))
    }

    fn has_snapshot(&self, vm: &VmPaths, id: &str) -> Result<bool, String> {
        Ok(self.snapshots(vm)?.iter().any(|s| s["name"] == id))
    }

    fn take_snapshot(&self, vm: &VmPaths, id: &str, running: bool) -> Result<(), String> {
        if running {
            return Qmp::connect(&vm.qmp(), SNAPSHOT_TIMEOUT)?.monitor(&format!("savevm {id}"));
        }
        let disk = vm.disk();
        let args = ["snapshot", "-c", id, &disk.to_string_lossy()];
        self.qemu_img(&args, SNAPSHOT_TIMEOUT).map(|_| ())
    }

    fn drop_snapshot(&self, vm: &VmPaths, id: &str, running: bool) -> Result<(), String> {
        if running {
            return Qmp::connect(&vm.qmp(), SNAPSHOT_TIMEOUT)?.monitor(&format!("delvm {id}"));
        }
        let disk = vm.disk();
        let args = ["snapshot", "-d", id, &disk.to_string_lossy()];
        self.qemu_img(&args, SNAPSHOT_TIMEOUT).map(|_| ())
    }

    fn snapshot_size_mb(&self, vm: &VmPaths, id: &str) -> Result<u64, String> {
        let snapshots = self.snapshots(vm)?;
        let memory = snapshots
            .iter()
            .find(|s| s["name"] == id)
            .and_then(|s| s["vm-state-size"].as_u64())
            .ok_or("qemu-img does not list it")?;
        // What a copy of just this snapshot would take.
        let image = vm.disk();
        let args = [
            "measure",
            "-U",
            "-f",
            "qcow2",
            "-O",
            "qcow2",
            "-l",
            &format!("snapshot.name={id}"),
            "--output=json",
            &image.to_string_lossy(),
        ];
        let measured: Value = serde_json::from_str(&self.qemu_img(&args, SNAPSHOT_TIMEOUT)?)
            .map_err(|e| format!("qemu-img measure: {e}"))?;
        let disk = measured["required"]
            .as_u64()
            .ok_or("qemu-img measure gave no size")?;
        Ok(disk.saturating_add(memory).div_ceil(MIB))
    }
}

/// QEMU splits option values at commas; a doubled comma is a literal one.
fn opt(path: &Path) -> String {
    path.to_string_lossy().replace(',', ",,")
}

/// A fixed, locally administered MAC address, so two VMs never share one.
fn mac_address(vm_id: &str) -> String {
    let hash = kiri_node_proto::fleet::sha256_hex(vm_id.as_bytes());
    format!("52:54:00:{}:{}:{}", &hash[0..2], &hash[2..4], &hash[4..6])
}

/// The node's end of the VM's network cable, when it is on a bridge. QEMU creates it and it goes
/// away with QEMU. Interface names are at most 15 characters long.
fn tap_name(vm_id: &str) -> String {
    let hash = kiri_node_proto::fleet::sha256_hex(vm_id.as_bytes());
    format!("kvm{}", &hash[..12])
}

/// Puts the VM's tap device on a bridge and turns it on.
#[cfg(target_os = "linux")]
fn join_bridge(vm_id: &str, bridge: &str) -> Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    const SIOCSIFHWADDR: u32 = 0x8924;
    const SIOCBRADDIF: u32 = 0x89a2;

    let tap = tap_name(vm_id);
    let failed = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
    // SAFETY: socket(2) takes no pointers.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(failed("open a socket"));
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let request = |name: &str| {
        // SAFETY: all zeros is a valid `ifreq`.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        // One byte stays zero to end the name.
        let room = req.ifr_name.len() - 1;
        for (to, from) in req.ifr_name[..room].iter_mut().zip(name.bytes()) {
            *to = from as libc::c_char;
        }
        req
    };
    let ioctl = |code: u32, req: &libc::ifreq, what: &str| {
        // SAFETY: both requests read an `ifreq`, which lives through the call.
        match unsafe { libc::ioctl(socket.as_raw_fd(), code as _, std::ptr::from_ref(req)) } {
            -1 => Err(failed(what)),
            _ => Ok(()),
        }
    };

    // A bridge takes the lowest address of its ports, so the node's own address would change with
    // the VMs. One that starts with fe is never the lowest.
    let mut address = request(&tap);
    let hash = ring::digest::digest(&ring::digest::SHA256, vm_id.as_bytes());
    let mac = [&[0xfe, 0x54, 0x00], &hash.as_ref()[..3]].concat();
    // SAFETY: every bit pattern is valid for the fields written here.
    unsafe {
        address.ifr_ifru.ifru_hwaddr.sa_family = libc::ARPHRD_ETHER;
        let data = &mut address.ifr_ifru.ifru_hwaddr.sa_data;
        for (to, from) in data.iter_mut().zip(mac) {
            *to = from as libc::c_char;
        }
    }
    ioctl(
        SIOCSIFHWADDR,
        &address,
        "set the address of its network device",
    )?;

    let name = std::ffi::CString::new(tap.as_str()).map_err(|e| e.to_string())?;
    // SAFETY: `name` ends with a zero byte and lives through the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(failed("find its network device"));
    }
    let mut port = request(bridge);
    port.ifr_ifru.ifru_ifindex = index as libc::c_int;
    ioctl(SIOCBRADDIF, &port, "add its network device")?;
    crate::netlink::set_link_up(&tap)
}

#[cfg(not(target_os = "linux"))]
fn join_bridge(_vm_id: &str, _bridge: &str) -> Result<(), String> {
    Err("bridges need Linux.".into())
}

/// How a VM is started, besides what its spec says.
struct Machine<'a> {
    accel: Accel,
    arm: bool,
    firmware: Option<&'a Path>,
    seed: bool,
    iso: Option<&'a Path>,
}

/// The command line. The VM's name never goes in: it is free text from a user.
fn qemu_args(machine: &Machine<'_>, vm: &VmPaths, spec: &VmCommandSpec) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    let mut add = |parts: &[&str]| args.extend(parts.iter().map(|s| s.to_string()));
    add(&["-name", &spec.vm_id, "-nodefaults", "-no-user-config"]);
    match machine.accel {
        Accel::Kvm => add(&["-enable-kvm", "-cpu", "host"]),
        Accel::Tcg => add(&["-accel", "tcg", "-cpu", "max"]),
    }
    if machine.arm {
        add(&["-machine", "virt"]);
        add(&["-device", "virtio-gpu-pci", "-device", "qemu-xhci"]);
        add(&["-device", "usb-kbd", "-device", "usb-tablet"]);
    } else {
        add(&["-machine", "q35", "-vga", "std"]);
    }
    if let Some(firmware) = machine.firmware {
        add(&["-bios", &firmware.to_string_lossy()]);
    }
    add(&["-smp", &spec.vcpus.to_string()]);
    add(&["-m", &spec.memory_mb.to_string()]);
    let disk = opt(&vm.disk());
    add(&[
        "-drive",
        &format!("file={disk},if=none,id={DISK_ID},format=qcow2,discard=unmap"),
        "-device",
        &format!("virtio-blk-pci,drive={DISK_ID},bootindex=1"),
    ]);
    if let Some(iso) = machine.iso {
        // After the disk, so an installer runs only while the disk is empty.
        let iso = opt(iso);
        add(&[
            "-drive",
            &format!("file={iso},if=none,id=cd0,media=cdrom,format=raw,readonly=on"),
        ]);
        if machine.arm {
            add(&["-device", "virtio-scsi-pci"]);
            add(&["-device", "scsi-cd,drive=cd0,bootindex=2"]);
        } else {
            add(&["-device", "ide-cd,drive=cd0,bootindex=2"]);
        }
    }
    if let Some(bdf) = &spec.gpu_pci_bdf {
        add(&["-device", &format!("vfio-pci,host={bdf}")]);
    }
    if machine.seed {
        // cloud-init finds it by its `cidata` label.
        let seed = opt(&vm.seed());
        add(&[
            "-drive",
            &format!("file={seed},if=virtio,format=raw,readonly=on"),
        ]);
    }
    let mac = mac_address(&spec.vm_id);
    let network = if spec.network_bridge.is_some() {
        let tap = tap_name(&spec.vm_id);
        format!("tap,id=net0,ifname={tap},script=no,downscript=no")
    } else {
        "user,id=net0".into()
    };
    add(&[
        "-netdev",
        &network,
        "-device",
        // Without its network boot ROM: there is nothing to boot from behind NAT, and not every
        // QEMU package has the file.
        &format!("virtio-net-pci,netdev=net0,mac={mac},romfile="),
        "-qmp",
        &format!("unix:{},server=on,wait=off", opt(&vm.qmp())),
        "-display",
        "none",
        "-vnc",
        &format!("unix:{}", opt(&vm.vnc())),
        "-chardev",
        &format!(
            "socket,id=serial0,path={},server=on,wait=off,logfile={},logappend=on",
            opt(&vm.serial()),
            opt(&vm.dir.join("serial.log"))
        ),
        "-serial",
        "chardev:serial0",
        "-pidfile",
        &vm.pid().to_string_lossy(),
        "-daemonize",
    ]);
    args
}

/// The arguments a process was started with. A zombie has none.
fn command_line(pid: i32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        Some(String::from_utf8_lossy(&raw).replace('\0', " "))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let pid = pid.to_string();
        let mut ps = Command::new("ps");
        run_tool(ps.args(["-ww", "-o", "command=", "-p", &pid]), QMP_TIMEOUT)
            .ok()
            .map(|out| out.stdout)
    }
}

/// Asks a process to end, or kills it.
fn signal(pid: i32, force: bool) {
    #[cfg(target_os = "linux")]
    {
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        // SAFETY: kill(2) touches no memory; `pid` is above 1 and was checked to be our QEMU.
        unsafe { libc::kill(pid, sig) };
    }
    #[cfg(not(target_os = "linux"))]
    {
        let sig = if force { "-KILL" } else { "-TERM" };
        let _ = run_tool(
            Command::new("kill").args([sig, &pid.to_string()]),
            QMP_TIMEOUT,
        );
    }
}

/// A connection to QEMU's control socket.
struct Qmp {
    stream: BufReader<UnixStream>,
    deadline: Instant,
}

impl Qmp {
    fn connect(path: &Path, timeout: Duration) -> Result<Self, String> {
        let stream = UnixStream::connect(path).map_err(|e| format!("QMP socket: {e}"))?;
        stream
            .set_read_timeout(Some(timeout))
            .and_then(|()| stream.set_write_timeout(Some(timeout)))
            .map_err(|e| format!("QMP socket: {e}"))?;
        let mut qmp = Self {
            stream: BufReader::new(stream),
            deadline: Instant::now() + timeout,
        };
        if qmp.read()?.get("QMP").is_none() {
            return Err("QMP: unexpected greeting".into());
        }
        qmp.execute("qmp_capabilities", Value::Null)?;
        Ok(qmp)
    }

    fn read(&mut self) -> Result<Value, String> {
        let mut line = String::new();
        self.stream
            .by_ref()
            .take(QMP_MAX_LINE)
            .read_line(&mut line)
            .map_err(|e| format!("QMP: {e}"))?;
        if line.is_empty() {
            return Err("QMP: QEMU closed the connection".into());
        }
        serde_json::from_str(&line).map_err(|e| format!("QMP: {e}"))
    }

    fn execute(&mut self, command: &str, arguments: Value) -> Result<Value, String> {
        let mut request = json!({ "execute": command });
        if !arguments.is_null() {
            request["arguments"] = arguments;
        }
        self.stream
            .get_mut()
            .write_all(format!("{request}\n").as_bytes())
            .map_err(|e| format!("QMP: {e}"))?;
        // Events may come in between.
        while Instant::now() < self.deadline {
            let mut answer = self.read()?;
            if let Some(error) = answer.get("error") {
                let why = error["desc"].as_str().unwrap_or("unknown error");
                return Err(format!("QEMU refused {command}: {why}"));
            }
            if let Some(result) = answer.get_mut("return") {
                return Ok(result.take());
            }
        }
        Err(format!("QMP: no answer to {command}"))
    }

    /// Runs a monitor command that prints only when it fails.
    fn monitor(&mut self, line: &str) -> Result<(), String> {
        let said = self.execute("human-monitor-command", json!({ "command-line": line }))?;
        match said.as_str().map(str::trim) {
            Some("") => Ok(()),
            Some(why) => Err(format!("QEMU could not run {line}: {why}")),
            None => Err(format!("QEMU gave no text for {line}")),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};

    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        /// Under `/tmp`, because Unix socket paths may only be about 100 bytes long.
        pub(crate) fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos();
            let dir = PathBuf::from(format!("/tmp/kvm-{tag}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug, Default)]
    pub(crate) struct FakeState {
        pub(crate) running: BTreeSet<PathBuf>,
        pub(crate) snapshots: BTreeMap<String, u64>,
        pub(crate) calls: Vec<String>,
        /// Calls that fail, by name.
        pub(crate) broken: BTreeSet<&'static str>,
        pub(crate) guest_ignores_power: bool,
    }

    #[derive(Debug, Clone, Default)]
    pub(crate) struct FakeRuntime(pub(crate) Arc<Mutex<FakeState>>);

    impl FakeRuntime {
        pub(crate) fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.0.lock().unwrap()
        }
        fn call(
            &self,
            name: &'static str,
            about: impl std::fmt::Display,
        ) -> Result<std::sync::MutexGuard<'_, FakeState>, String> {
            let mut s = self.state();
            s.calls.push(format!("{name} {about}").trim_end().into());
            if s.broken.contains(name) {
                return Err(format!("{name} is broken"));
            }
            Ok(s)
        }
    }

    impl VmRuntime for FakeRuntime {
        fn preflight(&self) -> Result<(), String> {
            self.call("preflight", "").map(|_| ())
        }
        fn check_hardware(&self, _spec: &VmCommandSpec) -> Result<(), String> {
            match self.state().broken.contains("check_hardware") {
                true => Err("check_hardware is broken".into()),
                false => Ok(()),
            }
        }
        fn create_disk(
            &self,
            vm: &VmPaths,
            disk_gb: u64,
            base: Option<&Path>,
        ) -> Result<(), String> {
            let _s = self.call("create_disk", disk_gb)?;
            match base {
                Some(base) => fs::copy(base, vm.disk()).map(|_| ()),
                None => fs::write(vm.disk(), "disk"),
            }
            .map_err(|e| e.to_string())
        }
        fn grow_disk(&self, _vm: &VmPaths, disk_gb: u64, running: bool) -> Result<(), String> {
            self.call("grow_disk", format!("{disk_gb} running={running}"))
                .map(|_| ())
        }
        fn clone_disk(&self, source: &VmPaths, vm: &VmPaths, full: bool) -> Result<(), String> {
            let _s = self.call("clone_disk", format!("full={full}"))?;
            fs::copy(source.disk(), vm.disk())
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        fn export_disk(&self, vm: &VmPaths, dest: &Path, running: bool) -> Result<(), String> {
            let copied = fs::copy(vm.disk(), dest).map_err(|e| e.to_string());
            let _s = self.call("export_disk", format!("running={running}"))?;
            copied.map(|_| ())
        }
        fn import_disk(&self, backup: &Path, dest: &Path, disk_gb: u64) -> Result<(), String> {
            let copied = fs::copy(backup, dest).map_err(|e| e.to_string());
            let _s = self.call("import_disk", disk_gb)?;
            copied.map(|_| ())
        }
        fn launch(
            &self,
            vm: &VmPaths,
            spec: &VmCommandSpec,
            iso: Option<&Path>,
        ) -> Result<String, String> {
            let iso = if iso.is_some() { " iso" } else { "" };
            let size = format!("{}/{}{iso}", spec.vcpus, spec.memory_mb);
            self.call("launch", size)?.running.insert(vm.dir.clone());
            Ok("KVM".into())
        }
        fn is_running(&self, vm: &VmPaths) -> bool {
            self.state().running.contains(&vm.dir)
        }
        fn press_power(&self, vm: &VmPaths) -> Result<(), String> {
            let mut s = self.call("press_power", "")?;
            if !s.guest_ignores_power {
                s.running.remove(&vm.dir);
            }
            Ok(())
        }
        fn reset(&self, _vm: &VmPaths) -> Result<(), String> {
            self.call("reset", "").map(|_| ())
        }
        fn terminate(&self, vm: &VmPaths) -> Result<(), String> {
            self.call("terminate", "")?.running.remove(&vm.dir);
            Ok(())
        }
        fn has_snapshot(&self, _vm: &VmPaths, id: &str) -> Result<bool, String> {
            Ok(self.state().snapshots.contains_key(id))
        }
        fn take_snapshot(&self, _vm: &VmPaths, id: &str, running: bool) -> Result<(), String> {
            let size = if running { 700 } else { 3 };
            let mut s = self.call("take_snapshot", format!("{id} running={running}"))?;
            s.snapshots.insert(id.into(), size);
            Ok(())
        }
        fn drop_snapshot(&self, _vm: &VmPaths, id: &str, running: bool) -> Result<(), String> {
            let mut s = self.call("drop_snapshot", format!("{id} running={running}"))?;
            s.snapshots.remove(id);
            Ok(())
        }
        fn snapshot_size_mb(&self, _vm: &VmPaths, id: &str) -> Result<u64, String> {
            Ok(self.call("snapshot_size_mb", id)?.snapshots[id])
        }
    }

    pub(crate) fn spec(vm_id: &str) -> VmCommandSpec {
        VmCommandSpec {
            vm_id: vm_id.into(),
            name: "web, one".into(),
            guest_os: "debian-12".into(),
            vcpus: 2,
            memory_mb: 512,
            disk_gb: 8,
            ip_address: "10.0.0.5".into(),
            ..VmCommandSpec::default()
        }
    }

    fn with_snapshot(vm_id: &str, snap: &str) -> VmCommandSpec {
        VmCommandSpec {
            snapshot_id: Some(snap.into()),
            snapshot_name: Some("before upgrade".into()),
            ..spec(vm_id)
        }
    }

    fn setup(tag: &str) -> (TempDir, FakeRuntime, VmManager) {
        let dir = TempDir::new(tag);
        let fake = FakeRuntime::default();
        let manager = VmManager::new(&dir.0, Box::new(fake.clone()), Duration::from_millis(20));
        (dir, fake, manager)
    }

    #[test]
    fn ids_cannot_leave_the_vm_directory() {
        for ok in ["vm_0123456789abcdef", "snap_1", "a-b_C"] {
            validate_slug("VM", ok).unwrap();
        }
        let long = "a".repeat(65);
        for bad in [
            "", ".", "..", "../x", "a/b", "/etc", "a.b", "a b", "a,b", "-c", "_x", "1", "\u{e9}a",
            "a\0", "a\n", &long,
        ] {
            assert!(validate_slug("VM", bad).is_err(), "{bad:?}");
        }

        let (dir, fake, vms) = setup("slug");
        let precious = dir.0.join("precious");
        fs::create_dir_all(&precious).unwrap();
        for action in ["create", "start", "stop", "reboot", "delete", "snapshot"] {
            let err = vms.execute(action, &spec("../precious")).unwrap_err();
            assert!(err.contains("not a valid ID"), "{action}: {err}");
        }
        assert!(vms.discard("../precious").is_err());
        assert!(precious.exists());

        vms.execute("create", &spec("vm_a")).unwrap();
        for action in ["snapshot", "snapshot-delete"] {
            for snap in ["../meta", "1", ""] {
                assert!(vms.execute(action, &with_snapshot("vm_a", snap)).is_err());
            }
            assert!(vms.execute(action, &spec("vm_a")).is_err(), "no snapshot");
        }
        assert!(!fake.state().calls.iter().any(|c| c.contains("snapshot")));
    }

    #[test]
    fn a_vm_goes_through_its_whole_life() {
        let (dir, fake, vms) = setup("life");
        let home = dir.0.join("vms/vm_a");
        let done = vms.execute("create", &spec("vm_a")).unwrap();
        assert_eq!(done.ip_address.as_deref(), Some("10.0.0.5"));
        assert!(done.detail.contains("Running with KVM"), "{done:?}");
        assert!(done.detail.contains("disk is empty"), "{done:?}");
        assert!(home.join("disk.qcow2").exists() && home.join("snapshots").is_dir());
        assert_eq!(
            fake.state().calls,
            ["preflight", "create_disk 8", "launch 2/512"]
        );
        let mode =
            std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&home).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o700, "the sockets give full control");

        let again = vms.execute("create", &spec("vm_a")).unwrap_err();
        assert!(again.contains("already exists"));
        assert!(home.join("disk.qcow2").exists(), "the first VM is kept");

        let done = vms.execute("start", &spec("vm_a")).unwrap();
        assert!(done.detail.contains("already running"));

        let done = vms.execute("stop", &spec("vm_a")).unwrap();
        assert_eq!(done.detail, "The guest shut down.");
        assert!(fake.state().running.is_empty());
        let done = vms.execute("stop", &spec("vm_a")).unwrap();
        assert!(done.detail.contains("already off"));

        // The controller's current size is used, without snapshot fields leaking in.
        let bigger = VmCommandSpec {
            vcpus: 4,
            memory_mb: 1024,
            ..spec("vm_a")
        };
        vms.execute("start", &bigger).unwrap();
        assert_eq!(fake.state().calls.last().unwrap(), "launch 4/1024");
        assert_eq!(vms.load("vm_a").unwrap().1.spec.vcpus, 4);

        vms.execute("reboot", &bigger).unwrap();
        assert_eq!(fake.state().calls.last().unwrap(), "reset");

        vms.execute("delete", &spec("vm_a")).unwrap();
        assert!(!home.exists() && fake.state().running.is_empty());
        vms.execute("delete", &spec("vm_a")).unwrap();

        let log = fs::read_to_string(dir.0.join("logs/hypervisor.log")).unwrap();
        assert!(log.contains("vm_a: create completed. "), "{log}");
        assert!(log.contains("vm_a: create failed. "), "{log}");
    }

    #[test]
    fn a_failed_create_leaves_nothing_behind() {
        for broken in ["preflight", "create_disk", "launch"] {
            let (dir, fake, vms) = setup("fail");
            fake.state().broken.insert(broken);
            let err = vms.execute("create", &spec("vm_a")).unwrap_err();
            assert!(err.contains(broken), "{err}");
            assert!(!dir.0.join("vms/vm_a").exists(), "{broken}");
            assert!(vms.to_resume().is_empty());

            fake.state().broken.clear();
            vms.execute("create", &spec("vm_a")).unwrap();
        }
        let (_dir, fake, vms) = setup("size");
        for (vcpus, memory_mb, disk_gb) in [(0, 512, 8), (2, 1, 8), (2, 512, 0), (999, 512, 8)] {
            let bad = VmCommandSpec {
                vcpus,
                memory_mb,
                disk_gb,
                ..spec("vm_a")
            };
            assert!(vms.execute("create", &bad).is_err());
        }
        assert!(fake.state().calls.is_empty());
    }

    #[test]
    fn a_guest_that_does_not_answer_is_forced_off() {
        let (_dir, fake, vms) = setup("force");
        vms.execute("create", &spec("vm_a")).unwrap();
        fake.state().guest_ignores_power = true;
        let done = vms.execute("stop", &spec("vm_a")).unwrap();
        assert!(done.detail.contains("forced off"), "{done:?}");
        assert!(fake.state().running.is_empty());

        // A VM that cannot be ended is not reported as stopped, and stays wanted.
        vms.execute("start", &spec("vm_a")).unwrap();
        fake.state().broken.extend(["press_power", "terminate"]);
        assert!(vms.execute("stop", &spec("vm_a")).is_err());
        assert!(vms.load("vm_a").unwrap().1.desired_running);
        assert!(vms.execute("delete", &spec("vm_a")).is_err());
        assert!(vms.load("vm_a").is_ok(), "the disk of a live VM is kept");
    }

    #[test]
    fn reboot_starts_a_vm_that_is_off_or_cannot_be_reset() {
        let (_dir, fake, vms) = setup("reboot");
        assert!(vms.execute("reboot", &spec("vm_a")).is_err());
        assert!(vms.execute("start", &spec("vm_a")).is_err());
        assert!(vms.execute("stop", &spec("vm_a")).is_err());
        vms.execute("create", &spec("vm_a")).unwrap();
        vms.execute("stop", &spec("vm_a")).unwrap();
        let done = vms.execute("reboot", &spec("vm_a")).unwrap();
        assert!(done.detail.contains("It was off"), "{done:?}");
        fake.state().broken.insert("reset");
        let done = vms.execute("reboot", &spec("vm_a")).unwrap();
        assert!(done.detail.contains("stopped and started"), "{done:?}");
        assert_eq!(fake.state().running.len(), 1);
        assert!(vms.execute("migrate", &spec("vm_a")).is_err());
    }

    #[test]
    fn snapshots_report_the_measured_size() {
        let (dir, fake, vms) = setup("snap");
        let snap = with_snapshot("vm_a", "snap_1");
        assert!(vms.execute("snapshot", &snap).is_err(), "no such VM");
        vms.execute("create", &spec("vm_a")).unwrap();

        let live = vms.execute("snapshot", &snap).unwrap();
        assert_eq!(live.size_mb, Some(700));
        let file = dir.0.join("vms/vm_a/snapshots/snap_1.json");
        let saved: Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(saved["name"], "before upgrade");
        assert_eq!(
            (&saved["size_mb"], &saved["with_memory"]),
            (&json!(700), &json!(true))
        );

        vms.execute("stop", &spec("vm_a")).unwrap();
        let off = vms
            .execute("snapshot-create", &with_snapshot("vm_a", "snap_2"))
            .unwrap();
        assert_eq!(off.size_mb, Some(3));

        // A size that cannot be measured is left out, never made up.
        fake.state().broken.insert("snapshot_size_mb");
        let unknown = vms
            .execute("snapshot", &with_snapshot("vm_a", "snap_3"))
            .unwrap();
        assert_eq!(unknown.size_mb, None);
        assert!(unknown.detail.contains("could not be measured"));

        fake.state().broken.insert("take_snapshot");
        assert!(
            vms.execute("snapshot", &with_snapshot("vm_a", "snap_4"))
                .is_err()
        );
        assert!(!dir.0.join("vms/vm_a/snapshots/snap_4.json").exists());

        vms.execute("snapshot-delete", &snap).unwrap();
        assert!(!file.exists() && !fake.state().snapshots.contains_key("snap_1"));
        let gone = vms.execute("snapshot-delete", &snap).unwrap();
        assert!(gone.detail.contains("no longer had"), "{gone:?}");
        fake.state().broken.insert("drop_snapshot");
        assert!(
            vms.execute("snapshot-delete", &with_snapshot("vm_a", "snap_2"))
                .is_err()
        );
    }

    #[test]
    fn vms_come_back_after_the_node_restarts() {
        let (_dir, fake, vms) = setup("resume");
        vms.execute("create", &spec("vm_on")).unwrap();
        vms.execute("create", &spec("vm_off")).unwrap();
        vms.execute("stop", &spec("vm_off")).unwrap();
        assert!(vms.to_resume().is_empty());
        vms.shutdown_all(Duration::from_millis(20));
        assert!(fake.state().running.is_empty());
        let resume = vms.to_resume();
        assert_eq!(resume.len(), 1);
        assert_eq!(resume[0].vm_id, "vm_on");
    }

    #[test]
    fn qemu_arguments_match_the_vm() {
        let vm = VmPaths {
            dir: "/var/lib/kiri/vms/vm_a".into(),
        };
        let pc = Machine {
            accel: Accel::Kvm,
            arm: false,
            firmware: None,
            seed: false,
            iso: None,
        };
        let line = qemu_args(&pc, &vm, &spec("vm_a")).join(" ");
        for part in [
            "-enable-kvm -cpu host",
            "-machine q35",
            "-smp 2 -m 512",
            "file=/var/lib/kiri/vms/vm_a/disk.qcow2,if=none,id=disk0,format=qcow2",
            "-device virtio-blk-pci,drive=disk0,bootindex=1",
            "-netdev user,id=net0",
            "virtio-net-pci,netdev=net0,mac=52:54:00:",
            "-qmp unix:/var/lib/kiri/vms/vm_a/qmp.sock,server=on,wait=off",
            "-vnc unix:/var/lib/kiri/vms/vm_a/vnc.sock",
            "path=/var/lib/kiri/vms/vm_a/serial.sock",
            "-pidfile /var/lib/kiri/vms/vm_a/qemu.pid -daemonize",
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }
        for part in ["seed.iso", "web, one", "-bios", "cdrom", "vfio"] {
            assert!(!line.contains(part), "{part}: {line}");
        }

        let full = VmCommandSpec {
            network_bridge: Some("vmbr0".into()),
            gpu_pci_bdf: Some("0000:01:00.0".into()),
            ..spec("vm_a")
        };
        let uefi = Machine {
            firmware: Some(Path::new("/fw.fd")),
            iso: Some(Path::new("/a,b.iso")),
            ..pc
        };
        let line = qemu_args(&uefi, &vm, &full).join(" ");
        let tap = tap_name("vm_a");
        assert_eq!(tap.len(), 15);
        for part in [
            "-machine q35 -vga std -bios /fw.fd",
            "file=/a,,b.iso,if=none,id=cd0,media=cdrom,format=raw,readonly=on",
            "-device ide-cd,drive=cd0,bootindex=2",
            "-device vfio-pci,host=0000:01:00.0",
            &format!("-netdev tap,id=net0,ifname={tap},script=no,downscript=no"),
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }

        let virt = Machine {
            accel: Accel::Tcg,
            arm: true,
            seed: true,
            ..uefi
        };
        let arm = qemu_args(&virt, &vm, &spec("vm_a")).join(" ");
        assert!(arm.contains("-accel tcg") && !arm.contains("-enable-kvm"));
        assert!(arm.contains("-machine virt") && arm.contains("-bios /fw.fd"));
        assert!(arm.contains("scsi-cd,drive=cd0"));
        assert!(arm.contains("seed.iso,if=virtio,format=raw,readonly=on"));
        assert_ne!(mac_address("vm_a"), mac_address("vm_b"));
        assert_eq!(opt(Path::new("/a,b")), "/a,,b");
    }

    #[test]
    fn missing_tools_and_kvm_are_explained() {
        let dir = TempDir::new("tools");
        let runtime = |tool_dirs: Vec<PathBuf>| QemuVmRuntime {
            tool_dirs,
            kvm: dir.0.join("no-kvm"),
            sys: dir.0.join("sys"),
            allow_tcg: false,
        };
        let vms = VmManager::new(&dir.0, Box::new(runtime(vec![])), Duration::ZERO);
        let err = vms.execute("create", &spec("vm_a")).unwrap_err();
        assert!(err.contains("qemu-img is not installed"), "{err}");
        assert!(!dir.0.join("vms/vm_a").exists());

        fs::write(dir.0.join("qemu-img"), "").unwrap();
        let err = runtime(vec![dir.0.clone()]).preflight().unwrap_err();
        assert!(err.contains("qemu-system-"), "{err}");

        let err = runtime(vec![]).accel().unwrap_err();
        assert!(err.contains("KIRI_VM_ALLOW_TCG=1"), "{err}");
    }

    #[test]
    fn a_pid_file_of_another_process_is_not_ours() {
        let dir = TempDir::new("pid");
        let vm = VmPaths { dir: dir.0.clone() };
        let qemu = QemuVmRuntime::from_env();
        assert!(!qemu.is_running(&vm));
        // This test itself, as if its PID had been reused after a restart.
        fs::write(vm.pid(), std::process::id().to_string()).unwrap();
        assert!(!qemu.is_running(&vm));
        qemu.terminate(&vm).unwrap();
    }

    #[test]
    fn qmp_skips_events_and_reports_errors() {
        let dir = TempDir::new("qmp");
        let path = dir.0.join("qmp.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut out = stream.try_clone().unwrap();
            let mut lines = BufReader::new(stream).lines();
            out.write_all(b"{\"QMP\": {}}\n").unwrap();
            for answer in [
                "{\"return\": {}}\n",
                "{\"event\": \"STOP\"}\n{\"event\": \"RESUME\"}\n{\"return\": \"\"}\n",
                "{\"return\": \"Error: no space left\\r\\n\"}\n",
                "{\"error\": {\"class\": \"GenericError\", \"desc\": \"nope\"}}\n",
            ] {
                lines.next().unwrap().unwrap();
                out.write_all(answer.as_bytes()).unwrap();
            }
        });
        let mut qmp = Qmp::connect(&path, Duration::from_secs(5)).unwrap();
        qmp.monitor("savevm snap_1").unwrap();
        assert!(
            qmp.monitor("savevm snap_2")
                .unwrap_err()
                .contains("no space left")
        );
        let err = qmp.execute("system_reset", Value::Null).unwrap_err();
        assert!(err.contains("nope"), "{err}");
        server.join().unwrap();
        assert!(qmp.execute("query-status", Value::Null).is_err());
    }

    #[test]
    fn tools_are_timed_out_and_their_output_kept() {
        let sh =
            |script: &str, timeout| run_tool(Command::new("/bin/sh").args(["-c", script]), timeout);
        let out = sh("echo hi; echo oops >&2; exit 3", Duration::from_secs(10)).unwrap();
        assert_eq!(
            (out.success, out.stdout.as_str(), out.stderr.as_str()),
            (false, "hi", "oops")
        );
        // More than a pipe holds.
        let big = sh(
            "head -c 300000 /dev/zero | tr '\\0' x",
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(big.stdout.len(), 300_000);
        let err = sh("exec sleep 30", Duration::from_millis(100)).unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        assert!(run_tool(&mut Command::new("/no/such/tool"), Duration::ZERO).is_err());
    }

    /// Serves `files` over HTTP and counts the requests.
    fn serve(files: Vec<(&'static str, Vec<u8>)>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut line = String::new();
                let mut request = BufReader::new(stream.try_clone().unwrap());
                request.read_line(&mut line).unwrap();
                let path = line.split(' ').nth(1).unwrap_or_default().to_string();
                let mut header = String::new();
                while request.read_line(&mut header).is_ok_and(|n| n > 2) {
                    header.clear();
                }
                let file = files.iter().find(|(name, _)| *name == path);
                // "/short" ends before the length it announced.
                let extra = u64::from(path == "/short");
                let _ = match file {
                    Some((_, body)) => write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len() as u64 + extra
                    )
                    .and_then(|()| stream.write_all(body)),
                    None => {
                        stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    }
                };
                log.lock().unwrap().push(path);
            }
        });
        (base, seen)
    }

    fn qcow2_header(backing: u64, features: u64, size: u64) -> Vec<u8> {
        let mut head = vec![0; 4096];
        head[..8].copy_from_slice(b"QFI\xfb\0\0\0\x03");
        head[8..16].copy_from_slice(&backing.to_be_bytes());
        head[24..32].copy_from_slice(&size.to_be_bytes());
        head[72..80].copy_from_slice(&features.to_be_bytes());
        head
    }

    /// Reads a file out of an ISO like a system without Rock Ridge would.
    fn iso_file(iso: &[u8], name: &[u8]) -> Vec<u8> {
        let le = |at: usize| u32::from_le_bytes(iso[at..at + 4].try_into().unwrap()) as usize;
        let mut at = le(16 * SECTOR + 156 + 2) * SECTOR;
        while iso[at] != 0 {
            let len = usize::from(iso[at + 32]);
            if &iso[at + 33..at + 33 + len] == name {
                let start = le(at + 2) * SECTOR;
                return iso[start..start + le(at + 10)].to_vec();
            }
            at += usize::from(iso[at]);
        }
        panic!("{} is not in the ISO", String::from_utf8_lossy(name));
    }

    #[test]
    fn the_seed_iso_is_a_valid_nocloud_disk() {
        let key = "ssh-ed25519 AAAAC3Nza me@laptop";
        let long = format!("#cloud-config\npackages: [htop]\n#{}", "x".repeat(5_000));
        let with = |key: Option<&str>, data: Option<&str>| VmCommandSpec {
            ssh_public_key: key.map(str::to_string),
            cloud_init_user_data: data.map(str::to_string),
            ..spec("vm_a")
        };
        let (meta_data, user_data) = cloud_init_files(&with(Some(key), Some(&long)));
        assert_eq!(user_data, long);
        assert_eq!(
            meta_data,
            format!(
                "instance-id: \"vm_a\"\nlocal-hostname: \"web--one\"\npublic-keys:\n  - \"{key}\"\n"
            )
        );

        let iso = seed_iso(meta_data.as_bytes(), user_data.as_bytes(), None);
        assert_eq!(iso.len() % SECTOR, 0);
        let volume = &iso[16 * SECTOR..17 * SECTOR];
        assert_eq!(&volume[..7], b"\x01CD001\x01");
        assert_eq!(&volume[40..72], format!("{:32}", "CIDATA").as_bytes());
        assert_eq!(&volume[80..88], &both_endian((iso.len() / SECTOR) as u32));
        assert_eq!(volume[881], 1);
        assert_eq!(&iso[17 * SECTOR..17 * SECTOR + 7], b"\xffCD001\x01");
        assert_eq!(iso_file(&iso, b"META-DATA.;1"), meta_data.as_bytes());
        assert_eq!(iso_file(&iso, b"USER-DATA.;1"), user_data.as_bytes());
        let root = &iso[20 * SECTOR..21 * SECTOR];
        for name in ["meta-data", "user-data"] {
            assert!(root.windows(9).any(|w| w == name.as_bytes()), "{name}");
        }

        // Only a key, and user data without the line cloud-init looks for.
        let (_, only_key) = cloud_init_files(&with(Some(key), None));
        assert!(only_key.starts_with("#cloud-config\nssh_authorized_keys:\n"));
        assert!(only_key.contains(key));
        let (_, bare) = cloud_init_files(&with(None, Some("hostname: x")));
        assert_eq!(bare, "#cloud-config\nhostname: x");

        let (dir, _, vms) = setup("seed");
        let plain = VmCommandSpec {
            ip_address: String::new(),
            ..spec("vm_plain")
        };
        vms.execute("create", &plain).unwrap();
        assert!(!dir.0.join("vms/vm_plain/seed.iso").exists());
        vms.execute("create", &with(Some(key), None)).unwrap();
        let written = fs::read(dir.0.join("vms/vm_a/seed.iso")).unwrap();
        assert!(iso_file(&written, b"USER-DATA.;1").ends_with(format!("\"{key}\"\n").as_bytes()));
    }

    #[test]
    fn static_ip_alone_seeds_nocloud_network_config() {
        let (dir, _, vms) = setup("network-seed");
        for (id, ip, expected) in [
            ("vm_default", "10.0.0.5", "10.0.0.5/24"),
            ("vm_prefix", "10.0.0.6/27", "10.0.0.6/27"),
            ("vm_ipv6", "2001:db8::1", "2001:db8::1/64"),
            ("vm_ipv6_prefix", "2001:db8::2/80", "2001:db8::2/80"),
        ] {
            let vm = VmCommandSpec {
                ip_address: ip.into(),
                ..spec(id)
            };
            vms.execute("create", &vm).unwrap();
            let iso = fs::read(dir.0.join(format!("vms/{id}/seed.iso"))).unwrap();
            let network = String::from_utf8(iso_file(&iso, b"NETWORK-CONFIG.;1")).unwrap();
            assert!(network.starts_with("version: 2\nethernets:"));
            assert!(network.contains("name: 'e[nt]*'") && network.contains(expected));
            assert!(iso_file(&iso, b"USER-DATA.;1").starts_with(b"#cloud-config"));
            assert_eq!(
                &iso[16 * SECTOR + 80..16 * SECTOR + 88],
                &both_endian((iso.len() / SECTOR) as u32)
            );
        }
        let vm = VmCommandSpec {
            ip_address: String::new(),
            cloud_init_user_data: Some("hostname: dhcp".into()),
            ..spec("vm_dhcp")
        };
        vms.execute("create", &vm).unwrap();
        let iso = fs::read(dir.0.join("vms/vm_dhcp/seed.iso")).unwrap();
        assert!(
            !String::from_utf8_lossy(&iso)
                .to_ascii_lowercase()
                .contains("network-config")
        );
        for ip in ["10.0.0.1/33", "10.0.0.1\nbad:", "2001:db8::1/129"] {
            assert!(
                validate_options(&VmCommandSpec {
                    ip_address: ip.into(),
                    ..spec("vm_bad")
                })
                .is_err()
            );
        }
    }

    #[test]
    fn options_that_do_not_fit_are_refused() {
        for ok in ["0000:01:00.0", "0000:ff:1f.7", "abcd:0a:10.3"] {
            assert!(is_pci_address(ok), "{ok}");
        }
        for bad in [
            "",
            "01:00.0",
            "0000:01:00.8",
            "0000:01:20.0",
            "0000:01:00,0",
            "0000:0g:00.0",
            "0000:01:00.0,",
            "0000:+1:00.0",
            "0000:01:00.A",
            "\u{e9}\u{e9}:01:00.0",
        ] {
            assert!(!is_pci_address(bad), "{bad}");
        }
        for ok in ["vmbr0", "br-lan", "eth0.10"] {
            assert!(is_interface_name(ok), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "a,b", "-x", "a b", "sixteen-letters-"] {
            assert!(!is_interface_name(bad), "{bad}");
        }
        for ok in ["https://a.example/x.img?sig=1", "http://10.0.0.1:8080/x"] {
            url_host(ok).unwrap();
        }
        for bad in [
            "",
            "file:///etc/passwd",
            "ftp://a/x",
            "https://",
            "https://u:p@a/x",
            "http://a/ b",
        ] {
            assert!(url_host(bad).is_err(), "{bad}");
        }
        let (_dir, fake, vms) = setup("options");
        let base = || spec("vm_a");
        for bad in [
            VmCommandSpec {
                image_url: Some("file:///etc/shadow".into()),
                ..base()
            },
            VmCommandSpec {
                iso_url: Some("/dev/sda".into()),
                ..base()
            },
            VmCommandSpec {
                ssh_public_key: Some("ssh-rsa A\nruncmd: x".into()),
                ..base()
            },
            VmCommandSpec {
                cloud_init_user_data: Some("x".repeat(32 * 1024 + 1)),
                ..base()
            },
            VmCommandSpec {
                network_bridge: Some("br0,script=/x".into()),
                ..base()
            },
            VmCommandSpec {
                gpu_pci_bdf: Some("01:00.0,romfile=/x".into()),
                ..base()
            },
        ] {
            assert!(vms.execute("create", &bad).is_err(), "{bad:?}");
        }
        assert!(fake.state().calls.is_empty());
    }

    #[test]
    fn images_are_downloaded_once_and_checked() {
        let mut iso = vec![0; 17 * SECTOR];
        iso[16 * SECTOR + 1..16 * SECTOR + 6].copy_from_slice(b"CD001");
        let (base, seen) = serve(vec![
            ("/raw", vec![7; 2 << 20]),
            ("/iso", iso),
            ("/short", vec![7; 2 << 20]),
            ("/page", b"<html>sign in</html>".to_vec()),
            ("/backing", qcow2_header(104, 0, GIB)),
            ("/data-file", qcow2_header(0, 4, GIB)),
        ]);
        let url = |path: &str| Some(format!("{base}{path}"));
        let (dir, fake, vms) = setup("image");
        let vm = |id: &str, image: &str| VmCommandSpec {
            image_url: url(image),
            ..spec(id)
        };
        for (path, why) in [
            ("/none", "answered 404"),
            ("/short", "broke off"),
            ("/page", "HTML"),
            ("/backing", "another file"),
            ("/data-file", "another file"),
            ("/iso", "is an ISO"),
        ] {
            let err = vms.execute("create", &vm("vm_a", path)).unwrap_err();
            assert!(err.contains(why), "{path}: {err}");
            assert!(!err.contains(path), "the address may hold a secret: {err}");
        }
        let images = dir.0.join("vm-images");
        assert_eq!(fs::read_dir(&images).unwrap().count(), 0);
        assert!(!dir.0.join("vms/vm_a").exists());

        let with_iso = VmCommandSpec {
            iso_url: url("/iso"),
            ..vm("vm_a", "/raw")
        };
        let done = vms.execute("create", &with_iso).unwrap();
        assert!(!done.detail.contains("disk is empty"), "{done:?}");
        assert_eq!(fake.state().calls.last().unwrap(), "launch 2/512 iso");
        assert_eq!(
            fs::metadata(dir.0.join("vms/vm_a/disk.qcow2"))
                .unwrap()
                .len(),
            2 << 20
        );
        vms.execute("create", &vm("vm_b", "/raw")).unwrap();
        let raw = seen.lock().unwrap().iter().filter(|p| *p == "/raw").count();
        assert_eq!(raw, 1, "the second VM uses the cached image");
        let hash = kiri_node_proto::fleet::sha256_hex(url("/raw").unwrap().as_bytes());
        assert!(images.join(format!("{hash}.img")).is_file());
    }

    #[test]
    fn hardware_changes_apply_when_the_vm_starts_again() {
        let (_dir, fake, vms) = setup("resize");
        vms.execute("create", &spec("vm_a")).unwrap();
        let bigger = VmCommandSpec {
            vcpus: 4,
            disk_gb: 20,
            ..spec("vm_a")
        };
        let done = vms.execute("resize", &bigger).unwrap();
        assert!(
            done.detail.contains("20 GB") && done.detail.contains("next reboot"),
            "{done:?}"
        );
        assert_eq!(
            fake.state().calls.last().unwrap(),
            "grow_disk 20 running=true"
        );
        assert_eq!(vms.load("vm_a").unwrap().1.spec.disk_gb, 20);

        // A reset would keep the old hardware.
        vms.execute("reboot", &bigger).unwrap();
        let calls = fake.state().calls.clone();
        assert_eq!(&calls[calls.len() - 2..], ["press_power", "launch 4/512"]);
        vms.execute("reboot", &bigger).unwrap();
        assert_eq!(fake.state().calls.last().unwrap(), "reset");

        let err = vms.execute("resize", &spec("vm_a")).unwrap_err();
        assert!(err.contains("cannot be made smaller"), "{err}");
        let template = VmCommandSpec {
            is_template: true,
            ..bigger.clone()
        };
        assert!(vms.execute("resize", &template).is_err(), "it is running");
        vms.execute("stop", &bigger).unwrap();
        fake.state().broken.insert("check_hardware");
        assert!(vms.execute("resize", &template).is_err());
        fake.state().broken.clear();
        vms.execute("resize", &template).unwrap();
        assert!(
            vms.execute("start", &bigger)
                .unwrap_err()
                .contains("template")
        );
        assert!(vms.to_resume().is_empty());
    }

    #[test]
    fn templates_are_cloned_and_kept_while_clones_need_them() {
        let (dir, fake, vms) = setup("clone");
        let template = VmCommandSpec {
            is_template: true,
            ssh_public_key: Some("ssh-ed25519 AAAA me".into()),
            ..spec("vm_t")
        };
        let done = vms.execute("create", &template).unwrap();
        assert!(done.detail.contains("template is ready"), "{done:?}");
        assert!(fake.state().running.is_empty(), "a template never runs");
        let clone = |id: &str, source: &str, full_clone: bool| VmCommandSpec {
            name: format!("copy {id}"),
            source_vm_id: Some(source.into()),
            full_clone,
            ..spec(id)
        };
        vms.execute("clone", &clone("vm_l", "vm_t", false)).unwrap();
        vms.execute("clone", &clone("vm_f", "vm_t", true)).unwrap();
        assert!(fake.state().running.is_empty());
        let meta = vms.load("vm_l").unwrap().1;
        assert_eq!(meta.linked_to.as_deref(), Some("vm_t"));
        assert_eq!(
            (meta.spec.source_vm_id, meta.spec.is_template),
            (None, false)
        );
        assert_eq!(vms.load("vm_f").unwrap().1.linked_to, None);
        let seed = fs::read(dir.0.join("vms/vm_l/seed.iso")).unwrap();
        let meta_data = String::from_utf8(iso_file(&seed, b"META-DATA.;1")).unwrap();
        assert!(meta_data.contains("instance-id: \"vm_l\""), "{meta_data}");
        assert!(meta_data.contains("copy-vm-l") && meta_data.contains("ssh-ed25519 AAAA me"));

        let restore = VmCommandSpec {
            backup_id: Some("bak_1".into()),
            ..template.clone()
        };
        vms.execute("backup", &restore).unwrap();
        for (action, spec) in [
            ("delete", &template),
            ("resize", &spec("vm_t")),
            ("backup-restore", &restore),
        ] {
            let err = vms.execute(action, spec).unwrap_err();
            assert!(
                err.contains("Linked clones") && err.contains("vm_l"),
                "{action}: {err}"
            );
        }

        vms.execute("start", &clone("vm_l", "vm_t", false)).unwrap();
        assert!(
            vms.execute("clone", &clone("vm_x", "vm_l", true)).is_err(),
            "it is running"
        );
        vms.execute("stop", &spec("vm_l")).unwrap();
        assert!(
            vms.execute("clone", &clone("vm_x", "vm_l", false)).is_err(),
            "not a template"
        );
        assert!(
            vms.execute("clone", &clone("vm_x", "../vm_l", true))
                .is_err()
        );
        fake.state().broken.insert("clone_disk");
        assert!(vms.execute("clone", &clone("vm_x", "vm_l", true)).is_err());
        assert!(!dir.0.join("vms/vm_x").exists());

        vms.execute("delete", &spec("vm_l")).unwrap();
        vms.execute("delete", &template).unwrap();
        assert!(vms.load("vm_f").is_ok());
    }

    #[test]
    fn backups_are_measured_and_checked_before_a_restore() {
        let (dir, fake, vms) = setup("backup");
        vms.execute("create", &spec("vm_a")).unwrap();
        let disk = dir.0.join("vms/vm_a/disk.qcow2");
        fs::write(&disk, vec![1; (MIB + 1) as usize]).unwrap();
        let backup = |id: &str, sha256: Option<&str>| VmCommandSpec {
            backup_id: Some(id.into()),
            backup_sha256: sha256.map(str::to_string),
            ..spec("vm_a")
        };
        let done = vms.execute("backup", &backup("bak_1", None)).unwrap();
        assert_eq!(done.size_mb, Some(2));
        let sha256 = kiri_node_proto::fleet::sha256_hex(&vec![1; (MIB + 1) as usize]);
        assert_eq!(done.sha256.as_deref(), Some(sha256.as_str()));
        assert!(done.detail.contains("while running"), "{done:?}");
        let file = dir.0.join("vm-backups/vm_a/bak_1.qcow2");
        assert!(file.is_file());
        assert!(vms.execute("backup", &backup("bak_1", None)).is_err());
        for bad in ["../x", "", "a.b"] {
            for action in ["backup", "backup-restore", "backup-delete"] {
                assert!(
                    vms.execute(action, &backup(bad, None)).is_err(),
                    "{action} {bad}"
                );
            }
        }
        fake.state().broken.insert("export_disk");
        assert!(vms.execute("backup", &backup("bak_2", None)).is_err());
        assert_eq!(fs::read_dir(file.parent().unwrap()).unwrap().count(), 1);

        fs::write(&disk, "changed").unwrap();
        let err = vms
            .execute("backup-restore", &backup("bak_1", Some("00")))
            .unwrap_err();
        assert!(err.contains("checksum"), "{err}");
        fake.state().broken.insert("import_disk");
        assert!(
            vms.execute("backup-restore", &backup("bak_1", None))
                .is_err()
        );
        assert_eq!(
            fake.state().running.len(),
            1,
            "the VM runs on after a failed restore"
        );
        assert_eq!(fs::read(&disk).unwrap(), b"changed");
        assert!(!disk.with_file_name("restore.qcow2").exists());
        fake.state().broken.clear();
        assert!(
            vms.execute("backup-restore", &backup("bak_9", None))
                .is_err()
        );

        vms.execute("backup-restore", &backup("bak_1", Some(&sha256)))
            .unwrap();
        assert_eq!(fs::metadata(&disk).unwrap().len(), MIB + 1);
        let off = VmLiveState {
            vm_id: "vm_a".into(),
            running: false,
        };
        assert_eq!(vms.live_states(), [off]);
        assert!(vms.to_resume().is_empty());

        vms.execute("backup-delete", &backup("bak_1", None))
            .unwrap();
        vms.execute("backup-delete", &backup("bak_1", None))
            .unwrap();
        assert!(!file.exists());
        vms.execute("delete", &spec("vm_a")).unwrap();
        assert!(!file.parent().unwrap().exists());
        assert!(vms.live_states().is_empty());
    }

    #[test]
    fn missing_bridges_and_gpus_are_explained() {
        let dir = TempDir::new("hw");
        let sys = dir.0.join("sys");
        let runtime = QemuVmRuntime {
            sys: sys.clone(),
            ..QemuVmRuntime::from_env()
        };
        fs::create_dir_all(sys.join("class/net/eth0")).unwrap();
        fs::create_dir_all(sys.join("class/net/vmbr0/bridge")).unwrap();
        runtime.check_bridge("vmbr0").unwrap();
        for not in ["eth0", "vmbr1"] {
            let err = runtime.check_bridge(not).unwrap_err();
            assert!(err.contains("no network bridge"), "{err}");
        }

        let gpu = "0000:01:00.0";
        let device = sys.join("bus/pci/devices").join(gpu);
        let fails = |claim: bool, why: &str| {
            let err = runtime.check_gpu(gpu, claim).unwrap_err();
            assert!(err.contains(why), "{err}");
        };
        fails(false, "no PCI device");
        fs::create_dir_all(&device).unwrap();
        fs::write(device.join("class"), "0x010802\n").unwrap();
        fails(false, "not a GPU");
        fs::write(device.join("class"), "0x030000\n").unwrap();
        fails(false, "IOMMU");
        fs::create_dir(device.join("iommu_group")).unwrap();
        runtime.check_gpu(gpu, false).unwrap();
        fails(true, "could not be bound");
        std::os::unix::fs::symlink("../drivers/nvidia", device.join("driver")).unwrap();
        fails(true, "nvidia driver");
        fs::remove_file(device.join("driver")).unwrap();
        std::os::unix::fs::symlink("../drivers/vfio-pci", device.join("driver")).unwrap();
        runtime.check_gpu(gpu, true).unwrap();
    }

    /// Images, clones, resizing and backups with the real QEMU. Skipped without QEMU.
    #[test]
    fn real_qemu_clones_resizes_and_restores_disks() {
        let qemu = QemuVmRuntime {
            allow_tcg: true,
            ..QemuVmRuntime::from_env()
        };
        if let Err(why) = qemu.preflight() {
            eprintln!("skipped: {why}");
            return;
        }
        let img = |args: &[&str]| {
            let out = run_tool(
                Command::new(qemu.tool("qemu-img").unwrap()).args(args),
                LAUNCH_TIMEOUT,
            )
            .unwrap();
            assert!(out.success, "{args:?}: {}", out.stderr);
            out.stdout
        };
        let dir = TempDir::new("real2");
        // A 4 GB cloud image with something to recognise at the start, as raw and as qcow2.
        let raw = dir.0.join("cloud.raw");
        let mut f = fs::File::create(&raw).unwrap();
        f.write_all(&[0x5a; 65536]).unwrap();
        f.set_len(4 * MIB).unwrap();
        let qcow2 = dir.0.join("cloud.qcow2");
        let (from, to) = (raw.to_str().unwrap(), qcow2.to_str().unwrap());
        img(&["convert", "-f", "raw", "-O", "qcow2", from, to]);
        img(&["resize", "-f", "qcow2", to, "5G"]);
        let (base, _) = serve(vec![
            ("/raw", fs::read(&raw).unwrap()),
            ("/qcow2", fs::read(&qcow2).unwrap()),
        ]);
        let starts_with_image = |disk: &Path| {
            let copy = dir.0.join("look.raw");
            let (disk, to) = (disk.to_str().unwrap(), copy.to_str().unwrap());
            img(&["convert", "-U", "-f", "qcow2", "-O", "raw", disk, to]);
            read_at(&copy, 0, 65536).unwrap() == [0x5a; 65536]
        };
        let info = |disk: &Path| -> Value {
            let disk = disk.to_str().unwrap();
            serde_json::from_str(&img(&["info", "-U", "-f", "qcow2", "--output=json", disk]))
                .unwrap()
        };

        let vms = VmManager::new(&dir.0, Box::new(qemu.clone()), Duration::from_secs(1));
        let small = |id: &str, image: &str| VmCommandSpec {
            vcpus: 1,
            memory_mb: 256,
            image_url: Some(format!("{base}{image}")),
            ssh_public_key: Some("ssh-ed25519 AAAA me".into()),
            ..spec(id)
        };
        let too_small = VmCommandSpec {
            disk_gb: 4,
            ..small("vm_q", "/qcow2")
        };
        let err = vms.execute("create", &too_small).unwrap_err();
        assert!(err.contains("at least 5 GB"), "{err}");

        let template = VmCommandSpec {
            is_template: true,
            ..small("vm_t", "/qcow2")
        };
        vms.execute("create", &template).unwrap();
        let clone = |id: &str, full_clone: bool| VmCommandSpec {
            source_vm_id: Some("vm_t".into()),
            full_clone,
            ..small(id, "/qcow2")
        };
        vms.execute("clone", &clone("vm_l", false)).unwrap();
        vms.execute("clone", &clone("vm_f", true)).unwrap();
        let backing = |id: &str| info(&vms.paths(id).disk())["backing-filename"].clone();
        assert_eq!(backing("vm_l"), vms.paths("vm_t").disk().to_str().unwrap());
        assert_eq!(backing("vm_f"), Value::Null);
        for id in ["vm_t", "vm_l", "vm_f"] {
            assert!(starts_with_image(&vms.paths(id).disk()), "{id}");
        }

        // The rest on a running VM from a raw image, with an ISO in the drive.
        let iso = dir.0.join("tools.iso");
        fs::write(&iso, seed_iso(b"a", b"b", None)).unwrap();
        let (iso_base, _) = serve(vec![("/iso", fs::read(&iso).unwrap())]);
        let vm = VmCommandSpec {
            iso_url: Some(format!("{iso_base}/iso")),
            ..small("vm_r", "/raw")
        };
        vms.execute("create", &vm).unwrap();
        let disk = vms.paths("vm_r").disk();
        let on = |id: &str| vms.live_states().iter().any(|s| s.vm_id == id && s.running);
        assert!(on("vm_r") && !on("vm_l"));
        let bigger = VmCommandSpec {
            disk_gb: 9,
            memory_mb: 512,
            ..vm.clone()
        };
        vms.execute("resize", &bigger).unwrap();
        assert_eq!(info(&disk)["virtual-size"], 9 * GIB);

        let backup = |id: &str, sha256: Option<String>| VmCommandSpec {
            backup_id: Some(id.into()),
            backup_sha256: sha256,
            ..bigger.clone()
        };
        let live = vms.execute("backup", &backup("bak_live", None)).unwrap();
        assert!(
            live.size_mb.unwrap() > 0 && live.sha256.is_some(),
            "{live:?}"
        );
        assert!(on("vm_r"), "a backup does not stop the VM");
        // QEMU gave the target up again, so the next one works too.
        vms.execute("backup", &backup("bak_two", None)).unwrap();
        let saved = dir.0.join("vm-backups/vm_r/bak_live.qcow2");
        assert_eq!(info(&saved)["backing-filename"], Value::Null);
        assert!(starts_with_image(&saved));

        vms.execute("reboot", &bigger).unwrap();
        assert!(on("vm_r"));
        vms.execute(
            "snapshot",
            &VmCommandSpec {
                snapshot_id: Some("snap_1".into()),
                ..bigger.clone()
            },
        )
        .unwrap();
        let grown = VmCommandSpec {
            disk_gb: 10,
            ..bigger.clone()
        };
        vms.execute("resize", &grown).unwrap();
        vms.execute("backup-restore", &backup("bak_live", live.sha256))
            .unwrap();
        assert!(!on("vm_r"));
        assert_eq!(info(&disk)["virtual-size"], 10 * GIB, "it does not shrink");
        assert!(starts_with_image(&disk));
        let off = vms.execute("backup", &backup("bak_off", None)).unwrap();
        assert!(off.detail.contains("while off"), "{off:?}");
        vms.execute("start", &grown).unwrap();
        vms.execute("delete", &grown).unwrap();
    }

    /// Puts a VM on the bridge named in `KIRI_TEST_BRIDGE`, which needs root. Skipped without one.
    #[cfg(target_os = "linux")]
    #[test]
    fn real_qemu_joins_a_bridge() {
        let Ok(bridge) = std::env::var("KIRI_TEST_BRIDGE") else {
            eprintln!("skipped: KIRI_TEST_BRIDGE is not set");
            return;
        };
        let qemu = QemuVmRuntime {
            allow_tcg: true,
            ..QemuVmRuntime::from_env()
        };
        let dir = TempDir::new("bridge");
        let vms = VmManager::new(&dir.0, Box::new(qemu), Duration::from_secs(1));
        let vm = |bridge: &str| VmCommandSpec {
            vcpus: 1,
            memory_mb: 256,
            network_bridge: Some(bridge.into()),
            ..spec("vm_bridge")
        };
        let err = vms.execute("create", &vm("nobridge0")).unwrap_err();
        assert!(err.contains("no network bridge named nobridge0"), "{err}");

        let of_bridge = |file: &str| {
            fs::read_to_string(format!("/sys/class/net/{bridge}/{file}")).unwrap_or_default()
        };
        let address = of_bridge("address");
        vms.execute("create", &vm(&bridge)).unwrap();
        let tap = PathBuf::from(format!("/sys/class/net/{}", tap_name("vm_bridge")));
        let master = fs::read_link(tap.join("master")).unwrap();
        assert_eq!(master.file_name().unwrap().to_str(), Some(bridge.as_str()));
        let mac = fs::read_to_string(tap.join("address")).unwrap();
        assert!(mac.starts_with("fe:54:00:"), "{mac}");
        let flags = fs::read_to_string(tap.join("flags")).unwrap();
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).unwrap();
        assert_eq!(flags & 1, 1, "it is up");
        assert_eq!(of_bridge("address"), address, "the node keeps its address");
        vms.execute("delete", &vm(&bridge)).unwrap();
        assert!(!tap.exists());
    }

    /// The whole life of a VM with the real QEMU, in software emulation. Skipped without QEMU.
    #[test]
    fn real_qemu_runs_snapshots_and_removes_a_vm() {
        let qemu = QemuVmRuntime {
            allow_tcg: true,
            ..QemuVmRuntime::from_env()
        };
        if let Err(why) = qemu.preflight() {
            eprintln!("skipped: {why}");
            return;
        }
        let dir = TempDir::new("real");
        let vms = VmManager::new(&dir.0, Box::new(qemu), Duration::from_secs(1));
        let vm = vms.paths("vm_real");
        let one = VmCommandSpec {
            vcpus: 1,
            memory_mb: 256,
            ..spec("vm_real")
        };
        let snap = |id: &str| VmCommandSpec {
            snapshot_id: Some(id.into()),
            ..one.clone()
        };
        vms.execute("create", &one).unwrap();
        for file in [vm.qmp(), vm.vnc(), vm.serial(), vm.pid(), vm.meta()] {
            assert!(file.exists(), "{}", file.display());
        }
        assert!(vms.runtime.is_running(&vm));
        vms.execute("reboot", &one).unwrap();

        let live = vms.execute("snapshot", &snap("snap_live")).unwrap();
        assert!(live.size_mb.unwrap() > 0, "{live:?}");
        vms.execute("snapshot", &snap("snap_gone")).unwrap();
        vms.execute("snapshot-delete", &snap("snap_gone")).unwrap();

        let done = vms.execute("stop", &one).unwrap();
        assert!(!vms.runtime.is_running(&vm), "{done:?}");
        let off = vms.execute("snapshot", &snap("snap_off")).unwrap();
        assert!(
            off.size_mb < live.size_mb,
            "no memory in it: {off:?} {live:?}"
        );
        vms.execute("snapshot-delete", &snap("snap_live")).unwrap();
        assert!(vms.runtime.has_snapshot(&vm, "snap_off").unwrap());

        vms.execute("start", &one).unwrap();
        vms.execute("delete", &one).unwrap();
        assert!(!vm.dir.exists());
    }
}
