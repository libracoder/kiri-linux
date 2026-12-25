//! Live Fleet Console backend APIs for `kiri-fleetd`:
//!
//! Actions are queued for the node that has to run them (see [`crate::commands`]) and are reported
//! as done only once that node says so.
//!
//! 1. Per-node lifecycle actions and hardware/security telemetry
//! 2. Hypervisor VMs, templates, snapshots, backups, and Kiri Viewer console tickets
//! 3. mTLS certificate inventory and rotation
//! 4. Zero-SSH live node log ingest, query, and SSE streaming
//! 5. Declarative machine config revisions with validation and diff
//! 6. ISO/PXE boot profile builder and Kubernetes etcd snapshots

use crate::commands::{CommandKind, CommandStatus, NewCommand, NodeCommand, VmCommandSpec};
use crate::netboot;
use crate::state::{FleetStore, now_epoch_secs};
use kiri_node_config::{NodeConfig, vm_address_cidr};
use kiri_node_proto::Slot;
use kiri_node_proto::fleet::{ClusterBackupRequest, ClusterRestoreRequest, EtcdClusterAction, MachineState};
use kiri_node_proto::tls;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Deserializer, Serialize};

const CONSOLE_TICKET_TTL_SECS: u64 = 60;
/// Largest node config accepted, in lines. The diff is quadratic in this.
const MAX_CONFIG_LINES: usize = 4_000;
const MAX_USER_DATA_BYTES: usize = 32 * 1024;
const MAX_SSH_KEY_BYTES: usize = 8 * 1024;
const MAX_URL_BYTES: usize = 2048;
/// The columns [`map_vm_row`] reads, in its order.
const VM_COLUMNS: &str = "id, name, machine_id, guest_os, vcpus, memory_mb, disk_gb, ip_address, status,
    status_detail, created_at, updated_at, image_url, iso_url, ssh_public_key,
    cloud_init_user_data IS NOT NULL, network_bridge, uefi, gpu_pci_bdf, is_template, template_id";

fn db_err(msg: String) -> (u16, String) {
    (500, format!("database error: {msg}"))
}

/// Ensures `machine_telemetry.environment` exists so existing SQLite databases upgrade cleanly.
fn ensure_telemetry_environment_column(conn: &rusqlite::Connection) -> Result<(), String> {
    if !conn
        .column_exists(None, "machine_telemetry", "environment")
        .map_err(|e| e.to_string())?
    {
        conn.execute("ALTER TABLE machine_telemetry ADD COLUMN environment TEXT", [])
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn validate_non_control(val: &str, field: &str, max_len: usize) -> Result<String, (u16, String)> {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > max_len
        || trimmed.chars().any(char::is_control)
    {
        return Err((
            400,
            format!("{field} must be 1-{max_len} printable characters"),
        ));
    }
    Ok(trimmed.to_string())
}

/// Tells a field that is `null` (`Some(None)`) from one that is missing (`None`).
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Runs `check` on an optional text field. Blank counts as not set.
fn optional(
    value: Option<&str>,
    check: impl FnOnce(&str) -> Result<String, String>,
) -> Result<Option<String>, (u16, String)> {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        Some(v) => check(v).map(Some).map_err(|e| (400, e)),
        None => Ok(None),
    }
}

fn check_vm_size(vcpus: u32, memory_mb: u64, disk_gb: u64) -> Result<(), (u16, String)> {
    if !(1..=128).contains(&vcpus) {
        return Err((400, "vcpus must be between 1 and 128".into()));
    }
    if !(256..=524_288).contains(&memory_mb) {
        return Err((400, "memoryMb must be between 256 and 524288".into()));
    }
    if !(4..=16_384).contains(&disk_gb) {
        return Err((400, "diskGb must be between 4 and 16384".into()));
    }
    Ok(())
}

fn check_image_url(url: &str, field: &str) -> Result<String, String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| format!("{field} must start with https:// or http://"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.contains('@') {
        return Err(format!("{field} must not contain a user name or password"));
    }
    let odd = |c: char| c.is_whitespace() || c.is_control() || c == '\\';
    if host.is_empty() || url.len() > MAX_URL_BYTES || url.contains(odd) {
        return Err(format!("{field} is not a valid URL"));
    }
    Ok(url.to_string())
}

/// One line as in an `authorized_keys` file, without options.
fn check_ssh_key(key: &str) -> Result<String, String> {
    let mut parts = key.split(' ').filter(|p| !p.is_empty());
    let kind = parts.next().unwrap_or_default();
    let known = matches!(
        kind,
        "ssh-ed25519" | "ssh-rsa" | "sk-ssh-ed25519@openssh.com" | "sk-ecdsa-sha2-nistp256@openssh.com"
    ) || kind.starts_with("ecdsa-sha2-nistp");
    let base64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
    let body_ok = parts.next().is_some_and(|body| body.bytes().all(base64));
    if !known || !body_ok || key.len() > MAX_SSH_KEY_BYTES || key.chars().any(char::is_control) {
        return Err("sshPublicKey must be one public key, such as 'ssh-ed25519 AAAA... name'".into());
    }
    Ok(key.to_string())
}

/// A Linux interface name that is also safe inside QEMU's arguments.
fn check_bridge_name(name: &str) -> Result<String, String> {
    let safe = name.len() <= 15
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if safe {
        Ok(name.to_string())
    } else {
        Err(format!("networkBridge {name:?} is not a network interface name"))
    }
}

/// `domain:bus:device.function`, returned in lowercase.
fn check_pci_address(bdf: &str) -> Result<String, String> {
    let bdf = bdf.to_ascii_lowercase();
    let shape = bdf.len() == 12
        && bdf.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b':',
            10 => b == b'.',
            // 32 devices with 8 functions each.
            8 => matches!(b, b'0' | b'1'),
            11 => matches!(b, b'0'..=b'7'),
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        });
    if shape {
        Ok(bdf)
    } else {
        Err(format!("gpuPciBdf {bdf:?} is not a PCI address like 0000:01:00.0"))
    }
}

/// Kept as it was sent, because white space means something in YAML.
fn check_user_data(data: Option<String>) -> Result<Option<String>, (u16, String)> {
    let Some(data) = data.filter(|d| !d.trim().is_empty()) else {
        return Ok(None);
    };
    if data.len() > MAX_USER_DATA_BYTES {
        return Err((400, "cloudInitUserData must be 32 KiB or smaller".into()));
    }
    if data.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
        return Err((400, "cloudInitUserData must be plain text".into()));
    }
    Ok(Some(data))
}

// =========================================================================
// 1. Per-Node Lifecycle Actions & Hardware/Security Telemetry
// =========================================================================

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineTelemetryIngest {
    #[serde(default, alias = "cpu_pct")]
    pub cpu_pct: f64,
    #[serde(default, alias = "mem_used_mb")]
    pub mem_used_mb: u64,
    #[serde(default, alias = "mem_total_mb")]
    pub mem_total_mb: u64,
    #[serde(default, alias = "disk_used_gb")]
    pub disk_used_gb: f64,
    #[serde(default, alias = "disk_total_gb")]
    pub disk_total_gb: f64,
    #[serde(default, alias = "slot_active")]
    pub slot_active: Option<String>,
    #[serde(default, alias = "slot_staged")]
    pub slot_staged: Option<String>,
    #[serde(default, alias = "rootfs_sha256")]
    pub rootfs_sha256: String,
    #[serde(default, alias = "kernel_version")]
    pub kernel_version: String,
    #[serde(default, alias = "tpm_status")]
    pub tpm_status: String,
    #[serde(default)]
    pub nics: Option<serde_json::Value>,
    #[serde(default, alias = "nics_json")]
    pub nics_json: Option<String>,
    #[serde(default)]
    pub drives: Option<serde_json::Value>,
    #[serde(default, alias = "drives_json")]
    pub drives_json: Option<String>,
    #[serde(default, alias = "cpu_temp_c")]
    pub cpu_temp_c: Option<f64>,
    #[serde(default, alias = "power_watts")]
    pub power_watts: Option<f64>,
    #[serde(default, alias = "rtt_probes")]
    pub rtt_probes: Option<serde_json::Value>,
    #[serde(default, alias = "disk_used_pct")]
    pub disk_used_pct: Option<f64>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub cordoned: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineActionRecord {
    pub id: String,
    pub machine_id: String,
    pub action: String,
    pub status: String,
    pub actor: String,
    pub created_at: u64,
    pub detail: String,
    pub finished_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyHealth {
    pub day_utc: String,
    pub samples: u64,
    pub cpu_avg_pct: f64,
    pub mem_avg_pct: Option<f64>,
    pub disk_avg_pct: Option<f64>,
    pub ok_samples: u64,
    pub warn_samples: u64,
    pub crit_samples: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyDisk {
    pub day_utc: String,
    pub disk_used_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineTelemetryRecord {
    pub machine_id: String,
    pub cpu_pct: f64,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_used_gb: f64,
    pub disk_total_gb: f64,
    pub slot_active: String,
    pub slot_staged: Option<String>,
    pub rootfs_sha256: String,
    pub kernel_version: String,
    pub tpm_status: String,
    #[serde(default)]
    pub environment: Option<String>,
    pub nics: serde_json::Value,
    pub drives: serde_json::Value,
    pub cpu_temp_c: Option<f64>,
    pub power_watts: Option<f64>,
    #[serde(default)]
    pub rtt_probes: serde_json::Value,
    pub disk_used_pct: Option<f64>,
    #[serde(default)]
    pub health_history: Vec<DailyHealth>,
    #[serde(default)]
    pub disk_history: Vec<DailyDisk>,
    pub cordoned: bool,
    pub updated_at: u64,
    pub actions: Vec<MachineActionRecord>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineActionRequest {
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineActionResponse {
    pub id: String,
    pub machine_id: String,
    pub action: String,
    pub status: String,
    /// What the node last reported, not what this action will change it to.
    pub slot_active: String,
    pub cordoned: bool,
}

// =========================================================================
// 2. Hypervisor VMs, Snapshots & Kiri Viewer Console Hook
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HypervisorVmRecord {
    pub id: String,
    pub name: String,
    pub machine_id: String,
    pub guest_os: String,
    pub vcpus: u32,
    pub memory_mb: u64,
    pub disk_gb: u64,
    pub ip_address: String,
    /// `queued`, `starting`, `running`, `stopping`, `stopped`, `rebooting`, `resizing`, `cloning`,
    /// `restoring`, `deleting` or `failed`.
    pub status: String,
    /// Why the last command did not succeed, or what is left to do after a hardware change.
    pub status_detail: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub image_url: Option<String>,
    pub iso_url: Option<String>,
    pub ssh_public_key: Option<String>,
    /// The user data itself is never returned: it may hold passwords, and viewers can read this.
    pub has_cloud_init_user_data: bool,
    pub network_bridge: Option<String>,
    /// Not set means the host's default: UEFI on arm64, BIOS on x86.
    pub uefi: Option<bool>,
    pub gpu_pci_bdf: Option<String>,
    pub is_template: bool,
    /// The template a linked clone shares its disk with.
    pub template_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVmRequest {
    pub name: String,
    #[serde(default, alias = "machine_id")]
    pub machine_id: String,
    #[serde(default, alias = "guest_os")]
    pub guest_os: String,
    pub vcpus: u32,
    #[serde(alias = "memory_mb")]
    pub memory_mb: u64,
    #[serde(alias = "disk_gb")]
    pub disk_gb: u64,
    #[serde(default, alias = "ip_address")]
    pub ip_address: String,
    #[serde(default, alias = "image_url")]
    pub image_url: Option<String>,
    #[serde(default, alias = "iso_url")]
    pub iso_url: Option<String>,
    #[serde(default, alias = "ssh_public_key")]
    pub ssh_public_key: Option<String>,
    #[serde(default, alias = "cloud_init_user_data")]
    pub cloud_init_user_data: Option<String>,
    #[serde(default, alias = "network_bridge")]
    pub network_bridge: Option<String>,
    #[serde(default)]
    pub uefi: Option<bool>,
    #[serde(default, alias = "gpu_pci_bdf")]
    pub gpu_pci_bdf: Option<String>,
    #[serde(default, alias = "is_template")]
    pub is_template: bool,
}

/// Changes to a VM's hardware. Fields left out stay as they are; `null` or an empty text takes the
/// ISO, bridge or GPU away.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateVmRequest {
    #[serde(default)]
    pub vcpus: Option<u32>,
    #[serde(default, alias = "memory_mb")]
    pub memory_mb: Option<u64>,
    #[serde(default, alias = "disk_gb")]
    pub disk_gb: Option<u64>,
    #[serde(default, alias = "iso_url", deserialize_with = "present")]
    pub iso_url: Option<Option<String>>,
    #[serde(default, alias = "network_bridge", deserialize_with = "present")]
    pub network_bridge: Option<Option<String>>,
    #[serde(default, alias = "gpu_pci_bdf", deserialize_with = "present")]
    pub gpu_pci_bdf: Option<Option<String>>,
    #[serde(default)]
    pub uefi: Option<bool>,
    #[serde(default, alias = "is_template")]
    pub is_template: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloneVmRequest {
    pub name: String,
    /// Copy the whole disk instead of sharing the template's. The default is a linked clone for
    /// templates and a full one for other VMs, which cannot have linked clones.
    #[serde(default, alias = "full_clone")]
    pub full_clone: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmActionRequest {
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmBackupRecord {
    pub id: String,
    pub vm_id: String,
    pub machine_id: String,
    pub name: String,
    /// `queued`, `ready`, `deleting` or `failed`.
    pub status: String,
    /// Size and checksum are reported by the host once the backup exists.
    pub size_mb: Option<u64>,
    pub sha256: Option<String>,
    pub created_at: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVmBackupRequest {
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmSnapshotRecord {
    pub id: String,
    pub vm_id: String,
    pub name: String,
    /// `queued`, `ready`, `deleting` or `failed`.
    pub status: String,
    /// Reported by the host once the snapshot exists.
    pub size_mb: Option<u64>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVmSnapshotRequest {
    pub name: String,
}

/// Answer to a delete: `deleting` while the host has to confirm, `deleted` when only a record was left.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteResponse {
    pub id: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmConsoleTicketResponse {
    pub ticket: String,
    pub vm_id: String,
    pub url: String,
    pub expires_at: u64,
    pub single_use: bool,
}

// =========================================================================
// 3. mTLS Certificate Inventory & Rotation
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetCertificateRecord {
    pub id: String,
    pub subject: String,
    pub kind: String,
    pub machine_id: Option<String>,
    /// SHA-256 of the certificate. Empty when the controller has no copy of it.
    pub fingerprint_sha256: String,
    pub not_before: Option<u64>,
    pub not_after: Option<u64>,
    pub rotated_at: Option<u64>,
    /// `active`, `renewal_queued`, `renewing` or `renewal_failed`.
    pub status: String,
    pub detail: String,
    pub rotatable: bool,
}

// =========================================================================
// 4. Zero-SSH Live Node Log Streaming
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineLogEntry {
    pub id: i64,
    pub machine_id: String,
    pub unit: String,
    pub level: String,
    pub message: String,
    pub ts: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineLogInput {
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
    pub message: String,
    #[serde(default)]
    pub ts: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum IngestMachineLogsRequest {
    Batch { entries: Vec<MachineLogInput> },
    Single(MachineLogInput),
}

// =========================================================================
// 5. Declarative Machine Config with Diff & Dry-Run
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineConfigRevision {
    pub id: i64,
    pub machine_id: String,
    pub revision: u64,
    pub config_yaml: String,
    /// Fleet config revision this was sent to the node as.
    pub fleet_rev: u64,
    pub actor: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineConfigResponse {
    pub machine_id: String,
    pub revision: u64,
    pub config_yaml: String,
    /// `queued` until the node reports the current fleet revision as applied, then `applied`.
    /// `none` when the controller never sent this node a config.
    pub delivery: String,
    pub desired_fleet_rev: u64,
    pub applied_fleet_rev: u64,
    pub revisions: Vec<MachineConfigRevision>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDiffLine {
    pub kind: String,
    pub line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeclarativeConfigDiffResponse {
    pub valid: bool,
    pub warnings: Vec<String>,
    pub diff_lines: Vec<ConfigDiffLine>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutMachineConfigRequest {
    #[serde(alias = "config_yaml")]
    pub config_yaml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutMachineConfigResponse {
    pub machine_id: String,
    pub revision: u64,
    /// Always `queued`: the node applies it on its next check-in.
    pub status: String,
    pub fleet_rev: u64,
    pub queued_at: u64,
    pub warnings: Vec<String>,
}

// =========================================================================
// 6. ISO/PXE Boot Profile Builder & Kubernetes etcd Snapshots
// =========================================================================

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootProfileRequest {
    pub token: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default, alias = "static_ip")]
    pub static_ip: Option<String>,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default, alias = "vlan_id")]
    pub vlan_id: Option<u16>,
    #[serde(default, alias = "install_disk")]
    pub install_disk: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootProfileResponse {
    pub ipxe_script: String,
    pub kernel_cmdline: String,
    /// The `[fleet]` user data a cloud or cloned machine reads at first boot.
    pub user_data_toml: String,
    /// Where the kernel and initramfs are loaded from.
    pub netboot_base: String,
    /// Things that keep this profile from doing what was asked.
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EtcdSnapshotRecord {
    /// The snapshot's name on the control plane, or the request ID while it does not exist yet.
    pub id: String,
    pub cluster_id: String,
    pub name: String,
    /// `queued`, `available`, `failed`, `restore_queued` or `restore_failed`.
    pub status: String,
    pub detail: String,
    /// Reported by the control plane once the snapshot exists.
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateEtcdSnapshotRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, alias = "s3_uri")]
    pub s3_uri: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreEtcdSnapshotRequest {
    #[serde(alias = "snapshot_id")]
    pub snapshot_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreEtcdSnapshotResponse {
    pub cluster_id: String,
    pub snapshot_id: String,
    pub request_id: String,
    pub status: String,
    pub requested_at: u64,
}

// =========================================================================
// FleetStore Implementation
// =========================================================================

impl FleetStore {
    // ---------------------------------------------------------------------
    // 1. Telemetry & Lifecycle Actions
    // ---------------------------------------------------------------------

    pub fn ingest_machine_telemetry(
        &self,
        machine_id: &str,
        req: MachineTelemetryIngest,
    ) -> Result<MachineTelemetryRecord, (u16, String)> {
        let machine_id = validate_non_control(machine_id, "machine_id", 128)?;
        if !req.cpu_pct.is_finite() || req.cpu_pct < 0.0 || req.cpu_pct > 100.0 {
            return Err((400, "cpuPct must be between 0.0 and 100.0".into()));
        }
        if !req.disk_used_gb.is_finite()
            || req.disk_used_gb < 0.0
            || !req.disk_total_gb.is_finite()
            || req.disk_total_gb < 0.0
        {
            return Err((400, "disk usage values must be non-negative numbers".into()));
        }
        if req
            .disk_used_pct
            .is_some_and(|pct| !(0.0..=100.0).contains(&pct))
        {
            return Err((400, "diskUsedPct must be between 0 and 100".into()));
        }
        if req.power_watts.is_some_and(|w| !w.is_finite() || w < 0.0) {
            return Err((400, "powerWatts must be a non-negative number".into()));
        }
        if req.cpu_temp_c.is_some_and(|t| !t.is_finite()) {
            return Err((400, "cpuTempC must be a finite number".into()));
        }
        let disk_pct = req
            .disk_used_pct
            .or_else(|| usage_pct(req.disk_used_gb, req.disk_total_gb));
        let mem_pct = usage_pct(req.mem_used_mb as f64, req.mem_total_mb as f64);
        let probes_json = normalize_json_field(req.rtt_probes, None, "rttProbes")?;
        let slot_active = match req.slot_active.as_deref().map(str::trim) {
            None | Some("") => "A".to_string(),
            Some("A") | Some("a") => "A".to_string(),
            Some("B") | Some("b") => "B".to_string(),
            Some(other) => {
                return Err((400, format!("slotActive must be 'A' or 'B', got '{other}'")));
            }
        };
        let slot_staged = match req.slot_staged.as_deref().map(str::trim) {
            None | Some("") => None,
            Some("A") | Some("a") => Some("A".to_string()),
            Some("B") | Some("b") => Some("B".to_string()),
            Some(other) => {
                return Err((400, format!("slotStaged must be 'A' or 'B', got '{other}'")));
            }
        };
        let nics_json = normalize_json_field(req.nics, req.nics_json, "nics")?;
        let drives_json = normalize_json_field(req.drives, req.drives_json, "drives")?;
        let tpm_status = if req.tpm_status.trim().is_empty() {
            "unknown".to_string()
        } else {
            req.tpm_status.trim().to_string()
        };
        let environment = match req.environment.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => Some(validate_non_control(raw, "environment", 32)?.to_ascii_lowercase()),
        };
        let now = now_epoch_secs();

        let resolved_environment = self
            .db()
            .with_sqlite(|conn| {
                ensure_telemetry_environment_column(conn)?;
                let tx = conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(|e| e.to_string())?;
                let existing: Option<(i64, Option<String>)> = tx
                    .query_row(
                        "SELECT cordoned, environment FROM machine_telemetry WHERE machine_id = ?1",
                        params![machine_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                let existing_cordoned = existing.as_ref().map(|(c, _)| *c).unwrap_or(0);
                let existing_env = existing
                    .and_then(|(_, e)| e)
                    .filter(|s| !s.trim().is_empty());
                let cordoned_int = req.cordoned.map(i64::from).unwrap_or(existing_cordoned);
                let final_env = environment.clone().or(existing_env);
                tx.execute(
                    "INSERT INTO machine_telemetry (
                         machine_id, cpu_pct, mem_used_mb, mem_total_mb,
                         disk_used_gb, disk_total_gb, slot_active, slot_staged,
                         rootfs_sha256, kernel_version, tpm_status, nics_json,
                         drives_json, cordoned, updated_at, cpu_temp_c, power_watts,
                         rtt_probes_json, disk_used_pct, environment
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
                     ON CONFLICT(machine_id) DO UPDATE SET
                         cpu_pct = excluded.cpu_pct,
                         mem_used_mb = excluded.mem_used_mb,
                         mem_total_mb = excluded.mem_total_mb,
                         disk_used_gb = excluded.disk_used_gb,
                         disk_total_gb = excluded.disk_total_gb,
                         slot_active = excluded.slot_active,
                         slot_staged = excluded.slot_staged,
                         rootfs_sha256 = excluded.rootfs_sha256,
                         kernel_version = excluded.kernel_version,
                         tpm_status = excluded.tpm_status,
                         nics_json = excluded.nics_json,
                         drives_json = excluded.drives_json,
                         cpu_temp_c = excluded.cpu_temp_c,
                         power_watts = excluded.power_watts,
                         rtt_probes_json = excluded.rtt_probes_json,
                         disk_used_pct = excluded.disk_used_pct,
                         environment = excluded.environment,
                         cordoned = excluded.cordoned,
                         updated_at = excluded.updated_at",
                    params![
                        machine_id,
                        req.cpu_pct,
                        req.mem_used_mb as i64,
                        req.mem_total_mb as i64,
                        req.disk_used_gb,
                        req.disk_total_gb,
                        slot_active,
                        slot_staged,
                        req.rootfs_sha256.trim(),
                        req.kernel_version.trim(),
                        tpm_status,
                        nics_json,
                        drives_json,
                        cordoned_int,
                        now as i64,
                        req.cpu_temp_c,
                        req.power_watts,
                        probes_json,
                        disk_pct,
                        final_env,
                    ],
                )
                .map_err(|e| e.to_string())?;
                record_health(&tx, &machine_id, now, req.cpu_pct, mem_pct, disk_pct)
                    .map_err(|e| e.to_string())?;
                tx.commit().map_err(|e| e.to_string())?;
                Ok(final_env)
            })
            .map_err(db_err)?;

        if let Some(env) = resolved_environment {
            let mut data = self.lock_state();
            if let Some(stored) = data.machines.get_mut(&machine_id)
                && stored.machine.labels.get("environment").map(String::as_str)
                    != Some(env.as_str())
            {
                stored.machine.labels.insert("environment".to_string(), env);
                self.persist_locked(&data)
                    .map_err(|e| db_err(e.to_string()))?;
            }
        }

        self.get_machine_telemetry(&machine_id)
    }

    pub fn get_machine_telemetry(
        &self,
        machine_id: &str,
    ) -> Result<MachineTelemetryRecord, (u16, String)> {
        self.settle_commands()?;
        let machine = self.get_machine(machine_id).ok();
        let actions: Vec<MachineActionRecord> = self
            .commands_for(machine_id, CommandKind::Machine)
            .into_iter()
            .take(25)
            .map(MachineActionRecord::from)
            .collect();
        // The slot in every check-in is what the node booted; telemetry rows may be older.
        let active_slot = machine
            .as_ref()
            .map(|m| slot_letter(m.active_slot).to_string());
        let label_env = machine
            .as_ref()
            .and_then(|m| m.labels.get("environment").cloned())
            .filter(|s| !s.trim().is_empty());
        let row = self
            .db()
            .with_sqlite(|conn| {
                ensure_telemetry_environment_column(conn)?;
                let mut telem = conn
                    .query_row(
                        "SELECT machine_id, cpu_pct, mem_used_mb, mem_total_mb,
                                disk_used_gb, disk_total_gb, slot_active, slot_staged,
                                rootfs_sha256, kernel_version, tpm_status, nics_json,
                                drives_json, cordoned, updated_at, cpu_temp_c, power_watts,
                                rtt_probes_json, disk_used_pct, environment
                         FROM machine_telemetry WHERE machine_id = ?1",
                        params![machine_id],
                        |r| {
                            let nics_raw: String = r.get(11)?;
                            let drives_raw: String = r.get(12)?;
                            let env_val: Option<String> = r.get(19)?;
                            Ok(MachineTelemetryRecord {
                                machine_id: r.get(0)?,
                                cpu_pct: r.get(1)?,
                                mem_used_mb: r.get::<_, i64>(2)?.max(0) as u64,
                                mem_total_mb: r.get::<_, i64>(3)?.max(0) as u64,
                                disk_used_gb: r.get(4)?,
                                disk_total_gb: r.get(5)?,
                                slot_active: r.get(6)?,
                                slot_staged: r.get(7)?,
                                rootfs_sha256: r.get(8)?,
                                kernel_version: r.get(9)?,
                                tpm_status: r.get(10)?,
                                environment: env_val.filter(|s| !s.trim().is_empty()),
                                nics: serde_json::from_str(&nics_raw)
                                    .unwrap_or_else(|_| serde_json::json!([])),
                                drives: serde_json::from_str(&drives_raw)
                                    .unwrap_or_else(|_| serde_json::json!([])),
                                cordoned: r.get::<_, i64>(13)? != 0,
                                updated_at: r.get::<_, i64>(14)?.max(0) as u64,
                                cpu_temp_c: r.get(15)?,
                                power_watts: r.get(16)?,
                                rtt_probes: serde_json::from_str(&r.get::<_, String>(17)?)
                                    .unwrap_or_else(|_| serde_json::json!([])),
                                disk_used_pct: r.get(18)?,
                                health_history: Vec::new(),
                                disk_history: Vec::new(),
                                actions: Vec::new(),
                            })
                        },
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;

                if let Some(t) = &mut telem {
                    t.disk_used_pct = t
                        .disk_used_pct
                        .or_else(|| usage_pct(t.disk_used_gb, t.disk_total_gb));
                    t.health_history = read_health(conn, machine_id, now_epoch_secs())
                        .map_err(|e| e.to_string())?;
                    t.disk_history = t
                        .health_history
                        .iter()
                        .filter_map(|day| {
                            Some(DailyDisk {
                                day_utc: day.day_utc.clone(),
                                disk_used_pct: day.disk_avg_pct?,
                            })
                        })
                        .collect();
                }
                Ok(telem)
            })
            .map_err(db_err)?;

        match row {
            Some(mut telem) => {
                telem.actions = actions;
                if let Some(slot) = active_slot {
                    telem.slot_active = slot;
                }
                if telem.environment.is_none() {
                    telem.environment = label_env;
                }
                Ok(telem)
            }
            None => {
                if let Some(m) = machine {
                    Ok(MachineTelemetryRecord {
                        machine_id: m.id,
                        cpu_pct: 0.0,
                        mem_used_mb: 0,
                        mem_total_mb: 0,
                        disk_used_gb: 0.0,
                        disk_total_gb: 0.0,
                        slot_active: slot_letter(m.active_slot).into(),
                        slot_staged: None,
                        rootfs_sha256: String::new(),
                        kernel_version: String::new(),
                        tpm_status: "unknown".into(),
                        environment: label_env,
                        nics: serde_json::json!([]),
                        drives: serde_json::json!([]),
                        cpu_temp_c: None,
                        power_watts: None,
                        rtt_probes: serde_json::json!([]),
                        disk_used_pct: None,
                        health_history: Vec::new(),
                        disk_history: Vec::new(),
                        cordoned: false,
                        updated_at: m.last_seen_epoch_secs,
                        actions,
                    })
                } else {
                    Err((
                        404,
                        format!("telemetry for machine '{machine_id}' not found"),
                    ))
                }
            }
        }
    }

    /// Queues a lifecycle action. Nothing about the node changes here until the node reports it.
    pub fn execute_machine_action(
        &self,
        machine_id: &str,
        req: MachineActionRequest,
        actor: &str,
    ) -> Result<MachineActionResponse, (u16, String)> {
        let machine_id = validate_non_control(machine_id, "machine_id", 128)?;
        let action = req.action.trim().to_ascii_lowercase();
        if !matches!(
            action.as_str(),
            "cordon" | "uncordon" | "drain" | "reboot" | "poweroff" | "rollback"
        ) {
            return Err((
                400,
                "action must be one of: cordon, uncordon, drain, reboot, poweroff, rollback"
                    .into(),
            ));
        }

        // Finish fallible reads before publishing a command. PostgreSQL keeps the
        // boot slot in the snapshot and has no cordon inventory.
        let (slot_active, cordoned) = if self.db().is_postgres() {
            (slot_letter(self.get_machine(&machine_id)?.active_slot).to_string(), false)
        } else {
            let telemetry = self.get_machine_telemetry(&machine_id)?;
            (telemetry.slot_active, telemetry.cordoned)
        };
        let command = self.enqueue_command(
            NewCommand {
                machine_id: &machine_id,
                kind: CommandKind::Machine,
                action: &action,
                vm: None,
                revert_status: "",
            },
            actor,
        )?;
        Ok(MachineActionResponse {
            id: command.id,
            machine_id,
            action,
            status: command.status.as_str().to_string(),
            slot_active,
            cordoned,
        })
    }

    // ---------------------------------------------------------------------
    // 2. Hypervisor VMs, Snapshots & Console Ticket
    // ---------------------------------------------------------------------

    pub fn list_vms(&self) -> Result<Vec<HypervisorVmRecord>, (u16, String)> {
        self.settle_commands()?;
        self.db()
            .with_sqlite(|conn| {
                let mut stmt = conn
                    .prepare(&format!("SELECT {VM_COLUMNS} FROM hypervisor_vms ORDER BY created_at DESC"))
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], map_vm_row)
                    .map_err(|e| e.to_string())?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;
                Ok(rows)
            })
            .map_err(db_err)
    }

    pub fn get_vm(&self, id: &str) -> Result<HypervisorVmRecord, (u16, String)> {
        self.settle_commands()?;
        let vm = self
            .db()
            .with_sqlite(|conn| {
                conn.query_row(
                    &format!("SELECT {VM_COLUMNS} FROM hypervisor_vms WHERE id = ?1"),
                    params![id],
                    map_vm_row,
                )
                .optional()
                .map_err(|e| e.to_string())
            })
            .map_err(db_err)?;
        vm.ok_or_else(|| (404, format!("VM '{id}' not found")))
    }

    pub fn create_vm(
        &self,
        req: CreateVmRequest,
        actor: &str,
    ) -> Result<HypervisorVmRecord, (u16, String)> {
        let name = validate_non_control(&req.name, "name", 64)?;
        check_vm_size(req.vcpus, req.memory_mb, req.disk_gb)?;
        let guest_os = if req.guest_os.trim().is_empty() {
            "kiri-linux".to_string()
        } else {
            validate_non_control(&req.guest_os, "guestOs", 64)?
        };
        let machine_id = validate_non_control(&req.machine_id, "machineId", 128)?;
        let ip_address = req.ip_address.trim().to_string();
        if !ip_address.is_empty() && vm_address_cidr(&ip_address).is_none() {
            return Err((
                400,
                format!("ipAddress '{ip_address}' is not an IP address with an optional prefix"),
            ));
        }
        let user_data = check_user_data(req.cloud_init_user_data)?;
        let now = now_epoch_secs();
        let record = HypervisorVmRecord {
            id: format!("vm_{}", self.random_hex_string(8)?),
            name,
            machine_id,
            guest_os,
            vcpus: req.vcpus,
            memory_mb: req.memory_mb,
            disk_gb: req.disk_gb,
            ip_address,
            status: "queued".into(),
            status_detail: String::new(),
            created_at: now,
            updated_at: now,
            image_url: optional(req.image_url.as_deref(), |u| check_image_url(u, "imageUrl"))?,
            iso_url: optional(req.iso_url.as_deref(), |u| check_image_url(u, "isoUrl"))?,
            ssh_public_key: optional(req.ssh_public_key.as_deref(), check_ssh_key)?,
            has_cloud_init_user_data: user_data.is_some(),
            network_bridge: optional(req.network_bridge.as_deref(), check_bridge_name)?,
            uefi: req.uefi,
            gpu_pci_bdf: optional(req.gpu_pci_bdf.as_deref(), check_pci_address)?,
            is_template: req.is_template,
            template_id: None,
        };
        let spec = VmCommandSpec { cloud_init_user_data: user_data.clone(), ..vm_spec(&record) };
        self.add_vm(record, user_data.as_deref(), "create", spec, actor)
    }

    /// Saves a new VM and asks its host to make it. Nothing is left of it when that is refused.
    fn add_vm(
        &self,
        vm: HypervisorVmRecord,
        user_data: Option<&str>,
        action: &str,
        spec: VmCommandSpec,
        actor: &str,
    ) -> Result<HypervisorVmRecord, (u16, String)> {
        self.db()
            .with_sqlite(|conn| {
                conn.execute(
                    "INSERT INTO hypervisor_vms (
                         id, name, machine_id, guest_os, vcpus, memory_mb, disk_gb, ip_address, status,
                         created_at, updated_at, image_url, iso_url, ssh_public_key,
                         cloud_init_user_data, network_bridge, uefi, gpu_pci_bdf, is_template, template_id
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                               ?18, ?19, ?20)",
                    params![
                        vm.id,
                        vm.name,
                        vm.machine_id,
                        vm.guest_os,
                        vm.vcpus as i64,
                        vm.memory_mb as i64,
                        vm.disk_gb as i64,
                        vm.ip_address,
                        vm.status,
                        vm.created_at as i64,
                        vm.updated_at as i64,
                        vm.image_url,
                        vm.iso_url,
                        vm.ssh_public_key,
                        user_data,
                        vm.network_bridge,
                        vm.uefi,
                        vm.gpu_pci_bdf,
                        vm.is_template,
                        vm.template_id,
                    ],
                )
                .map(|_| ())
                .map_err(|e| e.to_string())
            })
            .map_err(db_err)?;
        if let Err(e) = self.queue_vm_command(&vm, action, "failed", spec, actor) {
            self.delete_vm_rows(&vm.id)?;
            return Err(e);
        }
        Ok(vm)
    }

    /// Changes the hardware of a VM. The record changes once its host has confirmed. Also returns
    /// whether there was anything to ask the host for.
    pub fn update_vm(
        &self,
        id: &str,
        req: UpdateVmRequest,
        actor: &str,
    ) -> Result<(HypervisorVmRecord, bool), (u16, String)> {
        let vm = self.get_vm(id)?;
        let mut new = vm.clone();
        new.vcpus = req.vcpus.unwrap_or(vm.vcpus);
        new.memory_mb = req.memory_mb.unwrap_or(vm.memory_mb);
        new.disk_gb = req.disk_gb.unwrap_or(vm.disk_gb);
        check_vm_size(new.vcpus, new.memory_mb, new.disk_gb)?;
        if new.disk_gb < vm.disk_gb {
            return Err((400, format!("diskGb cannot go below the current {} GB: disks only grow", vm.disk_gb)));
        }
        if let Some(url) = &req.iso_url {
            new.iso_url = optional(url.as_deref(), |u| check_image_url(u, "isoUrl"))?;
        }
        if let Some(name) = &req.network_bridge {
            new.network_bridge = optional(name.as_deref(), check_bridge_name)?;
        }
        if let Some(bdf) = &req.gpu_pci_bdf {
            new.gpu_pci_bdf = optional(bdf.as_deref(), check_pci_address)?;
        }
        new.uefi = req.uefi.or(vm.uefi);
        new.is_template = req.is_template.unwrap_or(vm.is_template);
        let spec = vm_spec(&new);
        if spec == vm_spec(&vm) {
            return Ok((vm, false));
        }
        self.ensure_vm_settled(&vm)?;
        if new.is_template && vm.status != "stopped" {
            return Err((409, format!("stop VM '{}' before making it a template", vm.name)));
        }
        if vm.is_template && !new.is_template {
            self.ensure_no_linked_clones(&vm)?;
        }
        self.start_vm_command(&vm, "resize", "resizing", spec, actor)?;
        Ok((self.get_vm(id)?, true))
    }

    /// Makes a new VM on the same host from the disk of this one.
    pub fn clone_vm(
        &self,
        id: &str,
        req: CloneVmRequest,
        actor: &str,
    ) -> Result<HypervisorVmRecord, (u16, String)> {
        let source = self.get_vm(id)?;
        let name = validate_non_control(&req.name, "name", 64)?;
        let full_clone = req.full_clone.unwrap_or(!source.is_template);
        if !full_clone && !source.is_template {
            return Err((
                400,
                format!("VM '{}' is not a template, so only a full clone of it can be made", source.name),
            ));
        }
        self.ensure_vm_settled(&source)?;
        if source.status != "stopped" {
            return Err((409, format!("stop VM '{}' before cloning it", source.name)));
        }
        let user_data: Option<String> = self
            .db()
            .with_sqlite(|conn| {
                conn.query_row(
                    "SELECT cloud_init_user_data FROM hypervisor_vms WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())
            })
            .map_err(db_err)?;
        let now = now_epoch_secs();
        let vm = HypervisorVmRecord {
            id: format!("vm_{}", self.random_hex_string(8)?),
            name,
            // Two machines cannot share an address.
            ip_address: String::new(),
            status: "queued".into(),
            status_detail: String::new(),
            created_at: now,
            updated_at: now,
            is_template: false,
            template_id: (!full_clone).then(|| source.id.clone()),
            ..source
        };
        // The host has the cloud-init settings of the source, so they are not sent again.
        let spec = VmCommandSpec { source_vm_id: Some(id.to_string()), full_clone, ..vm_spec(&vm) };
        self.add_vm(vm, user_data.as_deref(), "clone", spec, actor)
    }

    /// Refuses when other VMs need this VM's disk to stay as it is.
    fn ensure_no_linked_clones(&self, vm: &HypervisorVmRecord) -> Result<(), (u16, String)> {
        let clones = self.count_vm_rows(
            "SELECT count(*) FROM hypervisor_vms WHERE template_id = ?1 AND status != 'failed'",
            &vm.id,
        )?;
        if clones == 0 {
            return Ok(());
        }
        Err((409, format!("{clones} linked clones still use the disk of '{}'", vm.name)))
    }

    fn count_vm_rows(&self, sql: &str, vm_id: &str) -> Result<i64, (u16, String)> {
        self.db()
            .with_sqlite(|conn| {
                conn.query_row(sql, params![vm_id], |r| r.get(0)).map_err(|e| e.to_string())
            })
            .map_err(db_err)
    }

    fn delete_vm_rows(&self, id: &str) -> Result<(), (u16, String)> {
        self.db()
            .with_sqlite(|conn| {
                for sql in [
                    "DELETE FROM vm_snapshots WHERE vm_id = ?1",
                    "DELETE FROM vm_backups WHERE vm_id = ?1",
                    "DELETE FROM vm_console_tickets WHERE vm_id = ?1",
                    "DELETE FROM hypervisor_vms WHERE id = ?1",
                ] {
                    conn.execute(sql, params![id]).map_err(|e| e.to_string())?;
                }
                Ok(())
            })
            .map_err(db_err)
    }

    /// Asks the VM's host to run `action`. `revert_status` is what the VM, snapshot or backup goes
    /// back to when the host does not do it.
    fn queue_vm_command(
        &self,
        vm: &HypervisorVmRecord,
        action: &str,
        revert_status: &str,
        spec: VmCommandSpec,
        actor: &str,
    ) -> Result<NodeCommand, (u16, String)> {
        self.enqueue_command(
            NewCommand {
                machine_id: &vm.machine_id,
                kind: CommandKind::Vm,
                action,
                vm: Some(spec),
                revert_status,
            },
            actor,
        )
    }

    /// Shows a VM as `during`, then queues the command. The row is changed first so that a host
    /// that answers at once is never overwritten.
    fn start_vm_command(
        &self,
        vm: &HypervisorVmRecord,
        action: &str,
        during: &str,
        spec: VmCommandSpec,
        actor: &str,
    ) -> Result<(), (u16, String)> {
        let set = |status: &str, detail: &str| {
            self.db()
                .with_sqlite(|conn| {
                    conn.execute(
                        "UPDATE hypervisor_vms SET status = ?1, status_detail = ?2, updated_at = ?3 WHERE id = ?4",
                        params![status, detail, now_epoch_secs() as i64, vm.id],
                    )
                    .map(|_| ())
                    .map_err(|e| e.to_string())
                })
                .map_err(db_err)
        };
        set(during, "")?;
        if let Err(e) = self.queue_vm_command(vm, action, &vm.status, spec, actor) {
            set(&vm.status, &vm.status_detail)?;
            return Err(e);
        }
        Ok(())
    }

    /// Asks the host to delete a VM. The record stays until the host confirms, unless the VM never
    /// got created or its host has left the fleet. Backups are not deleted along with it by
    /// accident: they have to go first.
    pub fn delete_vm(&self, id: &str, actor: &str) -> Result<DeleteResponse, (u16, String)> {
        let vm = self.get_vm(id)?;
        let host_gone =
            self.get_machine(&vm.machine_id).map_or(true, |m| m.state == MachineState::Revoked);
        let done = |status: &str| DeleteResponse { id: id.to_string(), status: status.into() };
        if vm.status == "failed" || host_gone {
            self.delete_vm_rows(id)?;
            self.record_audit(actor, "VM_DELETE", id, format!("Removed the record of VM {}", vm.name));
            return Ok(done("deleted"));
        }
        self.ensure_vm_settled(&vm)?;
        self.ensure_no_linked_clones(&vm)?;
        let backups = self.count_vm_rows("SELECT count(*) FROM vm_backups WHERE vm_id = ?1", id)?;
        if backups > 0 {
            return Err((409, format!("VM '{}' still has {backups} backups; delete them first", vm.name)));
        }
        self.start_vm_command(&vm, "delete", "deleting", vm_spec(&vm), actor)?;
        Ok(done("deleting"))
    }

    fn ensure_vm_settled(&self, vm: &HypervisorVmRecord) -> Result<(), (u16, String)> {
        if matches!(vm.status.as_str(), "running" | "stopped") {
            return Ok(());
        }
        Err((409, format!("VM '{}' is {}; wait for its host to answer", vm.name, vm.status)))
    }

    /// Queues a power action for the VM's host. The status names what was asked for until the host confirms.
    pub fn execute_vm_action(
        &self,
        id: &str,
        req: VmActionRequest,
        actor: &str,
    ) -> Result<HypervisorVmRecord, (u16, String)> {
        let action = req.action.trim().to_ascii_lowercase();
        let during = match action.as_str() {
            "start" => "starting",
            "stop" => "stopping",
            "reboot" => "rebooting",
            _ => return Err((400, "VM action must be one of: start, stop, reboot".into())),
        };
        let vm = self.get_vm(id)?;
        if vm.is_template {
            return Err((409, format!("'{}' is a template, which cannot run; clone it instead", vm.name)));
        }
        self.ensure_vm_settled(&vm)?;
        self.start_vm_command(&vm, &action, during, vm_spec(&vm), actor)?;
        self.get_vm(id)
    }

    pub fn list_vm_snapshots(&self, vm_id: &str) -> Result<Vec<VmSnapshotRecord>, (u16, String)> {
        let _ = self.get_vm(vm_id)?;
        self.db()
            .with_sqlite(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, vm_id, name, size_mb, created_at, status
                         FROM vm_snapshots
                         WHERE vm_id = ?1
                         ORDER BY created_at DESC",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![vm_id], |r| {
                        Ok(VmSnapshotRecord {
                            id: r.get(0)?,
                            vm_id: r.get(1)?,
                            name: r.get(2)?,
                            size_mb: r.get::<_, Option<i64>>(3)?.map(|n| n.max(0) as u64),
                            created_at: r.get::<_, i64>(4)?.max(0) as u64,
                            status: r.get(5)?,
                        })
                    })
                    .map_err(|e| e.to_string())?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;
                Ok(rows)
            })
            .map_err(db_err)
    }

    pub fn create_vm_snapshot(
        &self,
        vm_id: &str,
        req: CreateVmSnapshotRequest,
        actor: &str,
    ) -> Result<VmSnapshotRecord, (u16, String)> {
        let vm = self.get_vm(vm_id)?;
        let name = validate_non_control(&req.name, "name", 64)?;
        self.ensure_vm_settled(&vm)?;
        let id = format!("snap_{}", self.random_hex_string(8)?);
        let now = now_epoch_secs();
        let rec = VmSnapshotRecord {
            id: id.clone(),
            vm_id: vm_id.to_string(),
            name: name.clone(),
            status: "queued".into(),
            size_mb: None,
            created_at: now,
        };
        self.db()
            .with_sqlite(|conn| {
                conn.execute(
                    "INSERT INTO vm_snapshots (id, vm_id, name, size_mb, status, created_at)
                     VALUES (?1, ?2, ?3, NULL, ?4, ?5)",
                    params![rec.id, rec.vm_id, rec.name, rec.status, rec.created_at as i64],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            })
            .map_err(db_err)?;

        if let Err(e) = self.queue_vm_command(&vm, "snapshot", "failed", snapshot_spec(&vm, &rec), actor) {
            self.set_vm_snapshot_status(&rec.id, None)?;
            return Err(e);
        }
        Ok(rec)
    }

    /// Sets a snapshot's status, or removes its record.
    fn set_vm_snapshot_status(&self, id: &str, status: Option<&str>) -> Result<(), (u16, String)> {
        self.db()
            .with_sqlite(|conn| {
                match status {
                    Some(st) => conn.execute("UPDATE vm_snapshots SET status = ?1 WHERE id = ?2", params![st, id]),
                    None => conn.execute("DELETE FROM vm_snapshots WHERE id = ?1", params![id]),
                }
                .map(|_| ())
                .map_err(|e| e.to_string())
            })
            .map_err(db_err)
    }

    pub fn delete_vm_snapshot(
        &self,
        vm_id: &str,
        snap_id: &str,
        actor: &str,
    ) -> Result<DeleteResponse, (u16, String)> {
        let vm = self.get_vm(vm_id)?;
        let snap = self
            .list_vm_snapshots(vm_id)?
            .into_iter()
            .find(|s| s.id == snap_id)
            .ok_or_else(|| (404, format!("snapshot '{snap_id}' for VM '{vm_id}' not found")))?;
        let done = |status: &str| DeleteResponse { id: snap_id.to_string(), status: status.into() };
        match snap.status.as_str() {
            "failed" => {
                self.set_vm_snapshot_status(snap_id, None)?;
                self.record_audit(
                    actor,
                    "VM_SNAPSHOT_DELETE",
                    vm_id,
                    format!("Removed the record of snapshot {}", snap.name),
                );
                Ok(done("deleted"))
            }
            "ready" => {
                self.set_vm_snapshot_status(snap_id, Some("deleting"))?;
                let spec = snapshot_spec(&vm, &snap);
                if let Err(e) = self.queue_vm_command(&vm, "snapshot-delete", "ready", spec, actor) {
                    self.set_vm_snapshot_status(snap_id, Some("ready"))?;
                    return Err(e);
                }
                Ok(done("deleting"))
            }
            other => Err((409, format!("snapshot '{}' is {other}; wait for its host to answer", snap.name))),
        }
    }

    pub fn list_vm_backups(&self, vm_id: &str) -> Result<Vec<VmBackupRecord>, (u16, String)> {
        let _ = self.get_vm(vm_id)?;
        self.db()
            .with_sqlite(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, vm_id, machine_id, name, status, size_mb, sha256, created_at, detail
                         FROM vm_backups WHERE vm_id = ?1 ORDER BY created_at DESC, rowid DESC",
                    )
                    .map_err(|e| e.to_string())?;
                stmt.query_map(params![vm_id], |r| {
                    Ok(VmBackupRecord {
                        id: r.get(0)?,
                        vm_id: r.get(1)?,
                        machine_id: r.get(2)?,
                        name: r.get(3)?,
                        status: r.get(4)?,
                        size_mb: r.get::<_, Option<i64>>(5)?.map(|n| n.max(0) as u64),
                        sha256: r.get(6)?,
                        created_at: r.get::<_, i64>(7)?.max(0) as u64,
                        detail: r.get(8)?,
                    })
                })
                .and_then(Iterator::collect)
                .map_err(|e| e.to_string())
            })
            .map_err(db_err)
    }

    fn get_vm_backup(&self, vm_id: &str, backup_id: &str) -> Result<VmBackupRecord, (u16, String)> {
        self.list_vm_backups(vm_id)?
            .into_iter()
            .find(|b| b.id == backup_id)
            .ok_or_else(|| (404, format!("backup '{backup_id}' for VM '{vm_id}' not found")))
    }

    pub fn create_vm_backup(
        &self,
        vm_id: &str,
        req: CreateVmBackupRequest,
        actor: &str,
    ) -> Result<VmBackupRecord, (u16, String)> {
        let vm = self.get_vm(vm_id)?;
        let name = if req.name.trim().is_empty() {
            "backup".to_string()
        } else {
            validate_non_control(&req.name, "name", 64)?
        };
        self.ensure_vm_settled(&vm)?;
        let rec = VmBackupRecord {
            id: format!("bak_{}", self.random_hex_string(8)?),
            vm_id: vm_id.to_string(),
            machine_id: vm.machine_id.clone(),
            name,
            status: "queued".into(),
            size_mb: None,
            sha256: None,
            created_at: now_epoch_secs(),
            detail: String::new(),
        };
        self.db()
            .with_sqlite(|conn| {
                conn.execute(
                    "INSERT INTO vm_backups (id, vm_id, machine_id, name, status, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![rec.id, rec.vm_id, rec.machine_id, rec.name, rec.status, rec.created_at as i64],
                )
                .map(|_| ())
                .map_err(|e| e.to_string())
            })
            .map_err(db_err)?;
        let spec = VmCommandSpec { backup_id: Some(rec.id.clone()), ..vm_spec(&vm) };
        if let Err(e) = self.queue_vm_command(&vm, "backup", "failed", spec, actor) {
            self.set_vm_backup_status(&rec.id, None)?;
            return Err(e);
        }
        Ok(rec)
    }

    /// Sets a backup's status, or removes its record.
    fn set_vm_backup_status(&self, id: &str, status: Option<&str>) -> Result<(), (u16, String)> {
        self.db()
            .with_sqlite(|conn| {
                match status {
                    Some(st) => conn.execute("UPDATE vm_backups SET status = ?1 WHERE id = ?2", params![st, id]),
                    None => conn.execute("DELETE FROM vm_backups WHERE id = ?1", params![id]),
                }
                .map(|_| ())
                .map_err(|e| e.to_string())
            })
            .map_err(db_err)
    }

    /// Replaces the VM's disk by a backup. The VM is off afterwards and has no snapshots any more.
    pub fn restore_vm_backup(
        &self,
        vm_id: &str,
        backup_id: &str,
        actor: &str,
    ) -> Result<HypervisorVmRecord, (u16, String)> {
        let vm = self.get_vm(vm_id)?;
        let backup = self.get_vm_backup(vm_id, backup_id)?;
        if backup.status != "ready" {
            return Err((409, format!("backup '{}' is {}, so it cannot be restored", backup.name, backup.status)));
        }
        self.ensure_vm_settled(&vm)?;
        self.ensure_no_linked_clones(&vm)?;
        let spec =
            VmCommandSpec { backup_id: Some(backup.id), backup_sha256: backup.sha256, ..vm_spec(&vm) };
        self.start_vm_command(&vm, "backup-restore", "restoring", spec, actor)?;
        self.get_vm(vm_id)
    }

    /// Asks the host to delete a backup. Also one that failed: the host may have finished it after
    /// the controller gave up, and then the file would stay for good.
    pub fn delete_vm_backup(
        &self,
        vm_id: &str,
        backup_id: &str,
        actor: &str,
    ) -> Result<DeleteResponse, (u16, String)> {
        let vm = self.get_vm(vm_id)?;
        let backup = self.get_vm_backup(vm_id, backup_id)?;
        if !matches!(backup.status.as_str(), "ready" | "failed") {
            return Err((409, format!("backup '{}' is {}; wait for its host to answer", backup.name, backup.status)));
        }
        self.set_vm_backup_status(backup_id, Some("deleting"))?;
        let spec = VmCommandSpec { backup_id: Some(backup.id), ..vm_spec(&vm) };
        if let Err(e) = self.queue_vm_command(&vm, "backup-delete", &backup.status, spec, actor) {
            self.set_vm_backup_status(backup_id, Some(&backup.status))?;
            return Err(e);
        }
        Ok(DeleteResponse { id: backup_id.to_string(), status: "deleting".into() })
    }

    /// Uses up a console ticket. Exactly one caller gets `Ok` for a ticket that is known, unused,
    /// unexpired and issued for this VM; every other case is the same 401.
    pub fn redeem_console_ticket(&self, vm_id: &str, ticket: &str) -> Result<HypervisorVmRecord, (u16, String)> {
        let redeemed = self
            .db()
            .with_sqlite(|conn| {
                conn.execute(
                    "UPDATE vm_console_tickets SET used = 1
                     WHERE ticket = ?1 AND vm_id = ?2 AND used = 0 AND expires_at > ?3",
                    params![ticket, vm_id, now_epoch_secs() as i64],
                )
                .map_err(|e| e.to_string())
            })
            .map_err(db_err)?;
        if redeemed != 1 {
            return Err((401, "this console link was already used, has expired or is not valid".into()));
        }
        let vm = self.get_vm(vm_id)?;
        self.record_audit("console", "VM_CONSOLE_OPEN", vm_id, format!("Opened the console page of VM {}", vm.name));
        Ok(vm)
    }

    pub fn issue_vm_console_ticket(
        &self,
        vm_id: &str,
        actor: &str,
    ) -> Result<VmConsoleTicketResponse, (u16, String)> {
        let _ = self.get_vm(vm_id)?;
        let ticket = format!("kvt_{}", self.random_hex_string(16)?);
        let now = now_epoch_secs();
        let expires_at = now.saturating_add(CONSOLE_TICKET_TTL_SECS);
        self.db()
            .with_sqlite(|conn| {
                // Prune expired tickets opportunistically.
                let _ = conn.execute(
                    "DELETE FROM vm_console_tickets WHERE expires_at < ?1",
                    params![now as i64],
                );
                conn.execute(
                    "INSERT INTO vm_console_tickets (ticket, vm_id, actor, expires_at, used)
                     VALUES (?1, ?2, ?3, ?4, 0)",
                    params![ticket, vm_id, actor, expires_at as i64],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            })
            .map_err(db_err)?;

        self.record_audit(
            actor,
            "VM_CONSOLE_TICKET",
            vm_id,
            format!("Issued single-use Kiri Viewer console ticket for VM {vm_id}"),
        );

        Ok(VmConsoleTicketResponse {
            url: format!("/console/{vm_id}?ticket={ticket}"),
            ticket,
            vm_id: vm_id.to_string(),
            expires_at,
            single_use: true,
        })
    }

    // ---------------------------------------------------------------------
    // 3. mTLS Certificate Inventory & Rotation
    // ---------------------------------------------------------------------

    /// The certificates that really exist: the fleet CA, the one this server presents, and the last
    /// one signed for each node. Every fingerprint and date is read from the certificate itself.
    pub fn list_certificates(&self) -> Result<Vec<FleetCertificateRecord>, (u16, String)> {
        self.settle_commands()?;
        let mut out = vec![cert_record("cert-ca-root", "ca", Some(self.ca_cert_pem()), "kiri-fleet-root-ca")?];
        out[0].rotatable = false;

        let server = self.server_cert();
        let mut cp = cert_record("cert-cp-server", "control_plane", Some(&server.cert_pem), "kiri-fleetd")?;
        if server.acme {
            cp.rotatable = false;
            cp.detail = "Issued by ACME, which renews it by itself.".into();
        }

        let data = self.lock_state();
        cp.rotated_at = data.server_cert_rotated_at.filter(|_| !server.acme);
        out.push(cp);
        for m in data.machines.values().filter(|m| m.machine.state != MachineState::Revoked) {
            let id = format!("cert-node-{}", m.machine.id);
            let mut rec = cert_record(&id, "node", m.node_cert_pem.as_deref(), &m.machine.hostname)?;
            rec.machine_id = Some(m.machine.id.clone());
            rec.rotated_at = m.node_cert_rotated_at;
            rec.rotatable = m.machine.state != MachineState::Pending;
            let renewal = data
                .commands
                .iter()
                .rev()
                .find(|c| c.kind == CommandKind::CertRenew && c.machine_id == m.machine.id);
            if let Some(c) = renewal {
                let status = match c.status {
                    CommandStatus::Queued => "renewal_queued",
                    CommandStatus::Running => "renewing",
                    CommandStatus::Completed => "active",
                    CommandStatus::Failed | CommandStatus::Expired => "renewal_failed",
                };
                rec.status = status.into();
                if status != "active" {
                    rec.detail = c.detail.clone();
                }
                rec.rotatable &= !c.status.is_open();
            }
            out.push(rec);
        }
        Ok(out)
    }

    /// Renews a certificate. The controller's own is replaced at once; a node's is signed and
    /// installed over its mTLS API when it next checks in.
    pub fn rotate_certificate(&self, id: &str, actor: &str) -> Result<FleetCertificateRecord, (u16, String)> {
        let find = || {
            self.list_certificates()?
                .into_iter()
                .find(|c| c.id == id)
                .ok_or_else(|| (404, format!("certificate '{id}' not found")))
        };
        let cert = find()?;
        match (cert.kind.as_str(), &cert.machine_id) {
            ("ca", _) => {
                return Err((
                    400,
                    "the fleet root CA cannot be rotated: every node pins its fingerprint and would stop trusting this controller"
                        .into(),
                ));
            }
            ("node", Some(machine_id)) => {
                self.enqueue_command(
                    NewCommand {
                        machine_id,
                        kind: CommandKind::CertRenew,
                        action: "renew-certificate",
                        vm: None,
                        revert_status: "",
                    },
                    actor,
                )?;
            }
            _ => self.rotate_server_cert(actor)?,
        }
        find()
    }

    // ---------------------------------------------------------------------
    // 4. Zero-SSH Live Node Log Streaming
    // ---------------------------------------------------------------------

    pub fn ingest_machine_logs(
        &self,
        machine_id: &str,
        req: IngestMachineLogsRequest,
    ) -> Result<Vec<MachineLogEntry>, (u16, String)> {
        let machine_id = validate_non_control(machine_id, "machine_id", 128)?;
        let raw_entries = match req {
            IngestMachineLogsRequest::Batch { entries } => entries,
            IngestMachineLogsRequest::Single(one) => vec![one],
        };
        if raw_entries.is_empty() || raw_entries.len() > 1000 {
            return Err((400, "entries must contain 1 to 1000 log lines".into()));
        }

        let now = now_epoch_secs();
        let mut prepared = Vec::with_capacity(raw_entries.len());
        for entry in raw_entries {
            let unit = match entry.unit.as_deref().map(str::trim) {
                None | Some("") => "kiri-agent".to_string(),
                Some(u @ ("dmesg" | "kubelet" | "kiri-agent" | "hypervisor")) => u.to_string(),
                Some(other) => {
                    return Err((
                        400,
                        format!(
                            "unit must be one of dmesg, kubelet, kiri-agent, hypervisor, got '{other}'"
                        ),
                    ));
                }
            };
            let level = match entry.level.as_deref().map(str::trim) {
                None | Some("") => "info".to_string(),
                Some(lvl) => lvl.to_ascii_lowercase(),
            };
            let message = entry.message.trim().to_string();
            if message.is_empty() || message.len() > 8192 {
                return Err((400, "log message must be 1 to 8192 bytes".into()));
            }
            let ts = entry.ts.unwrap_or(now);
            prepared.push((unit, level, message, ts));
        }

        self.db()
            .with_sqlite(|conn| {
                let mut inserted = Vec::with_capacity(prepared.len());
                for (unit, level, message, ts) in prepared {
                    conn.execute(
                        "INSERT INTO machine_logs (machine_id, unit, level, message, ts)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![machine_id, unit, level, message, ts as i64],
                    )
                    .map_err(|e| e.to_string())?;
                    let id = conn.last_insert_rowid();
                    inserted.push(MachineLogEntry {
                        id,
                        machine_id: machine_id.clone(),
                        unit,
                        level,
                        message,
                        ts,
                    });
                }
                // Keep at most 2,000 log lines per machine so continuous log push stays bounded.
                conn.execute(
                    "DELETE FROM machine_logs
                     WHERE machine_id = ?1
                       AND id NOT IN (
                           SELECT id FROM machine_logs
                           WHERE machine_id = ?1
                           ORDER BY id DESC
                           LIMIT 2000
                       )",
                    params![machine_id],
                )
                .map_err(|e| e.to_string())?;
                Ok(inserted)
            })
            .map_err(db_err)
    }

    pub fn query_machine_logs(
        &self,
        machine_id: &str,
        unit: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MachineLogEntry>, (u16, String)> {
        let limit = limit.clamp(1, 2_000) as i64;
        if let Some(u) = unit
            && !matches!(u, "dmesg" | "kubelet" | "kiri-agent" | "hypervisor")
        {
            return Err((
                400,
                format!("unit must be one of dmesg, kubelet, kiri-agent, hypervisor, got '{u}'"),
            ));
        }
        self.db()
            .with_sqlite(|conn| {
                let rows = if let Some(u) = unit {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, machine_id, unit, level, message, ts
                             FROM (SELECT id, machine_id, unit, level, message, ts
                                   FROM machine_logs
                                   WHERE machine_id = ?1 AND unit = ?2
                                   ORDER BY ts DESC, id DESC LIMIT ?3)
                             ORDER BY ts ASC, id ASC",
                        )
                        .map_err(|e| e.to_string())?;
                    stmt.query_map(params![machine_id, u, limit], map_log_row)
                        .map_err(|e| e.to_string())?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| e.to_string())?
                } else {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, machine_id, unit, level, message, ts
                             FROM (SELECT id, machine_id, unit, level, message, ts
                                   FROM machine_logs
                                   WHERE machine_id = ?1
                                   ORDER BY ts DESC, id DESC LIMIT ?2)
                             ORDER BY ts ASC, id ASC",
                        )
                        .map_err(|e| e.to_string())?;
                    stmt.query_map(params![machine_id, limit], map_log_row)
                        .map_err(|e| e.to_string())?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| e.to_string())?
                };
                Ok(rows)
            })
            .map_err(db_err)
    }

    pub fn format_machine_logs_sse(
        &self,
        machine_id: &str,
        unit: Option<&str>,
        limit: usize,
    ) -> Result<String, (u16, String)> {
        let entries = self.query_machine_logs(machine_id, unit, limit)?;
        let mut out = String::new();
        out.push_str(": kiri-fleetd live log stream\n");
        if entries.is_empty() {
            let ready = serde_json::json!({
                "machineId": machine_id,
                "unit": unit,
                "status": "connected"
            });
            out.push_str(&format!("event: ready\ndata: {ready}\n\n"));
        } else {
            for entry in entries {
                let data = serde_json::to_string(&entry).unwrap_or_else(|_| "{}".into());
                out.push_str(&format!("id: {}\nevent: log\ndata: {data}\n\n", entry.id));
            }
        }
        Ok(out)
    }

    // ---------------------------------------------------------------------
    // 5. Declarative Machine Config with Diff & Dry-Run
    // ---------------------------------------------------------------------

    fn require_config_revisions(&self) -> Result<(), (u16, String)> {
        if self.db().is_postgres() {
            return Err((
                501,
                "Machine config revisions require SQLite and are unavailable on PostgreSQL".into(),
            ));
        }
        Ok(())
    }

    /// The config to edit. That is the last saved revision while it is still what the node is meant
    /// to run; after another change (a cluster join, a pushed TOML) it is the controller's current
    /// config instead, so saving never undoes that change by accident.
    pub fn get_machine_declarative_config(
        &self,
        machine_id: &str,
    ) -> Result<MachineConfigResponse, (u16, String)> {
        self.declarative_config_with_baseline(machine_id).map(|(response, _)| response)
    }

    // Use the same snapshot for the visible diff and the private credential lookup.
    fn declarative_config_with_baseline(
        &self,
        machine_id: &str,
    ) -> Result<(MachineConfigResponse, NodeConfig), (u16, String)> {
        self.require_config_revisions()?;
        let (current, desired, applied) = {
            let data = self.lock_state();
            let m = data
                .machines
                .get(machine_id)
                .ok_or_else(|| (404, format!("machine '{machine_id}' not found")))?;
            (m.current_config(), m.machine.desired_fleet_rev, m.machine.applied_fleet_rev)
        };
        let revisions = self
            .db()
            .with_sqlite(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, machine_id, revision, config_yaml, fleet_rev, actor, created_at
                         FROM machine_config_revisions
                         WHERE machine_id = ?1
                         ORDER BY revision DESC",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![machine_id], |r| {
                        Ok(MachineConfigRevision {
                            id: r.get(0)?,
                            machine_id: r.get(1)?,
                            revision: r.get::<_, i64>(2)?.max(0) as u64,
                            config_yaml: safe_revision(&r.get::<_, String>(3)?),
                            fleet_rev: r.get::<_, i64>(4)?.max(0) as u64,
                            actor: r.get(5)?,
                            created_at: r.get::<_, i64>(6)?.max(0) as u64,
                        })
                    })
                    .map_err(|e| e.to_string())?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;
                Ok(rows)
            })
            .map_err(db_err)?;

        let config_yaml = match revisions.first() {
            Some(latest) if latest.fleet_rev == desired && !latest.config_yaml.is_empty() => latest.config_yaml.clone(),
            _ => current.redacted().to_toml_string().map_err(|e| (500, e.to_string()))?,
        };
        let delivery = match desired {
            0 => "none",
            _ if applied >= desired => "applied",
            _ => "queued",
        };
        let response = MachineConfigResponse {
            machine_id: machine_id.to_string(),
            revision: revisions.first().map_or(0, |r| r.revision),
            config_yaml,
            delivery: delivery.into(),
            desired_fleet_rev: desired,
            applied_fleet_rev: applied,
            revisions,
        };
        Ok((response, current))
    }

    pub fn diff_machine_declarative_config(
        &self,
        machine_id: &str,
        candidate_yaml: &str,
    ) -> Result<DeclarativeConfigDiffResponse, (u16, String)> {
        let (current, baseline) = self.declarative_config_with_baseline(machine_id)?;
        let parsed = parse_node_config(candidate_yaml).and_then(|(mut candidate, warnings)| {
            Self::resolve_node_config(&mut candidate, &baseline)?;
            Ok((candidate, warnings))
        });
        let (candidate, mut warnings) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => {
                return Ok(DeclarativeConfigDiffResponse {
                    valid: false,
                    warnings: vec![e],
                    diff_lines: Vec::new(),
                });
            }
        };
        let candidate_text = scrub_config_secrets(&candidate)?;
        // Pretty-printing can expand inline TOML into many more lines.
        if current.config_yaml.lines().count() > MAX_CONFIG_LINES || candidate_text.lines().count() > MAX_CONFIG_LINES {
            return Err((
                400,
                format!("the rendered config exceeds the {MAX_CONFIG_LINES} line diff limit"),
            ));
        }
        let diff_lines = compute_line_diff(&current.config_yaml, &candidate_text);
        if diff_lines.iter().all(|d| d.kind == "ctx") {
            warnings.push("no visible changes relative to current config (secrets are hidden)".into());
        }
        Ok(DeclarativeConfigDiffResponse { valid: true, warnings, diff_lines })
    }

    /// Validates a config, queues it for the node the same way `POST /machines/{id}/config` does,
    /// and keeps the text as the next revision.
    pub fn put_machine_declarative_config(
        &self,
        machine_id: &str,
        req: PutMachineConfigRequest,
        actor: &str,
    ) -> Result<PutMachineConfigResponse, (u16, String)> {
        let machine_id = validate_non_control(machine_id, "machine_id", 128)?;
        self.require_config_revisions()?;
        let (config, warnings) = parse_node_config(&req.config_yaml).map_err(|e| (400, e))?;
        let stored_config_text = scrub_config_secrets(&config)?;
        let now = now_epoch_secs();
        let mut revision = 0;
        let machine = self.push_node_config(&machine_id, config, actor, |conn, fleet_rev| {
            let conn = conn.ok_or_else(|| "machine config revisions require SQLite".to_string())?;
            revision = conn
                .query_row(
                    "INSERT INTO machine_config_revisions (
                     machine_id, revision, config_yaml, fleet_rev, actor, created_at
                 ) SELECT ?1, COALESCE(MAX(revision), 0) + 1, ?2, ?3, ?4, ?5
                   FROM machine_config_revisions WHERE machine_id = ?1
                 RETURNING revision",
                    params![machine_id, stored_config_text, fleet_rev as i64, actor, now as i64],
                    |r| r.get::<_, u64>(0),
                )
                .map_err(|e| e.to_string())?;
            Ok(())
        })?;
        let fleet_rev = machine.desired_fleet_rev;

        Ok(PutMachineConfigResponse {
            machine_id,
            revision,
            status: "queued".into(),
            fleet_rev,
            queued_at: now,
            warnings,
        })
    }

    // ---------------------------------------------------------------------
    // 6. Boot Profile Builder & Kubernetes etcd Snapshots
    // ---------------------------------------------------------------------

    /// Builds boot files for one machine from arguments `kiri-initd` really reads, with the kernel
    /// and initramfs at paths this controller really serves.
    pub fn build_boot_profile(
        &self,
        req: BootProfileRequest,
    ) -> Result<BootProfileResponse, (u16, String)> {
        // Every value ends up in a kernel command line and an iPXE script, so nothing that either
        // of them would split or expand is let through.
        let clean = |raw: Option<&str>, field: &str, max: usize, extra: &str| {
            let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) else { return Ok(None) };
            if v.len() > max || !v.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c)) {
                return Err((400, format!("{field} may only contain letters, digits and {extra}")));
            }
            Ok(Some(v.to_string()))
        };
        let token = clean(Some(&req.token), "token", 256, "_-.")?.ok_or((400, "token is required".to_string()))?;
        let hostname = clean(req.hostname.as_deref(), "hostname", 63, "-.")?;
        let install_disk = clean(req.install_disk.as_deref(), "installDisk", 64, "/_-.:")?;
        if install_disk.as_deref().is_some_and(|d| !d.starts_with("/dev/")) {
            return Err((400, "installDisk must be a device such as /dev/nvme0n1".into()));
        }
        let arch = match req.arch.as_deref().map(str::trim) {
            None | Some("" | "amd64" | "x86_64") => "x86_64",
            Some("arm64" | "aarch64") => "arm64",
            Some(other) => return Err((400, format!("arch must be amd64 or arm64, got '{other}'"))),
        };
        if req.vlan_id.is_some_and(|v| !(1..=4094).contains(&v)) {
            return Err((400, "vlanId must be between 1 and 4094".into()));
        }

        let mut warnings = Vec::new();
        let set = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
        if set(&req.static_ip) || set(&req.gateway) || req.vlan_id.is_some() {
            warnings.push(
                "Kiri Linux uses DHCP at first boot and has no boot argument for a static IP, gateway or VLAN, so they are left out. Reserve the address in DHCP, or set the interface in the node's config after it joins."
                    .to_string(),
            );
        }
        let controller = self.controller_url();
        let netboot_base = netboot::advertised_base(self.ca_fingerprint()).unwrap_or_else(|| {
            warnings.push(
                "The network boot server is off, so this script loads from the controller over TLS. iPXE only accepts that when it trusts the controller's certificate. Start the controller with --netboot to serve boot files over HTTP."
                    .to_string(),
            );
            controller.to_string()
        });
        let staged = self
            .releases_dir()
            .is_some_and(|d| netboot::find_latest_release_dir(d, arch).is_some());
        if !staged {
            warnings.push(format!("No {arch} release is staged on the controller, so there is no kernel to load yet."));
        }

        let ca_fp = self.ca_fingerprint();
        let mut args = vec![
            "console=tty0".to_string(),
            "console=ttyS0,115200n8".to_string(),
            "kiri.slot=a".to_string(),
            format!("kiri.fleet={controller}"),
            format!("kiri.ca_fp={ca_fp}"),
            format!("kiri.join={token}"),
        ];
        let mut user_data = format!(
            "[fleet]\ncontroller = \"{controller}\"\nca_fingerprint = \"{ca_fp}\"\njoin_token = \"{token}\"\n"
        );
        if let Some(h) = &hostname {
            args.push(format!("kiri.hostname={h}"));
            user_data.push_str(&format!("hostname = \"{h}\"\n"));
        }
        if let Some(disk) = &install_disk {
            args.push(format!("kiri.install={disk}"));
            warnings.push(
                "Installing copies the image from the Kiri Linux ISO or USB stick the machine booted from. A machine booted over the network has no such image and also needs kiri.install_url and kiri.install_sha256."
                    .to_string(),
            );
        }
        let kernel_cmdline = args.join(" ");
        let ipxe_script = format!(
            "#!ipxe\n\
             set base {netboot_base}/netboot/{arch}\n\
             kernel ${{base}}/vmlinuz initrd=initramfs.cpio.gz {kernel_cmdline}\n\
             initrd ${{base}}/initramfs.cpio.gz\n\
             boot\n"
        );
        Ok(BootProfileResponse {
            ipxe_script,
            kernel_cmdline,
            user_data_toml: user_data,
            netboot_base,
            warnings,
        })
    }

    /// The snapshots the control plane reports, plus the backup or restore that is waiting or failed.
    pub fn list_etcd_snapshots(
        &self,
        cluster_id: &str,
    ) -> Result<Vec<EtcdSnapshotRecord>, (u16, String)> {
        let data = self.lock_state();
        let sc = data
            .clusters
            .get(cluster_id)
            .ok_or_else(|| (404, format!("cluster '{cluster_id}' not found")))?;
        let mut out: Vec<EtcdSnapshotRecord> = sc
            .etcd_snapshots
            .iter()
            .map(|s| EtcdSnapshotRecord {
                id: s.name.clone(),
                cluster_id: cluster_id.to_string(),
                name: s.name.clone(),
                status: "available".into(),
                detail: String::new(),
                size_bytes: Some(s.size_bytes),
                sha256: Some(s.sha256.clone()).filter(|h| !h.is_empty()),
                created_at: s.modified_epoch_secs,
            })
            .collect();
        let last = sc.last_etcd_action.as_ref();
        let failed = last.and_then(|l| Some((&l.action, l.error.clone()?, l.finished_at)));
        let waiting = sc.pending_etcd_action.as_ref().map(|a| (a, String::new(), now_epoch_secs()));
        for (action, detail, at) in failed.into_iter().chain(waiting) {
            let open = detail.is_empty();
            match action {
                EtcdClusterAction::Snapshot { request_id, name } => out.push(EtcdSnapshotRecord {
                    id: request_id.clone(),
                    cluster_id: cluster_id.to_string(),
                    name: name.clone().unwrap_or_else(|| "Named by the control plane".into()),
                    status: if open { "queued" } else { "failed" }.into(),
                    detail,
                    size_bytes: None,
                    sha256: None,
                    created_at: at,
                }),
                EtcdClusterAction::Restore { snapshot, .. } => {
                    for s in out.iter_mut().filter(|s| s.id == *snapshot) {
                        s.status = if open { "restore_queued" } else { "restore_failed" }.into();
                        s.detail.clone_from(&detail);
                    }
                }
                EtcdClusterAction::RemoveMember { .. } => {}
            }
        }
        out.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        Ok(out)
    }

    /// The control plane runs one etcd action at a time, and queueing a second replaces the first.
    fn ensure_etcd_idle(&self, cluster_id: &str) -> Result<(), (u16, String)> {
        match self.list_cluster_backups(cluster_id)?.pending_action {
            None => Ok(()),
            Some(a) => {
                let what = match a {
                    EtcdClusterAction::Snapshot { .. } => "a snapshot",
                    EtcdClusterAction::Restore { .. } => "a restore",
                    EtcdClusterAction::RemoveMember { .. } => "a member removal",
                };
                Err((409, format!("{what} is still waiting for the control plane of '{cluster_id}'")))
            }
        }
    }

    /// Queues a real etcd snapshot on the cluster's primary control plane.
    pub fn create_etcd_snapshot(
        &self,
        cluster_id: &str,
        req: CreateEtcdSnapshotRequest,
        actor: &str,
    ) -> Result<EtcdSnapshotRecord, (u16, String)> {
        if req.s3_uri.as_deref().is_some_and(|u| !u.trim().is_empty()) {
            return Err((
                400,
                "s3Uri is not supported: snapshots are written to the control-plane node's own disk".into(),
            ));
        }
        self.ensure_etcd_idle(cluster_id)?;
        let queued = self.trigger_cluster_backup(cluster_id, ClusterBackupRequest { name: req.name }, actor)?;
        let request_id = queued.pending_action.map(|a| a.request_id().to_string()).unwrap_or_default();
        self.list_etcd_snapshots(cluster_id)?
            .into_iter()
            .find(|s| s.id == request_id)
            .ok_or_else(|| (409, "the control plane finished another action meanwhile, try again".into()))
    }

    /// Queues a real etcd restore on the cluster's primary control plane.
    pub fn restore_etcd_snapshot(
        &self,
        cluster_id: &str,
        req: RestoreEtcdSnapshotRequest,
        actor: &str,
    ) -> Result<RestoreEtcdSnapshotResponse, (u16, String)> {
        let snapshot = req.snapshot_id.trim().to_string();
        if !self.list_cluster_backups(cluster_id)?.snapshots.iter().any(|s| s.name == snapshot) {
            return Err((404, format!("etcd snapshot '{snapshot}' for cluster '{cluster_id}' not found")));
        }
        self.ensure_etcd_idle(cluster_id)?;
        let queued =
            self.trigger_cluster_restore(cluster_id, ClusterRestoreRequest { snapshot: snapshot.clone() }, actor)?;
        Ok(RestoreEtcdSnapshotResponse {
            cluster_id: cluster_id.to_string(),
            snapshot_id: snapshot,
            request_id: queued.pending_action.map(|a| a.request_id().to_string()).unwrap_or_default(),
            status: "restore_queued".to_string(),
            requested_at: now_epoch_secs(),
        })
    }
}

// =========================================================================
// Internal Helpers
// =========================================================================

fn usage_pct(used: f64, total: f64) -> Option<f64> {
    (total > 0.0).then_some((used / total * 100.0).min(100.0))
}

// Use the console meter thresholds for the busiest resource. Older agents can omit
// memory or disk, so each average has to count only the readings actually supplied.
fn record_health(
    conn: &rusqlite::Transaction<'_>,
    machine_id: &str,
    now: u64,
    cpu: f64,
    mem: Option<f64>,
    disk: Option<f64>,
) -> rusqlite::Result<()> {
    let peak = cpu
        .max(mem.unwrap_or_default())
        .max(disk.unwrap_or_default());
    conn.execute(
        "INSERT INTO machine_health_daily (
             machine_id, day_utc, samples, cpu_avg_pct, mem_avg_pct, disk_avg_pct,
             ok_samples, warn_samples, crit_samples, mem_samples, disk_samples
         ) VALUES (?1, date(?2, 'unixepoch'), 1, ?3, ?4, ?5, ?6, ?7, ?8, ?4 IS NOT NULL, ?5 IS NOT NULL)
         ON CONFLICT(machine_id, day_utc) DO UPDATE SET
             cpu_avg_pct = (cpu_avg_pct * samples + ?3) / (samples + 1),
             mem_avg_pct = CASE WHEN ?4 IS NULL THEN mem_avg_pct
                 ELSE (COALESCE(mem_avg_pct, 0) * mem_samples + ?4) / (mem_samples + 1) END,
             disk_avg_pct = CASE WHEN ?5 IS NULL THEN disk_avg_pct
                 ELSE (COALESCE(disk_avg_pct, 0) * disk_samples + ?5) / (disk_samples + 1) END,
             samples = samples + 1,
             mem_samples = mem_samples + excluded.mem_samples,
             disk_samples = disk_samples + excluded.disk_samples,
             ok_samples = ok_samples + excluded.ok_samples,
             warn_samples = warn_samples + excluded.warn_samples,
             crit_samples = crit_samples + excluded.crit_samples",
        params![machine_id, now, cpu, mem, disk, peak < 75.0, (75.0..90.0).contains(&peak), peak >= 90.0],
    )?;
    // Today and the preceding 29 UTC dates. Prune inactive machines too.
    conn.execute(
        "DELETE FROM machine_health_daily WHERE day_utc < date(?1, 'unixepoch', '-29 days')",
        [now],
    )?;
    Ok(())
}

fn read_health(
    conn: &rusqlite::Connection,
    machine_id: &str,
    now: u64,
) -> rusqlite::Result<Vec<DailyHealth>> {
    let mut stmt = conn.prepare(
        "SELECT day_utc, samples, cpu_avg_pct, mem_avg_pct, disk_avg_pct, ok_samples, warn_samples, crit_samples
         FROM machine_health_daily WHERE machine_id = ?1
         AND day_utc BETWEEN date(?2, 'unixepoch', '-29 days') AND date(?2, 'unixepoch')
         ORDER BY day_utc",
    )?;
    stmt.query_map(params![machine_id, now], |r| {
        Ok(DailyHealth {
            day_utc: r.get(0)?,
            samples: r.get(1)?,
            cpu_avg_pct: r.get(2)?,
            mem_avg_pct: r.get(3)?,
            disk_avg_pct: r.get(4)?,
            ok_samples: r.get(5)?,
            warn_samples: r.get(6)?,
            crit_samples: r.get(7)?,
        })
    })?
    .collect()
}

fn normalize_json_field(
    val: Option<serde_json::Value>,
    raw_str: Option<String>,
    field: &str,
) -> Result<String, (u16, String)> {
    if let Some(v) = val {
        return serde_json::to_string(&v)
            .map_err(|e| (400, format!("invalid {field} JSON: {e}")));
    }
    if let Some(s) = raw_str {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok("[]".to_string());
        }
        let parsed: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| (400, format!("invalid {field}Json: {e}")))?;
        return serde_json::to_string(&parsed)
            .map_err(|e| (400, format!("invalid {field}Json: {e}")));
    }
    Ok("[]".to_string())
}

/// The VM as its host is told about it. Without the user data, which only `create` sends.
fn vm_spec(vm: &HypervisorVmRecord) -> VmCommandSpec {
    VmCommandSpec {
        vm_id: vm.id.clone(),
        name: vm.name.clone(),
        guest_os: vm.guest_os.clone(),
        vcpus: vm.vcpus,
        memory_mb: vm.memory_mb,
        disk_gb: vm.disk_gb,
        ip_address: vm.ip_address.clone(),
        image_url: vm.image_url.clone(),
        iso_url: vm.iso_url.clone(),
        ssh_public_key: vm.ssh_public_key.clone(),
        network_bridge: vm.network_bridge.clone(),
        uefi: vm.uefi,
        gpu_pci_bdf: vm.gpu_pci_bdf.clone(),
        is_template: vm.is_template,
        ..VmCommandSpec::default()
    }
}

fn snapshot_spec(vm: &HypervisorVmRecord, snapshot: &VmSnapshotRecord) -> VmCommandSpec {
    VmCommandSpec {
        snapshot_id: Some(snapshot.id.clone()),
        snapshot_name: Some(snapshot.name.clone()),
        ..vm_spec(vm)
    }
}

/// Reads [`VM_COLUMNS`].
fn map_vm_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HypervisorVmRecord> {
    Ok(HypervisorVmRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        machine_id: r.get(2)?,
        guest_os: r.get(3)?,
        vcpus: r.get::<_, i64>(4)?.max(0) as u32,
        memory_mb: r.get::<_, i64>(5)?.max(0) as u64,
        disk_gb: r.get::<_, i64>(6)?.max(0) as u64,
        ip_address: r.get(7)?,
        status: r.get(8)?,
        status_detail: r.get(9)?,
        created_at: r.get::<_, i64>(10)?.max(0) as u64,
        updated_at: r.get::<_, i64>(11)?.max(0) as u64,
        image_url: r.get(12)?,
        iso_url: r.get(13)?,
        ssh_public_key: r.get(14)?,
        has_cloud_init_user_data: r.get(15)?,
        network_bridge: r.get(16)?,
        uefi: r.get(17)?,
        gpu_pci_bdf: r.get(18)?,
        is_template: r.get(19)?,
        template_id: r.get(20)?,
    })
}

fn map_log_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<MachineLogEntry> {
    Ok(MachineLogEntry {
        id: r.get(0)?,
        machine_id: r.get(1)?,
        unit: r.get(2)?,
        level: r.get(3)?,
        message: r.get(4)?,
        ts: r.get::<_, i64>(5)?.max(0) as u64,
    })
}

fn slot_letter(slot: Slot) -> &'static str {
    match slot {
        Slot::A => "A",
        Slot::B => "B",
    }
}

impl From<NodeCommand> for MachineActionRecord {
    fn from(c: NodeCommand) -> Self {
        Self {
            id: c.id,
            machine_id: c.machine_id,
            action: c.action,
            status: c.status.as_str().into(),
            actor: c.actor,
            created_at: c.created_at,
            detail: c.detail,
            finished_at: c.finished_at,
        }
    }
}

/// Describes a certificate from its own bytes. Without a copy, only its name is known.
fn cert_record(
    id: &str,
    kind: &str,
    pem: Option<&str>,
    fallback_name: &str,
) -> Result<FleetCertificateRecord, (u16, String)> {
    let mut rec = FleetCertificateRecord {
        id: id.into(),
        subject: format!("CN={fallback_name}"),
        kind: kind.into(),
        machine_id: None,
        fingerprint_sha256: String::new(),
        not_before: None,
        not_after: None,
        rotated_at: None,
        status: "active".into(),
        detail: String::new(),
        rotatable: true,
    };
    let Some(pem) = pem else {
        rec.detail = "Issued before the controller kept a copy. Rotate it to record the new one.".into();
        return Ok(rec);
    };
    let bad = |e: String| (500, format!("cannot read certificate {id}: {e}"));
    let der = rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .ok_or_else(|| bad("no certificate in PEM".into()))?
        .map_err(|e| bad(e.to_string()))?;
    let (not_before, not_after) = cert_validity(&der).ok_or_else(|| bad("malformed validity".into()))?;
    rec.fingerprint_sha256 = tls::ca_fingerprint_sha256(pem).map_err(|e| bad(e.to_string()))?;
    rec.not_before = Some(not_before);
    rec.not_after = Some(not_after);
    if let Some(cn) = tls::extract_client_cn(&[der]) {
        rec.subject = format!("CN={cn}");
    }
    Ok(rec)
}

/// One container image hit returned by `GET /api/v1/registries/search`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySearchHit {
    pub name: String,
    pub description: String,
    pub official: bool,
    pub stars: u64,
    pub pulls: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySearchResponse {
    pub query: String,
    pub results: Vec<RegistrySearchHit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn parse_docker_hub_search_json(val: &serde_json::Value) -> Vec<RegistrySearchHit> {
    val.get("results")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let name = item
                .get("repo_name")
                .or_else(|| item.get("name"))
                .and_then(serde_json::Value::as_str)?
                .trim();
            if name.is_empty() {
                return None;
            }
            Some(RegistrySearchHit {
                name: name.to_owned(),
                description: item
                    .get("short_description")
                    .or_else(|| item.get("description"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
                official: item
                    .get("is_official")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                stars: item
                    .get("star_count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
                pulls: item
                    .get("pull_count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            })
        })
        .take(12)
        .collect()
}

/// Proxies a Docker Hub repository search for the Fleet Console image picker.
/// Returns an empty list with `error` (never a 500) on air-gapped networks.
pub fn search_docker_hub(raw_query: &str) -> RegistrySearchResponse {
    let query = raw_query.trim().chars().take(80).collect::<String>();
    if query.is_empty() {
        return RegistrySearchResponse { query, results: Vec::new(), error: None };
    }
    let url = format!(
        "https://hub.docker.com/v2/search/repositories/?query={}&page_size=12",
        encode_query_component(&query)
    );
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(4))
        .build();
    match agent
        .get(&url)
        .set("Accept", "application/json")
        .set("User-Agent", "kiri-fleetd")
        .call()
    {
        Ok(resp) => match resp.into_json::<serde_json::Value>() {
            Ok(val) => RegistrySearchResponse {
                query,
                results: parse_docker_hub_search_json(&val),
                error: None,
            },
            Err(e) => RegistrySearchResponse {
                query,
                results: Vec::new(),
                error: Some(format!("invalid search response: {e}")),
            },
        },
        Err(e) => RegistrySearchResponse {
            query,
            results: Vec::new(),
            error: Some(format!("registry search unavailable: {e}")),
        },
    }
}

/// Splits one DER element into its tag, its contents and what follows it.
fn der_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(n)?;
        (bytes.iter().fold(0usize, |a, b| (a << 8) | usize::from(*b)), rest)
    };
    let (body, after) = rest.split_at_checked(len)?;
    Some((tag, body, after))
}

/// Reads `notBefore` and `notAfter` of an X.509 certificate as Unix seconds.
fn cert_validity(der: &[u8]) -> Option<(u64, u64)> {
    let (_, cert, _) = der_element(der)?;
    let (_, mut rest, _) = der_element(cert)?;
    if rest.first() == Some(&0xa0) {
        rest = der_element(rest)?.2; // version
    }
    for _ in 0..3 {
        rest = der_element(rest)?.2; // serial number, signature algorithm, issuer
    }
    let (_, validity, _) = der_element(rest)?;
    let (tag, not_before, rest) = der_element(validity)?;
    let (tag2, not_after, _) = der_element(rest)?;
    Some((der_time(tag, not_before)?, der_time(tag2, not_after)?))
}

/// Parses a UTCTime (`YYMMDDhhmmssZ`) or GeneralizedTime (`YYYYMMDDhhmmssZ`).
fn der_time(tag: u8, body: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(body).ok()?.strip_suffix('Z')?;
    if !text.is_ascii() {
        return None;
    }
    let (year, rest) = match (tag, text.len()) {
        (0x17, 12) => {
            let yy: i64 = text[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &text[2..])
        }
        (0x18, 14) => (text[..4].parse().ok()?, &text[4..]),
        _ => return None,
    };
    let part = |i: usize| rest[i..i + 2].parse::<i64>().ok();
    let (month, day) = (part(0)?, part(2)?);
    // Days since 1970-01-01, counting years from March so the leap day comes last.
    let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
    u64::try_from(days * 86_400 + part(4)? * 3_600 + part(6)? * 60 + part(8)?).ok()
}

/// Parses a `kiri.node/v1` config written as TOML or YAML into what the node will run, with a
/// warning for every setting it would ignore.
fn parse_node_config(input: &str) -> Result<(NodeConfig, Vec<String>), String> {
    if input.trim().is_empty() {
        return Err("configYaml must not be empty".into());
    }
    if input.lines().count() > MAX_CONFIG_LINES {
        return Err(format!("the config is longer than {MAX_CONFIG_LINES} lines"));
    }
    // Every TOML config has a `key = value` line before anything YAML could read as a mapping.
    let written: serde_json::Value = match toml::from_str(input) {
        Ok(v) => v,
        Err(toml_err) => {
            let first = input.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).unwrap_or("");
            if first.starts_with('[') || first.split(':').next().is_some_and(|k| k.contains('=')) {
                return Err(format!("invalid TOML: {}", toml_err.to_string().trim_end()));
            }
            crate::yaml_lite::parse(input)?
        }
    };
    let config: NodeConfig =
        serde_json::from_value(written.clone()).map_err(|e| format!("not a kiri.node/v1 config: {e}"))?;
    // Push and dry-run both validate after restoring write-only credentials.
    let understood = serde_json::to_value(&config).map_err(|e| e.to_string())?;
    let mut ignored = Vec::new();
    unknown_settings(&written, &understood, "", &mut ignored);
    let warnings = ignored
        .into_iter()
        .take(20)
        .map(|path| format!("'{path}' is not a kiri.node/v1 setting, so the node ignores it"))
        .collect();
    Ok((config, warnings))
}

/// Collects the paths present in `written` that parsing dropped.
fn unknown_settings(
    written: &serde_json::Value,
    understood: &serde_json::Value,
    path: &str,
    out: &mut Vec<String>,
) {
    use serde_json::Value;
    match (written, understood) {
        (Value::Object(a), Value::Object(b)) => {
            for (key, value) in a.iter().filter(|(_, v)| !v.is_null()) {
                let at = if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
                match b.get(key) {
                    Some(known) => unknown_settings(value, known, &at, out),
                    None => out.push(at),
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for (i, (x, y)) in a.iter().zip(b).enumerate() {
                unknown_settings(x, y, &format!("{path}[{i}]"), out);
            }
        }
        _ => {}
    }
}

/// Store only typed, redacted settings. Comments, unknown values and original escaping
/// must never reach revision history.
fn scrub_config_secrets(cfg: &NodeConfig) -> Result<String, (u16, String)> {
    cfg.redacted().to_toml_string().map_err(|e| (500, e.to_string()))
}

/// Older rows may contain plaintext or may predate today's validation rules. Never return
/// their original text, even if the document is damaged or no longer understood.
fn safe_revision(raw: &str) -> String {
    toml::from_str::<NodeConfig>(raw)
        .ok()
        .or_else(|| serde_json::from_value(crate::yaml_lite::parse(raw).ok()?).ok())
        .and_then(|cfg| scrub_config_secrets(&cfg).ok())
        .unwrap_or_default()
}

/// Computes a clean line-by-line LCS diff returning `ctx`, `del`, and `add` entries.
pub fn compute_line_diff(old_text: &str, new_text: &str) -> Vec<ConfigDiffLine> {
    let old_lines: Vec<&str> = if old_text.is_empty() {
        Vec::new()
    } else {
        old_text.lines().collect()
    };
    let new_lines: Vec<&str> = if new_text.is_empty() {
        Vec::new()
    } else {
        new_text.lines().collect()
    };

    let n = old_lines.len();
    let m = new_lines.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            if old_lines[i] == new_lines[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    let mut out = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            out.push(ConfigDiffLine {
                kind: "ctx".into(),
                line: old_lines[i].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(ConfigDiffLine {
                kind: "del".into(),
                line: old_lines[i].to_string(),
            });
            i += 1;
        } else {
            out.push(ConfigDiffLine {
                kind: "add".into(),
                line: new_lines[j].to_string(),
            });
            j += 1;
        }
    }
    while i < n {
        out.push(ConfigDiffLine {
            kind: "del".into(),
            line: old_lines[i].to_string(),
        });
        i += 1;
    }
    while j < m {
        out.push(ConfigDiffLine {
            kind: "add".into(),
            line: new_lines[j].to_string(),
        });
        j += 1;
    }
    out
}

#[cfg(test)]
mod telemetry_tests {
    use super::*;
    use crate::db::FleetDb;
    use crate::state::FleetStoreConfig;
    use serde_json::{Value, json};

    #[test]
    fn daily_rollups_count_only_reported_values_and_prune_by_utc_date() {
        let db = FleetDb::open(":memory:".into()).unwrap();
        db.with_sqlite(|conn| {
            let tx = conn.transaction().unwrap();
            const DAY: u64 = 86400;
            for day in 0..=30 {
                record_health(&tx, "a", day * DAY, 30.0, Some(25.0), Some(40.0)).unwrap();
            }
            let now = 30 * DAY + DAY - 1;
            record_health(&tx, "a", now, 45.0, Some(75.0), None).unwrap();
            record_health(&tx, "a", now, 60.0, None, Some(90.0)).unwrap();
            record_health(&tx, "b", now, 0.0, None, None).unwrap();
            let count: u64 = tx
                .query_row("SELECT count(*) FROM machine_health_daily", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(count, 31);
            let history = read_health(&tx, "a", now).unwrap();
            assert_eq!(history.len(), 30);
            assert_eq!(history[0].day_utc, "1970-01-02");
            let today = &history[29];
            assert_eq!(today.day_utc, "1970-01-31");
            assert_eq!(
                (
                    today.samples,
                    today.ok_samples,
                    today.warn_samples,
                    today.crit_samples
                ),
                (3, 1, 1, 1)
            );
            assert_eq!(
                (today.cpu_avg_pct, today.mem_avg_pct, today.disk_avg_pct),
                (45.0, Some(50.0), Some(65.0))
            );
            assert_eq!(read_health(&tx, "b", now).unwrap()[0].disk_avg_pct, None);
            assert!(read_health(&tx, "a", 60 * DAY).unwrap().is_empty());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn telemetry_http_round_trip_and_legacy_payload() {
        let dir = std::env::temp_dir().join(format!("kiri-cockpit-{}", std::process::id()));
        let startup = FleetStore::open(FleetStoreConfig {
            data_dir: dir.clone(),
            fleet_name: "Telemetry".into(),
            controller_url: "https://127.0.0.1:8443".into(),
            extra_sans: vec![],
            releases_dir: None,
            admin_token_override: Some("kfa_test_admin_secret".into()),
            database_url: None,
            oidc: None,
        })
        .unwrap();
        let request = |method: &str, body: &str, status: u16| -> Value {
            let req = format!(
                "{method} /api/v1/machines/node1/telemetry HTTP/1.1\r\nAuthorization: Bearer kfa_test_admin_secret\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let mut stream = std::io::Cursor::new(req.as_bytes().to_vec());
            crate::http::handle_connection(&mut stream, &startup.store, None);
            let response = std::str::from_utf8(&stream.get_ref()[req.len()..]).unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{response}"
            );
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
        };
        let payload = json!({
            "cpuPct": 45.0, "memUsedMb": 768, "memTotalMb": 1024, "cpuTempC": 42.5,
            "powerWatts": 22.25, "rttProbes": [{"name":"ctrl","ms":0.5}], "diskUsedPct": 55.0,
            "nics": [{"name":"eth0","rxBytes":123}], "drives": [{"name":"vda","gb":100}],
            "cordoned": true, "slotActive": "B"
        });
        let saved = request("POST", &payload.to_string(), 200);
        assert_eq!(saved, request("GET", "", 200));
        for (key, value) in payload.as_object().unwrap() {
            assert_eq!(&saved[key], value, "{key}");
        }
        assert_eq!(saved["healthHistory"][0]["warnSamples"], 1);
        assert_eq!(saved["diskHistory"][0]["diskUsedPct"], 55.0);
        request("POST", r#"{"diskUsedPct":101}"#, 400);
        let legacy = request(
            "POST",
            r#"{"disk_used_gb":3,"disk_total_gb":4,"nics_json":"[{}]"}"#,
            200,
        );
        assert_eq!(legacy["diskUsedPct"], 75.0);
        assert_eq!(legacy["nics"], json!([{}]));
        assert_eq!(legacy["cordoned"], true);
        assert_eq!(legacy["rttProbes"], json!([]));
        assert!(legacy["cpuTempC"].is_null());

        // A failed rollup must leave both the snapshot and the history unchanged.
        startup
            .store
            .db()
            .with_sqlite(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER reject_health BEFORE INSERT ON machine_health_daily
                 BEGIN SELECT RAISE(ABORT, 'reject sample'); END;",
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        request("POST", &payload.to_string(), 500);
        assert_eq!(legacy, request("GET", "", 200));
        drop(startup);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn telemetry_environment_persists_and_attaches_to_machine_summary() {
        let dir = std::env::temp_dir().join(format!("kiri-env-telem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let startup = FleetStore::open(FleetStoreConfig {
            data_dir: dir.clone(),
            fleet_name: "EnvTest".into(),
            controller_url: "https://127.0.0.1:8443".into(),
            extra_sans: vec![],
            releases_dir: None,
            admin_token_override: Some("kfa_test_env_secret".into()),
            database_url: None,
            oidc: None,
        })
        .unwrap();

        let tok = startup
            .store
            .create_token(
                kiri_node_proto::fleet::CreateTokenRequest {
                    label: "docker-test".into(),
                    labels: std::collections::BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 4,
                    auto_approve: true,
                },
                "admin",
            )
            .unwrap();
        startup
            .store
            .join_machine(
                kiri_node_proto::fleet::MachineJoinRequest {
                    machine_id: "km-docker-01".into(),
                    join_token: tok.token,
                    hostname: "kiri-node-01".into(),
                    arch: "aarch64".into(),
                    kernel_version: "6.12.0".into(),
                    os_image: "kiri-linux:test".into(),
                    active_slot: Slot::A,
                    cpu_cores: 2,
                    mem_total_kib: 2_097_152,
                    mem_available_kib: 1_048_576,
                    wg_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                    wg_listen_port: 51820,
                    lan_ip: Some("172.20.0.10".into()),
                    reported_endpoint: None,
                    labels: std::collections::BTreeMap::new(),
                },
                None,
            )
            .unwrap();

        let request = |method: &str, path: &str, body: &str, status: u16| -> Value {
            let req = format!(
                "{method} {path} HTTP/1.1\r\nAuthorization: Bearer kfa_test_env_secret\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let mut stream = std::io::Cursor::new(req.as_bytes().to_vec());
            crate::http::handle_connection(&mut stream, &startup.store, None);
            let response = std::str::from_utf8(&stream.get_ref()[req.len()..]).unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{response}"
            );
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
        };

        let post = request(
            "POST",
            "/api/v1/machines/km-docker-01/telemetry",
            r#"{"cpuPct":12.5,"memUsedMb":256,"memTotalMb":2048,"environment":"docker"}"#,
            200,
        );
        assert_eq!(post["environment"], "docker");

        let get_telem = request("GET", "/api/v1/machines/km-docker-01/telemetry", "", 200);
        assert_eq!(get_telem["environment"], "docker");

        // Legacy telemetry update omitting environment preserves the recorded value.
        let legacy = request(
            "POST",
            "/api/v1/machines/km-docker-01/telemetry",
            r#"{"cpuPct":20.0,"memUsedMb":300,"memTotalMb":2048}"#,
            200,
        );
        assert_eq!(legacy["environment"], "docker");

        // GET /api/v1/machines carries the environment label on the machine summary.
        let machines = request("GET", "/api/v1/machines", "", 200);
        let list = machines.as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["id"], "km-docker-01");
        assert_eq!(list[0]["labels"]["environment"], "docker");

        drop(startup);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn scrub_config_secrets_redacts_container_env_and_registry_passwords() {
        let raw = r#"
schema = "kiri.node/v1"
[node]
hostname = "test-01"
image = "ghcr.io/libracoder/kiri-linux:test"
[workloads.containers.api]
image = "nginx:1.27"
[workloads.containers.api.env]
APP_MODE = "prod"
DB_PASSWORD = "super-secret-db-pass"
API_TOKEN = "tok_live_999"

[[workloads.registries]]
host = "ghcr.io"
kind = "ghcr"
username = "octocat"
password = "ghp_secret_registry_pw"
"#;
        let cfg = NodeConfig::parse_toml(raw).unwrap();
        let scrubbed = scrub_config_secrets(&cfg).unwrap();
        assert!(scrubbed.contains("APP_MODE = \"prod\""));
        assert!(!scrubbed.contains("super-secret-db-pass"));
        assert!(!scrubbed.contains("tok_live_999"));
        assert!(!scrubbed.contains("ghp_secret_registry_pw"));
        assert!(scrubbed.contains("DB_PASSWORD = \"<redacted>\""));
        assert!(scrubbed.contains("password = \"<redacted>\""));
    }

    #[test]
    fn revision_scrubbing_handles_escapes_duplicates_short_passwords_and_comments() {
        let raw = r#"
schema = "kiri.node/v1"
# comment-only-secret
ignored = "unknown-secret"
[node]
hostname = "alpha-1"
image = "alpha:1"
[[workloads.registries]]
host = "alpha.example"
password = "a\"b\\c"
[[workloads.registries]]
host = "beta.example"
password = "a\"b\\c"
[[workloads.registries]]
host = "gamma.example"
password = "a"
[[workloads.registries]]
host = "delta.example"
password = "1"
"#;
        let cfg = NodeConfig::parse_toml(raw).unwrap();
        let text = scrub_config_secrets(&cfg).unwrap();
        assert!(!text.contains("comment-only-secret") && !text.contains("unknown-secret"));
        let parsed = NodeConfig::parse_toml(&text).unwrap();
        assert!(parsed == cfg.redacted());
        assert_eq!(parsed.node.hostname, "alpha-1");
        assert!(
            parsed
                .workloads
                .registries
                .iter()
                .all(|r| r.password.as_deref() == Some(kiri_node_config::REDACTED))
        );
        assert!(safe_revision("unparseable private text").is_empty());
    }

    #[test]
    fn docker_hub_search_parser_and_query_encoder_handle_fields() {
        assert_eq!(encode_query_component("my org/app:1.0"), "my%20org%2Fapp%3A1.0");
        let payload = serde_json::json!({
            "results": [
                {
                    "repo_name": "postgres",
                    "short_description": "PostgreSQL object-relational database",
                    "is_official": true,
                    "star_count": 13400,
                    "pull_count": 1000000000
                },
                {
                    "repo_name": "",
                    "short_description": "ignored empty"
                }
            ]
        });
        let hits = parse_docker_hub_search_json(&payload);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "postgres");
        assert!(hits[0].official);
        assert_eq!(hits[0].stars, 13400);
        assert_eq!(hits[0].pulls, 1_000_000_000);
    }
}
