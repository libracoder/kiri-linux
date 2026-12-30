//! Transport-agnostic framed control protocol between `kiri-initd` (PID 1) and clients
//! (`kiri-node` CLI, Kiri Deck, and Kiri Cloud). Works over Unix sockets, vsock, or mTLS/TCP.

pub mod fleet;
pub mod fs_private;
pub mod observe;
pub mod rbac;
pub mod signing;
pub mod tls;

pub use rbac::ClientRole;

use kiri_node_config::{ConfigDiff, NodeConfig};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use thiserror::Error;

/// Maximum single frame size (4 MiB).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON codec error: {0}")]
    Codec(#[from] serde_json::Error),
    #[error("frame size {0} exceeds maximum {MAX_FRAME_BYTES}")]
    FrameTooLarge(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum BootState {
    Committed,
    Trial {
        staged_image: String,
        deadline_epoch_secs: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadStatus {
    pub name: String,
    pub kind: String,
    pub state: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceTelemetry {
    pub name: String,
    pub operstate: String,
    pub mac: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HostTelemetry {
    pub kernel_version: String,
    pub arch: String,
    pub uptime_secs: u64,
    pub load_avg: [f32; 3],
    pub cpu_cores: usize,
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
    pub state_disk_mounted: bool,
    #[serde(default)]
    pub state_encrypted: bool,
    #[serde(default)]
    pub tpm2_present: bool,
    pub interfaces: Vec<InterfaceTelemetry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub hostname: String,
    pub image: String,
    pub active_slot: Slot,
    pub boot_state: BootState,
    pub config_revision: u64,
    pub ssh_enabled: bool,
    pub break_glass_available: bool,
    pub telemetry: HostTelemetry,
    pub workloads: Vec<WorkloadStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtcdSnapshotInfo {
    pub name: String,
    pub size_bytes: u64,
    pub modified_epoch_secs: u64,
    pub sha256: String,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum Request {
    GetStatus,
    GetConfig,
    DiffConfig {
        desired: NodeConfig,
    },
    ApplyConfig {
        desired: NodeConfig,
        dry_run: bool,
    },
    ConfirmTransaction,
    StageUpgrade {
        oci_ref: String,
    },
    OpenBreakGlass {
        ttl_secs: u64,
        reason: String,
    },
    ExecBreakGlass {
        session_id: String,
        command: Vec<String>,
    },
    GetAuditLog {
        tail: usize,
    },
    GetLogs {
        name: String,
        tail: usize,
    },
    RotateCerts {
        ca_cert_pem: Option<String>,
        node_cert_pem: String,
        node_key_pem: String,
    },
    GetKubeconfig,
    Rollback,
    Reboot,
    EtcdSnapshot {
        #[serde(default)]
        name: Option<String>,
    },
    EtcdListSnapshots,
    EtcdRestore {
        snapshot: String,
    },
    EtcdRemoveMember {
        node_name: String,
    },
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Response {
    Status(NodeStatus),
    Config(NodeConfig),
    Diff(ConfigDiff),
    Applied {
        revision: u64,
        diff: ConfigDiff,
        dry_run: bool,
    },
    Confirmed {
        active_slot: Slot,
    },
    UpgradeStaged {
        target_slot: Slot,
        oci_ref: String,
    },
    BreakGlassGranted {
        session_id: String,
        expires_in_secs: u64,
    },
    BreakGlassOutput {
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    EtcdSnapshot(EtcdSnapshotInfo),
    EtcdSnapshots {
        snapshots: Vec<EtcdSnapshotInfo>,
    },
    EtcdRestored {
        snapshot: String,
        detail: String,
    },
    EtcdMemberRemoved {
        node_name: String,
        detail: String,
    },
    AuditLog {
        lines: Vec<String>,
    },
    Logs {
        name: String,
        lines: Vec<String>,
    },
    CertsRotated,
    Kubeconfig {
        kubeconfig: String,
    },
    RolledBack {
        active_slot: Slot,
        image: String,
    },
    Rebooting,
    Error {
        message: String,
    },
}

/// Writes a length-prefixed JSON frame (4-byte big-endian length + UTF-8 JSON payload).
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), ProtoError> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge(bytes.len()));
    }
    let len = (bytes.len() as u32).to_be_bytes();
    writer.write_all(&len)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Reads a length-prefixed JSON frame from any `Read` transport.
pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> Result<T, ProtoError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_round_trip() {
        let req = Request::StageUpgrade {
            oci_ref: "ghcr.io/kiri/linux:0.2.0".into(),
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &req).unwrap();
        let mut cursor = Cursor::new(buf);
        let decoded: Request = read_frame(&mut cursor).unwrap();
        match decoded {
            Request::StageUpgrade { oci_ref } => assert_eq!(oci_ref, "ghcr.io/kiri/linux:0.2.0"),
            other => panic!("unexpected variant: {other:?}"),
        }
    }
}
