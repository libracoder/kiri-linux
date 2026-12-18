//! Shared Kiri Fleet control-plane wire protocol: Kiri Machine inventory,
//! CA-pinned join tokens, deterministic 6-character pairing codes, WireGuard
//! Kiri Mesh peer tables, Kiri Cluster definitions, and canary rolling upgrades.

use crate::{EtcdSnapshotInfo, NodeStatus, Slot, WorkloadStatus};
use kiri_node_config::NodeConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Safe uppercase alphabet excluding visually ambiguous glyphs (`0`, `1`, `I`, `O`).
const PAIRING_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// Computes a lowercase hexadecimal SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Derives a deterministic 6-character human-verifiable pairing code (`XXX-XXX`, e.g. `4F7-K2Q`)
/// from a Kiri Machine's ID and WireGuard public key. Both PID 1 (on `/dev/tty0`) and `kiri-fleetd`
/// compute the exact same code independently without transmitting it.
pub fn pairing_code(machine_id: &str, wg_public_key: &str) -> String {
    let mut input = Vec::with_capacity(machine_id.len() + wg_public_key.len() + 16);
    input.extend_from_slice(b"kiri-pair-v1:");
    input.extend_from_slice(machine_id.as_bytes());
    input.push(b':');
    input.extend_from_slice(wg_public_key.as_bytes());
    let digest = ring::digest::digest(&ring::digest::SHA256, &input);
    let b = digest.as_ref();
    let c = |idx: usize| PAIRING_ALPHABET[(b[idx] as usize) % PAIRING_ALPHABET.len()] as char;
    format!("{}{}{}-{}{}{}", c(0), c(1), c(2), c(3), c(4), c(5))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MachineState {
    Pending,
    Free,
    Running,
    Upgrading,
    RolledBack,
    Revoked,
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClusterRole {
    ControlPlane,
    Worker,
}

impl ClusterRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ControlPlane => "control-plane",
            Self::Worker => "worker",
        }
    }
}

/// WireGuard peer entry distributed by `kiri-fleetd` to sibling Kiri Machines in the same cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeer {
    pub machine_id: String,
    pub hostname: String,
    /// Base64-encoded 32-byte X25519 public key.
    pub wg_public_key: String,
    /// Private mesh IPv4 address (e.g. `10.100.0.10`).
    pub mesh_ip: String,
    /// Reachable UDP endpoint (`ip:port`), if known.
    pub endpoint: Option<String>,
    /// Allowed CIDRs routed to this peer (typically `["10.100.0.10/32"]`).
    pub allowed_ips: Vec<String>,
    /// Persistent keepalive interval in seconds for NAT traversal.
    pub keepalive_secs: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineEvent {
    pub epoch_secs: u64,
    pub summary: String,
    pub detail: String,
}

/// Live container or Kubernetes pod container reported by Kiri CRI on a Kiri Machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineContainer {
    pub id: String,
    pub pod: String,
    pub name: String,
    pub namespace: String,
    pub image: String,
    pub state: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub started_epoch_secs: u64,
}

/// Fleet inventory record for a single Kiri Machine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KiriMachine {
    pub id: String,
    pub hostname: String,
    pub pairing_code: String,
    pub arch: String,
    pub kernel_version: String,
    pub os_image: String,
    pub active_slot: Slot,
    pub standby_image: Option<String>,
    pub cpu_cores: usize,
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
    pub lan_ip: Option<String>,
    pub mesh_ip: String,
    pub endpoint: Option<String>,
    pub wg_public_key: String,
    pub wg_listen_port: u16,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub state: MachineState,
    pub cluster: Option<String>,
    pub role: Option<ClusterRole>,
    pub config_revision: u64,
    pub applied_fleet_rev: u64,
    pub desired_fleet_rev: u64,
    pub last_seen_epoch_secs: u64,
    pub rollback_reason: Option<String>,
    #[serde(default)]
    pub workloads: Vec<WorkloadStatus>,
    #[serde(default)]
    pub recent_events: Vec<MachineEvent>,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub load_avg: [f32; 3],
    #[serde(default)]
    pub wg_rx_bytes: u64,
    #[serde(default)]
    pub wg_tx_bytes: u64,
    #[serde(default)]
    pub wg_peers: usize,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub containers: Vec<MachineContainer>,
}

/// Public summary of a join token (plaintext secret is never stored or returned after creation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinTokenSummary {
    pub id: String,
    pub prefix: String,
    pub label: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub auto_approve: bool,
    pub max_uses: u32,
    pub used_count: u32,
    pub created_epoch_secs: u64,
    pub expires_epoch_secs: u64,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTokenRequest {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default = "default_token_ttl")]
    pub ttl_secs: u64,
    #[serde(default = "default_max_uses")]
    pub max_uses: u32,
    #[serde(default)]
    pub auto_approve: bool,
}

fn default_token_ttl() -> u64 {
    900
}

fn default_max_uses() -> u32 {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTokenResponse {
    pub token: String,
    pub summary: JoinTokenSummary,
    pub ca_fingerprint: String,
    pub controller_url: String,
    pub kernel_cmdline: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineJoinRequest {
    pub machine_id: String,
    pub join_token: String,
    pub hostname: String,
    pub arch: String,
    pub kernel_version: String,
    pub os_image: String,
    pub active_slot: Slot,
    pub cpu_cores: usize,
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
    pub wg_public_key: String,
    pub wg_listen_port: u16,
    pub lan_ip: Option<String>,
    pub reported_endpoint: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineJoinResponse {
    pub machine_id: String,
    pub pairing_code: String,
    pub machine_token: String,
    pub approved: bool,
    pub ca_cert_pem: String,
    pub node_cert_pem: String,
    pub node_key_pem: String,
    pub mesh_ip: String,
    pub mesh_prefix: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineSyncRequest {
    pub machine_id: String,
    pub machine_token: String,
    pub status: NodeStatus,
    pub lan_ip: Option<String>,
    pub wg_listen_port: u16,
    pub reported_endpoint: Option<String>,
    pub applied_fleet_rev: u64,
    pub rolled_back_on_boot: bool,
    #[serde(default)]
    pub kubeconfig_pem: Option<String>,
    #[serde(default)]
    pub wg_rx_bytes: u64,
    #[serde(default)]
    pub wg_tx_bytes: u64,
    #[serde(default)]
    pub wg_peers: usize,
    #[serde(default)]
    pub containers: Vec<MachineContainer>,
    #[serde(default)]
    pub logs: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub etcd_snapshots: Vec<EtcdSnapshotInfo>,
    #[serde(default)]
    pub completed_etcd_action_id: Option<String>,
    #[serde(default)]
    pub etcd_action_error: Option<String>,
    #[serde(default)]
    pub observe: Option<crate::observe::ObserveSnapshot>,
}

/// Fleet-dispatched embedded etcd management command executed by a cluster control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum EtcdClusterAction {
    Snapshot {
        request_id: String,
        #[serde(default)]
        name: Option<String>,
    },
    Restore {
        request_id: String,
        snapshot: String,
    },
    RemoveMember {
        request_id: String,
        node_name: String,
    },
}

impl EtcdClusterAction {
    pub fn request_id(&self) -> &str {
        match self {
            Self::Snapshot { request_id, .. }
            | Self::Restore { request_id, .. }
            | Self::RemoveMember { request_id, .. } => request_id,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClusterBackupRequest {
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterRestoreRequest {
    pub snapshot: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterBackupsResponse {
    pub cluster: String,
    pub snapshots: Vec<EtcdSnapshotInfo>,
    pub pending_action: Option<EtcdClusterAction>,
}

/// Signed/verified OS release bundle metadata served by `kiri-fleetd` for real A/B slot flashing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifact {
    pub image: String,
    pub arch: String,
    pub bundle_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    /// Optional offline Ed25519 signature (128-char hex) over `kiri-release-v1` canonical envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_ed25519: Option<String>,
    /// Optional 16-char hex signing key ID matching the Ed25519 key used to sign this release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineSyncResponse {
    pub approved: bool,
    pub revoked: bool,
    pub pairing_code: String,
    pub mesh_ip: String,
    pub mesh_prefix: u8,
    #[serde(default)]
    pub peers: Vec<MeshPeer>,
    pub desired_config_rev: u64,
    #[serde(default)]
    pub desired_config: Option<NodeConfig>,
    #[serde(default)]
    pub desired_upgrade: Option<String>,
    #[serde(default)]
    pub desired_upgrade_artifact: Option<ReleaseArtifact>,
    #[serde(default)]
    pub drain_before_reboot: bool,
    #[serde(default)]
    pub confirm_trial: bool,
    pub cluster_name: Option<String>,
    pub cluster_role: Option<ClusterRole>,
    #[serde(default)]
    pub pending_etcd_action: Option<EtcdClusterAction>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RolloutStatus {
    Running,
    Paused,
    Completed,
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RolloutNodeStatus {
    Waiting,
    Staging,
    Verifying,
    Done,
    RolledBack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutNodeProgress {
    pub machine_id: String,
    pub hostname: String,
    pub role: ClusterRole,
    pub status: RolloutNodeStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterRollout {
    pub from_image: String,
    pub target_image: String,
    pub started_by: String,
    pub started_epoch_secs: u64,
    pub status: RolloutStatus,
    pub pause_reason: Option<String>,
    pub nodes: Vec<RolloutNodeProgress>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiriCluster {
    pub name: String,
    pub control_plane: Vec<String>,
    pub workers: Vec<String>,
    pub containers_enabled: bool,
    pub k3s_enabled: bool,
    pub k3s_version: String,
    #[serde(default)]
    pub runtime_engine: Option<String>,
    pub desired_image: String,
    pub rollback_timeout_secs: u64,
    pub created_epoch_secs: u64,
    pub has_kubeconfig: bool,
    pub rollout: Option<ClusterRollout>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateClusterRequest {
    pub name: String,
    pub control_plane: Vec<String>,
    #[serde(default)]
    pub workers: Vec<String>,
    #[serde(default = "default_true")]
    pub containers_enabled: bool,
    #[serde(default = "default_true")]
    pub k3s_enabled: bool,
    #[serde(default = "default_k3s_ver")]
    pub k3s_version: String,
    #[serde(default = "default_rollback")]
    pub rollback_timeout_secs: u64,
    #[serde(default)]
    pub runtime_engine: Option<String>,
    /// Force embedded etcd (`--cluster-init`) even on a 1-node control plane so extra
    /// control planes can join later via `POST /api/v1/clusters/:name/join`.
    #[serde(default)]
    pub ha_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinClusterRequest {
    pub machine_id: String,
    #[serde(default = "default_worker_role")]
    pub role: ClusterRole,
}

fn default_worker_role() -> ClusterRole {
    ClusterRole::Worker
}

/// Team RBAC user token summary (plaintext token is shown only once on creation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamUserSummary {
    pub id: String,
    pub name: String,
    pub email: String,
    pub role: String,
    pub token_prefix: String,
    pub created_epoch_secs: u64,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default = "default_user_role")]
    pub role: String,
}

fn default_user_role() -> String {
    "operator".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserResponse {
    pub token: String,
    pub user: TeamUserSummary,
}

fn default_true() -> bool {
    true
}

fn default_k3s_ver() -> String {
    "v1.31.4+k3s1".into()
}

fn default_rollback() -> u64 {
    90
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeClusterRequest {
    pub target_image: String,
    #[serde(default)]
    pub started_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushMachineConfigRequest {
    pub config_toml: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub epoch_secs: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetOverview {
    pub fleet_name: String,
    pub controller_url: String,
    pub ca_fingerprint: String,
    pub mesh_cidr: String,
    pub total_machines: usize,
    pub pending_machines: usize,
    pub free_machines: usize,
    pub cluster_machines: usize,
    pub rolled_back_machines: usize,
    #[serde(default)]
    pub offline_machines: usize,
    pub total_clusters: usize,
    pub active_rollouts: usize,
    pub paused_rollouts: usize,
    pub latest_image: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportKiriConfigResponse {
    pub machine_id: String,
    pub hostname: String,
    pub addr: String,
    pub mesh_ip: String,
    pub ca_cert_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub kiri_config_toml: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_code_is_deterministic_and_formatted() {
        let a = pairing_code("km-1234567890abcdef", "dGVzdC1wdWJrZXk=");
        let b = pairing_code("km-1234567890abcdef", "dGVzdC1wdWJrZXk=");
        let c = pairing_code("km-0000000000000000", "dGVzdC1wdWJrZXk=");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 7);
        assert_eq!(a.as_bytes()[3], b'-');
        for (idx, ch) in a.bytes().enumerate() {
            if idx != 3 {
                assert!(PAIRING_ALPHABET.contains(&ch), "invalid char in {a}");
            }
        }
    }

    #[test]
    fn mesh_peer_and_sync_roundtrip() {
        let resp = MachineSyncResponse {
            approved: true,
            revoked: false,
            pairing_code: "4F7-K2Q".into(),
            mesh_ip: "10.100.0.10".into(),
            mesh_prefix: 16,
            peers: vec![MeshPeer {
                machine_id: "km-b".into(),
                hostname: "node-b".into(),
                wg_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                mesh_ip: "10.100.0.11".into(),
                endpoint: Some("192.168.77.11:51820".into()),
                allowed_ips: vec!["10.100.0.11/32".into()],
                keepalive_secs: 25,
            }],
            desired_config_rev: 3,
            desired_config: None,
            desired_upgrade: None,
            desired_upgrade_artifact: None,
            drain_before_reboot: false,
            confirm_trial: false,
            cluster_name: Some("prod".into()),
            cluster_role: Some(ClusterRole::ControlPlane),
            pending_etcd_action: None,
        };
        let raw = serde_json::to_string(&resp).unwrap();
        let back: MachineSyncResponse = serde_json::from_str(&raw).unwrap();
        assert_eq!(back.peers.len(), 1);
        assert_eq!(back.peers[0].mesh_ip, "10.100.0.11");
        assert_eq!(back.cluster_role, Some(ClusterRole::ControlPlane));
    }
}
