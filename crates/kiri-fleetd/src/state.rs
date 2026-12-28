//! Persistent transactional Fleet State Manager (`FleetStore`) backed by SQLite WAL
//! (`<data-dir>/fleet-state.db`) with automatic migration from legacy `fleet-state.json`
//! and an fsynced append-only `<data-dir>/audit.log`.

use crate::commands::NodeCommand;
use crate::db::{
    ClusterIndexRow, FleetDb, MachineIndexRow, SharedPkiRecord, StateWriteBatch, TokenIndexRow,
    UserIndexRow,
};
use crate::observe::{self, UnifiedAuditQuery};
use crate::oidc::{OidcConfig, OidcVerifier};
use kiri_node_config::{
    ConfigDiff, InterfaceConfig, KubernetesWorkload, NodeConfig, NodeMeta, SCHEMA_V1,
};
use kiri_node_proto::fleet::{
    AuditEvent, ClusterBackupRequest, ClusterBackupsResponse, ClusterRestoreRequest, ClusterRole,
    ClusterRollout, CreateClusterRequest, CreateTokenRequest, CreateTokenResponse,
    CreateUserRequest, CreateUserResponse, EtcdClusterAction, ExportKiriConfigResponse,
    FleetOverview, JoinClusterRequest, JoinTokenSummary, KiriCluster, KiriMachine, MachineEvent,
    MachineJoinRequest, MachineJoinResponse, MachineState, MachineSyncRequest, MachineSyncResponse,
    MeshPeer, ReleaseArtifact, RolloutNodeProgress, RolloutNodeStatus, RolloutStatus,
    TeamUserSummary, UpgradeClusterRequest, pairing_code, sha256_hex,
};
use kiri_node_proto::observe::{
    ObserveAlertsResponse, ObserveFlowsResponse, ObserveGpusResponse, ObserveMetricsResponse,
    ObserveOverviewResponse, SecurityAction, UnifiedAuditSearchResponse,
};
use kiri_node_proto::{ClientRole, EtcdSnapshotInfo, tls};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const MESH_CIDR: &str = "100.88.0.0/16";
pub const MESH_PREFIX: u8 = 16;
const OFFLINE_GRACE_SECS: u64 = 25;

fn effective_machine(m: &KiriMachine, now: u64) -> KiriMachine {
    let mut out = m.clone();
    let online = out.state != MachineState::Revoked
        && out.last_seen_epoch_secs > 0
        && now.saturating_sub(out.last_seen_epoch_secs) <= OFFLINE_GRACE_SECS;
    out.online = online;
    if !online
        && matches!(
            out.state,
            MachineState::Running | MachineState::Free | MachineState::Upgrading
        )
    {
        out.state = MachineState::Offline;
    }
    out
}
const DEFAULT_OS_IMAGE: &str = "Kiri Linux 0.2.0";

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
const MAX_AUDIT_IN_MEMORY: usize = 500;
const MAX_MACHINE_EVENTS: usize = 64;

#[derive(Debug, Error)]
pub enum FleetStoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Db(String),
    #[error("TLS/PKI error: {0}")]
    Tls(#[from] tls::TlsError),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("random generator error")]
    Random,
}

/// Configuration used to open or initialize a [`FleetStore`].
#[derive(Debug, Clone)]
pub struct FleetStoreConfig {
    pub data_dir: PathBuf,
    pub fleet_name: String,
    pub controller_url: String,
    pub extra_sans: Vec<String>,
    pub admin_token_override: Option<String>,
    /// Optional OS release artifact directory (`<dir>/<version>/<arch>/{manifest.json,bundle.tar.gz}`).
    pub releases_dir: Option<PathBuf>,
    /// Optional database URL (`postgres://...` / `postgresql://...` / `sqlite://...`).
    /// Defaults to embedded SQLite WAL at `<data-dir>/fleet-state.db` when `None`.
    pub database_url: Option<String>,
    /// Optional OIDC / SSO Bearer JWT verifier (Okta, GitHub Actions, Keycloak, Auth0, Google).
    pub oidc: Option<OidcConfig>,
}

/// Result returned when opening [`FleetStore`], including startup display info.
#[derive(Debug)]
pub struct FleetStartupInfo {
    pub store: Arc<FleetStore>,
    pub admin_token: String,
    pub admin_token_path: PathBuf,
    pub ca_fingerprint: String,
    pub controller_url: String,
    pub storage_backend: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredJoinToken {
    id: String,
    token_hash: String,
    prefix: String,
    label: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    auto_approve: bool,
    max_uses: u32,
    used_count: u32,
    created_epoch_secs: u64,
    expires_epoch_secs: u64,
    revoked: bool,
}

impl StoredJoinToken {
    fn summary(&self) -> JoinTokenSummary {
        JoinTokenSummary {
            id: self.id.clone(),
            prefix: self.prefix.clone(),
            label: self.label.clone(),
            labels: self.labels.clone(),
            auto_approve: self.auto_approve,
            max_uses: self.max_uses,
            used_count: self.used_count,
            created_epoch_secs: self.created_epoch_secs,
            expires_epoch_secs: self.expires_epoch_secs,
            revoked: self.revoked,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredMachine {
    pub(crate) machine: KiriMachine,
    token_hash: String,
    #[serde(default)]
    pub(crate) desired_config: Option<NodeConfig>,
    #[serde(default)]
    logs: BTreeMap<String, Vec<String>>,
    /// Public certificate last issued to this node (never its key). `None` for nodes that joined
    /// before the controller kept it.
    #[serde(default)]
    pub(crate) node_cert_pem: Option<String>,
    #[serde(default)]
    pub(crate) node_cert_rotated_at: Option<u64>,
    /// Strictly operator-assigned labels (from join tokens or admin actions). Never mutated by
    /// machine self-reported join labels or telemetry ingest, and used as the sole authoritative
    /// label source for Kiri Stacks placement constraints and secret routing.
    #[serde(default)]
    pub(crate) operator_labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredCluster {
    pub(crate) cluster: KiriCluster,
    k3s_token: String,
    #[serde(default)]
    kubeconfig_pem: Option<String>,
    #[serde(default)]
    pub(crate) etcd_snapshots: Vec<EtcdSnapshotInfo>,
    #[serde(default)]
    pub(crate) pending_etcd_action: Option<EtcdClusterAction>,
    #[serde(default)]
    pub(crate) last_etcd_action: Option<EtcdActionOutcome>,
}

impl StoredMachine {
    /// The config the controller last sent this node, or a minimal one when it never sent any.
    pub(crate) fn current_config(&self) -> NodeConfig {
        self.desired_config.clone().unwrap_or_else(|| NodeConfig {
            schema: SCHEMA_V1.to_string(),
            node: NodeMeta {
                hostname: self.machine.hostname.clone(),
                image: self.machine.os_image.clone(),
                rollback_timeout_secs: 90,
            },
            fleet: Default::default(),
            network: Default::default(),
            security: Default::default(),
            storage: Default::default(),
            workloads: Default::default(),
            observe: Default::default(),
            debug: Default::default(),
        })
    }
}

/// What the control plane reported for the last etcd action it finished.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct EtcdActionOutcome {
    pub(crate) action: EtcdClusterAction,
    pub(crate) error: Option<String>,
    pub(crate) finished_at: u64,
}

/// The certificate the HTTPS listener is serving.
#[derive(Debug, Clone)]
pub(crate) struct ServerCertInfo {
    pub(crate) cert_pem: String,
    /// Issued by an ACME CA, which renews it on its own schedule.
    pub(crate) acme: bool,
}

/// Role of an authenticated API principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TeamRole {
    Viewer,
    Operator,
    Admin,
}

impl TeamRole {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }
}

/// An authenticated API caller: the bootstrap root admin or a Team RBAC user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub name: String,
    pub role: TeamRole,
}

/// Persisted Team RBAC user. Only the SHA-256 hash of the API key is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TeamUserRecord {
    id: String,
    name: String,
    #[serde(default)]
    email: String,
    role: String,
    token_hash: String,
    token_prefix: String,
    created_epoch_secs: u64,
    #[serde(default)]
    revoked: bool,
}

impl TeamUserRecord {
    fn summary(&self) -> TeamUserSummary {
        TeamUserSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            email: self.email.clone(),
            role: self.role.clone(),
            token_prefix: self.token_prefix.clone(),
            created_epoch_secs: self.created_epoch_secs,
            revoked: self.revoked,
        }
    }
}

/// Lenient on-disk release manifest (`manifest.json`). `bundle_path` is always recomputed.
#[derive(Debug, Deserialize)]
struct ReleaseManifestFile {
    image: String,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    size_bytes: u64,
    #[serde(default)]
    signature_ed25519: Option<String>,
    #[serde(default)]
    signing_key_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct FleetStateData {
    fleet_name: String,
    next_mesh_host: u32,
    #[serde(default)]
    tokens: BTreeMap<String, StoredJoinToken>,
    #[serde(default)]
    pub(crate) machines: BTreeMap<String, StoredMachine>,
    #[serde(default)]
    pub(crate) clusters: BTreeMap<String, StoredCluster>,
    #[serde(default)]
    audit: Vec<AuditEvent>,
    #[serde(default)]
    users: Vec<TeamUserRecord>,
    /// Commands for nodes, oldest first, with what became of them.
    #[serde(default)]
    pub(crate) commands: Vec<NodeCommand>,
    #[serde(default)]
    pub(crate) server_cert_rotated_at: Option<u64>,
}

impl FleetStateData {
    fn new(fleet_name: String) -> Self {
        Self {
            fleet_name,
            next_mesh_host: 10,
            tokens: BTreeMap::new(),
            machines: BTreeMap::new(),
            clusters: BTreeMap::new(),
            audit: Vec::new(),
            users: Vec::new(),
            commands: Vec::new(),
            server_cert_rotated_at: None,
        }
    }
}

/// Thread-safe, crash-safe SQLite WAL / PostgreSQL HA control-plane state store for `kiri-fleetd`.
pub struct FleetStore {
    data_dir: PathBuf,
    db: FleetDb,
    local_rev: AtomicU64,
    audit_path: PathBuf,
    controller_url: String,
    ca_cert_pem: String,
    pub(crate) ca_key_pem: String,
    ca_fingerprint: String,
    server_sans: Vec<String>,
    server_cert: RwLock<ServerCertInfo>,
    tls_server_config: RwLock<Arc<ServerConfig>>,
    /// Handle to itself, for work that outlives a request.
    pub(crate) this: Weak<FleetStore>,
    /// TCP port of the mTLS node API (`kiri-initd`).
    pub(crate) node_api_port: AtomicU16,
    /// Nodes whose node API is being called right now.
    pub(crate) dispatching: Mutex<HashSet<String>>,
    boot_assets: Mutex<crate::netboot::BootAssetCache>,
    admin_token_hash: String,
    oidc: Option<OidcVerifier>,
    releases_dir: Option<PathBuf>,
    pub(crate) rng: SystemRandom,
    state: Mutex<FleetStateData>,
    stacks_rev: AtomicU64,
    stacks_state: Mutex<crate::stacks::StacksRuntimeState>,
}

impl fmt::Debug for FleetStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FleetStore")
            .field("data_dir", &self.data_dir)
            .field("controller_url", &self.controller_url)
            .field("ca_fingerprint", &self.ca_fingerprint)
            .finish_non_exhaustive()
    }
}

impl FleetStore {
    /// Opens an existing Fleet store in `cfg.data_dir` or initializes PKI, admin token,
    /// and empty state atomically on first run.
    pub fn open(cfg: FleetStoreConfig) -> Result<FleetStartupInfo, FleetStoreError> {
        fs::create_dir_all(&cfg.data_dir)?;
        let pki_dir = cfg.data_dir.join("pki");
        fs::create_dir_all(&pki_dir)?;

        let rng = SystemRandom::new();

        // Open persistence backend early so PostgreSQL replicas can coordinate shared PKI
        // (`kiri.ca_fp` + admin token hash) atomically via `fleet_pki` before binding TLS.
        let db_path = cfg.data_dir.join("fleet-state.db");
        let legacy_state_path = cfg.data_dir.join("fleet-state.json");
        let audit_path = cfg.data_dir.join("audit.log");
        let db = FleetDb::open_configured(db_path.clone(), cfg.database_url.as_deref())
            .map_err(FleetStoreError::Db)?;
        let storage_backend = db.backend_label();

        // Collect default + user-supplied SANs for the Fleet controller TLS cert.
        let sans = build_controller_sans(&cfg.controller_url, &cfg.extra_sans);

        let ca_cert_path = pki_dir.join("ca.crt");
        let ca_key_path = pki_dir.join("ca.key");
        let server_cert_path = pki_dir.join("server.crt");
        let server_key_path = pki_dir.join("server.key");

        // Admin bearer token (0600 on disk unless overridden via CLI flag).
        let admin_token_path = cfg.data_dir.join("admin.token");
        let admin_token = if let Some(tok) = cfg.admin_token_override {
            let trimmed = tok.trim().to_string();
            if trimmed.is_empty() {
                return Err(FleetStoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "admin token must not be empty",
                )));
            }
            trimmed
        } else if admin_token_path.exists() {
            fs::read_to_string(&admin_token_path)?.trim().to_string()
        } else {
            let generated = format!("kfa_{}", random_hex(&rng, 16)?);
            write_atomic_bytes(&admin_token_path, format!("{generated}\n").as_bytes(), true)?;
            generated
        };
        let mut admin_token_hash = sha256_hex(admin_token.as_bytes());

        let (ca_cert_pem, ca_key_pem, server_cert_pem, server_key_pem) = if db.is_postgres() {
            // Prepare candidate Root CA (local if present, otherwise fresh) and atomically
            // coordinate the authoritative Fleet Root CA + admin token hash in PostgreSQL.
            let (cand_ca_cert, cand_ca_key) = if ca_cert_path.exists() && ca_key_path.exists() {
                (
                    fs::read_to_string(&ca_cert_path)?,
                    fs::read_to_string(&ca_key_path)?,
                )
            } else {
                let bundle = tls::PkiBundle::generate("kiri-fleetd", &sans)?;
                (bundle.ca_cert_pem, bundle.ca_key_pem)
            };
            let shared = db
                .load_or_init_shared_pki(&SharedPkiRecord {
                    ca_cert_pem: cand_ca_cert,
                    ca_key_pem: cand_ca_key,
                    admin_token_hash: admin_token_hash.clone(),
                })
                .map_err(FleetStoreError::Db)?;
            admin_token_hash = shared.admin_token_hash;
            write_atomic_bytes(&ca_cert_path, shared.ca_cert_pem.as_bytes(), false)?;
            write_atomic_bytes(&ca_key_path, shared.ca_key_pem.as_bytes(), true)?;
            // Issue a replica-local server leaf cert signed by the shared Fleet Root CA.
            let (srv_cert, srv_key) = tls::issue_node_cert(
                &shared.ca_cert_pem,
                &shared.ca_key_pem,
                "kiri-fleetd",
                &sans,
            )?;
            write_atomic_bytes(&server_cert_path, srv_cert.as_bytes(), false)?;
            write_atomic_bytes(&server_key_path, srv_key.as_bytes(), true)?;
            (shared.ca_cert_pem, shared.ca_key_pem, srv_cert, srv_key)
        } else if ca_cert_path.exists() && ca_key_path.exists() {
            let ca_cert = fs::read_to_string(&ca_cert_path)?;
            let ca_key = fs::read_to_string(&ca_key_path)?;
            let (srv_cert, srv_key) = if server_cert_path.exists()
                && server_key_path.exists()
                && cfg.extra_sans.is_empty()
            {
                (
                    fs::read_to_string(&server_cert_path)?,
                    fs::read_to_string(&server_key_path)?,
                )
            } else {
                let (cert, key) = tls::issue_node_cert(&ca_cert, &ca_key, "kiri-fleetd", &sans)?;
                write_atomic_bytes(&server_cert_path, cert.as_bytes(), false)?;
                write_atomic_bytes(&server_key_path, key.as_bytes(), true)?;
                (cert, key)
            };
            (ca_cert, ca_key, srv_cert, srv_key)
        } else {
            let bundle = tls::PkiBundle::generate("kiri-fleetd", &sans)?;
            write_atomic_bytes(&ca_cert_path, bundle.ca_cert_pem.as_bytes(), false)?;
            write_atomic_bytes(&ca_key_path, bundle.ca_key_pem.as_bytes(), true)?;
            write_atomic_bytes(&server_cert_path, bundle.node_cert_pem.as_bytes(), false)?;
            write_atomic_bytes(&server_key_path, bundle.node_key_pem.as_bytes(), true)?;
            (
                bundle.ca_cert_pem,
                bundle.ca_key_pem,
                bundle.node_cert_pem,
                bundle.node_key_pem,
            )
        };

        let ca_fingerprint = tls::ca_fingerprint_sha256(&ca_cert_pem)?;
        let tls_server_config =
            tls::server_config_tls_only_from_pem(&ca_cert_pem, &server_cert_pem, &server_key_pem)?;

        let (initial_rev, mut state_data, needs_initial_persist) =
            if let Some((rev, raw)) = db.load_snapshot_with_rev().map_err(FleetStoreError::Db)? {
                (rev, serde_json::from_str::<FleetStateData>(&raw)?, false)
            } else if db.is_postgres() && db_path.exists() {
                // Seamlessly migrate existing local SQLite WAL state into an empty PostgreSQL backend.
                let data = if let Ok(local_db) = FleetDb::open(db_path)
                    && let Ok(Some(raw)) = local_db.load_snapshot_json()
                {
                    serde_json::from_str::<FleetStateData>(&raw)?
                } else if legacy_state_path.exists() {
                    let raw = fs::read_to_string(&legacy_state_path)?;
                    serde_json::from_str::<FleetStateData>(&raw)?
                } else {
                    FleetStateData::new(cfg.fleet_name.clone())
                };
                (0, data, true)
            } else if legacy_state_path.exists() {
                let raw = fs::read_to_string(&legacy_state_path)?;
                (0, serde_json::from_str::<FleetStateData>(&raw)?, true)
            } else {
                (0, FleetStateData::new(cfg.fleet_name.clone()), true)
            };
        let name_changed =
            !cfg.fleet_name.trim().is_empty() && state_data.fleet_name != cfg.fleet_name;
        if name_changed {
            state_data.fleet_name = cfg.fleet_name;
        }

        // If an ACME-issued certificate exists on disk, prefer it for the HTTPS server config.
        let acme_cert_path = pki_dir.join("acme-server.crt");
        let acme_key_path = pki_dir.join("acme-server.key");
        let acme = fs::read_to_string(&acme_cert_path)
            .ok()
            .zip(fs::read_to_string(&acme_key_path).ok())
            .and_then(|(cert, key)| {
                let config = tls::server_config_tls_chain_from_pem(&cert, &key).ok()?;
                Some((
                    config,
                    ServerCertInfo {
                        cert_pem: cert,
                        acme: true,
                    },
                ))
            });
        let (active_tls_config, server_cert) = acme.unwrap_or((
            tls_server_config,
            ServerCertInfo {
                cert_pem: server_cert_pem,
                acme: false,
            },
        ));

        let (initial_stacks_rev, stacks_data) =
            match db.load_stacks_with_rev().map_err(FleetStoreError::Db)? {
                Some((rev, raw)) => (
                    rev,
                    serde_json::from_str::<crate::stacks::StacksRuntimeState>(&raw)?,
                ),
                None => (0, crate::stacks::StacksRuntimeState::default()),
            };

        let store = Arc::new_cyclic(|this| Self {
            data_dir: cfg.data_dir,
            db,
            local_rev: AtomicU64::new(initial_rev),
            audit_path,
            controller_url: cfg.controller_url.trim_end_matches('/').to_string(),
            ca_cert_pem,
            ca_key_pem,
            ca_fingerprint: ca_fingerprint.clone(),
            server_sans: sans,
            server_cert: RwLock::new(server_cert),
            tls_server_config: RwLock::new(active_tls_config),
            this: this.clone(),
            node_api_port: AtomicU16::new(crate::commands::NODE_API_PORT),
            dispatching: Mutex::new(HashSet::new()),
            boot_assets: Mutex::default(),
            admin_token_hash,
            oidc: cfg.oidc.map(OidcVerifier::new),
            releases_dir: cfg.releases_dir,
            rng,
            state: Mutex::new(state_data),
            stacks_rev: AtomicU64::new(initial_stacks_rev),
            stacks_state: Mutex::new(stacks_data),
        });

        // Commit initial (or migrated legacy JSON / renamed) state immediately.
        if needs_initial_persist || name_changed {
            let guard = store.state.lock().unwrap_or_else(PoisonError::into_inner);
            store.persist_locked(&guard)?;
        }
        // Bump manager epoch atomically via CAS on `stacks_snapshot` and propagate any DB error
        // so a restarting controller never runs with a stale epoch after a failed write.
        store
            .update_stacks_cas(|s| Ok((s.bump_epoch_on_restart(), ())))
            .map_err(|(_, msg)| FleetStoreError::Db(msg))?;

        Ok(FleetStartupInfo {
            controller_url: store.controller_url.clone(),
            store,
            admin_token,
            admin_token_path,
            ca_fingerprint,
            storage_backend,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn db_journal_mode(&self) -> Result<String, String> {
        self.db.journal_mode()
    }

    pub fn tls_server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(
            &self
                .tls_server_config
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Hot-reloads the live HTTPS server certificate and private key (used by ACME renewal).
    pub fn swap_tls_cert_pem(&self, cert_pem: &str, key_pem: &str) -> Result<(), String> {
        let next = tls::server_config_tls_chain_from_pem(cert_pem, key_pem)
            .map_err(|e| format!("invalid TLS cert/key PEM: {e}"))?;
        self.install_server_cert(next, cert_pem, true);
        Ok(())
    }

    fn install_server_cert(&self, config: Arc<ServerConfig>, cert_pem: &str, acme: bool) {
        *self
            .tls_server_config
            .write()
            .unwrap_or_else(PoisonError::into_inner) = config;
        *self
            .server_cert
            .write()
            .unwrap_or_else(PoisonError::into_inner) = ServerCertInfo {
            cert_pem: cert_pem.to_string(),
            acme,
        };
    }

    pub(crate) fn server_cert(&self) -> ServerCertInfo {
        self.server_cert
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Signs a new certificate for the HTTPS listener with the fleet CA and starts serving it.
    /// Connections that are already open keep the old one.
    pub(crate) fn rotate_server_cert(&self, actor: &str) -> Result<(), (u16, String)> {
        if self.server_cert().acme {
            return Err((
                409,
                "the controller certificate comes from ACME, which renews it by itself".into(),
            ));
        }
        let fail = |e: String| {
            (
                500,
                format!("failed to renew the controller certificate: {e}"),
            )
        };
        let mut data = self.lock_state();
        let (cert, key) = tls::issue_node_cert(
            &self.ca_cert_pem,
            &self.ca_key_pem,
            "kiri-fleetd",
            &self.server_sans,
        )
        .map_err(|e| fail(e.to_string()))?;
        let config = tls::server_config_tls_only_from_pem(&self.ca_cert_pem, &cert, &key)
            .map_err(|e| fail(e.to_string()))?;
        let pki = self.data_dir.join("pki");
        write_atomic_bytes(&pki.join("server.key"), key.as_bytes(), true)
            .map_err(|e| fail(e.to_string()))?;
        write_atomic_bytes(&pki.join("server.crt"), cert.as_bytes(), false)
            .map_err(|e| fail(e.to_string()))?;
        self.install_server_cert(config, &cert, false);
        data.server_cert_rotated_at = Some(now_epoch_secs());
        self.append_audit_locked(
            &mut data,
            actor,
            "CERT_ROTATE",
            "cert-cp-server",
            "Signed and installed a new controller certificate",
        );
        self.persist_locked(&data).map_err(|e| fail(e.to_string()))
    }

    /// Signs a node certificate naming the hostname, machine ID, mesh IP and LAN IP. Returns (cert, key).
    pub(crate) fn issue_machine_cert(
        &self,
        machine_id: &str,
        hostname: &str,
        mesh_ip: &str,
        lan_ip: Option<&str>,
    ) -> Result<(String, String), (u16, String)> {
        let mut sans = vec![
            hostname.to_string(),
            machine_id.to_string(),
            mesh_ip.to_string(),
            "127.0.0.1".to_string(),
            "10.0.2.15".to_string(),
        ];
        if let Some(lan) = lan_ip.map(str::trim).filter(|s| !s.is_empty()) {
            sans.push(lan.to_string());
        }
        tls::issue_node_cert(&self.ca_cert_pem, &self.ca_key_pem, hostname, &sans)
            .map_err(|e| (500, format!("failed to mint machine certificate: {e}")))
    }

    pub(crate) fn releases_dir(&self) -> Option<&Path> {
        self.releases_dir.as_deref()
    }

    /// Kernel or initramfs of the newest staged release.
    pub(crate) fn boot_asset(&self, arch: &str, file: &'static str) -> Result<Vec<u8>, String> {
        let dir = self
            .releases_dir()
            .ok_or("no releases directory is configured")?;
        self.boot_assets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .load(dir, arch, file)
    }

    pub fn controller_url(&self) -> &str {
        &self.controller_url
    }

    pub fn ca_fingerprint(&self) -> &str {
        &self.ca_fingerprint
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub(crate) fn db(&self) -> &FleetDb {
        &self.db
    }

    pub(crate) fn random_hex_string(&self, num_bytes: usize) -> Result<String, (u16, String)> {
        random_hex(&self.rng, num_bytes).map_err(|_| (500, "random generator failure".into()))
    }

    /// Appends an audit event to SQLite, `audit.log`, and the in-memory ring buffer.
    pub fn record_audit(&self, actor: &str, action: &str, target: &str, detail: impl Into<String>) {
        let mut data = self.lock_state();
        self.append_audit_locked(&mut data, actor, action, target, detail);
    }

    /// Constant-time verification of the admin bearer token.
    pub fn verify_admin_token(&self, candidate: &str) -> bool {
        let candidate_hash = sha256_hex(candidate.as_bytes());
        ct_eq(candidate_hash.as_bytes(), self.admin_token_hash.as_bytes())
    }

    /// Resolves a bearer token to a [`Principal`]: the bootstrap root admin token (`kfa_...`),
    /// any non-revoked Team user key (`kfu_...`) whose SHA-256 hash matches, or (when configured)
    /// a verified OIDC/JWKS SSO Bearer JWT.
    pub fn authenticate_bearer(&self, candidate: &str) -> Option<Principal> {
        let candidate_hash = sha256_hex(candidate.as_bytes());
        if ct_eq(candidate_hash.as_bytes(), self.admin_token_hash.as_bytes()) {
            return Some(Principal {
                name: "admin".into(),
                role: TeamRole::Admin,
            });
        }
        {
            let data = self.lock_state();
            let mut found = None;
            for user in &data.users {
                // Compare every record so timing does not reveal which hash matched.
                if ct_eq(candidate_hash.as_bytes(), user.token_hash.as_bytes()) && !user.revoked {
                    found = TeamRole::parse(&user.role).map(|role| Principal {
                        name: user.name.clone(),
                        role,
                    });
                }
            }
            if found.is_some() {
                return found;
            }
        }
        if let Some(ref oidc) = self.oidc
            && candidate.bytes().filter(|&b| b == b'.').count() == 2
        {
            return oidc.verify_jwt(candidate).ok();
        }
        None
    }

    /// Verifies a machine credential (`machine_id` + bearer `machine_token`) without side effects.
    pub fn verify_machine_credentials(&self, machine_id: &str, machine_token: &str) -> bool {
        let incoming_hash = sha256_hex(machine_token.as_bytes());
        let data = self.lock_state();
        data.machines.get(machine_id).is_some_and(|stored| {
            stored.machine.state != MachineState::Revoked
                && ct_eq(stored.token_hash.as_bytes(), incoming_hash.as_bytes())
        })
    }

    /// True if `machine_id` exists in Fleet, has been approved, and has not been revoked/rejected.
    pub fn is_machine_approved_active(&self, machine_id: &str) -> bool {
        let data = self.lock_state();
        data.machines.get(machine_id).is_some_and(|stored| {
            !matches!(
                stored.machine.state,
                MachineState::Pending | MachineState::Revoked
            )
        })
    }

    // ---------------------------------------------------------------------
    // Team RBAC users
    // ---------------------------------------------------------------------

    pub fn list_users(&self) -> Vec<TeamUserSummary> {
        let data = self.lock_state();
        data.users.iter().map(TeamUserRecord::summary).collect()
    }

    pub fn create_user(
        &self,
        req: CreateUserRequest,
        actor: &str,
    ) -> Result<CreateUserResponse, (u16, String)> {
        let name = req.name.trim().to_string();
        if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
            return Err((400, "user name must be 1-64 printable characters".into()));
        }
        let email = req.email.trim().to_string();
        if email.chars().count() > 254 || email.chars().any(char::is_control) {
            return Err((400, "user email is invalid".into()));
        }
        let role = req.role.trim().to_ascii_lowercase();
        if TeamRole::parse(&role).is_none() {
            return Err((400, "role must be one of: admin, operator, viewer".into()));
        }
        let id = format!(
            "usr_{}",
            random_hex(&self.rng, 6).map_err(|e| (500, e.to_string()))?
        );
        let token = format!(
            "kfu_{}",
            random_hex(&self.rng, 24).map_err(|e| (500, e.to_string()))?
        );
        let record = TeamUserRecord {
            id: id.clone(),
            name: name.clone(),
            email,
            role: role.clone(),
            token_hash: sha256_hex(token.as_bytes()),
            token_prefix: token.chars().take(8).collect(),
            created_epoch_secs: now_epoch_secs(),
            revoked: false,
        };
        let summary = record.summary();
        let mut data = self.lock_state();
        data.users.push(record);
        self.append_audit_locked(
            &mut data,
            actor,
            "USER_CREATE",
            &id,
            format!("Created {role} user {name}"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(CreateUserResponse {
            token,
            user: summary,
        })
    }

    pub fn revoke_user(&self, id: &str, actor: &str) -> Result<TeamUserSummary, (u16, String)> {
        let mut data = self.lock_state();
        let Some(user) = data.users.iter_mut().find(|u| u.id == id) else {
            return Err((404, format!("user '{id}' not found")));
        };
        user.revoked = true;
        let summary = user.summary();
        self.append_audit_locked(
            &mut data,
            actor,
            "USER_REVOKE",
            id,
            format!("Revoked {} user {}", summary.role, summary.name),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(summary)
    }

    // ---------------------------------------------------------------------
    // OS release artifacts
    // ---------------------------------------------------------------------

    /// Locates `<releases_dir>/<tag>/<arch>/` trying arch aliases (`amd64`/`x86_64`, `arm64`/`aarch64`).
    fn release_dir(&self, tag: &str, arch: &str) -> Option<(PathBuf, String)> {
        let root = self.releases_dir.as_ref()?;
        if !is_safe_path_component(tag) || !is_safe_path_component(arch) {
            return None;
        }
        arch_candidates(arch).into_iter().find_map(|cand| {
            let dir = root.join(tag).join(&cand);
            dir.join("manifest.json").is_file().then_some((dir, cand))
        })
    }

    /// Reads a release manifest and checks that the bundle exists; `None` when unavailable.
    pub fn release_artifact(&self, tag: &str, arch: &str) -> Option<ReleaseArtifact> {
        let (dir, found_arch) = self.release_dir(tag, arch)?;
        let raw = fs::read_to_string(dir.join("manifest.json")).ok()?;
        let manifest: ReleaseManifestFile = serde_json::from_str(&raw).ok()?;
        let bundle_len = fs::metadata(dir.join("bundle.tar.gz"))
            .ok()
            .filter(|m| m.is_file())?
            .len();
        let sha256 = manifest.sha256.trim().to_ascii_lowercase();
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let size_bytes = if manifest.size_bytes == 0 {
            bundle_len
        } else {
            manifest.size_bytes
        };
        let arch_name = if manifest.arch.trim().is_empty() {
            found_arch
        } else {
            manifest.arch.trim().to_string()
        };
        let signature_ed25519 = manifest
            .signature_ed25519
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                fs::read_to_string(dir.join("bundle.tar.gz.sig"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        let signing_key_id = manifest
            .signing_key_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Some(ReleaseArtifact {
            image: manifest.image,
            bundle_path: format!("/v1/releases/{tag}/{arch}/bundle.tar.gz"),
            arch: arch_name,
            sha256,
            size_bytes,
            signature_ed25519,
            signing_key_id,
        })
    }

    /// Resolves the target image string (e.g. `Kiri Linux 0.2.1`) to its release for `arch`.
    pub fn release_for_image(&self, image: &str, arch: &str) -> Option<ReleaseArtifact> {
        let tag = release_tag_from_image(image)?;
        let mut art = self.release_artifact(&tag, arch)?;
        // Preserve the exact signed manifest image string when signed; otherwise mirror the requested target.
        if art.signature_ed25519.is_none() || art.image.trim().is_empty() {
            art.image = image.to_string();
        }
        Some(art)
    }

    /// Path to a release bundle for streaming, or `None` (traversal-safe).
    pub fn release_bundle_file(&self, tag: &str, arch: &str) -> Option<PathBuf> {
        let (dir, _) = self.release_dir(tag, arch)?;
        let path = dir.join("bundle.tar.gz");
        path.is_file().then_some(path)
    }

    /// Scans `releases_dir` for every `<version>/<arch>` release with a valid manifest and bundle.
    pub fn list_releases(&self) -> Vec<ReleaseArtifact> {
        let Some(root) = &self.releases_dir else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let Ok(versions) = fs::read_dir(root) else {
            return out;
        };
        for v in versions.flatten() {
            let Some(tag) = v.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !is_safe_path_component(&tag) || !v.path().is_dir() {
                continue;
            }
            let Ok(arches) = fs::read_dir(v.path()) else {
                continue;
            };
            for a in arches.flatten() {
                let Some(arch) = a.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if !is_safe_path_component(&arch) {
                    continue;
                }
                if let Some(art) = self.release_artifact(&tag, &arch) {
                    out.push(art);
                }
            }
        }
        out.sort_by(|a, b| (&b.image, &a.arch).cmp(&(&a.image, &b.arch)));
        out
    }

    pub(crate) fn lock_state(&self) -> std::sync::MutexGuard<'_, FleetStateData> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if self.db.is_postgres() {
            self.sync_from_db_if_stale(&mut guard);
        }
        guard
    }

    fn sync_from_db_if_stale(&self, data: &mut FleetStateData) {
        let local = self.local_rev.load(Ordering::Acquire);
        if let Ok(remote_rev) = self.db.current_rev()
            && remote_rev > local
            && let Ok(Some((loaded_rev, raw))) = self.db.load_snapshot_with_rev()
            && let Ok(fresh) = serde_json::from_str::<FleetStateData>(&raw)
        {
            *data = fresh;
            self.local_rev.store(loaded_rev, Ordering::Release);
        }
    }

    pub(crate) fn lock_stacks(
        &self,
    ) -> std::sync::MutexGuard<'_, crate::stacks::StacksRuntimeState> {
        let mut guard = self
            .stacks_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.db.is_postgres() {
            self.sync_stacks_from_db_if_stale(&mut guard);
        }
        guard
    }

    fn sync_stacks_from_db_if_stale(&self, stacks: &mut crate::stacks::StacksRuntimeState) {
        let local = self.stacks_rev.load(Ordering::Acquire);
        if let Ok(remote_rev) = self.db.current_stacks_rev()
            && remote_rev > local
            && let Ok(Some((loaded_rev, raw))) = self.db.load_stacks_with_rev()
            && let Ok(fresh) = serde_json::from_str::<crate::stacks::StacksRuntimeState>(&raw)
        {
            *stacks = fresh;
            self.stacks_rev.store(loaded_rev, Ordering::Release);
        }
    }

    fn force_sync_stacks_from_db_locked(&self, stacks: &mut crate::stacks::StacksRuntimeState) {
        if let Ok(Some((loaded_rev, raw))) = self.db.load_stacks_with_rev()
            && let Ok(fresh) = serde_json::from_str::<crate::stacks::StacksRuntimeState>(&raw)
        {
            *stacks = fresh;
            self.stacks_rev.store(loaded_rev, Ordering::Release);
        }
    }

    /// Executes a transactional read-modify-write against `stacks_snapshot` using compare-and-swap
    /// on `stacks_snapshot.rev`. Completely isolated from `fleet_snapshot`, so ordinary Fleet
    /// mutations and concurrent Stacks writes across PostgreSQL HA replicas never overwrite each
    /// other. Returns HTTP 409 Conflict if retries are exhausted.
    pub(crate) fn update_stacks_cas<T>(
        &self,
        mut f: impl FnMut(&mut crate::stacks::StacksRuntimeState) -> Result<(bool, T), (u16, String)>,
    ) -> Result<T, (u16, String)> {
        self.update_stacks_cas_audited(|stacks| {
            let (changed, val) = f(stacks)?;
            Ok((changed, None, val))
        })
    }

    /// Executes a transactional read-modify-write against `stacks_snapshot` and atomically commits
    /// an optional [`AuditEvent`] into `audit_events` inside the exact same DB transaction.
    pub(crate) fn update_stacks_cas_audited<T>(
        &self,
        mut f: impl FnMut(
            &mut crate::stacks::StacksRuntimeState,
        ) -> Result<(bool, Option<AuditEvent>, T), (u16, String)>,
    ) -> Result<T, (u16, String)> {
        const MAX_CAS_RETRIES: usize = 16;
        for attempt in 0..MAX_CAS_RETRIES {
            let mut guard = self.lock_stacks();
            let expected_rev = self.stacks_rev.load(Ordering::Acquire);
            let mut next = guard.clone();
            let (changed, audit_ev, val) = f(&mut next)?;
            if !changed {
                return Ok(val);
            }
            let payload_json = serde_json::to_string(&next)
                .map_err(|e| (500, format!("failed to serialize stacks state: {e}")))?;
            match self
                .db
                .save_stacks_cas(expected_rev, &payload_json, audit_ev.as_ref())
            {
                Ok(new_rev) => {
                    *guard = next;
                    self.stacks_rev.store(new_rev, Ordering::Release);
                    drop(guard);
                    if let Some(ev) = audit_ev {
                        if let Ok(line) = serde_json::to_string(&ev) {
                            let _ = append_fsync_line(&self.audit_path, &line);
                        }
                        let mut data = self.lock_state();
                        data.audit.push(ev);
                        if data.audit.len() > MAX_AUDIT_IN_MEMORY {
                            let excess = data.audit.len() - MAX_AUDIT_IN_MEMORY;
                            data.audit.drain(0..excess);
                        }
                    }
                    return Ok(val);
                }
                Err(msg) if msg.contains(crate::db::PG_CAS_CONFLICT) => {
                    if attempt + 1 < MAX_CAS_RETRIES {
                        self.force_sync_stacks_from_db_locked(&mut guard);
                        drop(guard);
                        std::thread::yield_now();
                    }
                }
                Err(err) => {
                    return Err((500, format!("failed to persist stacks state: {err}")));
                }
            }
        }
        Err((
            409,
            "concurrent stacks state update conflict; retry request".to_owned(),
        ))
    }

    pub(crate) fn persist_locked(&self, data: &FleetStateData) -> Result<(), FleetStoreError> {
        self.persist_locked_with(data, |_| Ok(()))
    }

    fn persist_locked_with(
        &self,
        data: &FleetStateData,
        related: impl FnOnce(Option<&rusqlite::Connection>) -> Result<(), String>,
    ) -> Result<(), FleetStoreError> {
        let snapshot_json = serde_json::to_string(data)?;
        let machines: Vec<MachineIndexRow> = data
            .machines
            .values()
            .map(|s| MachineIndexRow {
                id: s.machine.id.clone(),
                hostname: s.machine.hostname.clone(),
                state: format!("{:?}", s.machine.state).to_ascii_lowercase(),
                cluster: s.machine.cluster.clone(),
                role: s.machine.role.map(|r| r.as_str().to_string()),
                mesh_ip: s.machine.mesh_ip.clone(),
                last_seen_epoch_secs: s.machine.last_seen_epoch_secs,
            })
            .collect();
        let clusters: Vec<ClusterIndexRow> = data
            .clusters
            .values()
            .map(|s| ClusterIndexRow {
                name: s.cluster.name.clone(),
                desired_image: s.cluster.desired_image.clone(),
                k3s_enabled: s.cluster.k3s_enabled,
                control_plane_count: s.cluster.control_plane.len(),
                worker_count: s.cluster.workers.len(),
            })
            .collect();
        let tokens: Vec<TokenIndexRow> = data
            .tokens
            .values()
            .map(|t| TokenIndexRow {
                id: t.id.clone(),
                prefix: t.prefix.clone(),
                revoked: t.revoked,
                expires_epoch_secs: t.expires_epoch_secs,
            })
            .collect();
        let users: Vec<UserIndexRow> = data
            .users
            .iter()
            .map(|u| UserIndexRow {
                id: u.id.clone(),
                name: u.name.clone(),
                role: u.role.clone(),
                revoked: u.revoked,
            })
            .collect();

        let new_rev = self
            .db
            .save_state_with(
                &StateWriteBatch {
                    fleet_name: &data.fleet_name,
                    next_mesh_host: data.next_mesh_host,
                    snapshot_json: &snapshot_json,
                    machines: &machines,
                    clusters: &clusters,
                    tokens: &tokens,
                    users: &users,
                },
                related,
            )
            .map_err(FleetStoreError::Db)?;
        self.local_rev.store(new_rev, Ordering::Release);
        Ok(())
    }

    /// Keep the previous in-memory snapshot live until the transaction commits. A failed
    /// write must leave the next check-in free to retry the same change.
    pub(crate) fn commit_staged(
        &self,
        current: &mut FleetStateData,
        mut next: FleetStateData,
        events: &[AuditEvent],
        related: impl FnOnce(Option<&rusqlite::Connection>) -> Result<(), String>,
    ) -> Result<(), (u16, String)> {
        next.audit.extend_from_slice(events);
        next.audit
            .drain(..next.audit.len().saturating_sub(MAX_AUDIT_IN_MEMORY));
        self.persist_locked_with(&next, |conn| {
            related(conn)?;
            if let Some(conn) = conn {
                for event in events {
                    FleetDb::insert_audit_sqlite(conn, event)?;
                }
            }
            Ok(())
        })
        .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        *current = next;
        for event in events {
            if self.db.is_postgres() {
                let _ = self.db.append_audit(event);
            }
            if let Ok(line) = serde_json::to_string(event) {
                let _ = append_fsync_line(&self.audit_path, &line);
            }
        }
        Ok(())
    }

    pub(crate) fn append_audit_locked(
        &self,
        data: &mut FleetStateData,
        actor: &str,
        action: &str,
        target: &str,
        detail: impl Into<String>,
    ) {
        let ev = AuditEvent {
            epoch_secs: now_epoch_secs(),
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            detail: detail.into(),
        };
        let _ = self.db.append_audit(&ev);
        if let Ok(line) = serde_json::to_string(&ev) {
            let _ = append_fsync_line(&self.audit_path, &line);
        }
        data.audit.push(ev);
        if data.audit.len() > MAX_AUDIT_IN_MEMORY {
            let excess = data.audit.len() - MAX_AUDIT_IN_MEMORY;
            data.audit.drain(0..excess);
        }
    }

    // ---------------------------------------------------------------------
    // Overview & Audit
    // ---------------------------------------------------------------------

    pub fn overview(&self) -> FleetOverview {
        let now = now_epoch_secs();
        let data = self.lock_state();
        let total_machines = data.machines.len();
        let mut pending_machines = 0usize;
        let mut free_machines = 0usize;
        let mut cluster_machines = 0usize;
        let mut rolled_back_machines = 0usize;
        let mut offline_machines = 0usize;
        let mut latest_image: Option<String> = None;

        for stored in data.machines.values() {
            let eff = effective_machine(&stored.machine, now);
            if !eff.online && eff.state != MachineState::Revoked {
                offline_machines += 1;
            }
            match eff.state {
                MachineState::Pending => pending_machines += 1,
                MachineState::Free => free_machines += 1,
                MachineState::RolledBack => {
                    rolled_back_machines += 1;
                    if eff.cluster.is_some() {
                        cluster_machines += 1;
                    }
                }
                MachineState::Running | MachineState::Upgrading | MachineState::Offline => {
                    if eff.cluster.is_some() {
                        cluster_machines += 1;
                    }
                }
                MachineState::Revoked => {}
            }
            if !eff.os_image.is_empty() {
                match &latest_image {
                    None => latest_image = Some(eff.os_image.clone()),
                    Some(cur) if eff.os_image > *cur => {
                        latest_image = Some(eff.os_image.clone());
                    }
                    _ => {}
                }
            }
        }

        let mut active_rollouts = 0usize;
        let mut paused_rollouts = 0usize;
        for c in data.clusters.values() {
            if let Some(ro) = &c.cluster.rollout {
                match ro.status {
                    RolloutStatus::Running => active_rollouts += 1,
                    RolloutStatus::Paused => paused_rollouts += 1,
                    RolloutStatus::Completed | RolloutStatus::Aborted => {}
                }
            }
        }

        FleetOverview {
            fleet_name: data.fleet_name.clone(),
            controller_url: self.controller_url.clone(),
            ca_fingerprint: self.ca_fingerprint.clone(),
            mesh_cidr: MESH_CIDR.to_string(),
            total_machines,
            pending_machines,
            free_machines,
            cluster_machines,
            rolled_back_machines,
            offline_machines,
            total_clusters: data.clusters.len(),
            active_rollouts,
            paused_rollouts,
            latest_image: latest_image.unwrap_or_else(|| DEFAULT_OS_IMAGE.to_string()),
        }
    }

    pub fn list_audit(&self) -> Vec<AuditEvent> {
        if let Ok(mut rows) = self.db.recent_audit(MAX_AUDIT_IN_MEMORY)
            && !rows.is_empty()
        {
            rows.reverse();
            return rows;
        }
        let data = self.lock_state();
        let mut out = data.audit.clone();
        out.reverse();
        out
    }

    // ---------------------------------------------------------------------
    // Observe & Runtime Security
    // ---------------------------------------------------------------------

    pub fn observe_overview(&self) -> Result<ObserveOverviewResponse, (u16, String)> {
        let total_machines = {
            let data = self.lock_state();
            data.machines.len()
        };
        let latest_machines = self
            .db
            .latest_machine_observe_status()
            .map_err(|e| (500, format!("query observe status: {e}")))?;
        let latest_gpus = self
            .db
            .latest_observe_gpus()
            .map_err(|e| (500, format!("query observe gpus: {e}")))?;
        let alerts = self
            .db
            .query_observe_alerts(None, None, None, false, 10_000)
            .map_err(|e| (500, format!("query observe alerts: {e}")))?;
        let fleet_audit_count = self
            .db
            .count_audit_events()
            .map_err(|e| (500, format!("count audit events: {e}")))?;
        Ok(observe::build_overview(
            total_machines,
            &latest_machines,
            &latest_gpus,
            &alerts,
            fleet_audit_count,
        ))
    }

    pub fn observe_metrics(
        &self,
        machine: Option<&str>,
        since: Option<u64>,
        limit: usize,
    ) -> Result<ObserveMetricsResponse, (u16, String)> {
        let points = self
            .db
            .query_observe_metrics(machine, since, limit)
            .map_err(|e| (500, format!("query observe metrics: {e}")))?;
        Ok(ObserveMetricsResponse { points })
    }

    pub fn observe_flows(
        &self,
        machine: Option<&str>,
        proto: Option<&str>,
        verdict: Option<&str>,
        q: Option<&str>,
        since: Option<u64>,
        limit: usize,
    ) -> Result<ObserveFlowsResponse, (u16, String)> {
        let rows = self
            .db
            .query_observe_flows(machine, proto, verdict, since, limit)
            .map_err(|e| (500, format!("query observe flows: {e}")))?;
        Ok(observe::build_flows_response(rows, q))
    }

    pub fn observe_gpus(
        &self,
        machine: Option<&str>,
        since: Option<u64>,
        limit: usize,
    ) -> Result<ObserveGpusResponse, (u16, String)> {
        let history = self
            .db
            .query_observe_gpus(machine, since, limit)
            .map_err(|e| (500, format!("query observe gpus: {e}")))?;
        Ok(observe::build_gpus_response(history))
    }

    pub fn observe_alerts(
        &self,
        machine: Option<&str>,
        severity: Option<&str>,
        rule_id: Option<&str>,
        unacked_only: bool,
        limit: usize,
    ) -> Result<ObserveAlertsResponse, (u16, String)> {
        let alerts = self
            .db
            .query_observe_alerts(machine, severity, rule_id, unacked_only, limit)
            .map_err(|e| (500, format!("query observe alerts: {e}")))?;
        let all_alerts = self
            .db
            .query_observe_alerts(None, None, None, false, 10_000)
            .map_err(|e| (500, format!("query observe alert totals: {e}")))?;
        let latest_machines = self
            .db
            .latest_machine_observe_status()
            .map_err(|e| (500, format!("query observe status totals: {e}")))?;
        let total_open = all_alerts.iter().filter(|a| !a.acknowledged).count();
        let blocked_from_alerts = all_alerts
            .iter()
            .filter(|a| matches!(a.action, SecurityAction::Blocked | SecurityAction::Killed))
            .count() as u64;
        let blocked_from_machines: u64 = latest_machines
            .iter()
            .map(|m| m.sec_enforced_blocks)
            .fold(0u64, u64::saturating_add);
        Ok(ObserveAlertsResponse {
            alerts,
            total_open,
            total_blocked: blocked_from_machines.max(blocked_from_alerts),
        })
    }

    pub fn ack_observe_alert(&self, alert_id: &str, actor: &str) -> Result<(), (u16, String)> {
        let id = alert_id.trim();
        if id.is_empty() {
            return Err((400, "alert id must not be empty".into()));
        }
        let found = self
            .db
            .ack_observe_alert(id)
            .map_err(|e| (500, format!("ack observe alert: {e}")))?;
        if !found {
            return Err((404, format!("security alert '{id}' not found")));
        }
        let mut data = self.lock_state();
        self.append_audit_locked(
            &mut data,
            actor,
            "observe.alert.ack",
            id,
            format!("Acknowledged runtime security alert {id}"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn search_unified_audit(
        &self,
        q: Option<&str>,
        source: Option<&str>,
        severity: Option<&str>,
        actor: Option<&str>,
        action: Option<&str>,
        machine: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
    ) -> Result<UnifiedAuditSearchResponse, (u16, String)> {
        let fleet_audits = self
            .db
            .list_all_audit_events(5_000)
            .map_err(|e| (500, format!("query fleet audit events: {e}")))?;
        let sec_alerts = self
            .db
            .query_observe_alerts(None, None, None, false, 5_000)
            .map_err(|e| (500, format!("query security alerts: {e}")))?;
        Ok(observe::search_unified_audit(
            &fleet_audits,
            &sec_alerts,
            &UnifiedAuditQuery {
                q,
                source,
                severity,
                actor,
                action,
                machine,
                since,
                until,
                limit,
            },
        ))
    }

    // ---------------------------------------------------------------------
    // Join Tokens
    // ---------------------------------------------------------------------

    pub fn create_token(
        &self,
        req: CreateTokenRequest,
        actor: &str,
    ) -> Result<CreateTokenResponse, (u16, String)> {
        let token = format!(
            "kjt_{}",
            random_hex(&self.rng, 16).map_err(|e| (500, e.to_string()))?
        );
        let id = format!(
            "tok_{}",
            random_hex(&self.rng, 4).map_err(|e| (500, e.to_string()))?
        );
        let token_hash = sha256_hex(token.as_bytes());
        let last4 = &token[token.len() - 4..];
        let prefix = format!("kjt_••••{last4}");
        let now = now_epoch_secs();
        let expires_epoch_secs = now.saturating_add(req.ttl_secs);

        let label = if req.label.trim().is_empty() {
            "Join token".to_string()
        } else {
            req.label.trim().to_string()
        };

        let mut kernel_cmdline = format!(
            "kiri.fleet={} kiri.ca_fp={} kiri.join={}",
            self.controller_url, self.ca_fingerprint, token
        );
        if !req.labels.is_empty() {
            let pairs: Vec<String> = req.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
            kernel_cmdline.push_str(&format!(" kiri.labels={}", pairs.join(",")));
        }

        let stored = StoredJoinToken {
            id: id.clone(),
            token_hash,
            prefix,
            label: label.clone(),
            labels: req.labels,
            auto_approve: req.auto_approve,
            max_uses: req.max_uses,
            used_count: 0,
            created_epoch_secs: now,
            expires_epoch_secs,
            revoked: false,
        };
        let summary = stored.summary();

        let mut data = self.lock_state();
        data.tokens.insert(id.clone(), stored);
        self.append_audit_locked(
            &mut data,
            actor,
            "TOKEN_CREATE",
            &id,
            format!(
                "Created join token '{}' (max_uses={}, auto_approve={})",
                label, summary.max_uses, summary.auto_approve
            ),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;

        Ok(CreateTokenResponse {
            token,
            summary,
            ca_fingerprint: self.ca_fingerprint.clone(),
            controller_url: self.controller_url.clone(),
            kernel_cmdline,
        })
    }

    pub fn list_tokens(&self) -> Vec<JoinTokenSummary> {
        let data = self.lock_state();
        let mut out: Vec<JoinTokenSummary> =
            data.tokens.values().map(StoredJoinToken::summary).collect();
        out.sort_by(|a, b| {
            b.created_epoch_secs
                .cmp(&a.created_epoch_secs)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    pub fn revoke_token(&self, id: &str, actor: &str) -> Result<JoinTokenSummary, (u16, String)> {
        let mut data = self.lock_state();
        let summary = {
            let Some(tok) = data.tokens.get_mut(id) else {
                return Err((404, format!("join token '{id}' not found")));
            };
            tok.revoked = true;
            tok.summary()
        };
        self.append_audit_locked(
            &mut data,
            actor,
            "TOKEN_REVOKE",
            id,
            format!("Revoked join token {} ({})", summary.prefix, summary.label),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(summary)
    }

    // ---------------------------------------------------------------------
    // Machine Enrollment & Sync
    // ---------------------------------------------------------------------

    pub fn join_machine(
        &self,
        req: MachineJoinRequest,
        remote_ip: Option<String>,
    ) -> Result<MachineJoinResponse, (u16, String)> {
        if req.machine_id.trim().is_empty() {
            return Err((400, "machine_id must not be empty".into()));
        }
        if req.wg_public_key.trim().is_empty() {
            return Err((400, "wg_public_key must not be empty".into()));
        }
        if req.join_token.trim().is_empty() {
            return Err((401, "missing join_token".into()));
        }

        let now = now_epoch_secs();
        let incoming_hash = sha256_hex(req.join_token.as_bytes());
        let mut data = self.lock_state();

        // Find token by constant-time SHA-256 comparison.
        let matched_token_id = data
            .tokens
            .iter()
            .find(|(_, t)| ct_eq(t.token_hash.as_bytes(), incoming_hash.as_bytes()))
            .map(|(id, _)| id.clone());

        let Some(token_id) = matched_token_id else {
            return Err((401, "invalid join token".into()));
        };

        let (auto_approve, token_labels, token_prefix) = {
            let tok = data.tokens.get(&token_id).expect("token existed");
            if tok.revoked {
                return Err((403, "join token has been revoked".into()));
            }
            if now >= tok.expires_epoch_secs {
                return Err((403, "join token has expired".into()));
            }
            if tok.max_uses > 0 && tok.used_count >= tok.max_uses {
                return Err((403, "join token max uses exceeded".into()));
            }
            (tok.auto_approve, tok.labels.clone(), tok.prefix.clone())
        };

        let hostname = if req.hostname.trim().is_empty() {
            req.machine_id.trim().to_string()
        } else {
            req.hostname.trim().to_string()
        };

        let pcode = pairing_code(&req.machine_id, &req.wg_public_key);
        let mesh_ip = if let Some(existing) = data.machines.get(&req.machine_id) {
            existing.machine.mesh_ip.clone()
        } else {
            allocate_mesh_ip(&mut data)?
        };

        let (node_cert_pem, node_key_pem) =
            self.issue_machine_cert(&req.machine_id, &hostname, &mesh_ip, req.lan_ip.as_deref())?;

        let machine_token = format!(
            "kmt_{}",
            random_hex(&self.rng, 16).map_err(|e| (500, e.to_string()))?
        );
        let machine_token_hash = sha256_hex(machine_token.as_bytes());

        // Operator-assigned join-token labels always override machine-supplied labels.
        // Keep `operator_labels` strictly separate so self-reported join labels or telemetry
        // can never influence Kiri Stacks placement constraints or secret routing.
        let operator_labels = token_labels.clone();
        let mut merged_labels = req.labels;
        for (k, v) in token_labels {
            merged_labels.insert(k, v);
        }

        let wg_port = if req.wg_listen_port == 0 {
            51820
        } else {
            req.wg_listen_port
        };
        let clean_lan_ip = req
            .lan_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let endpoint = req
            .reported_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                clean_lan_ip
                    .as_deref()
                    .map(|ip| format_host_port(ip, wg_port))
            })
            .or_else(|| remote_ip.as_deref().map(|ip| format_host_port(ip, wg_port)));

        let initial_state = if let Some(existing) = data.machines.get(&req.machine_id) {
            match existing.machine.state {
                MachineState::Pending | MachineState::Revoked => {
                    if auto_approve {
                        MachineState::Free
                    } else {
                        MachineState::Pending
                    }
                }
                other => other,
            }
        } else if auto_approve {
            MachineState::Free
        } else {
            MachineState::Pending
        };

        let approved =
            initial_state != MachineState::Pending && initial_state != MachineState::Revoked;

        let join_event = MachineEvent {
            epoch_secs: now,
            summary: "Joined fleet".into(),
            detail: format!(
                "Enrolled with token {token_prefix}, pairing code {pcode}, mesh IP {mesh_ip} ({})",
                if approved {
                    "auto-approved"
                } else {
                    "waiting for approval"
                }
            ),
        };

        let existing_cluster = data
            .machines
            .get(&req.machine_id)
            .and_then(|m| m.machine.cluster.clone());
        let existing_role = data
            .machines
            .get(&req.machine_id)
            .and_then(|m| m.machine.role);
        let existing_desired_rev = data
            .machines
            .get(&req.machine_id)
            .map(|m| m.machine.desired_fleet_rev)
            .unwrap_or(0);
        let existing_desired_cfg = data
            .machines
            .get(&req.machine_id)
            .and_then(|m| m.desired_config.clone());
        let mut recent_events = data
            .machines
            .get(&req.machine_id)
            .map(|m| m.machine.recent_events.clone())
            .unwrap_or_default();
        push_machine_event(&mut recent_events, join_event);

        let machine = KiriMachine {
            id: req.machine_id.clone(),
            hostname: hostname.clone(),
            pairing_code: pcode.clone(),
            arch: req.arch,
            kernel_version: req.kernel_version,
            os_image: req.os_image,
            active_slot: req.active_slot,
            standby_image: None,
            cpu_cores: req.cpu_cores,
            mem_total_kib: req.mem_total_kib,
            mem_available_kib: req.mem_available_kib,
            lan_ip: clean_lan_ip,
            mesh_ip: mesh_ip.clone(),
            endpoint,
            wg_public_key: req.wg_public_key,
            wg_listen_port: wg_port,
            labels: merged_labels,
            state: initial_state,
            cluster: if approved { existing_cluster } else { None },
            role: if approved { existing_role } else { None },
            config_revision: 0,
            applied_fleet_rev: 0,
            desired_fleet_rev: existing_desired_rev,
            last_seen_epoch_secs: now,
            rollback_reason: None,
            workloads: Vec::new(),
            recent_events,
            uptime_secs: 0,
            load_avg: [0.0; 3],
            wg_rx_bytes: 0,
            wg_tx_bytes: 0,
            wg_peers: 0,
            online: true,
            containers: Vec::new(),
        };

        if let Some(tok) = data.tokens.get_mut(&token_id) {
            tok.used_count += 1;
        }
        data.machines.insert(
            req.machine_id.clone(),
            StoredMachine {
                machine,
                token_hash: machine_token_hash,
                desired_config: existing_desired_cfg,
                logs: BTreeMap::new(),
                node_cert_pem: Some(node_cert_pem.clone()),
                node_cert_rotated_at: None,
                operator_labels,
            },
        );

        self.append_audit_locked(
            &mut data,
            &hostname,
            "JOIN",
            &req.machine_id,
            format!(
                "Machine {hostname} joined via {token_prefix} (code {pcode}, mesh {mesh_ip}, approved={approved})"
            ),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        drop(data);
        if approved {
            self.update_stacks_cas(|s| Ok((s.clear_revoked(&req.machine_id), ())))?;
        }

        Ok(MachineJoinResponse {
            machine_id: req.machine_id,
            pairing_code: pcode,
            machine_token,
            approved,
            ca_cert_pem: self.ca_cert_pem.clone(),
            node_cert_pem,
            node_key_pem,
            mesh_ip,
            mesh_prefix: MESH_PREFIX,
        })
    }

    pub fn sync_machine(
        &self,
        req: MachineSyncRequest,
        remote_ip: Option<String>,
    ) -> Result<MachineSyncResponse, (u16, String)> {
        let now = now_epoch_secs();
        let incoming_hash = sha256_hex(req.machine_token.as_bytes());
        let mut data = self.lock_state();

        {
            let Some(stored) = data.machines.get(&req.machine_id) else {
                return Err((401, "unknown machine_id".into()));
            };
            if !ct_eq(stored.token_hash.as_bytes(), incoming_hash.as_bytes()) {
                return Err((401, "invalid machine_token".into()));
            }
            if stored.machine.state == MachineState::Revoked {
                return Ok(MachineSyncResponse {
                    approved: false,
                    revoked: true,
                    pairing_code: stored.machine.pairing_code.clone(),
                    mesh_ip: stored.machine.mesh_ip.clone(),
                    mesh_prefix: MESH_PREFIX,
                    peers: Vec::new(),
                    desired_config_rev: 0,
                    desired_config: None,
                    desired_upgrade: None,
                    desired_upgrade_artifact: None,
                    drain_before_reboot: false,
                    confirm_trial: false,
                    cluster_name: None,
                    cluster_role: None,
                    pending_etcd_action: None,
                });
            }
        }

        // Update live telemetry.
        let (cluster_name, cluster_role, current_image, current_hostname, reporting_ip) = {
            let stored = data
                .machines
                .get_mut(&req.machine_id)
                .expect("machine exists");
            let m = &mut stored.machine;
            if !req.status.hostname.trim().is_empty() {
                m.hostname = req.status.hostname.trim().to_string();
            }
            if !req.status.image.trim().is_empty() {
                m.os_image = req.status.image.clone();
            }
            m.active_slot = req.status.active_slot;
            if !req.status.telemetry.arch.is_empty() {
                m.arch = req.status.telemetry.arch.clone();
            }
            if !req.status.telemetry.kernel_version.is_empty() {
                m.kernel_version = req.status.telemetry.kernel_version.clone();
            }
            m.cpu_cores = req.status.telemetry.cpu_cores;
            m.mem_total_kib = req.status.telemetry.mem_total_kib;
            m.mem_available_kib = req.status.telemetry.mem_available_kib;
            m.uptime_secs = req.status.telemetry.uptime_secs;
            m.load_avg = req.status.telemetry.load_avg;
            m.wg_rx_bytes = req.wg_rx_bytes;
            m.wg_tx_bytes = req.wg_tx_bytes;
            m.wg_peers = req.wg_peers;
            m.online = true;
            m.workloads = req.status.workloads.clone();
            m.containers = req.containers.clone();
            m.config_revision = req.status.config_revision;
            m.applied_fleet_rev = req.applied_fleet_rev;
            m.last_seen_epoch_secs = now;
            if !req.logs.is_empty() {
                stored.logs = req.logs.clone();
            }

            if req.wg_listen_port != 0 {
                m.wg_listen_port = req.wg_listen_port;
            }
            if let Some(lan) = &req.lan_ip
                && !lan.trim().is_empty()
            {
                m.lan_ip = Some(lan.trim().to_string());
            }
            if let Some(ep) = &req.reported_endpoint
                && !ep.trim().is_empty()
            {
                m.endpoint = Some(ep.trim().to_string());
            } else if let Some(lan) = &m.lan_ip {
                m.endpoint = Some(format_host_port(lan, m.wg_listen_port));
            } else if let Some(rem) = &remote_ip {
                m.endpoint = Some(format_host_port(rem, m.wg_listen_port));
            }

            if m.state == MachineState::Offline {
                m.state = if m.cluster.is_some() {
                    MachineState::Running
                } else {
                    MachineState::Free
                };
            }

            let kube_host = if !m.mesh_ip.trim().is_empty() {
                Some(m.mesh_ip.clone())
            } else {
                m.lan_ip.clone()
            };

            (
                m.cluster.clone(),
                m.role,
                m.os_image.clone(),
                m.hostname.clone(),
                kube_host,
            )
        };

        // Store kubeconfig if reported by a control-plane machine, rewriting loopback server URLs.
        if let Some(kc) = req.kubeconfig_pem.as_deref()
            && !kc.trim().is_empty()
            && let Some(cname) = &cluster_name
            && cluster_role == Some(ClusterRole::ControlPlane)
            && let Some(c) = data.clusters.get_mut(cname)
        {
            let normalized = match reporting_ip.as_deref() {
                Some(host) => rewrite_kubeconfig_server(kc, host),
                None => kc.to_string(),
            };
            c.kubeconfig_pem = Some(normalized);
            c.cluster.has_kubeconfig = true;
        }

        // Advance canary rolling upgrade state machine if applicable.
        let (desired_upgrade, confirm_trial) = if let Some(cname) = &cluster_name {
            self.advance_rollout_locked(
                &mut data,
                cname,
                &req.machine_id,
                &current_hostname,
                &current_image,
                req.rolled_back_on_boot,
                now,
            )
        } else {
            if req.rolled_back_on_boot {
                if let Some(stored) = data.machines.get_mut(&req.machine_id) {
                    stored.machine.state = MachineState::RolledBack;
                    stored.machine.rollback_reason =
                        Some(format!("Rolled back to {current_image} on boot"));
                    push_machine_event(
                        &mut stored.machine.recent_events,
                        MachineEvent {
                            epoch_secs: now,
                            summary: "Rolled back on boot".into(),
                            detail: format!(
                                "Returned to {current_image} after boot health check failure"
                            ),
                        },
                    );
                }
                self.append_audit_locked(
                    &mut data,
                    &current_hostname,
                    "ROLLBACK",
                    &req.machine_id,
                    format!("Machine {current_hostname} rolled back to {current_image} on boot"),
                );
            }
            (None, false)
        };

        // Build cluster-scoped WireGuard mesh peers (strict isolation).
        let (approved, pairing_code_str, mesh_ip, desired_config_rev, desired_config, peers) = {
            let stored = data.machines.get(&req.machine_id).expect("machine exists");
            let m = &stored.machine;
            let approved = m.state != MachineState::Pending && m.state != MachineState::Revoked;

            let peers = if approved && let Some(cname) = &m.cluster {
                data.machines
                    .values()
                    .filter(|other| {
                        other.machine.id != m.id
                            && other.machine.cluster.as_deref() == Some(cname.as_str())
                            && other.machine.state != MachineState::Pending
                            && other.machine.state != MachineState::Revoked
                    })
                    .map(|other| MeshPeer {
                        machine_id: other.machine.id.clone(),
                        hostname: other.machine.hostname.clone(),
                        wg_public_key: other.machine.wg_public_key.clone(),
                        mesh_ip: other.machine.mesh_ip.clone(),
                        endpoint: other.machine.endpoint.clone(),
                        allowed_ips: vec![format!("{}/32", other.machine.mesh_ip)],
                        keepalive_secs: 25,
                    })
                    .collect()
            } else {
                Vec::new()
            };

            let desired_config = if approved && m.desired_fleet_rev > req.applied_fleet_rev {
                stored.desired_config.clone()
            } else {
                None
            };

            (
                approved,
                m.pairing_code.clone(),
                m.mesh_ip.clone(),
                m.desired_fleet_rev,
                desired_config,
                peers,
            )
        };

        // Attach the real OS release bundle (sha256 + size) when one is staged for this arch.
        let (desired_upgrade_artifact, drain_before_reboot) = match desired_upgrade.as_deref() {
            Some(target) => {
                let arch = data
                    .machines
                    .get(&req.machine_id)
                    .map(|s| s.machine.arch.clone())
                    .unwrap_or_default();
                match self.release_for_image(target, &arch) {
                    Some(art) => {
                        let drain = cluster_name
                            .as_ref()
                            .and_then(|c| data.clusters.get(c))
                            .is_some_and(|c| c.cluster.k3s_enabled);
                        (Some(art), drain)
                    }
                    None => (None, false),
                }
            }
            None => (None, false),
        };

        let mut pending_etcd_action = None;
        if let Some(cname) = &cluster_name
            && cluster_role == Some(ClusterRole::ControlPlane)
            && let Some(sc) = data.clusters.get_mut(cname)
        {
            if !req.etcd_snapshots.is_empty() {
                sc.etcd_snapshots = req.etcd_snapshots.clone();
            }
            if let Some(done_id) = req.completed_etcd_action_id.as_deref()
                && sc
                    .pending_etcd_action
                    .as_ref()
                    .is_some_and(|a| a.request_id() == done_id)
            {
                let finished = sc.pending_etcd_action.take();
                sc.last_etcd_action = finished.clone().map(|action| EtcdActionOutcome {
                    action,
                    error: req.etcd_action_error.clone(),
                    finished_at: now,
                });
                let detail = match (&finished, req.etcd_action_error.as_deref()) {
                    (Some(act), None) => {
                        format!("Control plane {current_hostname} completed {act:?}")
                    }
                    (Some(act), Some(err)) => {
                        format!("Control plane {current_hostname} failed {act:?}: {err}")
                    }
                    (None, _) => format!("Control plane {current_hostname} finished {done_id}"),
                };
                self.append_audit_locked(
                    &mut data,
                    &current_hostname,
                    "ETCD_ACTION_DONE",
                    cname,
                    detail,
                );
            }
            // Dispatch any pending etcd action to the primary control plane (or any surviving CP).
            let is_primary_cp = data
                .clusters
                .get(cname)
                .and_then(|sc| sc.cluster.control_plane.first())
                .is_some_and(|first| first == &req.machine_id);
            if is_primary_cp && let Some(sc) = data.clusters.get(cname) {
                pending_etcd_action = sc.pending_etcd_action.clone();
            }
        }

        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        drop(data);

        if let Some(ref snap) = req.observe
            && let Err(err) =
                self.db
                    .ingest_observe_snapshot(&req.machine_id, &current_hostname, snap)
        {
            eprintln!(
                "[kiri-fleetd] warn: failed to ingest observe snapshot for {}: {err}",
                req.machine_id
            );
        }

        Ok(MachineSyncResponse {
            approved,
            revoked: false,
            pairing_code: pairing_code_str,
            mesh_ip,
            mesh_prefix: MESH_PREFIX,
            peers,
            desired_config_rev,
            desired_config,
            desired_upgrade,
            desired_upgrade_artifact,
            drain_before_reboot,
            confirm_trial,
            cluster_name,
            cluster_role,
            pending_etcd_action,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn advance_rollout_locked(
        &self,
        data: &mut FleetStateData,
        cluster_name: &str,
        machine_id: &str,
        hostname: &str,
        current_image: &str,
        rolled_back_on_boot: bool,
        now: u64,
    ) -> (Option<String>, bool) {
        let Some(stored_cluster) = data.clusters.get(cluster_name) else {
            return (None, false);
        };
        let Some(ro) = stored_cluster.cluster.rollout.clone() else {
            return (None, false);
        };

        if matches!(ro.status, RolloutStatus::Completed | RolloutStatus::Aborted) {
            return (None, false);
        }

        let mut ro = ro;
        let Some(node_idx) = ro.nodes.iter().position(|n| n.machine_id == machine_id) else {
            return (None, false);
        };

        // 1. Handle automatic A/B rollback detection -> immediately pause rollout.
        if rolled_back_on_boot {
            let already_paused_for_node = ro.status == RolloutStatus::Paused
                && ro.nodes[node_idx].status == RolloutNodeStatus::RolledBack;
            if !already_paused_for_node {
                let target = ro.target_image.clone();
                ro.nodes[node_idx].status = RolloutNodeStatus::RolledBack;
                ro.nodes[node_idx].detail =
                    format!("Back on {current_image} (rolled back on boot)");
                ro.status = RolloutStatus::Paused;
                ro.pause_reason = Some(format!(
                    "{hostname} failed health check on {target} and rolled back to {current_image}"
                ));

                if let Some(m) = data.machines.get_mut(machine_id) {
                    m.machine.state = MachineState::RolledBack;
                    m.machine.rollback_reason = Some(format!(
                        "Automatic A/B rollback from {target} to {current_image}"
                    ));
                    m.machine.standby_image = Some(target.clone());
                    push_machine_event(
                        &mut m.machine.recent_events,
                        MachineEvent {
                            epoch_secs: now,
                            summary: format!("Rolled back to {current_image}"),
                            detail: format!(
                                "Boot into {target} failed health check; rollout for {cluster_name} paused"
                            ),
                        },
                    );
                }

                if let Some(c) = data.clusters.get_mut(cluster_name) {
                    c.cluster.rollout = Some(ro);
                }

                self.append_audit_locked(
                    data,
                    hostname,
                    "ROLLBACK",
                    machine_id,
                    format!(
                        "{hostname} rolled back to {current_image} during {cluster_name} upgrade to {target}; rollout paused"
                    ),
                );
            }
            return (None, false);
        }

        if ro.status == RolloutStatus::Completed {
            let done_on_target = ro.nodes[node_idx].status == RolloutNodeStatus::Done
                && current_image == ro.target_image;
            return (None, done_on_target);
        }

        if ro.status != RolloutStatus::Running {
            return (None, false);
        }

        let mut confirm_trial = ro.nodes[node_idx].status == RolloutNodeStatus::Done
            && current_image == ro.target_image;
        let mut newly_promoted_machine: Option<(String, String)> = None;
        let mut completed_target: Option<String> = None;

        // 2. If this node is currently Staging/Verifying and reports target_image, confirm its
        //    trial slot immediately; on Kubernetes nodes wait until k3s is running and settled
        //    (uptime >= 20s) before marking Done and promoting the next canary node so HA
        //    embedded etcd never loses quorum mid-rollout.
        let k8s_not_settled = data.machines.get(machine_id).is_some_and(|m| {
            let has_k8s = m.machine.workloads.iter().any(|w| w.name == "kubernetes");
            if !has_k8s {
                return false;
            }
            let k8s_running = m
                .machine
                .workloads
                .iter()
                .any(|w| w.name == "kubernetes" && w.state == "running");
            !k8s_running || m.machine.uptime_secs < 20
        });
        if matches!(
            ro.nodes[node_idx].status,
            RolloutNodeStatus::Staging | RolloutNodeStatus::Verifying
        ) && current_image == ro.target_image
        {
            confirm_trial = true;
            if k8s_not_settled {
                ro.nodes[node_idx].status = RolloutNodeStatus::Verifying;
                ro.nodes[node_idx].detail =
                    format!("On {}, waiting for Kubernetes", ro.target_image);
            } else {
                ro.nodes[node_idx].status = RolloutNodeStatus::Done;
                ro.nodes[node_idx].detail = format!("On {}, healthy", ro.target_image);

                if let Some(m) = data.machines.get_mut(machine_id) {
                    m.machine.state = MachineState::Running;
                    m.machine.rollback_reason = None;
                    m.machine.standby_image = Some(ro.from_image.clone());
                    if let Some(cfg) = &mut m.desired_config {
                        cfg.node.image = ro.target_image.clone();
                    }
                    push_machine_event(
                        &mut m.machine.recent_events,
                        MachineEvent {
                            epoch_secs: now,
                            summary: format!("Upgraded to {}", ro.target_image),
                            detail: format!(
                                "Health checks passed; committing slot on {cluster_name}"
                            ),
                        },
                    );
                }
            }
        }

        // 3. Ensure max_unavailable = 1: if no node is Staging/Verifying, advance to the next Waiting node.
        let in_flight = ro
            .nodes
            .iter()
            .filter(|n| {
                matches!(
                    n.status,
                    RolloutNodeStatus::Staging | RolloutNodeStatus::Verifying
                )
            })
            .count();

        if in_flight == 0 {
            if let Some(next) = ro
                .nodes
                .iter_mut()
                .find(|n| n.status == RolloutNodeStatus::Waiting)
            {
                next.status = RolloutNodeStatus::Staging;
                next.detail = format!("Staging {}", ro.target_image);
                newly_promoted_machine = Some((next.machine_id.clone(), ro.target_image.clone()));
            } else if ro.nodes.iter().all(|n| n.status == RolloutNodeStatus::Done) {
                ro.status = RolloutStatus::Completed;
                ro.pause_reason = None;
                completed_target = Some(ro.target_image.clone());
            }
        }

        if let Some((next_id, target_img)) = newly_promoted_machine
            && let Some(m) = data.machines.get_mut(&next_id)
        {
            m.machine.state = MachineState::Upgrading;
            m.machine.standby_image = Some(target_img.clone());
            push_machine_event(
                &mut m.machine.recent_events,
                MachineEvent {
                    epoch_secs: now,
                    summary: "Upgrade scheduled".into(),
                    detail: format!("Selected next in canary rollout to {target_img}"),
                },
            );
        }

        // 4. Decide whether THIS syncing machine should stage an upgrade right now.
        let desired_upgrade = if ro.status == RolloutStatus::Running
            && ro.nodes[node_idx].status == RolloutNodeStatus::Staging
            && current_image != ro.target_image
        {
            Some(ro.target_image.clone())
        } else {
            None
        };

        if let Some(c) = data.clusters.get_mut(cluster_name) {
            if let Some(target_img) = &completed_target {
                c.cluster.desired_image = target_img.clone();
            }
            c.cluster.rollout = Some(ro);
        }

        if let Some(target_img) = completed_target {
            self.append_audit_locked(
                data,
                "kiri-fleetd",
                "ROLLOUT_COMPLETE",
                cluster_name,
                format!("Cluster {cluster_name} rollout to {target_img} completed"),
            );
        }

        (desired_upgrade, confirm_trial)
    }

    // ---------------------------------------------------------------------
    // Admin Machine Operations
    // ---------------------------------------------------------------------

    pub fn list_machines(&self) -> Vec<KiriMachine> {
        let now = now_epoch_secs();
        let data = self.lock_state();
        let mut out: Vec<KiriMachine> = data
            .machines
            .values()
            .map(|s| effective_machine(&s.machine, now))
            .collect();
        out.sort_by(|a, b| a.hostname.cmp(&b.hostname).then_with(|| a.id.cmp(&b.id)));
        out
    }

    pub fn get_machine(&self, id: &str) -> Result<KiriMachine, (u16, String)> {
        let now = now_epoch_secs();
        let data = self.lock_state();
        data.machines
            .get(id)
            .map(|s| effective_machine(&s.machine, now))
            .ok_or_else(|| (404, format!("machine '{id}' not found")))
    }

    pub fn get_machine_logs(
        &self,
        id: &str,
    ) -> Result<BTreeMap<String, Vec<String>>, (u16, String)> {
        let data = self.lock_state();
        data.machines
            .get(id)
            .map(|s| s.logs.clone())
            .ok_or_else(|| (404, format!("machine '{id}' not found")))
    }

    pub fn approve_machine(&self, id: &str, actor: &str) -> Result<KiriMachine, (u16, String)> {
        let now = now_epoch_secs();
        let mut data = self.lock_state();
        let (machine, hostname, pcode) = {
            let Some(stored) = data.machines.get_mut(id) else {
                return Err((404, format!("machine '{id}' not found")));
            };
            if stored.machine.state != MachineState::Pending {
                return Err((
                    409,
                    format!(
                        "machine '{id}' is in state '{:?}', expected Pending",
                        stored.machine.state
                    ),
                ));
            }
            stored.machine.state = MachineState::Free;
            push_machine_event(
                &mut stored.machine.recent_events,
                MachineEvent {
                    epoch_secs: now,
                    summary: "Approved".into(),
                    detail: format!(
                        "Approved by {actor} (pairing code {})",
                        stored.machine.pairing_code
                    ),
                },
            );
            (
                stored.machine.clone(),
                stored.machine.hostname.clone(),
                stored.machine.pairing_code.clone(),
            )
        };
        self.append_audit_locked(
            &mut data,
            actor,
            "APPROVE",
            id,
            format!("Approved machine {hostname} (code {pcode})"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        drop(data);
        self.update_stacks_cas(|s| Ok((s.clear_revoked(id), ())))?;
        Ok(machine)
    }

    pub fn reject_machine(&self, id: &str, actor: &str) -> Result<(), (u16, String)> {
        let mut data = self.lock_state();
        let Some(stored) = data.machines.get(id) else {
            return Err((404, format!("machine '{id}' not found")));
        };
        if stored.machine.state != MachineState::Pending {
            return Err((
                409,
                "only Pending machines can be rejected; use revoke for approved machines".into(),
            ));
        }
        let hostname = stored.machine.hostname.clone();
        let pcode = stored.machine.pairing_code.clone();
        data.machines.remove(id);
        self.append_audit_locked(
            &mut data,
            actor,
            "REJECT",
            id,
            format!("Rejected pending machine {hostname} (code {pcode})"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(())
    }

    pub fn revoke_machine(&self, id: &str, actor: &str) -> Result<KiriMachine, (u16, String)> {
        let now = now_epoch_secs();
        let mut data = self.lock_state();

        let (prev_cluster, hostname) = {
            let Some(stored) = data.machines.get_mut(id) else {
                return Err((404, format!("machine '{id}' not found")));
            };
            let prev_cluster = stored.machine.cluster.take();
            stored.machine.role = None;
            stored.machine.state = MachineState::Revoked;
            push_machine_event(
                &mut stored.machine.recent_events,
                MachineEvent {
                    epoch_secs: now,
                    summary: "Revoked".into(),
                    detail: format!("Revoked by {actor}; removed from cluster mesh"),
                },
            );
            (prev_cluster, stored.machine.hostname.clone())
        };

        if let Some(cname) = &prev_cluster
            && let Some(c) = data.clusters.get_mut(cname)
        {
            c.cluster.control_plane.retain(|m| m != id);
            c.cluster.workers.retain(|m| m != id);
            if let Some(ro) = &mut c.cluster.rollout {
                ro.nodes.retain(|n| n.machine_id != id);
            }
        }

        let machine = data
            .machines
            .get(id)
            .expect("machine exists")
            .machine
            .clone();
        self.append_audit_locked(
            &mut data,
            actor,
            "REVOKE",
            id,
            format!("Revoked machine {hostname} and removed from peer mesh"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        drop(data);
        // Atomically record a Stacks revocation tombstone (`revoked_nodes`) and fence any
        // existing node state so in-flight worker syncs on any replica cannot race and commit
        // `approved=true` after revocation.
        self.update_stacks_cas(|s| {
            let changed = s.revoke_machine(id);
            Ok((changed, ()))
        })?;
        Ok(machine)
    }

    pub fn diff_machine_config(
        &self,
        id: &str,
        config_toml: &str,
    ) -> Result<(String, u64, ConfigDiff), (u16, String)> {
        let mut desired = NodeConfig::parse_toml(config_toml)
            .map_err(|e| (400, format!("invalid node config TOML: {e}")))?;
        let data = self.lock_state();
        let Some(stored) = data.machines.get(id) else {
            return Err((404, format!("machine '{id}' not found")));
        };
        if stored.machine.state == MachineState::Revoked {
            return Err((409, "cannot diff config for a revoked machine".into()));
        }
        let baseline = stored.current_config();
        desired
            .restore_redacted_secrets(&baseline)
            .map_err(|e| (400, e.to_string()))?;
        let diff = baseline.diff(&desired);
        Ok((
            stored.machine.hostname.clone(),
            stored.machine.desired_fleet_rev,
            diff,
        ))
    }

    pub fn push_machine_config(
        &self,
        id: &str,
        config_toml: &str,
        actor: &str,
    ) -> Result<KiriMachine, (u16, String)> {
        let parsed = NodeConfig::parse_toml(config_toml)
            .map_err(|e| (400, format!("invalid node config TOML: {e}")))?;
        self.push_node_config(id, parsed, actor, |_, _| Ok(()))
    }

    pub(crate) fn resolve_node_config(
        candidate: &mut NodeConfig,
        baseline: &NodeConfig,
    ) -> Result<(), String> {
        candidate
            .restore_redacted_secrets(baseline)
            .map_err(|e| e.to_string())?;
        candidate.validate().map_err(|e| e.to_string())
    }

    /// Queues a validated config; the node gets it on its next sync (`desired_config_rev` goes up).
    pub(crate) fn push_node_config(
        &self,
        id: &str,
        mut parsed: NodeConfig,
        actor: &str,
        save_revision: impl FnOnce(Option<&rusqlite::Connection>, u64) -> Result<(), String>,
    ) -> Result<KiriMachine, (u16, String)> {
        let now = now_epoch_secs();
        let mut current = self.lock_state();
        let mut data = current.clone();
        let (machine, hostname, rev) = {
            let Some(stored) = data.machines.get_mut(id) else {
                return Err((404, format!("machine '{id}' not found")));
            };
            if stored.machine.state == MachineState::Revoked {
                return Err((409, "cannot push config to a revoked machine".into()));
            }
            Self::resolve_node_config(&mut parsed, &stored.current_config())
                .map_err(|e| (400, e))?;
            stored.machine.desired_fleet_rev = stored
                .machine
                .desired_fleet_rev
                .max(stored.machine.applied_fleet_rev)
                + 1;
            let rev = stored.machine.desired_fleet_rev;
            stored.desired_config = Some(parsed);
            push_machine_event(
                &mut stored.machine.recent_events,
                MachineEvent {
                    epoch_secs: now,
                    summary: format!("Desired config rev {rev} queued"),
                    detail: format!("Validated and queued by {actor}"),
                },
            );
            (stored.machine.clone(), stored.machine.hostname.clone(), rev)
        };
        let event = AuditEvent {
            epoch_secs: now,
            actor: actor.into(),
            action: "PUSH_CONFIG".into(),
            target: id.into(),
            detail: format!("Queued desired config rev {rev} for {hostname}"),
        };
        self.commit_staged(&mut current, data, &[event], |conn| {
            save_revision(conn, rev)
        })?;
        Ok(machine)
    }

    pub fn export_kiri_config(
        &self,
        id: &str,
        actor: &str,
    ) -> Result<ExportKiriConfigResponse, (u16, String)> {
        let mut data = self.lock_state();
        let (hostname, mesh_ip, lan_ip) = {
            let Some(stored) = data.machines.get(id) else {
                return Err((404, format!("machine '{id}' not found")));
            };
            if stored.machine.state == MachineState::Revoked {
                return Err((
                    409,
                    "cannot export credentials for a revoked machine".into(),
                ));
            }
            (
                stored.machine.hostname.clone(),
                stored.machine.mesh_ip.clone(),
                stored.machine.lan_ip.clone(),
            )
        };

        let cn = format!("fleet-admin-{hostname}");
        let (client_cert_pem, client_key_pem) =
            tls::issue_client_cert(&self.ca_cert_pem, &self.ca_key_pem, &cn, ClientRole::Admin)
                .map_err(|e| (500, format!("failed to issue admin client cert: {e}")))?;

        let addr = format_host_port(&mesh_ip, 7443);
        let clean_lan = lan_ip.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let lan_line = clean_lan
            .map(|ip| format!("lan_addr = {}\n", toml_str(&format_host_port(ip, 7443))))
            .unwrap_or_default();

        let kiri_config_toml = format!(
            "# Kiri Node mTLS client configuration for {hostname} ({id})\n\
             # Save ca.crt, client.crt, client.key into a directory and run:\n\
             #   kirictl status --addr {addr} --pki-dir <dir>\n\
             \n\
             [target]\n\
             machine_id = {}\n\
             hostname = {}\n\
             addr = {}\n\
             mesh_ip = {}\n\
             {lan_line}\n\
             [fleet]\n\
             controller = {}\n\
             ca_fingerprint = {}\n\
             \n\
             [tls]\n\
             ca_cert = \"ca.crt\"\n\
             client_cert = \"client.crt\"\n\
             client_key = \"client.key\"\n\
             role = \"admin\"\n",
            toml_str(id),
            toml_str(&hostname),
            toml_str(&addr),
            toml_str(&mesh_ip),
            toml_str(&self.controller_url),
            toml_str(&self.ca_fingerprint),
        );

        self.append_audit_locked(
            &mut data,
            actor,
            "EXPORT_KIRI_CONFIG",
            id,
            format!("Issued admin mTLS client certificate ({cn}) for {hostname}"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;

        Ok(ExportKiriConfigResponse {
            machine_id: id.to_string(),
            hostname,
            addr,
            mesh_ip,
            ca_cert_pem: self.ca_cert_pem.clone(),
            client_cert_pem,
            client_key_pem,
            kiri_config_toml,
        })
    }

    // ---------------------------------------------------------------------
    // Cluster Operations & Canary Rolling Upgrades
    // ---------------------------------------------------------------------

    pub fn list_clusters(&self) -> Vec<KiriCluster> {
        let data = self.lock_state();
        let mut out: Vec<KiriCluster> = data.clusters.values().map(|s| s.cluster.clone()).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn create_cluster(
        &self,
        req: CreateClusterRequest,
        actor: &str,
    ) -> Result<KiriCluster, (u16, String)> {
        let name = req.name.trim().to_string();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err((
                400,
                "cluster name must be non-empty alphanumeric with '-' or '_'".into(),
            ));
        }
        if req.rollback_timeout_secs < 15 {
            return Err((
                400,
                "rollback_timeout_secs must be at least 15 seconds".into(),
            ));
        }
        if req.k3s_enabled && req.control_plane.is_empty() {
            return Err((
                400,
                "at least one control-plane machine is required when Kubernetes is enabled".into(),
            ));
        }
        if req.control_plane.is_empty() && req.workers.is_empty() {
            return Err((400, "select at least one machine for the cluster".into()));
        }
        if let Some(engine) = req.runtime_engine.as_deref().map(str::trim)
            && !engine.is_empty()
            && !matches!(engine, "auto" | "kiri" | "containerd")
        {
            return Err((
                400,
                "runtime_engine must be one of: auto, kiri, containerd".into(),
            ));
        }

        let mut seen = HashSet::new();
        let mut members: Vec<(String, ClusterRole)> = Vec::new();
        for id in &req.control_plane {
            if !seen.insert(id.clone()) {
                return Err((400, format!("duplicate machine '{id}' in cluster request")));
            }
            members.push((id.clone(), ClusterRole::ControlPlane));
        }
        for id in &req.workers {
            if !seen.insert(id.clone()) {
                return Err((400, format!("duplicate machine '{id}' in cluster request")));
            }
            members.push((id.clone(), ClusterRole::Worker));
        }

        let k3s_token = format!(
            "k3s_{}",
            random_hex(&self.rng, 16).map_err(|e| (500, e.to_string()))?
        );
        let now = now_epoch_secs();
        let mut data = self.lock_state();

        if data.clusters.contains_key(&name) {
            return Err((409, format!("cluster '{name}' already exists")));
        }

        for (id, _) in &members {
            let Some(stored) = data.machines.get(id) else {
                return Err((404, format!("machine '{id}' not found")));
            };
            if stored.machine.state != MachineState::Free {
                return Err((
                    409,
                    format!(
                        "machine '{}' is not Free (current state: {:?})",
                        stored.machine.hostname, stored.machine.state
                    ),
                ));
            }
            if stored.machine.cluster.is_some() {
                return Err((
                    409,
                    format!(
                        "machine '{}' is already assigned to a cluster",
                        stored.machine.hostname
                    ),
                ));
            }
        }

        let runtime_engine = req
            .runtime_engine
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(str::to_string);

        let primary_cp_ip = req
            .control_plane
            .first()
            .and_then(|id| data.machines.get(id))
            .map(|m| m.machine.mesh_ip.clone());

        let desired_image = members
            .first()
            .and_then(|(id, _)| data.machines.get(id))
            .map(|m| m.machine.os_image.clone())
            .filter(|img| !img.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_OS_IMAGE.to_string());

        // Pre-compile and validate every member's NodeConfig before mutating state.
        let mut compiled_configs: Vec<(String, ClusterRole, NodeConfig)> =
            Vec::with_capacity(members.len());
        for (idx, (id, role)) in members.iter().enumerate() {
            let stored = data.machines.get(id).expect("validated machine");
            let m = &stored.machine;

            let mut network = stored
                .desired_config
                .as_ref()
                .map(|c| c.network.clone())
                .unwrap_or_default();
            if network.interfaces.is_empty() {
                network.interfaces.insert(
                    "eth0".to_string(),
                    InterfaceConfig {
                        dhcp: true,
                        addresses: Vec::new(),
                        gateway: None,
                    },
                );
            }

            let mut workloads = stored
                .desired_config
                .as_ref()
                .map(|c| c.workloads.clone())
                .unwrap_or_default();

            if req.k3s_enabled {
                let cp_ip = primary_cp_ip
                    .as_deref()
                    .ok_or_else(|| (400, "missing primary control-plane mesh IP".into()))?;
                let ha = req.ha_enabled || req.control_plane.len() > 1;
                let (server_url, cluster_init) = match role {
                    // First control plane: bootstraps embedded etcd when HA, SQLite otherwise.
                    ClusterRole::ControlPlane if idx == 0 => (None, ha),
                    // Additional control planes join the first one as `server`; workers as `agent`.
                    ClusterRole::ControlPlane | ClusterRole::Worker => {
                        (Some(format!("https://{cp_ip}:6443")), false)
                    }
                };
                workloads.kubernetes = KubernetesWorkload {
                    enabled: true,
                    role: Some(match role {
                        ClusterRole::ControlPlane => "server".to_string(),
                        ClusterRole::Worker => "agent".to_string(),
                    }),
                    version: Some(req.k3s_version.clone()),
                    server_url,
                    token: Some(k3s_token.clone()),
                    node_ip: Some(m.mesh_ip.clone()),
                    flannel_iface: Some("wg0".to_string()),
                    cluster_init,
                };
            } else {
                workloads.kubernetes = KubernetesWorkload::default();
            }

            // Container runtime: honor the requested engine; standalone (non-Kubernetes)
            // clusters boot Kiri CRI + Docker Engine automatically.
            workloads.runtime.engine = runtime_engine.clone();
            workloads.runtime.docker_api = !req.k3s_enabled
                && (req.containers_enabled || runtime_engine.as_deref() == Some("kiri"));

            let mut fleet_cfg = stored
                .desired_config
                .as_ref()
                .map(|c| c.fleet.clone())
                .unwrap_or_default();
            fleet_cfg.controller = Some(self.controller_url.clone());
            fleet_cfg.ca_fingerprint = Some(self.ca_fingerprint.clone());
            fleet_cfg.labels = m.labels.clone();
            fleet_cfg.mesh_port = if m.wg_listen_port == 0 {
                51820
            } else {
                m.wg_listen_port
            };

            let effective_hostname = if m.hostname.trim().is_empty() {
                m.id.clone()
            } else {
                m.hostname.trim().to_string()
            };

            let cfg = NodeConfig {
                schema: SCHEMA_V1.to_string(),
                node: NodeMeta {
                    hostname: effective_hostname,
                    image: if m.os_image.trim().is_empty() {
                        desired_image.clone()
                    } else {
                        m.os_image.clone()
                    },
                    rollback_timeout_secs: req.rollback_timeout_secs,
                },
                fleet: fleet_cfg,
                network,
                security: stored
                    .desired_config
                    .as_ref()
                    .map(|c| c.security.clone())
                    .unwrap_or_default(),
                storage: stored
                    .desired_config
                    .as_ref()
                    .map(|c| c.storage.clone())
                    .unwrap_or_default(),
                workloads,
                observe: stored
                    .desired_config
                    .as_ref()
                    .map(|c| c.observe.clone())
                    .unwrap_or_default(),
                debug: stored
                    .desired_config
                    .as_ref()
                    .map(|c| c.debug.clone())
                    .unwrap_or_default(),
            };
            cfg.validate().map_err(|e| {
                (
                    500,
                    format!("compiled NodeConfig invalid for {}: {e}", m.hostname),
                )
            })?;
            compiled_configs.push((id.clone(), *role, cfg));
        }

        // Commit member assignments and desired configs.
        for (id, role, cfg) in compiled_configs {
            let stored = data.machines.get_mut(&id).expect("validated machine");
            stored.machine.cluster = Some(name.clone());
            stored.machine.role = Some(role);
            stored.machine.state = MachineState::Running;
            stored.machine.desired_fleet_rev = stored
                .machine
                .desired_fleet_rev
                .max(stored.machine.applied_fleet_rev)
                + 1;
            let rev = stored.machine.desired_fleet_rev;
            stored.desired_config = Some(cfg);
            push_machine_event(
                &mut stored.machine.recent_events,
                MachineEvent {
                    epoch_secs: now,
                    summary: format!("Assigned to cluster {name}"),
                    detail: format!("Role {}, desired config rev {rev}", role.as_str()),
                },
            );
        }

        let cluster = KiriCluster {
            name: name.clone(),
            control_plane: req.control_plane,
            workers: req.workers,
            containers_enabled: req.containers_enabled,
            k3s_enabled: req.k3s_enabled,
            k3s_version: req.k3s_version,
            runtime_engine,
            desired_image,
            rollback_timeout_secs: req.rollback_timeout_secs,
            created_epoch_secs: now,
            has_kubeconfig: false,
            rollout: None,
        };

        data.clusters.insert(
            name.clone(),
            StoredCluster {
                cluster: cluster.clone(),
                k3s_token,
                kubeconfig_pem: None,
                etcd_snapshots: Vec::new(),
                pending_etcd_action: None,
                last_etcd_action: None,
            },
        );

        self.append_audit_locked(
            &mut data,
            actor,
            "CLUSTER_CREATE",
            &name,
            format!(
                "Created cluster {name} ({} control-plane, {} workers, k3s={})",
                cluster.control_plane.len(),
                cluster.workers.len(),
                cluster.k3s_enabled
            ),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;

        Ok(cluster)
    }

    /// Joins an existing `free` machine into a running cluster as a worker or control plane.
    pub fn join_cluster(
        &self,
        cluster_name: &str,
        req: JoinClusterRequest,
        actor: &str,
    ) -> Result<KiriCluster, (u16, String)> {
        let machine_id = req.machine_id.trim();
        if machine_id.is_empty() {
            return Err((400, "machine_id is required".into()));
        }

        let now = now_epoch_secs();
        let mut data = self.lock_state();

        let (
            primary_cp_id,
            k3s_enabled,
            k3s_version,
            k3s_token,
            runtime_engine,
            containers_enabled,
            desired_image,
            rollback_timeout_secs,
            existing_cp_len,
        ) = {
            let Some(sc) = data.clusters.get(cluster_name) else {
                return Err((404, format!("cluster '{cluster_name}' not found")));
            };
            if sc.cluster.control_plane.iter().any(|id| id == machine_id)
                || sc.cluster.workers.iter().any(|id| id == machine_id)
            {
                return Err((
                    409,
                    format!("machine '{machine_id}' is already in cluster '{cluster_name}'"),
                ));
            }
            let primary_cp = sc.cluster.control_plane.first().cloned().ok_or_else(|| {
                (
                    409,
                    format!("cluster '{cluster_name}' has no primary control plane"),
                )
            })?;
            (
                primary_cp,
                sc.cluster.k3s_enabled,
                sc.cluster.k3s_version.clone(),
                sc.k3s_token.clone(),
                sc.cluster.runtime_engine.clone(),
                sc.cluster.containers_enabled,
                sc.cluster.desired_image.clone(),
                sc.cluster.rollback_timeout_secs,
                sc.cluster.control_plane.len(),
            )
        };

        let (primary_cp_ip, primary_ha_ready) = {
            let cp = data.machines.get(&primary_cp_id).ok_or_else(|| {
                (
                    500,
                    format!("primary control plane '{primary_cp_id}' missing"),
                )
            })?;
            let ha_init = cp
                .desired_config
                .as_ref()
                .map(|c| c.workloads.kubernetes.cluster_init)
                .unwrap_or(false);
            (cp.machine.mesh_ip.clone(), existing_cp_len > 1 || ha_init)
        };

        if req.role == ClusterRole::ControlPlane && k3s_enabled && !primary_ha_ready {
            return Err((
                409,
                format!(
                    "cluster '{cluster_name}' was created with a single SQLite control plane; create it with --ha (or 3 control planes) to add control planes, or join '{machine_id}' as a worker"
                ),
            ));
        }

        let cfg = {
            let Some(stored) = data.machines.get(machine_id) else {
                return Err((404, format!("machine '{machine_id}' not found")));
            };
            if stored.machine.state != MachineState::Free {
                return Err((
                    409,
                    format!(
                        "machine '{}' is in state {:?}; approve it so it is Free before joining a cluster",
                        stored.machine.hostname, stored.machine.state
                    ),
                ));
            }
            if stored.machine.cluster.is_some() {
                return Err((
                    409,
                    format!(
                        "machine '{}' already belongs to cluster '{}'",
                        stored.machine.hostname,
                        stored.machine.cluster.as_deref().unwrap_or("")
                    ),
                ));
            }

            let m = &stored.machine;
            let mut network = stored
                .desired_config
                .as_ref()
                .map(|c| c.network.clone())
                .unwrap_or_default();
            if network.interfaces.is_empty() {
                network.interfaces.insert(
                    "eth0".to_string(),
                    InterfaceConfig {
                        dhcp: true,
                        addresses: Vec::new(),
                        gateway: None,
                    },
                );
            }
            let mut workloads = stored
                .desired_config
                .as_ref()
                .map(|c| c.workloads.clone())
                .unwrap_or_default();
            if k3s_enabled {
                workloads.kubernetes = KubernetesWorkload {
                    enabled: true,
                    role: Some(match req.role {
                        ClusterRole::ControlPlane => "server".to_string(),
                        ClusterRole::Worker => "agent".to_string(),
                    }),
                    version: Some(k3s_version),
                    server_url: Some(format!("https://{primary_cp_ip}:6443")),
                    token: Some(k3s_token),
                    node_ip: Some(m.mesh_ip.clone()),
                    flannel_iface: Some("wg0".to_string()),
                    cluster_init: false,
                };
            } else {
                workloads.kubernetes = KubernetesWorkload::default();
            }
            workloads.runtime.engine = runtime_engine.clone();
            workloads.runtime.docker_api =
                !k3s_enabled && (containers_enabled || runtime_engine.as_deref() == Some("kiri"));

            let mut fleet_cfg = stored
                .desired_config
                .as_ref()
                .map(|c| c.fleet.clone())
                .unwrap_or_default();
            fleet_cfg.controller = Some(self.controller_url.clone());
            fleet_cfg.ca_fingerprint = Some(self.ca_fingerprint.clone());
            fleet_cfg.labels = m.labels.clone();
            fleet_cfg.mesh_port = if m.wg_listen_port == 0 {
                51820
            } else {
                m.wg_listen_port
            };

            let effective_hostname = if m.hostname.trim().is_empty() {
                m.id.clone()
            } else {
                m.hostname.trim().to_string()
            };

            let cfg = NodeConfig {
                schema: SCHEMA_V1.to_string(),
                node: NodeMeta {
                    hostname: effective_hostname,
                    image: if m.os_image.trim().is_empty() {
                        desired_image
                    } else {
                        m.os_image.clone()
                    },
                    rollback_timeout_secs,
                },
                fleet: fleet_cfg,
                network,
                security: stored
                    .desired_config
                    .as_ref()
                    .map(|c| c.security.clone())
                    .unwrap_or_default(),
                storage: stored
                    .desired_config
                    .as_ref()
                    .map(|c| c.storage.clone())
                    .unwrap_or_default(),
                workloads,
                observe: stored
                    .desired_config
                    .as_ref()
                    .map(|c| c.observe.clone())
                    .unwrap_or_default(),
                debug: stored
                    .desired_config
                    .as_ref()
                    .map(|c| c.debug.clone())
                    .unwrap_or_default(),
            };
            cfg.validate().map_err(|e| {
                (
                    500,
                    format!("compiled NodeConfig invalid for {}: {e}", m.hostname),
                )
            })?;
            cfg
        };

        let stored = data
            .machines
            .get_mut(machine_id)
            .expect("validated machine");
        stored.machine.cluster = Some(cluster_name.to_string());
        stored.machine.role = Some(req.role);
        stored.machine.state = MachineState::Running;
        stored.machine.desired_fleet_rev = stored
            .machine
            .desired_fleet_rev
            .max(stored.machine.applied_fleet_rev)
            + 1;
        let rev = stored.machine.desired_fleet_rev;
        stored.desired_config = Some(cfg);
        push_machine_event(
            &mut stored.machine.recent_events,
            MachineEvent {
                epoch_secs: now,
                summary: format!("Joined cluster {cluster_name}"),
                detail: format!("Role {}, desired config rev {rev}", req.role.as_str()),
            },
        );

        let updated_cluster = {
            let sc = data
                .clusters
                .get_mut(cluster_name)
                .expect("cluster existed");
            match req.role {
                ClusterRole::ControlPlane => sc.cluster.control_plane.push(machine_id.to_string()),
                ClusterRole::Worker => sc.cluster.workers.push(machine_id.to_string()),
            }
            sc.cluster.clone()
        };

        self.append_audit_locked(
            &mut data,
            actor,
            "CLUSTER_JOIN",
            cluster_name,
            format!(
                "Joined machine {machine_id} into cluster {cluster_name} as {}",
                req.role.as_str()
            ),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;

        Ok(updated_cluster)
    }

    /// Removes a worker (or non-sole control plane) machine from a running cluster and returns it to `Free`.
    pub fn remove_from_cluster(
        &self,
        cluster_name: &str,
        machine_id: &str,
        actor: &str,
    ) -> Result<KiriCluster, (u16, String)> {
        let now = now_epoch_secs();
        let mut data = self.lock_state();

        let removed_hostname = data
            .machines
            .get(machine_id)
            .map(|s| s.machine.hostname.clone())
            .unwrap_or_else(|| machine_id.to_string());

        let (updated_cluster, queued_etcd_remove) = {
            let Some(sc) = data.clusters.get_mut(cluster_name) else {
                return Err((404, format!("cluster '{cluster_name}' not found")));
            };
            let is_cp = sc.cluster.control_plane.iter().any(|id| id == machine_id);
            let is_wk = sc.cluster.workers.iter().any(|id| id == machine_id);
            if !is_cp && !is_wk {
                return Err((
                    404,
                    format!("machine '{machine_id}' is not in cluster '{cluster_name}'"),
                ));
            }
            if is_cp && sc.cluster.control_plane.len() <= 1 {
                return Err((
                    409,
                    format!(
                        "cannot remove the last control plane '{machine_id}' from cluster '{cluster_name}' (delete the cluster instead)"
                    ),
                ));
            }
            sc.cluster.control_plane.retain(|id| id != machine_id);
            sc.cluster.workers.retain(|id| id != machine_id);
            let queued = if is_cp && sc.cluster.k3s_enabled {
                let req_id = format!(
                    "etcd-rm-{}",
                    random_hex(&self.rng, 6).unwrap_or_else(|_| now.to_string())
                );
                sc.pending_etcd_action = Some(EtcdClusterAction::RemoveMember {
                    request_id: req_id,
                    node_name: removed_hostname.clone(),
                });
                true
            } else {
                false
            };
            (sc.cluster.clone(), queued)
        };

        if let Some(stored) = data.machines.get_mut(machine_id)
            && stored.machine.state != MachineState::Revoked
        {
            stored.machine.cluster = None;
            stored.machine.role = None;
            stored.machine.state = MachineState::Free;
            stored.machine.desired_fleet_rev = stored
                .machine
                .desired_fleet_rev
                .max(stored.machine.applied_fleet_rev)
                + 1;
            if let Some(cfg) = &mut stored.desired_config {
                cfg.workloads.kubernetes = KubernetesWorkload::default();
            }
            push_machine_event(
                &mut stored.machine.recent_events,
                MachineEvent {
                    epoch_secs: now,
                    summary: format!("Removed from cluster {cluster_name}"),
                    detail: if queued_etcd_remove {
                        "Machine is now Free (graceful etcd peer drain queued)".into()
                    } else {
                        "Machine is now Free".into()
                    },
                },
            );
        }

        self.append_audit_locked(
            &mut data,
            actor,
            "CLUSTER_REMOVE",
            cluster_name,
            format!(
                "Removed machine {machine_id} ({removed_hostname}) from cluster {cluster_name}{}",
                if queued_etcd_remove {
                    " (etcd member removal queued)"
                } else {
                    ""
                }
            ),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;

        Ok(updated_cluster)
    }

    /// Lists known embedded etcd snapshots and any pending backup/restore/drain action for a cluster.
    pub fn list_cluster_backups(
        &self,
        cluster_name: &str,
    ) -> Result<ClusterBackupsResponse, (u16, String)> {
        let data = self.lock_state();
        let Some(sc) = data.clusters.get(cluster_name) else {
            return Err((404, format!("cluster '{cluster_name}' not found")));
        };
        Ok(ClusterBackupsResponse {
            cluster: cluster_name.to_string(),
            snapshots: sc.etcd_snapshots.clone(),
            pending_action: sc.pending_etcd_action.clone(),
        })
    }

    /// Queues an embedded etcd snapshot on the cluster's primary control plane.
    pub fn trigger_cluster_backup(
        &self,
        cluster_name: &str,
        req: ClusterBackupRequest,
        actor: &str,
    ) -> Result<ClusterBackupsResponse, (u16, String)> {
        let mut data = self.lock_state();
        let req_id = format!(
            "etcd-snap-{}",
            random_hex(&self.rng, 6).map_err(|e| (500, e.to_string()))?
        );
        let snap_name = req
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(n) = &snap_name
            && !is_safe_path_component(n)
        {
            return Err((400, format!("invalid snapshot name '{n}'")));
        }
        let resp = {
            let Some(sc) = data.clusters.get_mut(cluster_name) else {
                return Err((404, format!("cluster '{cluster_name}' not found")));
            };
            if !sc.cluster.k3s_enabled {
                return Err((
                    409,
                    format!("cluster '{cluster_name}' does not have Kubernetes/etcd enabled"),
                ));
            }
            sc.pending_etcd_action = Some(EtcdClusterAction::Snapshot {
                request_id: req_id.clone(),
                name: snap_name.clone(),
            });
            ClusterBackupsResponse {
                cluster: cluster_name.to_string(),
                snapshots: sc.etcd_snapshots.clone(),
                pending_action: sc.pending_etcd_action.clone(),
            }
        };
        self.append_audit_locked(
            &mut data,
            actor,
            "CLUSTER_BACKUP",
            cluster_name,
            format!("Queued etcd snapshot ({req_id}, name={snap_name:?})"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(resp)
    }

    /// Queues an embedded etcd restore from a named snapshot on the cluster's primary control plane.
    pub fn trigger_cluster_restore(
        &self,
        cluster_name: &str,
        req: ClusterRestoreRequest,
        actor: &str,
    ) -> Result<ClusterBackupsResponse, (u16, String)> {
        let snap = req.snapshot.trim().to_string();
        if !is_safe_path_component(&snap) {
            return Err((400, format!("invalid snapshot name '{snap}'")));
        }
        let mut data = self.lock_state();
        let req_id = format!(
            "etcd-rst-{}",
            random_hex(&self.rng, 6).map_err(|e| (500, e.to_string()))?
        );
        let resp = {
            let Some(sc) = data.clusters.get_mut(cluster_name) else {
                return Err((404, format!("cluster '{cluster_name}' not found")));
            };
            if !sc.cluster.k3s_enabled {
                return Err((
                    409,
                    format!("cluster '{cluster_name}' does not have Kubernetes/etcd enabled"),
                ));
            }
            sc.pending_etcd_action = Some(EtcdClusterAction::Restore {
                request_id: req_id.clone(),
                snapshot: snap.clone(),
            });
            ClusterBackupsResponse {
                cluster: cluster_name.to_string(),
                snapshots: sc.etcd_snapshots.clone(),
                pending_action: sc.pending_etcd_action.clone(),
            }
        };
        self.append_audit_locked(
            &mut data,
            actor,
            "CLUSTER_RESTORE",
            cluster_name,
            format!("Queued etcd restore ({req_id}, snapshot={snap})"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(resp)
    }

    pub fn delete_cluster(&self, name: &str, actor: &str) -> Result<(), (u16, String)> {
        let now = now_epoch_secs();
        let mut data = self.lock_state();
        let Some(removed) = data.clusters.remove(name) else {
            return Err((404, format!("cluster '{name}' not found")));
        };

        let member_ids: Vec<String> = removed
            .cluster
            .control_plane
            .into_iter()
            .chain(removed.cluster.workers)
            .collect();

        for id in member_ids {
            if let Some(stored) = data.machines.get_mut(&id)
                && stored.machine.state != MachineState::Revoked
            {
                stored.machine.cluster = None;
                stored.machine.role = None;
                stored.machine.state = MachineState::Free;
                stored.machine.desired_fleet_rev = stored
                    .machine
                    .desired_fleet_rev
                    .max(stored.machine.applied_fleet_rev)
                    + 1;
                if let Some(cfg) = &mut stored.desired_config {
                    cfg.workloads.kubernetes = KubernetesWorkload::default();
                }
                push_machine_event(
                    &mut stored.machine.recent_events,
                    MachineEvent {
                        epoch_secs: now,
                        summary: format!("Released from cluster {name}"),
                        detail: "Cluster deleted; machine is now Free".into(),
                    },
                );
            }
        }

        self.append_audit_locked(
            &mut data,
            actor,
            "CLUSTER_DELETE",
            name,
            format!("Deleted cluster {name} and released member machines"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(())
    }

    pub fn upgrade_cluster(
        &self,
        name: &str,
        req: UpgradeClusterRequest,
        actor: &str,
    ) -> Result<KiriCluster, (u16, String)> {
        let target_image = req.target_image.trim().to_string();
        if target_image.is_empty() {
            return Err((400, "target_image must not be empty".into()));
        }
        let started_by = req
            .started_by
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| actor.to_string());

        let now = now_epoch_secs();
        let mut data = self.lock_state();

        let (from_image, ordered_ids) = {
            let Some(stored) = data.clusters.get(name) else {
                return Err((404, format!("cluster '{name}' not found")));
            };
            if let Some(ro) = &stored.cluster.rollout
                && matches!(ro.status, RolloutStatus::Running | RolloutStatus::Paused)
            {
                return Err((
                    409,
                    format!(
                        "cluster '{name}' already has an active rollout ({:?}); abort it first",
                        ro.status
                    ),
                ));
            }
            let mut ids: Vec<(String, ClusterRole)> = Vec::new();
            for id in &stored.cluster.control_plane {
                ids.push((id.clone(), ClusterRole::ControlPlane));
            }
            for id in &stored.cluster.workers {
                ids.push((id.clone(), ClusterRole::Worker));
            }
            (stored.cluster.desired_image.clone(), ids)
        };

        let mut nodes: Vec<RolloutNodeProgress> = Vec::new();
        let mut first_staging_id: Option<String> = None;

        for (id, role) in ordered_ids {
            let Some(m) = data.machines.get(&id) else {
                continue;
            };
            if m.machine.state == MachineState::Revoked {
                continue;
            }
            let (status, detail) = if m.machine.os_image == target_image {
                (
                    RolloutNodeStatus::Done,
                    format!("Already on {target_image}"),
                )
            } else if first_staging_id.is_none() {
                first_staging_id = Some(id.clone());
                (
                    RolloutNodeStatus::Staging,
                    format!("Staging {target_image}"),
                )
            } else {
                (
                    RolloutNodeStatus::Waiting,
                    "Waiting for earlier node".to_string(),
                )
            };
            nodes.push(RolloutNodeProgress {
                machine_id: id,
                hostname: m.machine.hostname.clone(),
                role,
                status,
                detail,
            });
        }

        if nodes.is_empty() {
            return Err((400, format!("cluster '{name}' has no eligible machines")));
        }

        let rollout_status = if first_staging_id.is_some() {
            RolloutStatus::Running
        } else {
            RolloutStatus::Completed
        };

        if let Some(first_id) = &first_staging_id
            && let Some(m) = data.machines.get_mut(first_id)
        {
            m.machine.state = MachineState::Upgrading;
            m.machine.standby_image = Some(target_image.clone());
            push_machine_event(
                &mut m.machine.recent_events,
                MachineEvent {
                    epoch_secs: now,
                    summary: "Canary upgrade started".into(),
                    detail: format!("Staging {target_image} (first in {name} rollout)"),
                },
            );
        }

        let rollout = ClusterRollout {
            from_image: from_image.clone(),
            target_image: target_image.clone(),
            started_by: started_by.clone(),
            started_epoch_secs: now,
            status: rollout_status,
            pause_reason: None,
            nodes,
        };

        let cluster = {
            let stored = data.clusters.get_mut(name).expect("cluster exists");
            if rollout_status == RolloutStatus::Completed {
                stored.cluster.desired_image = target_image.clone();
            }
            stored.cluster.rollout = Some(rollout);
            stored.cluster.clone()
        };

        self.append_audit_locked(
            &mut data,
            &started_by,
            "UPGRADE_START",
            name,
            format!("Started canary rollout for {name}: {from_image} -> {target_image}"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(cluster)
    }

    pub fn retry_rollout_node(
        &self,
        name: &str,
        machine_id: &str,
        actor: &str,
    ) -> Result<KiriCluster, (u16, String)> {
        let now = now_epoch_secs();
        let mut data = self.lock_state();

        let (target_image, hostname) = {
            let Some(stored) = data.clusters.get_mut(name) else {
                return Err((404, format!("cluster '{name}' not found")));
            };
            let Some(ro) = &mut stored.cluster.rollout else {
                return Err((409, format!("cluster '{name}' has no active rollout")));
            };
            if matches!(ro.status, RolloutStatus::Completed | RolloutStatus::Aborted) {
                return Err((
                    409,
                    format!("rollout for '{name}' is already {:?}", ro.status),
                ));
            }
            if ro.nodes.iter().any(|n| {
                n.machine_id != machine_id
                    && matches!(
                        n.status,
                        RolloutNodeStatus::Staging | RolloutNodeStatus::Verifying
                    )
            }) {
                return Err((
                    409,
                    format!("another machine is already staging in rollout for '{name}'"),
                ));
            }
            let Some(node) = ro.nodes.iter_mut().find(|n| n.machine_id == machine_id) else {
                return Err((
                    404,
                    format!("machine '{machine_id}' is not part of rollout"),
                ));
            };
            if node.status == RolloutNodeStatus::Done {
                return Err((
                    409,
                    format!("machine '{machine_id}' already completed rollout for '{name}'"),
                ));
            }
            let target_image = ro.target_image.clone();
            let hostname = node.hostname.clone();
            node.status = RolloutNodeStatus::Staging;
            node.detail = format!("Retrying {target_image}");
            ro.status = RolloutStatus::Running;
            ro.pause_reason = None;
            (target_image, hostname)
        };

        if let Some(m) = data.machines.get_mut(machine_id) {
            m.machine.state = MachineState::Upgrading;
            m.machine.rollback_reason = None;
            m.machine.standby_image = Some(target_image.clone());
            push_machine_event(
                &mut m.machine.recent_events,
                MachineEvent {
                    epoch_secs: now,
                    summary: "Upgrade retried".into(),
                    detail: format!("Retrying {target_image} requested by {actor}"),
                },
            );
        }

        let cluster = data
            .clusters
            .get(name)
            .expect("cluster exists")
            .cluster
            .clone();
        self.append_audit_locked(
            &mut data,
            actor,
            "ROLLOUT_RETRY",
            name,
            format!("Retried {hostname} ({machine_id}) in {name} rollout to {target_image}"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(cluster)
    }

    pub fn abort_rollout(&self, name: &str, actor: &str) -> Result<KiriCluster, (u16, String)> {
        let now = now_epoch_secs();
        let mut data = self.lock_state();

        let upgrading_ids: Vec<String> = {
            let Some(stored) = data.clusters.get_mut(name) else {
                return Err((404, format!("cluster '{name}' not found")));
            };
            let Some(ro) = &mut stored.cluster.rollout else {
                return Err((409, format!("cluster '{name}' has no rollout to abort")));
            };
            if matches!(ro.status, RolloutStatus::Completed | RolloutStatus::Aborted) {
                return Err((
                    409,
                    format!("rollout for '{name}' is already {:?}", ro.status),
                ));
            }
            ro.status = RolloutStatus::Aborted;
            ro.pause_reason = Some(format!("Aborted by {actor}"));
            ro.nodes
                .iter()
                .filter(|n| {
                    matches!(
                        n.status,
                        RolloutNodeStatus::Staging | RolloutNodeStatus::Verifying
                    )
                })
                .map(|n| n.machine_id.clone())
                .collect()
        };

        for id in upgrading_ids {
            if let Some(m) = data.machines.get_mut(&id)
                && m.machine.state == MachineState::Upgrading
            {
                m.machine.state = MachineState::Running;
                push_machine_event(
                    &mut m.machine.recent_events,
                    MachineEvent {
                        epoch_secs: now,
                        summary: "Upgrade aborted".into(),
                        detail: format!("Cluster {name} rollout aborted by {actor}"),
                    },
                );
            }
        }

        let cluster = data
            .clusters
            .get(name)
            .expect("cluster exists")
            .cluster
            .clone();
        self.append_audit_locked(
            &mut data,
            actor,
            "ROLLOUT_ABORT",
            name,
            format!("Aborted rollout on cluster {name}"),
        );
        self.persist_locked(&data)
            .map_err(|e| (500, format!("failed to persist state: {e}")))?;
        Ok(cluster)
    }

    pub fn get_cluster_kubeconfig(&self, name: &str) -> Result<String, (u16, String)> {
        let data = self.lock_state();
        let Some(stored) = data.clusters.get(name) else {
            return Err((404, format!("cluster '{name}' not found")));
        };
        let raw = stored.kubeconfig_pem.as_deref().ok_or_else(|| {
            (
                404,
                format!("kubeconfig for cluster '{name}' is not ready yet"),
            )
        })?;
        let cp_host = stored
            .cluster
            .control_plane
            .iter()
            .filter_map(|id| data.machines.get(id))
            .find(|m| m.machine.state != MachineState::Revoked)
            .and_then(|m| {
                if !m.machine.mesh_ip.trim().is_empty() {
                    Some(m.machine.mesh_ip.as_str())
                } else {
                    m.machine
                        .lan_ip
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                }
            });
        Ok(match cp_host {
            Some(host) => rewrite_kubeconfig_server(raw, host),
            None => raw.to_string(),
        })
    }
}

/// True when `s` is a non-empty path component made only of `[a-zA-Z0-9._-]` (and not `.`/`..`).
pub fn is_safe_path_component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Derives the release folder name from an image string: `"Kiri Linux 0.2.1"` -> `"0.2.1"`.
fn release_tag_from_image(image: &str) -> Option<String> {
    let tag = image.split_whitespace().last()?;
    is_safe_path_component(tag).then(|| tag.to_string())
}

/// The requested arch followed by its `amd64`/`x86_64` and `arm64`/`aarch64` alias.
fn arch_candidates(arch: &str) -> Vec<String> {
    let mut out = vec![arch.to_string()];
    let alias = match arch {
        "amd64" => Some("x86_64"),
        "x86_64" => Some("amd64"),
        "arm64" => Some("aarch64"),
        "aarch64" => Some("arm64"),
        _ => None,
    };
    if let Some(a) = alias {
        out.push(a.to_string());
    }
    out
}

fn toml_str(val: &str) -> String {
    toml::Value::String(val.to_string()).to_string()
}

fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Rewrites loopback/unspecified `server:` URLs (e.g. `https://127.0.0.1:6443`) in a kubeconfig
/// YAML document to `target_host`, preserving indentation, quotes, comments, line endings, and
/// all embedded certificate/key data byte-for-byte.
fn rewrite_kubeconfig_server(raw: &str, target_host: &str) -> String {
    let target_host = target_host.trim();
    if target_host.is_empty() {
        return raw.to_string();
    }
    let formatted_host = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]")
    } else {
        target_host.to_string()
    };
    let mut out = String::with_capacity(raw.len() + 32);
    for segment in raw.split_inclusive('\n') {
        let (line, ending) = if let Some(s) = segment.strip_suffix("\r\n") {
            (s, "\r\n")
        } else if let Some(s) = segment.strip_suffix('\n') {
            (s, "\n")
        } else {
            (segment, "")
        };
        if let Some(rewritten) = rewrite_kubeconfig_server_line(line, &formatted_host) {
            out.push_str(&rewritten);
        } else {
            out.push_str(line);
        }
        out.push_str(ending);
    }
    out
}

fn rewrite_kubeconfig_server_line(line: &str, host: &str) -> Option<String> {
    let trimmed = line.trim_start();
    let after_key = trimmed.strip_prefix("server:")?;
    let key_and_ws_len = line.len() - after_key.len();
    let val_ws_len = after_key.len() - after_key.trim_start().len();
    let prefix = &line[..key_and_ws_len + val_ws_len];
    let val = after_key.trim_start();

    let (quote, inner, suffix) = if let Some(rest) = val.strip_prefix('"') {
        let end = rest.find('"')?;
        ("\"", &rest[..end], &rest[end..])
    } else if let Some(rest) = val.strip_prefix('\'') {
        let end = rest.find('\'')?;
        ("'", &rest[..end], &rest[end..])
    } else {
        let end = val
            .find(|c: char| c.is_whitespace() || c == '#')
            .unwrap_or(val.len());
        ("", &val[..end], &val[end..])
    };

    let scheme_end = inner.find("://")?;
    let scheme = &inner[..scheme_end + 3];
    let rest = &inner[scheme_end + 3..];

    let (authority_host, after_host) = if let Some(bracketed) = rest.strip_prefix('[') {
        let close = bracketed.find(']')?;
        (&rest[..close + 2], &rest[close + 2..])
    } else {
        let end = rest.find([':', '/', '?']).unwrap_or(rest.len());
        (&rest[..end], &rest[end..])
    };

    if matches!(
        authority_host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "0.0.0.0" | "[::1]"
    ) {
        Some(format!("{prefix}{quote}{scheme}{host}{after_host}{suffix}"))
    } else {
        None
    }
}

fn push_machine_event(events: &mut Vec<MachineEvent>, event: MachineEvent) {
    events.push(event);
    if events.len() > MAX_MACHINE_EVENTS {
        let excess = events.len() - MAX_MACHINE_EVENTS;
        events.drain(0..excess);
    }
}

fn allocate_mesh_ip(state: &mut FleetStateData) -> Result<String, (u16, String)> {
    let used: HashSet<&str> = state
        .machines
        .values()
        .map(|m| m.machine.mesh_ip.as_str())
        .collect();

    const MIN_HOST: u32 = 10; // 100.88.0.10
    const MAX_HOST: u32 = 250 * 256 + 250; // 100.88.250.250

    let start = state.next_mesh_host.clamp(MIN_HOST, MAX_HOST);
    for offset in 0..=(MAX_HOST - MIN_HOST) {
        let candidate_num = MIN_HOST + ((start - MIN_HOST + offset) % (MAX_HOST - MIN_HOST + 1));
        let third = (candidate_num / 256) as u8;
        let fourth = (candidate_num % 256) as u8;
        if fourth == 0
            || fourth == 255
            || (third == 0 && fourth < 10)
            || third > 250
            || (third == 250 && fourth > 250)
        {
            continue;
        }
        let ip = format!("100.88.{third}.{fourth}");
        if !used.contains(ip.as_str()) {
            state.next_mesh_host = if candidate_num >= MAX_HOST {
                MIN_HOST
            } else {
                candidate_num + 1
            };
            return Ok(ip);
        }
    }
    Err((503, "mesh IPv4 address pool exhausted".into()))
}

fn build_controller_sans(controller_url: &str, extra_sans: &[String]) -> Vec<String> {
    let mut sans = vec![
        "127.0.0.1".to_string(),
        "10.0.2.2".to_string(),
        "localhost".to_string(),
    ];
    if let Ok(hostname) = std::env::var("HOSTNAME")
        && !hostname.trim().is_empty()
        && !sans.contains(&hostname)
    {
        sans.push(hostname);
    }
    if let Some(host) = extract_url_host(controller_url)
        && !sans.contains(&host)
    {
        sans.push(host);
    }
    for s in extra_sans {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !sans.iter().any(|x| x == trimmed) {
            sans.push(trimmed.to_string());
        }
    }
    sans
}

fn extract_url_host(url: &str) -> Option<String> {
    let stripped = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let authority = stripped.split('/').next()?;
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority)
    };
    if host.is_empty() || host == "0.0.0.0" {
        None
    } else {
        Some(host.to_string())
    }
}

pub(crate) fn random_hex(rng: &SystemRandom, num_bytes: usize) -> Result<String, FleetStoreError> {
    let mut buf = vec![0u8; num_bytes];
    rng.fill(&mut buf).map_err(|_| FleetStoreError::Random)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_atomic_bytes(path: &Path, content: &[u8], secret: bool) -> Result<(), std::io::Error> {
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);

    let result = (|| -> Result<(), std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if secret {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
        drop(f);
        #[cfg(unix)]
        if secret {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp, path)?;
        if let Some(parent) = path.parent()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn append_fsync_line(path: &Path, line: &str) -> Result<(), std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(line.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_node_proto::{BootState, HostTelemetry, NodeStatus, Slot};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn test_store(tag: &str) -> (PathBuf, FleetStartupInfo) {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kiri-fleetd-test-{tag}-{}-{seq}",
            std::process::id(),
        ));
        let _ = fs::remove_dir_all(&dir);
        let startup = FleetStore::open(FleetStoreConfig {
            data_dir: dir.clone(),
            fleet_name: "Test Fleet".into(),
            controller_url: "https://127.0.0.1:8443".into(),
            extra_sans: vec!["127.0.0.1".into()],
            releases_dir: None,
            admin_token_override: Some("kfa_test_admin_secret".into()),
            database_url: None,
            oidc: None,
        })
        .expect("open store");
        (dir, startup)
    }

    fn test_store_releases(tag: &str, releases_dir: PathBuf) -> (PathBuf, FleetStartupInfo) {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kiri-fleetd-test-{tag}-{}-{seq}",
            std::process::id(),
        ));
        let _ = fs::remove_dir_all(&dir);
        let startup = FleetStore::open(FleetStoreConfig {
            data_dir: dir.clone(),
            fleet_name: "Test Fleet".into(),
            controller_url: "https://127.0.0.1:8443".into(),
            extra_sans: vec!["127.0.0.1".into()],
            releases_dir: Some(releases_dir),
            admin_token_override: Some("kfa_test_admin_secret".into()),
            database_url: None,
            oidc: None,
        })
        .expect("open store");
        (dir, startup)
    }

    fn join_n(startup: &FleetStartupInfo, n: usize) -> Vec<MachineJoinResponse> {
        let tok = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "ha".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 20,
                    auto_approve: true,
                },
                "test-admin",
            )
            .unwrap();
        (0..n)
            .map(|i| {
                startup
                    .store
                    .join_machine(
                        sample_join(
                            &format!("km-{i}"),
                            &format!("node-{i}"),
                            &format!("pub{i}"),
                            &tok.token,
                            &format!("192.168.77.{}:51820", 10 + i),
                        ),
                        None,
                    )
                    .unwrap()
            })
            .collect()
    }

    fn cluster_req(
        name: &str,
        cp: &[&str],
        workers: &[&str],
        k3s: bool,
        engine: Option<&str>,
    ) -> CreateClusterRequest {
        CreateClusterRequest {
            name: name.into(),
            control_plane: cp.iter().map(|s| s.to_string()).collect(),
            workers: workers.iter().map(|s| s.to_string()).collect(),
            containers_enabled: true,
            k3s_enabled: k3s,
            k3s_version: "v1.31.4+k3s1".into(),
            rollback_timeout_secs: 90,
            runtime_engine: engine.map(str::to_string),
            ha_enabled: false,
        }
    }

    fn sync_cfg(
        startup: &FleetStartupInfo,
        j: &MachineJoinResponse,
        id: &str,
        host: &str,
    ) -> MachineSyncResponse {
        startup
            .store
            .sync_machine(
                sample_sync(
                    id,
                    &j.machine_token,
                    host,
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    0,
                    false,
                ),
                None,
            )
            .unwrap()
    }

    #[test]
    fn ha_three_control_planes_use_cluster_init_and_secondaries_join_first() {
        let (dir, startup) = test_store("ha");
        let js = join_n(&startup, 4);
        let cl = startup
            .store
            .create_cluster(
                cluster_req(
                    "ha",
                    &["km-0", "km-1", "km-2"],
                    &["km-3"],
                    true,
                    Some("kiri"),
                ),
                "test-admin",
            )
            .unwrap();
        assert_eq!(cl.runtime_engine.as_deref(), Some("kiri"));

        let cp0 = sync_cfg(&startup, &js[0], "km-0", "node-0")
            .desired_config
            .unwrap();
        let k0 = &cp0.workloads.kubernetes;
        assert!(k0.cluster_init, "first CP must bootstrap embedded etcd");
        assert_eq!(k0.role.as_deref(), Some("server"));
        assert!(k0.server_url.is_none());
        assert_eq!(cp0.workloads.runtime.engine.as_deref(), Some("kiri"));
        assert!(
            !cp0.workloads.runtime.docker_api,
            "k3s clusters do not need standalone docker_api"
        );

        let token0 = k0.token.clone().unwrap();
        for i in 1..3 {
            let cfg = sync_cfg(&startup, &js[i], &format!("km-{i}"), &format!("node-{i}"))
                .desired_config
                .unwrap();
            let k = &cfg.workloads.kubernetes;
            assert_eq!(k.role.as_deref(), Some("server"));
            assert!(!k.cluster_init);
            assert_eq!(
                k.server_url.as_deref(),
                Some(format!("https://{}:6443", js[0].mesh_ip).as_str())
            );
            assert_eq!(k.token.as_deref(), Some(token0.as_str()));
        }
        let wk = sync_cfg(&startup, &js[3], "km-3", "node-3")
            .desired_config
            .unwrap();
        assert_eq!(wk.workloads.kubernetes.role.as_deref(), Some("agent"));
        assert!(!wk.workloads.kubernetes.cluster_init);
        assert_eq!(
            wk.workloads.kubernetes.server_url.as_deref(),
            Some(format!("https://{}:6443", js[0].mesh_ip).as_str())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_control_plane_keeps_sqlite_and_standalone_enables_docker_api() {
        let (dir, startup) = test_store("standalone");
        let js = join_n(&startup, 3);
        startup
            .store
            .create_cluster(cluster_req("one", &["km-0"], &[], true, None), "test-admin")
            .unwrap();
        let one = sync_cfg(&startup, &js[0], "km-0", "node-0")
            .desired_config
            .unwrap();
        assert!(
            !one.workloads.kubernetes.cluster_init,
            "single CP stays on SQLite"
        );
        assert!(one.workloads.runtime.engine.is_none());

        // Standalone Kiri CRI + Docker Engine (no Kubernetes).
        startup
            .store
            .create_cluster(
                cluster_req("solo", &["km-1"], &[], false, Some("kiri")),
                "test-admin",
            )
            .unwrap();
        let solo = sync_cfg(&startup, &js[1], "km-1", "node-1")
            .desired_config
            .unwrap();
        assert!(!solo.workloads.kubernetes.enabled);
        assert_eq!(solo.workloads.runtime.engine.as_deref(), Some("kiri"));
        assert!(solo.workloads.runtime.docker_api);

        // containerd standalone with containers disabled gets no Docker API.
        let mut req = cluster_req("plain", &["km-2"], &[], false, Some("containerd"));
        req.containers_enabled = false;
        startup.store.create_cluster(req, "test-admin").unwrap();
        let plain = sync_cfg(&startup, &js[2], "km-2", "node-2")
            .desired_config
            .unwrap();
        assert_eq!(
            plain.workloads.runtime.engine.as_deref(),
            Some("containerd")
        );
        assert!(!plain.workloads.runtime.docker_api);

        let bad = startup.store.create_cluster(
            cluster_req("bad", &["km-0"], &[], false, Some("rkt")),
            "test-admin",
        );
        assert_eq!(bad.unwrap_err().0, 400);
        let _ = fs::remove_dir_all(&dir);
    }

    fn write_release(root: &Path, tag: &str, arch_dir: &str, manifest: &str, bundle: &[u8]) {
        let d = root.join(tag).join(arch_dir);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("manifest.json"), manifest).unwrap();
        fs::write(d.join("bundle.tar.gz"), bundle).unwrap();
    }

    #[test]
    fn release_artifact_is_attached_to_upgrade_sync_with_sha256_and_arch_aliases() {
        let rel = std::env::temp_dir().join(format!("kiri-fleetd-rel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&rel);
        let bundle = b"fake bundle bytes for sha256";
        let sha = sha256_hex(bundle);
        // Machines report aarch64; the release is staged under the `arm64` alias.
        write_release(
            &rel,
            "0.2.1",
            "arm64",
            &format!(
                r#"{{ "image": "Kiri Linux 0.2.1", "arch": "aarch64", "sha256": "{sha}", "size_bytes": {} }}"#,
                bundle.len()
            ),
            bundle,
        );
        let (dir, startup) = test_store_releases("rel", rel.clone());
        let js = join_n(&startup, 2);
        startup
            .store
            .create_cluster(
                cluster_req("prod", &["km-0"], &["km-1"], true, None),
                "test-admin",
            )
            .unwrap();
        startup
            .store
            .upgrade_cluster(
                "prod",
                UpgradeClusterRequest {
                    target_image: "Kiri Linux 0.2.1".into(),
                    started_by: None,
                },
                "test-admin",
            )
            .unwrap();

        let sa = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-0",
                    &js[0].machine_token,
                    "node-0",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(sa.desired_upgrade.as_deref(), Some("Kiri Linux 0.2.1"));
        let art = sa.desired_upgrade_artifact.expect("artifact attached");
        assert_eq!(art.image, "Kiri Linux 0.2.1");
        assert_eq!(art.sha256, sha);
        assert_eq!(art.size_bytes, bundle.len() as u64);
        assert_eq!(art.bundle_path, "/v1/releases/0.2.1/aarch64/bundle.tar.gz");
        assert!(sa.drain_before_reboot, "k3s clusters drain before reboot");
        assert!(
            startup
                .store
                .release_bundle_file("0.2.1", "aarch64")
                .is_some()
        );
        assert!(startup.store.release_bundle_file("..", "aarch64").is_none());
        assert!(startup.store.release_bundle_file("0.2.1", "../x").is_none());
        assert_eq!(startup.store.list_releases().len(), 1);

        // No staged bundle for the target: the sync stays compatible (no artifact).
        let _ = fs::remove_dir_all(rel.join("0.2.1"));
        let sa2 = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-0",
                    &js[0].machine_token,
                    "node-0",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(sa2.desired_upgrade.as_deref(), Some("Kiri Linux 0.2.1"));
        assert!(sa2.desired_upgrade_artifact.is_none());
        assert!(!sa2.drain_before_reboot);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&rel);
    }

    #[test]
    fn signed_release_artifact_preserves_ed25519_signature_and_verifies() {
        use kiri_node_proto::signing::{ReleaseKeyPair, verify_release};
        let rel =
            std::env::temp_dir().join(format!("kiri-fleetd-signed-rel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&rel);
        let bundle = b"signed release bundle payload";
        let sha = sha256_hex(bundle);
        let kp = ReleaseKeyPair::generate().unwrap();
        let sig = kp.sign_release("Kiri Linux 0.2.4", "aarch64", &sha, bundle.len() as u64);
        write_release(
            &rel,
            "0.2.4",
            "arm64",
            &format!(
                r#"{{ "image": "Kiri Linux 0.2.4", "arch": "aarch64", "sha256": "{sha}", "size_bytes": {}, "signature_ed25519": "{}", "signing_key_id": "{}" }}"#,
                bundle.len(),
                sig.signature_hex,
                sig.key_id
            ),
            bundle,
        );
        let (dir, startup) = test_store_releases("signed-rel", rel.clone());
        let art = startup
            .store
            .release_for_image("Kiri Linux 0.2.4", "aarch64")
            .expect("signed artifact");
        assert_eq!(
            art.signature_ed25519.as_deref(),
            Some(sig.signature_hex.as_str())
        );
        assert_eq!(art.signing_key_id.as_deref(), Some(sig.key_id.as_str()));
        let matched = verify_release(
            &[kp.public_key_bytes()],
            &art.image,
            &art.arch,
            &art.sha256,
            art.size_bytes,
            art.signature_ed25519.as_deref().unwrap(),
        )
        .expect("signature from fleetd verifies");
        assert_eq!(matched, kp.key_id());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&rel);
    }

    #[test]
    fn release_tag_derivation_and_safe_components() {
        assert_eq!(
            release_tag_from_image("Kiri Linux 0.2.1").as_deref(),
            Some("0.2.1")
        );
        assert_eq!(release_tag_from_image("0.2.1").as_deref(), Some("0.2.1"));
        assert!(release_tag_from_image("Kiri Linux ../etc").is_none());
        assert!(!is_safe_path_component("a/b"));
        assert!(!is_safe_path_component(".."));
        assert!(!is_safe_path_component(""));
        assert!(is_safe_path_component("0.2.1-rc_1"));
    }

    #[test]
    fn team_users_store_only_hashes_authenticate_by_role_and_revoke() {
        let (dir, startup) = test_store("users");
        let store = &startup.store;
        let root = store.authenticate_bearer("kfa_test_admin_secret").unwrap();
        assert_eq!(root.role, TeamRole::Admin);

        let created = store
            .create_user(
                CreateUserRequest {
                    name: "Ada".into(),
                    email: "ada@example.com".into(),
                    role: "viewer".into(),
                },
                "admin",
            )
            .unwrap();
        assert!(created.token.starts_with("kfu_"));
        assert!(created.token.starts_with(&created.user.token_prefix));
        assert_eq!(created.user.token_prefix.len(), 8);
        let p = store.authenticate_bearer(&created.token).unwrap();
        assert_eq!((p.name.as_str(), p.role), ("Ada", TeamRole::Viewer));
        assert!(store.authenticate_bearer("kfu_nope").is_none());

        let on_disk = store.db.load_snapshot_json().unwrap().unwrap();
        assert!(
            !on_disk.contains(&created.token),
            "plaintext user key leaked to sqlite snapshot"
        );
        assert!(on_disk.contains(&sha256_hex(created.token.as_bytes())));
        assert_eq!(store.db_journal_mode().unwrap().to_ascii_lowercase(), "wal");

        assert_eq!(
            store
                .create_user(
                    CreateUserRequest {
                        name: "x".into(),
                        email: String::new(),
                        role: "root".into()
                    },
                    "admin"
                )
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(store.list_users().len(), 1);
        store.revoke_user(&created.user.id, "admin").unwrap();
        assert!(store.authenticate_bearer(&created.token).is_none());
        assert!(store.list_users()[0].revoked);
        assert_eq!(
            store.revoke_user("usr_missing", "admin").unwrap_err().0,
            404
        );
        let audit: Vec<String> = store.list_audit().into_iter().map(|e| e.action).collect();
        assert!(
            audit.contains(&"USER_CREATE".to_string())
                && audit.contains(&"USER_REVOKE".to_string())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn sample_join(
        id: &str,
        host: &str,
        wg_pub: &str,
        token: &str,
        ep: &str,
    ) -> MachineJoinRequest {
        MachineJoinRequest {
            machine_id: id.into(),
            join_token: token.into(),
            hostname: host.into(),
            arch: "aarch64".into(),
            kernel_version: "6.18.58".into(),
            os_image: "Kiri Linux 0.2.0".into(),
            active_slot: Slot::A,
            cpu_cores: 4,
            mem_total_kib: 4 * 1024 * 1024,
            mem_available_kib: 3 * 1024 * 1024,
            wg_public_key: wg_pub.into(),
            wg_listen_port: 51820,
            lan_ip: Some("192.168.77.10".into()),
            reported_endpoint: Some(ep.into()),
            labels: BTreeMap::from([("site".into(), "ams".into())]),
        }
    }

    fn sample_sync(
        id: &str,
        mtok: &str,
        host: &str,
        image: &str,
        slot: Slot,
        rev: u64,
        rolled_back: bool,
    ) -> MachineSyncRequest {
        MachineSyncRequest {
            machine_id: id.into(),
            machine_token: mtok.into(),
            status: NodeStatus {
                hostname: host.into(),
                image: image.into(),
                active_slot: slot,
                boot_state: BootState::Committed,
                config_revision: 1,
                ssh_enabled: false,
                break_glass_available: true,
                telemetry: HostTelemetry {
                    kernel_version: "6.18.58".into(),
                    arch: "aarch64".into(),
                    cpu_cores: 4,
                    mem_total_kib: 4 * 1024 * 1024,
                    mem_available_kib: 3 * 1024 * 1024,
                    state_disk_mounted: true,
                    ..Default::default()
                },
                workloads: Vec::new(),
            },
            lan_ip: Some("192.168.77.10".into()),
            wg_listen_port: 51820,
            reported_endpoint: None,
            applied_fleet_rev: rev,
            rolled_back_on_boot: rolled_back,
            kubeconfig_pem: None,
            wg_rx_bytes: 0,
            wg_tx_bytes: 0,
            wg_peers: 0,
            containers: Vec::new(),
            logs: BTreeMap::new(),
            etcd_snapshots: Vec::new(),
            completed_etcd_action_id: None,
            etcd_action_error: None,
            observe: None,
        }
    }

    #[test]
    fn tokens_are_hashed_and_enforce_max_uses_and_revocation() {
        let (dir, startup) = test_store("tokens");
        let created = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "one-shot".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 1,
                    auto_approve: false,
                },
                "test-admin",
            )
            .unwrap();
        assert!(created.token.starts_with("kjt_"));
        assert!(created.kernel_cmdline.contains("kiri.ca_fp="));
        // Plaintext token must never appear on disk in SQLite WAL state.
        let on_disk = startup.store.db.load_snapshot_json().unwrap().unwrap();
        assert!(
            !on_disk.contains(&created.token),
            "plaintext join token leaked to sqlite snapshot"
        );

        let joined = startup
            .store
            .join_machine(
                sample_join(
                    "km-a",
                    "node-a",
                    "pubA",
                    &created.token,
                    "192.168.77.10:51820",
                ),
                None,
            )
            .unwrap();
        assert!(!joined.approved);
        assert!(joined.mesh_ip.starts_with("100.88."));

        // Second use of max_uses=1 token must fail.
        let second = startup.store.join_machine(
            sample_join(
                "km-b",
                "node-b",
                "pubB",
                &created.token,
                "192.168.77.11:51820",
            ),
            None,
        );
        assert_eq!(second.unwrap_err().0, 403);

        // Revoked token must fail.
        let tok2 = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "revocable".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 5,
                    auto_approve: true,
                },
                "test-admin",
            )
            .unwrap();
        startup
            .store
            .revoke_token(&tok2.summary.id, "test-admin")
            .unwrap();
        let rev_err = startup.store.join_machine(
            sample_join("km-c", "node-c", "pubC", &tok2.token, "192.168.77.12:51820"),
            None,
        );
        assert_eq!(rev_err.unwrap_err().0, 403);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cluster_scoped_mesh_peers_and_revocation() {
        let (dir, startup) = test_store("mesh");
        let tok = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "lab".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 10,
                    auto_approve: true,
                },
                "test-admin",
            )
            .unwrap();
        let ja = startup
            .store
            .join_machine(
                sample_join("km-a", "node-a", "pubA", &tok.token, "192.168.77.10:51820"),
                None,
            )
            .unwrap();
        let jb = startup
            .store
            .join_machine(
                sample_join("km-b", "node-b", "pubB", &tok.token, "192.168.77.11:51820"),
                None,
            )
            .unwrap();
        let jc = startup
            .store
            .join_machine(
                sample_join("km-c", "node-c", "pubC", &tok.token, "192.168.77.12:51820"),
                None,
            )
            .unwrap();

        // Cluster prod has A (CP) + B (worker); cluster lab has C only.
        startup
            .store
            .create_cluster(
                CreateClusterRequest {
                    name: "prod".into(),
                    control_plane: vec!["km-a".into()],
                    workers: vec!["km-b".into()],
                    containers_enabled: true,
                    k3s_enabled: true,
                    k3s_version: "v1.31.4+k3s1".into(),
                    rollback_timeout_secs: 90,
                    runtime_engine: None,
                    ha_enabled: false,
                },
                "test-admin",
            )
            .unwrap();
        startup
            .store
            .create_cluster(
                CreateClusterRequest {
                    name: "lab".into(),
                    control_plane: vec!["km-c".into()],
                    workers: vec![],
                    containers_enabled: true,
                    k3s_enabled: false,
                    k3s_version: "v1.31.4+k3s1".into(),
                    rollback_timeout_secs: 90,
                    runtime_engine: None,
                    ha_enabled: false,
                },
                "test-admin",
            )
            .unwrap();

        // A sees ONLY B (never C from lab); desired config configures k3s server on mesh IP.
        let sa = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "node-a",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    0,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(sa.peers.len(), 1);
        assert_eq!(sa.peers[0].machine_id, "km-b");
        let cfg_a = sa.desired_config.expect("desired config for CP");
        assert!(cfg_a.workloads.kubernetes.enabled);
        assert_eq!(cfg_a.workloads.kubernetes.role.as_deref(), Some("server"));
        assert_eq!(
            cfg_a.workloads.kubernetes.node_ip.as_deref(),
            Some(ja.mesh_ip.as_str())
        );
        assert_eq!(
            cfg_a.workloads.kubernetes.flannel_iface.as_deref(),
            Some("wg0")
        );

        // B sees ONLY A; desired config configures k3s agent pointing to A's mesh IP.
        let sb = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-b",
                    &jb.machine_token,
                    "node-b",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    0,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(sb.peers.len(), 1);
        assert_eq!(sb.peers[0].machine_id, "km-a");
        let cfg_b = sb.desired_config.expect("desired config for worker");
        assert_eq!(cfg_b.workloads.kubernetes.role.as_deref(), Some("agent"));
        assert_eq!(
            cfg_b.workloads.kubernetes.server_url.as_deref(),
            Some(format!("https://{}:6443", ja.mesh_ip).as_str())
        );

        // C sees 0 peers (never leaks prod nodes).
        let sc = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-c",
                    &jc.machine_token,
                    "node-c",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    0,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(sc.peers.is_empty());

        // Revoking B immediately strips B from A's peers and returns revoked=true to B.
        startup.store.revoke_machine("km-b", "test-admin").unwrap();
        let sa2 = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "node-a",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    sa.desired_config_rev,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(sa2.peers.is_empty());
        let sb2 = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-b",
                    &jb.machine_token,
                    "node-b",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    sb.desired_config_rev,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(sb2.revoked);
        assert!(!sb2.approved);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn canary_rollout_stages_one_node_and_pauses_on_rollback() {
        let (dir, startup) = test_store("rollout");
        let tok = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "prod".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 5,
                    auto_approve: true,
                },
                "test-admin",
            )
            .unwrap();
        let ja = startup
            .store
            .join_machine(
                sample_join("km-a", "cp-1", "pubA", &tok.token, "192.168.77.10:51820"),
                None,
            )
            .unwrap();
        let jb = startup
            .store
            .join_machine(
                sample_join("km-b", "wk-1", "pubB", &tok.token, "192.168.77.11:51820"),
                None,
            )
            .unwrap();
        startup
            .store
            .create_cluster(
                CreateClusterRequest {
                    name: "prod".into(),
                    control_plane: vec!["km-a".into()],
                    workers: vec!["km-b".into()],
                    containers_enabled: true,
                    k3s_enabled: false,
                    k3s_version: "v1.31.4+k3s1".into(),
                    rollback_timeout_secs: 90,
                    runtime_engine: None,
                    ha_enabled: false,
                },
                "test-admin",
            )
            .unwrap();

        let cl = startup
            .store
            .upgrade_cluster(
                "prod",
                UpgradeClusterRequest {
                    target_image: "Kiri Linux 0.2.1".into(),
                    started_by: Some("admin".into()),
                },
                "test-admin",
            )
            .unwrap();
        let ro = cl.rollout.expect("rollout started");
        assert_eq!(ro.status, RolloutStatus::Running);
        assert_eq!(ro.nodes[0].machine_id, "km-a");
        assert_eq!(ro.nodes[0].status, RolloutNodeStatus::Staging);
        assert_eq!(ro.nodes[1].status, RolloutNodeStatus::Waiting);

        // Only km-a receives desired_upgrade; km-b waits!
        let sa = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "cp-1",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(sa.desired_upgrade.as_deref(), Some("Kiri Linux 0.2.1"));
        let sb = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-b",
                    &jb.machine_token,
                    "wk-1",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(sb.desired_upgrade.is_none());

        // km-a reports rolled_back_on_boot=true -> rollout MUST pause and NEVER touch km-b!
        let _ = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "cp-1",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    true,
                ),
                None,
            )
            .unwrap();
        let cl_paused = startup
            .store
            .list_clusters()
            .into_iter()
            .find(|c| c.name == "prod")
            .unwrap();
        assert_eq!(
            cl_paused.rollout.as_ref().unwrap().status,
            RolloutStatus::Paused
        );
        let sb_after = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-b",
                    &jb.machine_token,
                    "wk-1",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(
            sb_after.desired_upgrade.is_none(),
            "paused rollout must not stage worker"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kubeconfig_rewrites_loopback_and_preserves_certs_and_indentation() {
        let (dir, startup) = test_store("kubeconfig");
        let tok = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "kc".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 5,
                    auto_approve: true,
                },
                "test-admin",
            )
            .unwrap();
        let ja = startup
            .store
            .join_machine(
                sample_join("km-a", "cp-1", "pubA", &tok.token, "192.168.77.10:51820"),
                None,
            )
            .unwrap();
        let jb = startup
            .store
            .join_machine(
                sample_join("km-b", "wk-1", "pubB", &tok.token, "192.168.77.11:51820"),
                None,
            )
            .unwrap();

        startup
            .store
            .create_cluster(
                CreateClusterRequest {
                    name: "prod".into(),
                    control_plane: vec!["km-a".into()],
                    workers: vec!["km-b".into()],
                    containers_enabled: true,
                    k3s_enabled: true,
                    k3s_version: "v1.31.4+k3s1".into(),
                    rollback_timeout_secs: 90,
                    runtime_engine: None,
                    ha_enabled: false,
                },
                "test-admin",
            )
            .unwrap();

        // Not ready before control-plane reports kubeconfig.
        assert_eq!(
            startup.store.get_cluster_kubeconfig("prod").unwrap_err().0,
            404
        );

        // Worker attempting to upload a kubeconfig must be ignored.
        let mut worker_sync = sample_sync(
            "km-b",
            &jb.machine_token,
            "wk-1",
            "Kiri Linux 0.2.0",
            Slot::A,
            1,
            false,
        );
        worker_sync.kubeconfig_pem =
            Some("apiVersion: v1\nserver: https://127.0.0.1:6443\n".into());
        startup.store.sync_machine(worker_sync, None).unwrap();
        assert_eq!(
            startup.store.get_cluster_kubeconfig("prod").unwrap_err().0,
            404
        );

        // Control-plane reports realistic k3s kubeconfig with loopback server and embedded certs.
        let raw_kc = concat!(
            "apiVersion: v1\n",
            "clusters:\n",
            "- cluster:\n",
            "    certificate-authority-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tMTI3LjAuMC4x\n",
            "    server: https://127.0.0.1:6443\n",
            "  name: default\n",
            "contexts:\n",
            "- context:\n",
            "    cluster: default\n",
            "    user: default\n",
            "  name: default\n",
            "current-context: default\n",
            "kind: Config\n",
            "preferences: {}\n",
            "users:\n",
            "- name: default\n",
            "  user:\n",
            "    client-certificate-data: LS0tLS1CRUdJTiBDTElFTlQtLS0tLQ==\n",
            "    client-key-data: LS0tLS1CRUdJTiBLRVktLS0tLQ==\n",
        );
        let mut cp_sync = sample_sync(
            "km-a",
            &ja.machine_token,
            "cp-1",
            "Kiri Linux 0.2.0",
            Slot::A,
            1,
            false,
        );
        cp_sync.kubeconfig_pem = Some(raw_kc.into());
        startup.store.sync_machine(cp_sync, None).unwrap();

        let kc = startup.store.get_cluster_kubeconfig("prod").unwrap();
        let expected_server_line = format!("    server: https://{}:6443\n", ja.mesh_ip);
        assert!(
            kc.contains(&expected_server_line),
            "rewritten kubeconfig missing mesh_ip server line:\n{kc}"
        );
        assert!(
            !kc.contains("https://127.0.0.1:6443"),
            "loopback server URL must be rewritten"
        );
        // Embedded cert/key lines and indentation must remain byte-for-byte identical.
        assert!(kc.contains(
            "    certificate-authority-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tMTI3LjAuMC4x\n"
        ));
        assert!(kc.contains("    client-certificate-data: LS0tLS1CRUdJTiBDTElFTlQtLS0tLQ==\n"));
        assert!(kc.contains("    client-key-data: LS0tLS1CRUdJTiBLRVktLS0tLQ==\n"));
        assert!(kc.ends_with('\n'));

        // Verify direct helper edge cases: localhost, 0.0.0.0, [::1], quoted URLs, and non-loopback passthrough.
        assert_eq!(
            rewrite_kubeconfig_server(
                "    server: \"https://localhost:6443\" # comment\n",
                "100.88.0.10"
            ),
            "    server: \"https://100.88.0.10:6443\" # comment\n"
        );
        assert_eq!(
            rewrite_kubeconfig_server("    server: https://0.0.0.0:6443\r\n", "100.88.0.10"),
            "    server: https://100.88.0.10:6443\r\n"
        );
        assert_eq!(
            rewrite_kubeconfig_server("    server: https://[::1]:6443\n", "100.88.0.10"),
            "    server: https://100.88.0.10:6443\n"
        );
        assert_eq!(
            rewrite_kubeconfig_server(
                "    server: https://api.kiri.internal:6443\n",
                "100.88.0.10"
            ),
            "    server: https://api.kiri.internal:6443\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn canary_rollout_full_lifecycle_confirm_promote_complete_retry_and_abort() {
        let (dir, startup) = test_store("rollout-full");
        let tok = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "prod".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 5,
                    auto_approve: true,
                },
                "test-admin",
            )
            .unwrap();
        let ja = startup
            .store
            .join_machine(
                sample_join("km-a", "cp-1", "pubA", &tok.token, "192.168.77.10:51820"),
                None,
            )
            .unwrap();
        let jb = startup
            .store
            .join_machine(
                sample_join("km-b", "wk-1", "pubB", &tok.token, "192.168.77.11:51820"),
                None,
            )
            .unwrap();
        let jc = startup
            .store
            .join_machine(
                sample_join("km-c", "wk-2", "pubC", &tok.token, "192.168.77.12:51820"),
                None,
            )
            .unwrap();
        startup
            .store
            .create_cluster(
                CreateClusterRequest {
                    name: "prod".into(),
                    control_plane: vec!["km-a".into()],
                    workers: vec!["km-b".into(), "km-c".into()],
                    containers_enabled: true,
                    k3s_enabled: false,
                    k3s_version: "v1.31.4+k3s1".into(),
                    rollback_timeout_secs: 90,
                    runtime_engine: None,
                    ha_enabled: false,
                },
                "test-admin",
            )
            .unwrap();

        // Start rollout to 0.2.1.
        startup
            .store
            .upgrade_cluster(
                "prod",
                UpgradeClusterRequest {
                    target_image: "Kiri Linux 0.2.1".into(),
                    started_by: Some("ops".into()),
                },
                "test-admin",
            )
            .unwrap();

        // While km-a is Staging, retrying km-b must fail with 409 (max_unavailable = 1).
        assert_eq!(
            startup
                .store
                .retry_rollout_node("prod", "km-b", "test-admin")
                .unwrap_err()
                .0,
            409
        );

        // km-a rolls back on boot -> pauses rollout and sets pause_reason.
        let sa_rb = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "cp-1",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    true,
                ),
                None,
            )
            .unwrap();
        assert!(sa_rb.desired_upgrade.is_none());
        assert!(!sa_rb.confirm_trial);
        let cl_paused = startup
            .store
            .list_clusters()
            .into_iter()
            .find(|c| c.name == "prod")
            .unwrap();
        let ro_paused = cl_paused.rollout.as_ref().unwrap();
        assert_eq!(ro_paused.status, RolloutStatus::Paused);
        assert!(
            ro_paused
                .pause_reason
                .as_deref()
                .unwrap_or("")
                .contains("cp-1")
        );
        assert_eq!(ro_paused.nodes[0].status, RolloutNodeStatus::RolledBack);
        assert_eq!(ro_paused.nodes[1].status, RolloutNodeStatus::Waiting);
        assert_eq!(ro_paused.nodes[2].status, RolloutNodeStatus::Waiting);

        // Retry km-a -> rollout resumes Running and re-stages km-a.
        let cl_resumed = startup
            .store
            .retry_rollout_node("prod", "km-a", "test-admin")
            .unwrap();
        let ro_resumed = cl_resumed.rollout.as_ref().unwrap();
        assert_eq!(ro_resumed.status, RolloutStatus::Running);
        assert!(ro_resumed.pause_reason.is_none());
        assert_eq!(ro_resumed.nodes[0].status, RolloutNodeStatus::Staging);

        let sa_retry = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "cp-1",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(
            sa_retry.desired_upgrade.as_deref(),
            Some("Kiri Linux 0.2.1")
        );

        // km-a succeeds on 0.2.1 -> Done, confirm_trial=true, promotes km-b to Staging.
        let sa_ok = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "cp-1",
                    "Kiri Linux 0.2.1",
                    Slot::B,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(sa_ok.confirm_trial);
        assert!(sa_ok.desired_upgrade.is_none());
        let cl_mid = startup
            .store
            .list_clusters()
            .into_iter()
            .find(|c| c.name == "prod")
            .unwrap();
        let ro_mid = cl_mid.rollout.as_ref().unwrap();
        assert_eq!(ro_mid.nodes[0].status, RolloutNodeStatus::Done);
        assert_eq!(ro_mid.nodes[1].status, RolloutNodeStatus::Staging);
        assert_eq!(ro_mid.nodes[2].status, RolloutNodeStatus::Waiting);

        // km-b gets desired_upgrade, km-c still waits.
        let sb_stage = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-b",
                    &jb.machine_token,
                    "wk-1",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(
            sb_stage.desired_upgrade.as_deref(),
            Some("Kiri Linux 0.2.1")
        );
        let sc_wait = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-c",
                    &jc.machine_token,
                    "wk-2",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(sc_wait.desired_upgrade.is_none());

        // km-b succeeds -> promotes km-c.
        let sb_ok = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-b",
                    &jb.machine_token,
                    "wk-1",
                    "Kiri Linux 0.2.1",
                    Slot::B,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(sb_ok.confirm_trial);

        // km-c stages and succeeds -> rollout Completed and cluster.desired_image updated.
        let sc_stage = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-c",
                    &jc.machine_token,
                    "wk-2",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(
            sc_stage.desired_upgrade.as_deref(),
            Some("Kiri Linux 0.2.1")
        );
        let sc_ok = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-c",
                    &jc.machine_token,
                    "wk-2",
                    "Kiri Linux 0.2.1",
                    Slot::B,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(sc_ok.confirm_trial);
        let cl_done = startup
            .store
            .list_clusters()
            .into_iter()
            .find(|c| c.name == "prod")
            .unwrap();
        assert_eq!(cl_done.desired_image, "Kiri Linux 0.2.1");
        assert_eq!(
            cl_done.rollout.as_ref().unwrap().status,
            RolloutStatus::Completed
        );

        // Aborting or retrying a Completed rollout must return 409.
        assert_eq!(
            startup
                .store
                .abort_rollout("prod", "test-admin")
                .unwrap_err()
                .0,
            409
        );
        assert_eq!(
            startup
                .store
                .retry_rollout_node("prod", "km-a", "test-admin")
                .unwrap_err()
                .0,
            409
        );

        // Start a second upgrade and abort it cleanly.
        startup
            .store
            .upgrade_cluster(
                "prod",
                UpgradeClusterRequest {
                    target_image: "Kiri Linux 0.2.2".into(),
                    started_by: None,
                },
                "test-admin",
            )
            .unwrap();
        assert_eq!(
            startup.store.get_machine("km-a").unwrap().state,
            MachineState::Upgrading
        );
        let cl_aborted = startup.store.abort_rollout("prod", "test-admin").unwrap();
        assert_eq!(
            cl_aborted.rollout.as_ref().unwrap().status,
            RolloutStatus::Aborted
        );
        assert_eq!(
            startup.store.get_machine("km-a").unwrap().state,
            MachineState::Running
        );
        let sa_after_abort = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "cp-1",
                    "Kiri Linux 0.2.1",
                    Slot::B,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(sa_after_abort.desired_upgrade.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn push_machine_config_validates_bumps_persists_and_never_delivers_stale_revs() {
        let (dir, startup) = test_store("push-config");
        let tok = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "cfg".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 5,
                    auto_approve: true,
                },
                "test-admin",
            )
            .unwrap();
        let ja = startup
            .store
            .join_machine(
                sample_join("km-a", "node-a", "pubA", &tok.token, "192.168.77.10:51820"),
                None,
            )
            .unwrap();

        // Invalid TOML must be rejected with 400 and leave desired_fleet_rev untouched.
        let bad =
            startup
                .store
                .push_machine_config("km-a", "schema = \"invalid/v99\"\n", "test-admin");
        assert_eq!(bad.unwrap_err().0, 400);
        assert_eq!(
            startup.store.get_machine("km-a").unwrap().desired_fleet_rev,
            0
        );

        let valid_toml = r#"
schema = "kiri.node/v1"

[node]
hostname = "node-a"
image = "Kiri Linux 0.2.0"

[network.interfaces.eth0]
dhcp = true
"#;
        // Dry-run diff must validate and return semantic diff without mutating revision or desired config.
        let (diff_host, diff_rev, diff) = startup
            .store
            .diff_machine_config("km-a", valid_toml)
            .unwrap();
        assert_eq!(diff_host, "node-a");
        assert_eq!(diff_rev, 0);
        assert!(!diff.is_empty());
        assert_eq!(
            startup.store.get_machine("km-a").unwrap().desired_fleet_rev,
            0
        );

        let updated = startup
            .store
            .push_machine_config("km-a", valid_toml, "test-admin")
            .unwrap();
        assert_eq!(updated.desired_fleet_rev, 1);

        // Reopen store from disk to verify atomic persistence of desired_config and desired_fleet_rev.
        drop(startup);
        let reopened = FleetStore::open(FleetStoreConfig {
            data_dir: dir.clone(),
            fleet_name: "Test Fleet".into(),
            controller_url: "https://127.0.0.1:8443".into(),
            extra_sans: vec!["127.0.0.1".into()],
            releases_dir: None,
            admin_token_override: Some("kfa_test_admin_secret".into()),
            database_url: None,
            oidc: None,
        })
        .expect("reopen store");

        // Sync with applied_fleet_rev=0 receives rev 1 config.
        let s1 = reopened
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "node-a",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    0,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(s1.desired_config_rev, 1);
        assert!(s1.desired_config.is_some());

        // Sync with applied_fleet_rev=1 must NOT re-deliver already-applied config.
        let s2 = reopened
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "node-a",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(s2.desired_config_rev, 1);
        assert!(
            s2.desired_config.is_none(),
            "already-applied revision must not be re-delivered"
        );

        // Sync with applied_fleet_rev=5 (ahead of controller) must NEVER deliver stale revision.
        let s3 = reopened
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "node-a",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    5,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(
            s3.desired_config.is_none(),
            "stale revision must never be delivered"
        );

        // Next push bumps desired_fleet_rev strictly above applied_fleet_rev (6) and delivers it.
        let bumped = reopened
            .store
            .push_machine_config("km-a", valid_toml, "test-admin")
            .unwrap();
        assert_eq!(bumped.desired_fleet_rev, 6);
        let s4 = reopened
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "node-a",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    5,
                    false,
                ),
                None,
            )
            .unwrap();
        assert_eq!(s4.desired_config_rev, 6);
        assert!(s4.desired_config.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_kiri_config_issues_valid_admin_mtls_cert_and_toml() {
        let (dir, startup) = test_store("export-kiri");
        let tok = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "exp".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 5,
                    auto_approve: true,
                },
                "test-admin",
            )
            .unwrap();
        let ja = startup
            .store
            .join_machine(
                sample_join("km-a", "node-a", "pubA", &tok.token, "192.168.77.10:51820"),
                None,
            )
            .unwrap();

        let exp = startup
            .store
            .export_kiri_config("km-a", "test-admin")
            .unwrap();
        assert_eq!(exp.machine_id, "km-a");
        assert_eq!(exp.hostname, "node-a");
        assert_eq!(exp.mesh_ip, ja.mesh_ip);
        assert_eq!(exp.addr, format!("{}:7443", ja.mesh_ip));
        assert_eq!(exp.ca_cert_pem, startup.store.ca_cert_pem());

        // Validate kiri_config_toml parses as valid TOML with expected sections and fields.
        let parsed: toml::Value = toml::from_str(&exp.kiri_config_toml).expect("valid TOML");
        assert_eq!(parsed["target"]["machine_id"].as_str(), Some("km-a"));
        assert_eq!(parsed["target"]["addr"].as_str(), Some(exp.addr.as_str()));
        assert_eq!(
            parsed["target"]["lan_addr"].as_str(),
            Some("192.168.77.10:7443")
        );
        assert_eq!(
            parsed["fleet"]["ca_fingerprint"].as_str(),
            Some(startup.ca_fingerprint.as_str())
        );
        assert_eq!(parsed["tls"]["role"].as_str(), Some("admin"));

        // Perform a real loopback mTLS handshake using the node's cert and exported admin client cert.
        let srv_cfg =
            tls::server_config_from_pem(&ja.ca_cert_pem, &ja.node_cert_pem, &ja.node_key_pem)
                .expect("node server TLS config");
        let cli_cfg = tls::client_config_from_pem(
            &exp.ca_cert_pem,
            &exp.client_cert_pem,
            &exp.client_key_pem,
        )
        .expect("exported admin client TLS config");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(srv_cfg).unwrap();
            conn.complete_io(&mut tcp).unwrap();
            let certs = conn.peer_certificates().expect("client cert presented");
            tls::extract_client_role(certs)
        });
        let mut client_tcp = std::net::TcpStream::connect(listen_addr).unwrap();
        let sni = tls::server_name_from_addr("127.0.0.1:7443").unwrap();
        let mut cli_conn = rustls::ClientConnection::new(cli_cfg, sni).unwrap();
        cli_conn.complete_io(&mut client_tcp).unwrap();
        let role = server_thread.join().unwrap();
        assert_eq!(role, Some(ClientRole::Admin));

        // Revoked machine cannot export credentials.
        startup.store.revoke_machine("km-a", "test-admin").unwrap();
        assert_eq!(
            startup
                .store
                .export_kiri_config("km-a", "test-admin")
                .unwrap_err()
                .0,
            409
        );
        assert_eq!(
            startup
                .store
                .export_kiri_config("km-missing", "test-admin")
                .unwrap_err()
                .0,
            404
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cluster_config_preserves_existing_network_interfaces_and_real_hostname() {
        let (dir, startup) = test_store("net-hostname");
        let tok = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "net".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 5,
                    auto_approve: true,
                },
                "test-admin",
            )
            .unwrap();
        let ja = startup
            .store
            .join_machine(
                sample_join(
                    "km-a",
                    "edge-alpha",
                    "pubA",
                    &tok.token,
                    "192.168.77.10:51820",
                ),
                None,
            )
            .unwrap();
        let jb = startup
            .store
            .join_machine(
                sample_join(
                    "km-b",
                    "edge-beta",
                    "pubB",
                    &tok.token,
                    "192.168.77.11:51820",
                ),
                None,
            )
            .unwrap();
        // Machine C joins with an empty hostname -> should fall back to machine_id, never blank.
        let jc = startup
            .store
            .join_machine(
                sample_join("km-c", "   ", "pubC", &tok.token, "192.168.77.12:51820"),
                None,
            )
            .unwrap();

        // Pre-configure custom static network interfaces on km-a.
        let custom_net_toml = r#"
schema = "kiri.node/v1"

[node]
hostname = "edge-alpha"
image = "Kiri Linux 0.2.0"

[network.interfaces.eth0]
dhcp = false
addresses = ["10.42.0.10/24"]
gateway = "10.42.0.1"

[network.interfaces.eth1]
dhcp = true
"#;
        startup
            .store
            .push_machine_config("km-a", custom_net_toml, "test-admin")
            .unwrap();

        startup
            .store
            .create_cluster(
                CreateClusterRequest {
                    name: "edge".into(),
                    control_plane: vec!["km-a".into()],
                    workers: vec!["km-b".into(), "km-c".into()],
                    containers_enabled: true,
                    k3s_enabled: true,
                    k3s_version: "v1.31.4+k3s1".into(),
                    rollback_timeout_secs: 90,
                    runtime_engine: None,
                    ha_enabled: false,
                },
                "test-admin",
            )
            .unwrap();

        // km-a preserves its static eth0 + eth1 interfaces and real hostname.
        let sa = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-a",
                    &ja.machine_token,
                    "edge-alpha",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    0,
                    false,
                ),
                None,
            )
            .unwrap();
        let cfg_a = sa.desired_config.expect("desired config for km-a");
        assert_eq!(cfg_a.node.hostname, "edge-alpha");
        let eth0_a = cfg_a
            .network
            .interfaces
            .get("eth0")
            .expect("eth0 preserved");
        assert!(!eth0_a.dhcp);
        assert_eq!(eth0_a.addresses, vec!["10.42.0.10/24".to_string()]);
        assert_eq!(eth0_a.gateway.as_deref(), Some("10.42.0.1"));
        assert!(
            cfg_a
                .network
                .interfaces
                .get("eth1")
                .expect("eth1 preserved")
                .dhcp
        );

        // km-b has no prior config -> defaults cleanly to eth0: dhcp=true and real hostname.
        let sb = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-b",
                    &jb.machine_token,
                    "edge-beta",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    0,
                    false,
                ),
                None,
            )
            .unwrap();
        let cfg_b = sb.desired_config.expect("desired config for km-b");
        assert_eq!(cfg_b.node.hostname, "edge-beta");
        assert_eq!(cfg_b.network.interfaces.len(), 1);
        assert!(
            cfg_b
                .network
                .interfaces
                .get("eth0")
                .expect("default eth0")
                .dhcp
        );

        // km-c joined with blank hostname -> receives non-blank fallback hostname ("km-c").
        let sc = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-c",
                    &jc.machine_token,
                    "",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    0,
                    false,
                ),
                None,
            )
            .unwrap();
        let cfg_c = sc.desired_config.expect("desired config for km-c");
        assert_eq!(cfg_c.node.hostname, "km-c");
        assert!(cfg_c.validate().is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn join_and_remove_cluster_members_with_ha_and_sqlite_guards() {
        let (dir, startup) = test_store("join-remove");
        let tok = startup
            .store
            .create_token(
                CreateTokenRequest {
                    label: "t".into(),
                    ttl_secs: 3600,
                    max_uses: 10,
                    auto_approve: true,
                    labels: BTreeMap::new(),
                },
                "admin",
            )
            .unwrap();

        let j1 = startup
            .store
            .join_machine(
                sample_join("km-1", "cp-1", "key1", &tok.token, "192.168.77.10:51820"),
                None,
            )
            .unwrap();
        let j2 = startup
            .store
            .join_machine(
                sample_join("km-2", "wk-1", "key2", &tok.token, "192.168.77.11:51820"),
                None,
            )
            .unwrap();
        let j3 = startup
            .store
            .join_machine(
                sample_join("km-3", "cp-2", "key3", &tok.token, "192.168.77.12:51820"),
                None,
            )
            .unwrap();

        // Single-CP cluster with ha_enabled = true allows joining workers AND extra control planes later.
        startup
            .store
            .create_cluster(
                CreateClusterRequest {
                    name: "ha-grow".into(),
                    control_plane: vec!["km-1".into()],
                    workers: vec![],
                    containers_enabled: true,
                    k3s_enabled: true,
                    k3s_version: "v1.31.4+k3s1".into(),
                    rollback_timeout_secs: 90,
                    runtime_engine: Some("kiri".into()),
                    ha_enabled: true,
                },
                "admin",
            )
            .unwrap();

        // Join worker km-2
        let c = startup
            .store
            .join_cluster(
                "ha-grow",
                JoinClusterRequest {
                    machine_id: "km-2".into(),
                    role: ClusterRole::Worker,
                },
                "admin",
            )
            .unwrap();
        assert_eq!(c.workers, vec!["km-2"]);

        // Join second control plane km-3 (allowed because ha_enabled = true initialized etcd)
        let c2 = startup
            .store
            .join_cluster(
                "ha-grow",
                JoinClusterRequest {
                    machine_id: "km-3".into(),
                    role: ClusterRole::ControlPlane,
                },
                "admin",
            )
            .unwrap();
        assert_eq!(c2.control_plane, vec!["km-1", "km-3"]);

        // Sync km-2 and confirm it gets k3s agent pointing at km-1's mesh IP and peers with km-1 + km-3
        let s2 = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-2",
                    &j2.machine_token,
                    "wk-1",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    0,
                    false,
                ),
                None,
            )
            .unwrap();
        let cfg2 = s2.desired_config.expect("desired config for joined worker");
        assert_eq!(cfg2.workloads.kubernetes.role.as_deref(), Some("agent"));
        assert_eq!(
            cfg2.workloads.kubernetes.server_url.as_deref(),
            Some(format!("https://{}:6443", j1.mesh_ip).as_str())
        );
        assert_eq!(s2.peers.len(), 2);

        // Remove worker km-2 -> becomes Free again
        let c3 = startup
            .store
            .remove_from_cluster("ha-grow", "km-2", "admin")
            .unwrap();
        assert!(c3.workers.is_empty());

        // Single-CP SQLite cluster rejects joining a 2nd control plane (409)
        let j4 = startup
            .store
            .join_machine(
                sample_join("km-4", "sq-cp", "key4", &tok.token, "192.168.77.13:51820"),
                None,
            )
            .unwrap();
        let _ = (j3, j4);
        startup
            .store
            .create_cluster(
                CreateClusterRequest {
                    name: "sqlite-one".into(),
                    control_plane: vec!["km-4".into()],
                    workers: vec![],
                    containers_enabled: true,
                    k3s_enabled: true,
                    k3s_version: "v1.31.4+k3s1".into(),
                    rollback_timeout_secs: 90,
                    runtime_engine: Some("kiri".into()),
                    ha_enabled: false,
                },
                "admin",
            )
            .unwrap();
        let (code, msg) = startup
            .store
            .join_cluster(
                "sqlite-one",
                JoinClusterRequest {
                    machine_id: "km-2".into(),
                    role: ClusterRole::ControlPlane,
                },
                "admin",
            )
            .unwrap_err();
        assert_eq!(code, 409);
        assert!(msg.contains("SQLite"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn etcd_backup_restore_graceful_cp_drain_and_wal_migration() {
        let (dir, startup) = test_store("etcd-wal");
        assert_eq!(
            startup
                .store
                .db_journal_mode()
                .unwrap()
                .to_ascii_lowercase(),
            "wal"
        );
        let js = join_n(&startup, 3);
        startup
            .store
            .create_cluster(
                cluster_req("prod", &["km-0", "km-1", "km-2"], &[], true, None),
                "admin",
            )
            .unwrap();

        // 1. Trigger cluster backup -> primary CP km-0 receives EtcdClusterAction::Snapshot.
        let b = startup
            .store
            .trigger_cluster_backup(
                "prod",
                ClusterBackupRequest {
                    name: Some("nightly".into()),
                },
                "admin",
            )
            .unwrap();
        let req_id = match b.pending_action.expect("pending snapshot") {
            EtcdClusterAction::Snapshot { request_id, name } => {
                assert_eq!(name.as_deref(), Some("nightly"));
                request_id
            }
            other => panic!("expected Snapshot, got {other:?}"),
        };

        let sync0 = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-0",
                    &js[0].machine_token,
                    "node-0",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(matches!(
            sync0.pending_etcd_action,
            Some(EtcdClusterAction::Snapshot { .. })
        ));

        // Non-primary CP km-1 does not receive the primary action.
        let sync1 = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-1",
                    &js[1].machine_token,
                    "node-1",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        assert!(sync1.pending_etcd_action.is_none());

        // km-0 completes the snapshot and reports it back on next sync.
        let mut ack_sync = sample_sync(
            "km-0",
            &js[0].machine_token,
            "node-0",
            "Kiri Linux 0.2.0",
            Slot::A,
            1,
            false,
        );
        ack_sync.completed_etcd_action_id = Some(req_id);
        ack_sync.etcd_snapshots.push(EtcdSnapshotInfo {
            name: "nightly".into(),
            size_bytes: 4096,
            modified_epoch_secs: 1_700_000_000,
            sha256: "a".repeat(64),
        });
        let after = startup.store.sync_machine(ack_sync, None).unwrap();
        assert!(after.pending_etcd_action.is_none());

        let backups = startup.store.list_cluster_backups("prod").unwrap();
        assert_eq!(backups.snapshots.len(), 1);
        assert_eq!(backups.snapshots[0].name, "nightly");
        assert!(backups.pending_action.is_none());

        // 2. Removing CP km-2 automatically queues graceful etcd member removal on surviving CP km-0.
        startup
            .store
            .remove_from_cluster("prod", "km-2", "admin")
            .unwrap();
        let sync_rm = startup
            .store
            .sync_machine(
                sample_sync(
                    "km-0",
                    &js[0].machine_token,
                    "node-0",
                    "Kiri Linux 0.2.0",
                    Slot::A,
                    1,
                    false,
                ),
                None,
            )
            .unwrap();
        match sync_rm.pending_etcd_action {
            Some(EtcdClusterAction::RemoveMember { node_name, .. }) => {
                assert_eq!(node_name, "node-2")
            }
            other => panic!("expected RemoveMember for node-2, got {other:?}"),
        }

        // 3. Hot-swap TLS certificate works cleanly.
        let fresh_pki = tls::PkiBundle::generate("fleet.example.com", &[]).unwrap();
        startup
            .store
            .swap_tls_cert_pem(&fresh_pki.node_cert_pem, &fresh_pki.node_key_pem)
            .expect("hot-swap TLS cert");

        // 4. Reopen same data_dir and verify SQLite WAL state survived restart intact.
        drop(startup);
        let reopened = FleetStore::open(FleetStoreConfig {
            data_dir: dir.clone(),
            fleet_name: "Test Fleet".into(),
            controller_url: "https://127.0.0.1:8443".into(),
            extra_sans: vec![],
            admin_token_override: Some("kfa_test_admin_secret".into()),
            releases_dir: None,
            database_url: None,
            oidc: None,
        })
        .expect("reopen sqlite wal");
        assert_eq!(
            reopened
                .store
                .list_cluster_backups("prod")
                .unwrap()
                .snapshots
                .len(),
            1
        );
        assert_eq!(reopened.store.list_clusters().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_enqueue_leaves_no_command_or_audit_entry() {
        let (dir, startup) = test_store("enqueue");
        join_n(&startup, 1);
        let store = &startup.store;
        let audit_len = store.list_audit().len();
        let durable_len = store.db().count_audit_events().unwrap();
        store
            .db()
            .with_sqlite(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER fail_snapshot BEFORE UPDATE ON fleet_snapshot
                 BEGIN SELECT RAISE(ABORT, 'forced enqueue failure'); END;",
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        let request = crate::console_api::MachineActionRequest {
            action: "poweroff".into(),
        };
        let (status, message) = store
            .execute_machine_action("km-0", request, "admin")
            .unwrap_err();
        assert_eq!(status, 500);
        assert!(message.contains("forced enqueue failure"));
        assert!(store.lock_state().commands.is_empty());
        assert_eq!(store.list_audit().len(), audit_len);
        assert_eq!(store.db().count_audit_events().unwrap(), durable_len);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn two_postgres_replicas_share_pki_and_sync_state_live() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::AtomicBool;

        // If KIRI_TEST_POSTGRES_URL is set, run directly against that real live PostgreSQL server;
        // otherwise spin up an in-process multi-connection PostgreSQL v3 wire server.
        let external_url = std::env::var("KIRI_TEST_POSTGRES_URL")
            .ok()
            .filter(|v| !v.trim().is_empty());

        struct MockPgShared {
            pki: Option<(String, String, String)>,
            snapshot: Option<(u64, String)>,
            stacks_snapshot: Option<(u64, String)>,
        }
        let shared = Arc::new(Mutex::new(MockPgShared {
            pki: None,
            snapshot: None,
            stacks_snapshot: None,
        }));
        let stop = Arc::new(AtomicBool::new(false));

        let (pg_url, srv_handle) = if let Some(url) = external_url {
            (url, None)
        } else {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let shared_c = Arc::clone(&shared);
            let stop_c = Arc::clone(&stop);
            let h = std::thread::spawn(move || {
                fn write_pg(s: &mut TcpStream, tag: u8, body: &[u8]) {
                    let len = (body.len() + 4) as u32;
                    let _ = s.write_all(&[tag]);
                    let _ = s.write_all(&len.to_be_bytes());
                    let _ = s.write_all(body);
                }
                fn write_row(s: &mut TcpStream, cols: &[Option<&str>]) {
                    let mut buf = Vec::new();
                    buf.extend_from_slice(&(cols.len() as u16).to_be_bytes());
                    for c in cols {
                        match c {
                            Some(v) => {
                                buf.extend_from_slice(&(v.len() as i32).to_be_bytes());
                                buf.extend_from_slice(v.as_bytes());
                            }
                            None => buf.extend_from_slice(&(-1i32).to_be_bytes()),
                        }
                    }
                    write_pg(s, b'D', &buf);
                }
                let mut conns = Vec::new();
                while !stop_c.load(Ordering::Relaxed) {
                    if let Ok((mut sock, _)) = listener.accept() {
                        sock.set_nonblocking(false).unwrap();
                        let sh = Arc::clone(&shared_c);
                        conns.push(std::thread::spawn(move || {
                            let mut lbuf = [0u8; 4];
                            if sock.read_exact(&mut lbuf).is_err() {
                                return;
                            }
                            let n = u32::from_be_bytes(lbuf) as usize;
                            let mut st = vec![0u8; n - 4];
                            if sock.read_exact(&mut st).is_err() {
                                return;
                            }
                            write_pg(&mut sock, b'R', &0u32.to_be_bytes());
                            write_pg(&mut sock, b'Z', b"I");
                            let mut last_sql = String::new();
                            let mut last_params: Vec<Option<String>> = Vec::new();
                            loop {
                                let mut hdr = [0u8; 5];
                                if sock.read_exact(&mut hdr).is_err() {
                                    break;
                                }
                                let blen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])
                                    as usize
                                    - 4;
                                let mut body = vec![0u8; blen];
                                if blen > 0 && sock.read_exact(&mut body).is_err() {
                                    break;
                                }
                                match hdr[0] {
                                    b'Q' => {
                                        write_pg(&mut sock, b'C', b"OK\0");
                                        write_pg(&mut sock, b'Z', b"I");
                                    }
                                    b'P' => {
                                        let rest = &body[1..];
                                        let nul = rest.iter().position(|&b| b == 0).unwrap();
                                        last_sql = String::from_utf8(rest[..nul].to_vec()).unwrap();
                                        write_pg(&mut sock, b'1', &[]);
                                    }
                                    b'B' => {
                                        let cnt = u16::from_be_bytes([body[4], body[5]]) as usize;
                                        let mut pos = 6;
                                        last_params.clear();
                                        for _ in 0..cnt {
                                            let pl = i32::from_be_bytes([
                                                body[pos],
                                                body[pos + 1],
                                                body[pos + 2],
                                                body[pos + 3],
                                            ]);
                                            pos += 4;
                                            if pl < 0 {
                                                last_params.push(None);
                                            } else {
                                                let l = pl as usize;
                                                last_params.push(Some(
                                                    String::from_utf8(body[pos..pos + l].to_vec())
                                                        .unwrap(),
                                                ));
                                                pos += l;
                                            }
                                        }
                                        write_pg(&mut sock, b'2', &[]);
                                    }
                                    b'E' => {
                                        let mut db = sh.lock().unwrap();
                                        if last_sql.contains("INSERT INTO fleet_pki") {
                                            if db.pki.is_none() {
                                                db.pki = Some((
                                                    last_params[0].clone().unwrap_or_default(),
                                                    last_params[1].clone().unwrap_or_default(),
                                                    last_params[2].clone().unwrap_or_default(),
                                                ));
                                            }
                                        } else if last_sql.contains("SELECT ca_cert_pem, ca_key_pem, admin_token_hash FROM fleet_pki") {
                                            if let Some((ref c, ref k, ref h)) = db.pki {
                                                write_row(&mut sock, &[Some(c), Some(k), Some(h)]);
                                            }
                                        } else if last_sql.contains("INSERT INTO fleet_snapshot") {
                                            let nr = db.snapshot.as_ref().map(|(r, _)| r + 1).unwrap_or(1);
                                            if let Some(json) = last_params.get(1).cloned().flatten() {
                                                db.snapshot = Some((nr, json));
                                            }
                                            let s = nr.to_string();
                                            write_row(&mut sock, &[Some(s.as_str())]);
                                        } else if last_sql.contains("SELECT rev::text, payload_json FROM fleet_snapshot") {
                                            if let Some((r, ref j)) = db.snapshot {
                                                let s = r.to_string();
                                                write_row(&mut sock, &[Some(s.as_str()), Some(j.as_str())]);
                                            }
                                        } else if last_sql.contains("SELECT rev::text FROM fleet_snapshot")
                                            && let Some((r, _)) = db.snapshot
                                        {
                                            let s = r.to_string();
                                            write_row(&mut sock, &[Some(s.as_str())]);
                                        } else if last_sql.contains("COALESCE((SELECT rev FROM stacks_snapshot") {
                                            let r = db.stacks_snapshot.as_ref().map_or(0, |(r, _)| *r);
                                            let s = r.to_string();
                                            write_row(&mut sock, &[Some(s.as_str())]);
                                        } else if last_sql.contains("INSERT INTO stacks_snapshot") {
                                            let nr = last_params
                                                .first()
                                                .and_then(|v| v.as_deref())
                                                .and_then(|s| s.parse::<u64>().ok())
                                                .unwrap_or(1);
                                            if let Some(json) = last_params.get(2).cloned().flatten() {
                                                db.stacks_snapshot = Some((nr, json));
                                            }
                                            let s = nr.to_string();
                                            write_row(&mut sock, &[Some(s.as_str())]);
                                        } else if last_sql.contains("SELECT rev::text, payload_json FROM stacks_snapshot") {
                                            if let Some((r, ref j)) = db.stacks_snapshot {
                                                let s = r.to_string();
                                                write_row(&mut sock, &[Some(s.as_str()), Some(j.as_str())]);
                                            }
                                        } else if last_sql.contains("SELECT rev::text FROM stacks_snapshot")
                                            && let Some((r, _)) = db.stacks_snapshot
                                        {
                                            let s = r.to_string();
                                            write_row(&mut sock, &[Some(s.as_str())]);
                                        }
                                        write_pg(&mut sock, b'C', b"OK\0");
                                    }
                                    b'S' => {
                                        write_pg(&mut sock, b'Z', b"I");
                                    }
                                    _ => {}
                                }
                            }
                        }));
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
                for c in conns {
                    let _ = c.join();
                }
            });
            (
                format!(
                    "postgres://kiri:pw@127.0.0.1:{}/fleet?sslmode=disable",
                    addr.port()
                ),
                Some(h),
            )
        };

        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir_a = std::env::temp_dir().join(format!("kiri-ha-a-{}-{seq}", std::process::id()));
        let dir_b = std::env::temp_dir().join(format!("kiri-ha-b-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);

        let rep_a = FleetStore::open(FleetStoreConfig {
            data_dir: dir_a.clone(),
            fleet_name: "HA Fleet".into(),
            controller_url: "https://fleet.internal:8443".into(),
            extra_sans: vec!["127.0.0.1".into()],
            admin_token_override: Some("kfa_shared_ha_secret".into()),
            releases_dir: None,
            database_url: Some(pg_url.clone()),
            oidc: None,
        })
        .expect("open replica A");

        let rep_b = FleetStore::open(FleetStoreConfig {
            data_dir: dir_b.clone(),
            fleet_name: "HA Fleet".into(),
            controller_url: "https://fleet.internal:8443".into(),
            extra_sans: vec!["127.0.0.1".into()],
            admin_token_override: None, // should adopt Replica A's shared PKI + admin hash from Postgres
            releases_dir: None,
            database_url: Some(pg_url),
            oidc: None,
        })
        .expect("open replica B");

        // Both replicas share the exact same Fleet Root CA fingerprint and root admin credential.
        assert_eq!(rep_a.ca_fingerprint, rep_b.ca_fingerprint);
        assert!(rep_b.store.verify_admin_token("kfa_shared_ha_secret"));

        // Write on Replica A -> immediately visible on Replica B without restart.
        let tok = rep_a
            .store
            .create_token(
                CreateTokenRequest {
                    label: "ha-sync".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 5,
                    auto_approve: true,
                },
                "admin",
            )
            .expect("create token on A");
        assert!(
            rep_b
                .store
                .list_tokens()
                .iter()
                .any(|t| t.id == tok.summary.id),
            "replica B must see token created on replica A via rev sync"
        );

        // The revision API is SQLite-only. Reject it before publishing desired state.
        let machine = "km-pg-revision";
        rep_a
            .store
            .join_machine(
                sample_join(
                    machine,
                    "pg-node",
                    "pubPG",
                    &tok.token,
                    "192.168.77.10:51820",
                ),
                None,
            )
            .unwrap();
        let rev = rep_a.store.db().current_rev().unwrap();
        let request = crate::console_api::PutMachineConfigRequest {
            config_yaml: "schema: kiri.node/v1\nnode:\n  hostname: updated\n  image: example\n"
                .into(),
        };
        let (status, reason) = rep_a
            .store
            .put_machine_declarative_config(machine, request, "admin")
            .unwrap_err();
        assert_eq!(status, 501);
        assert!(reason.contains("PostgreSQL"));
        assert_eq!(
            rep_a
                .store
                .get_machine_declarative_config(machine)
                .unwrap_err()
                .0,
            501
        );
        assert_eq!(rep_a.store.db().current_rev().unwrap(), rev);
        assert_eq!(
            rep_a.store.get_machine(machine).unwrap().desired_fleet_rev,
            0
        );

        let act = |action: &str| {
            let req = crate::console_api::MachineActionRequest {
                action: action.into(),
            };
            rep_a.store.execute_machine_action(machine, req, "admin")
        };
        let audit_len = rep_a.store.list_audit().len();
        for action in ["cordon", "drain", "uncordon"] {
            assert_eq!(act(action).unwrap_err().0, 501);
            assert!(rep_a.store.lock_state().commands.is_empty());
            assert_eq!(rep_a.store.list_audit().len(), audit_len);
            assert_eq!(rep_a.store.db().current_rev().unwrap(), rev);
        }
        let queued = act("poweroff").unwrap();
        assert_eq!(queued.status, "queued");
        assert_eq!(rep_b.store.lock_state().commands[0].id, queued.id);

        // Write on Replica B -> immediately visible on Replica A without restart.
        let user = rep_b
            .store
            .create_user(
                CreateUserRequest {
                    name: "sre-b".into(),
                    email: "sre@example.com".into(),
                    role: "operator".into(),
                },
                "admin",
            )
            .expect("create user on B");
        let principal = rep_a
            .store
            .authenticate_bearer(&user.token)
            .expect("replica A must authenticate user created on replica B");
        assert_eq!(principal.name, "sre-b");

        // Stacks HA isolation + cross-replica CAS + revocation tombstone:
        // Replica A writes a Stacks secret while Replica B writes an ordinary Fleet token and
        // a second Stacks secret; both secrets and the Fleet token survive without lost writes.
        rep_a
            .store
            .stacks_put_secret("admin", "pg_ha_a", b"secret-a")
            .expect("put secret A on replica A");
        let _tok_b = rep_b
            .store
            .create_token(
                CreateTokenRequest {
                    label: "fleet-write-b".into(),
                    labels: BTreeMap::new(),
                    ttl_secs: 600,
                    max_uses: 5,
                    auto_approve: true,
                },
                "admin",
            )
            .expect("create token on B");
        rep_b
            .store
            .stacks_put_secret("admin", "pg_ha_b", b"secret-b")
            .expect("put secret B on replica B");
        let secrets_a: Vec<String> = rep_a
            .store
            .stacks_list_secrets(true)
            .into_iter()
            .map(|s| s.name)
            .collect();
        let secrets_b: Vec<String> = rep_b
            .store
            .stacks_list_secrets(true)
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(secrets_a, vec!["pg_ha_a", "pg_ha_b"]);
        assert_eq!(secrets_b, vec!["pg_ha_a", "pg_ha_b"]);

        // Revoking a machine on Replica B before its first Stacks sync must record a durable
        // tombstone in `stacks_snapshot` so Replica A cannot race and persist `approved=true`.
        let rev_id = "km-pg-revoked-before-sync";
        rep_a
            .store
            .join_machine(
                sample_join(
                    rev_id,
                    "rev-node",
                    "pubREV",
                    &tok.token,
                    "192.168.77.11:51820",
                ),
                None,
            )
            .unwrap();
        // Force Replica A's cached stacks_rev behind so it hits CAS conflict against Replica B.
        rep_b
            .store
            .revoke_machine(rev_id, "admin")
            .expect("revoke on replica B");
        let sync_err = rep_a
            .store
            .stacks_worker_sync(
                rev_id,
                crate::stacks::WorkerSyncRequest {
                    heartbeat: Some(crate::stacks::WorkerHeartbeat {
                        machine_id: rev_id.to_owned(),
                        healthy: true,
                        arch: "amd64".to_owned(),
                        labels: BTreeMap::new(),
                        cpu_millicores_total: 4000,
                        memory_mib_total: 4096,
                        gpus: Vec::new(),
                        lease_ttl_ms: Some(60_000),
                        edge_proxy: false,
                    }),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(sync_err.0, 403);
        assert!(
            rep_b
                .store
                .stacks_nodes()
                .into_iter()
                .all(|n| n.machine_id != rev_id || !n.approved),
            "revoked machine must never be persisted as approved across replicas"
        );

        drop(rep_a);
        drop(rep_b);
        stop.store(true, Ordering::Relaxed);
        if let Some(h) = srv_handle {
            let _ = h.join();
        }
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn stacks_cas_returns_409_when_retries_exhausted() {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("kiri-stacks-cas-409-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = FleetStore::open(FleetStoreConfig {
            data_dir: dir.clone(),
            fleet_name: "CAS Test".into(),
            controller_url: "https://fleet.internal:8443".into(),
            extra_sans: vec!["127.0.0.1".into()],
            admin_token_override: Some("kfa_cas_409_secret".into()),
            releases_dir: None,
            database_url: None,
            oidc: None,
        })
        .expect("open store")
        .store;

        // Every closure invocation bumps the underlying DB rev directly so CAS always conflicts.
        let err = store
            .update_stacks_cas(|s| {
                let cur = store.db().current_stacks_rev().unwrap();
                let payload = serde_json::to_string(s).unwrap();
                let _ = store.db().save_stacks_cas(cur, &payload, None).unwrap();
                Ok((true, ()))
            })
            .unwrap_err();
        assert_eq!(err.0, 409, "CAS exhaustion must return HTTP 409 Conflict");
        let _ = fs::remove_dir_all(&dir);
    }
}
