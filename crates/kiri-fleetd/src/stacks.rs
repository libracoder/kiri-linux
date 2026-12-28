//! Kiri Stacks control-plane integration inside `kiri-fleetd`.
//!
//! Persists the deterministic [`ClusterSnapshot`] reconciler, AES-256-GCM encrypted versioned
//! secrets, per-edge route acknowledgements, revocation tombstones, and redacted deployment events
//! atomically in `stacks_snapshot` (using compare-and-swap on `stacks_snapshot.rev` so both
//! embedded SQLite WAL and multi-replica PostgreSQL HA deployments are linearizable with zero
//! lost writes, isolated from ordinary Fleet writes).
//!
//! Worker directive delivery is strictly level-triggered from `snapshot.tasks`: there is no
//! lossy imperative outbox queue. Any active `Assigned` task is delivered with the current
//! manager `epoch` and hydrated pinned secrets until the worker reports `Starting`/`Running`;
//! any `stop_requested` or unfenced `Lost` task emits `StopTask` with its exact `generation`
//! until the worker confirms termination or the node is fenced.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use kiri_node_proto::fleet::{AuditEvent, MachineState};
use kiri_stacks_compose::{
    ComposeError, Diagnostic, MigrationReport, SecretCandidate, TranslateOptions,
    analyze_migration, render_compose_yaml, translate_compose,
};
use kiri_stacks_core::{
    ApplyError, ClusterSnapshot, Command, DEFAULT_STATEFUL_LEASE_SECS, Effect,
    InMemoryStateMachine, RolloutStatus, ServicePlanAction, StackPlan, StackRecord,
    StackStateMachine, TaskRecord, compute_plan,
};
use kiri_stacks_proto::{
    Assignment, DeploymentEvent, GpuDevice, NodeInfo, PROTOCOL_VERSION, PublishedRoute,
    ServiceSpec, StackSpec, TaskObservation, TaskState, validate_secret_name,
};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use ring::hkdf;
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};

use crate::state::FleetStore;

/// Maximum plaintext secret payload size accepted by `PUT /api/v1/secrets/{name}` (64 KiB).
pub const MAX_SECRET_VALUE_BYTES: usize = 64 * 1024;

/// Maximum redacted deployment events retained in snapshots.
const MAX_STACK_EVENTS: usize = 256;

/// Default worker lease duration applied on heartbeat if caller omits `lease_ttl_ms`.
const DEFAULT_WORKER_LEASE_TTL_MS: u64 = 30_000;

/// Minimum allowed worker lease TTL (ms).
const MIN_WORKER_LEASE_TTL_MS: u64 = 5_000;

/// Maximum allowed worker lease TTL (ms) so a worker cannot grant itself an infinite lease.
const MAX_WORKER_LEASE_TTL_MS: u64 = 120_000;

/// Periodic background tick interval for lease expiry, rollouts, retries, and cron schedules.
pub const STACKS_TICK_INTERVAL: Duration = Duration::from_secs(5);

const SECRET_HKDF_SALT: &[u8] = b"kiri-stacks-secret-salt-v1";
const SECRET_HKDF_INFO: &[u8] = b"kiri-stacks-secret-aes256gcm-v1";

fn default_cluster_snapshot() -> ClusterSnapshot {
    InMemoryStateMachine::new(1).snapshot()
}

const fn default_true() -> bool {
    true
}

/// AES-256-GCM encrypted secret stored in `stacks_snapshot` (never plaintext on disk).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct EncryptedSecretRecord {
    pub(crate) digest: String,
    pub(crate) version: u64,
    pub(crate) byte_len: usize,
    pub(crate) updated_at_ms: u64,
    pub(crate) nonce_b64: String,
    pub(crate) ciphertext_b64: String,
}

/// Public secret metadata (NEVER includes plaintext or ciphertext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub name: String,
    /// Content digest (populated for Operator/Admin callers; omitted for Viewers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    pub version: u64,
    pub byte_len: usize,
    pub updated_at_ms: u64,
}

/// Authoritative route snapshot served to `kiri-edge` workers and admin API callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedRouteTable {
    pub generation: u64,
    pub acked_generation: u64,
    pub routes: Vec<PublishedRoute>,
}

/// Directive delivered to an authenticated worker node during `/v1/stacks/worker/sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum WorkerDirective {
    DispatchTask {
        assignment: Box<Assignment>,
        /// Base64-encoded secret bytes scoped strictly to `assignment.secrets`
        /// (exact pinned version matching `SecretRef.digest`).
        #[serde(default)]
        secrets_b64: BTreeMap<String, String>,
    },
    StopTask {
        task_id: String,
        attempt_id: String,
        /// Assignment generation for strict `TaskObservation` confirmation.
        generation: u64,
        drain_timeout_secs: u32,
    },
}

/// Persisted Kiri Stacks control-plane runtime state stored in `stacks_snapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StacksRuntimeState {
    #[serde(default = "default_cluster_snapshot")]
    pub(crate) snapshot: ClusterSnapshot,
    /// Encrypted secret versions keyed by `name -> version -> record`.
    /// Retaining versions pinned by active/retained stack revisions guarantees rollbacks can
    /// decrypt the exact secret version pinned when that revision was deployed.
    #[serde(default)]
    pub(crate) encrypted_secrets: BTreeMap<String, BTreeMap<u64, EncryptedSecretRecord>>,
    /// Per-edge-node highest acknowledged route generation (`machine_id -> generation`).
    /// Global `acked_route_generation` only advances to the minimum across all live edge nodes.
    #[serde(default)]
    pub(crate) edge_acked_generations: BTreeMap<String, u64>,
    /// Durable machine revocation tombstones stored inside `stacks_snapshot` so cross-replica
    /// CAS checks linearize revocation against in-flight `stacks_worker_sync` requests.
    #[serde(default)]
    pub(crate) revoked_nodes: BTreeSet<String>,
    #[serde(default)]
    pub(crate) recent_events: Vec<DeploymentEvent>,
}

impl Default for StacksRuntimeState {
    fn default() -> Self {
        Self {
            snapshot: default_cluster_snapshot(),
            encrypted_secrets: BTreeMap::new(),
            edge_acked_generations: BTreeMap::new(),
            revoked_nodes: BTreeSet::new(),
            recent_events: Vec::new(),
        }
    }
}

impl StacksRuntimeState {
    /// Increments the manager epoch once when reopening persisted Stacks state after a restart.
    pub(crate) fn bump_epoch_on_restart(&mut self) -> bool {
        if self.snapshot.stacks.is_empty()
            && self.snapshot.nodes.is_empty()
            && self.snapshot.tasks.is_empty()
            && self.snapshot.secrets.is_empty()
        {
            return false;
        }
        if let Ok(sm) = InMemoryStateMachine::try_from_snapshot(self.snapshot.clone()) {
            self.snapshot = sm.snapshot();
            true
        } else {
            false
        }
    }

    /// Immediately records a durable revocation tombstone, marks any known Stacks node unapproved,
    /// and removes it from live edge acks. Always returns `true` the first time a machine is
    /// revoked so `stacks_snapshot.rev` advances and invalidates any in-flight worker sync CAS.
    pub(crate) fn revoke_machine(&mut self, machine_id: &str) -> bool {
        let mut changed = self.revoked_nodes.insert(machine_id.to_owned());
        if let Some(node) = self.snapshot.nodes.get_mut(machine_id)
            && (node.approved || node.healthy)
        {
            node.approved = false;
            node.healthy = false;
            changed = true;
        }
        if self.edge_acked_generations.remove(machine_id).is_some() {
            changed = true;
        }
        changed
    }

    /// Clears a revocation tombstone when a machine is explicitly approved or re-enrolled with
    /// auto-approval.
    pub(crate) fn clear_revoked(&mut self, machine_id: &str) -> bool {
        self.revoked_nodes.remove(machine_id)
    }
}

/// Input accepted by `POST /api/v1/stacks`, `/api/v1/stacks/plan`, and `/api/v1/stacks/migrate`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ComposeInput {
    /// Raw Docker Compose / Swarm YAML document.
    #[serde(default)]
    pub compose_yaml: Option<String>,
    /// Optional stack name override (equivalent to `--name`).
    #[serde(default)]
    pub stack_name: Option<String>,
    /// Environment variables for `${VAR}` interpolation (from `.env` / `--env-file`).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Active Compose profiles (`--profile`).
    #[serde(default)]
    pub profiles: BTreeSet<String>,
    /// Pre-built normalized [`StackSpec`] (alternative to `compose_yaml`).
    #[serde(default)]
    pub spec: Option<StackSpec>,
}

/// Deploy request submitted to `POST /api/v1/stacks`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackDeployRequest {
    #[serde(flatten)]
    pub input: ComposeInput,
    /// Optional optimistic concurrency check against `latest_revision`.
    #[serde(default)]
    pub expected_revision: Option<u64>,
    /// Optional client idempotency key for safe retries.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// Response returned by `POST /api/v1/stacks`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackDeployResponse {
    pub stack: StackRecord,
    pub tasks: Vec<TaskRecord>,
    pub diagnostics: Vec<Diagnostic>,
    pub secret_candidates: Vec<SecretCandidate>,
    pub effects_count: usize,
}

/// Response returned by `POST /api/v1/stacks/plan`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackPlanResponse {
    pub deployable: bool,
    pub spec: Option<StackSpec>,
    pub plan: Option<StackPlan>,
    pub diagnostics: Vec<Diagnostic>,
    pub secret_candidates: Vec<SecretCandidate>,
}

/// Response returned by `POST /api/v1/stacks/migrate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackMigrateResponse {
    pub deployable: bool,
    pub spec: Option<StackSpec>,
    /// Normalized Compose YAML rendered from `spec` (absent when translation was blocked).
    pub rendered_yaml: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
    pub secret_candidates: Vec<SecretCandidate>,
}

/// Compact summary row returned by `GET /api/v1/stacks`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackSummary {
    pub name: String,
    pub active_revision: u64,
    pub latest_revision: u64,
    pub rolling_revision: Option<u64>,
    pub status: RolloutStatus,
    pub services_count: usize,
    pub running_tasks: usize,
    pub desired_replicas: u32,
    pub domains: Vec<String>,
}

/// Response returned by `GET /api/v1/stacks`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StacksListResponse {
    pub stacks: Vec<StackSummary>,
    pub route_generation: u64,
    pub acked_route_generation: u64,
    pub nodes_count: usize,
    pub epoch: u64,
}

/// Detailed view returned by `GET /api/v1/stacks/{name}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackDetailResponse {
    pub stack: StackRecord,
    pub active_spec: Option<StackSpec>,
    pub rolling_spec: Option<StackSpec>,
    pub tasks: Vec<TaskRecord>,
    pub events: Vec<DeploymentEvent>,
    pub routes: PublishedRouteTable,
}

/// Request body for `POST /api/v1/stacks/{name}/scale`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackScaleRequest {
    pub service: String,
    pub replicas: u32,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// Request body for `POST /api/v1/stacks/{name}/rollback`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackRollbackRequest {
    #[serde(default)]
    pub target_revision: Option<u64>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// Generic action response for scale, rollback, remove, cordon, and fence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackActionResponse {
    pub ok: bool,
    pub stack: Option<StackRecord>,
    pub effects_count: usize,
}

/// Request body for `PUT /api/v1/secrets/{name}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutSecretRequest {
    /// UTF-8 secret value (alternative to `value_b64`).
    #[serde(default)]
    pub value: Option<String>,
    /// Base64-encoded binary secret bytes (alternative to `value`).
    #[serde(default)]
    pub value_b64: Option<String>,
}

/// Worker heartbeat payload included in `POST /v1/stacks/worker/sync`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerHeartbeat {
    /// Optional machine ID (if non-empty, must match authenticated `X-Kiri-Machine-Id`).
    #[serde(default)]
    pub machine_id: String,
    /// Whether the worker engine and local agent health probes are passing.
    #[serde(default = "default_true")]
    pub healthy: bool,
    /// CPU architecture (e.g. `amd64`, `arm64`). Falls back to Fleet machine arch if empty.
    #[serde(default)]
    pub arch: String,
    /// Ignored for placement scheduling: operator-assigned Fleet machine labels are authoritative
    /// so a compromised worker cannot self-assert placement labels to attract restricted secrets.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Total allocatable CPU in millicores.
    pub cpu_millicores_total: u32,
    /// Total allocatable memory in MiB.
    pub memory_mib_total: u64,
    /// Physical GPUs advertised from validated hook-free static CDI specs.
    #[serde(default)]
    pub gpus: Vec<GpuDevice>,
    /// Requested lease TTL in ms (clamped server-side to `5_000..=120_000`).
    #[serde(default)]
    pub lease_ttl_ms: Option<u64>,
    /// True if this node runs `kiri-edge` and participates in route cutover acknowledgements.
    #[serde(default)]
    pub edge_proxy: bool,
}

/// Request body for machine-authenticated `POST /v1/stacks/worker/sync`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerSyncRequest {
    /// Worker capacity and GPU/arch/label inventory heartbeat.
    #[serde(default)]
    pub heartbeat: Option<WorkerHeartbeat>,
    /// Task lifecycle and health observations reported since last sync.
    #[serde(default)]
    pub observations: Vec<TaskObservation>,
    /// Latest `route_generation` activated by this node's `kiri-edge` proxy.
    #[serde(default)]
    pub edge_ack_generation: Option<u64>,
    /// Last `route_generation` already applied by this worker.
    #[serde(default)]
    pub last_seen_route_generation: u64,
}

/// Response body returned by `POST /v1/stacks/worker/sync`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSyncResponse {
    pub epoch: u64,
    pub directives: Vec<WorkerDirective>,
    /// Populated whenever the control plane's `route_generation` differs from
    /// `last_seen_route_generation` (or when an out-of-range ack requires full resync).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_table: Option<PublishedRouteTable>,
    pub server_time_ms: u64,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sha256_secret_digest(plaintext: &[u8]) -> String {
    let d = digest(&SHA256, plaintext);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in d.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn derive_secret_key(ca_key_pem: &str) -> Result<LessSafeKey, String> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, SECRET_HKDF_SALT);
    let prk = salt.extract(ca_key_pem.as_bytes());
    let okm = prk
        .expand(&[SECRET_HKDF_INFO], &AES_256_GCM)
        .map_err(|_| "failed to derive secret encryption key".to_owned())?;
    let mut key_bytes = [0u8; 32];
    okm.fill(&mut key_bytes)
        .map_err(|_| "failed to materialize secret encryption key".to_owned())?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| "invalid AES-256-GCM key material".to_owned())?;
    Ok(LessSafeKey::new(unbound))
}

fn secret_aad(name: &str, version: u64) -> Aad<Vec<u8>> {
    Aad::from(format!("kiri-secret:{name}:v{version}").into_bytes())
}

fn encrypt_secret(
    ca_key_pem: &str,
    rng: &ring::rand::SystemRandom,
    name: &str,
    version: u64,
    plaintext: &[u8],
) -> Result<(String, String), String> {
    let key = derive_secret_key(ca_key_pem)?;
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| "random generator failure while encrypting secret".to_owned())?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, secret_aad(name, version), &mut in_out)
        .map_err(|_| "secret encryption failed".to_owned())?;
    Ok((B64.encode(nonce_bytes), B64.encode(in_out)))
}

fn decrypt_secret(
    ca_key_pem: &str,
    name: &str,
    rec: &EncryptedSecretRecord,
) -> Result<Vec<u8>, String> {
    let key = derive_secret_key(ca_key_pem)?;
    let nonce_vec = B64
        .decode(&rec.nonce_b64)
        .map_err(|_| format!("corrupted nonce for secret {name:?}"))?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| format!("invalid nonce length for secret {name:?}"))?;
    let mut ciphertext = B64
        .decode(&rec.ciphertext_b64)
        .map_err(|_| format!("corrupted ciphertext for secret {name:?}"))?;
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_arr),
            secret_aad(name, rec.version),
            &mut ciphertext,
        )
        .map_err(|_| format!("secret decryption authentication failed for {name:?}"))?;
    Ok(plaintext.to_vec())
}

fn map_apply_err(err: ApplyError) -> (u16, String) {
    match &err {
        ApplyError::StackNotFound(_)
        | ApplyError::ServiceNotFound { .. }
        | ApplyError::NodeNotFound(_)
        | ApplyError::SecretNotFound(_) => (404, err.to_string()),
        ApplyError::RevisionConflict { .. }
        | ApplyError::IdempotencyConflict { .. }
        | ApplyError::DomainConflict { .. }
        | ApplyError::InsufficientCapacity { .. }
        | ApplyError::SecretInUse { .. } => (409, err.to_string()),
        ApplyError::Validation(_)
        | ApplyError::InvalidRouteGeneration { .. }
        | ApplyError::ScaleOutOfBounds { .. }
        | ApplyError::RollbackUnavailable { .. } => (400, err.to_string()),
    }
}

fn apply_core_command(
    stacks: &mut StacksRuntimeState,
    now_ms: u64,
    cmd: Command,
) -> Result<Vec<Effect>, ApplyError> {
    let mut sm = InMemoryStateMachine::from_snapshot_same_epoch(stacks.snapshot.clone())?;
    let effects = sm.apply(now_ms, cmd)?;
    stacks.snapshot = sm.snapshot();
    record_events(stacks, &effects);
    gc_unreferenced_secret_versions(stacks);
    Ok(effects)
}

fn record_events(stacks: &mut StacksRuntimeState, effects: &[Effect]) {
    for eff in effects {
        if let Effect::EmitEvent(ev) = eff {
            stacks.recent_events.push(ev.clone());
            if stacks.recent_events.len() > MAX_STACK_EVENTS {
                let excess = stacks.recent_events.len() - MAX_STACK_EVENTS;
                stacks.recent_events.drain(0..excess);
            }
        }
    }
}

/// Prunes non-live nodes from `edge_acked_generations` and advances global
/// `acked_route_generation` to the minimum ack across all live participating edge nodes.
fn reconcile_edge_acks(stacks: &mut StacksRuntimeState, now_ms: u64) -> Result<bool, ApplyError> {
    stacks.edge_acked_generations.retain(|mid, _| {
        stacks
            .snapshot
            .nodes
            .get(mid)
            .is_some_and(|n| n.approved && n.healthy && n.lease_expires_at_ms > now_ms)
    });
    let Some(min_ack) = stacks.edge_acked_generations.values().copied().min() else {
        return Ok(false);
    };
    let clamped = min_ack.min(stacks.snapshot.route_generation);
    if clamped > stacks.snapshot.acked_route_generation {
        apply_core_command(
            stacks,
            now_ms,
            Command::AckRouteGeneration {
                route_generation: clamped,
            },
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Synthesizes level-triggered directives for `machine_id` directly from authoritative
/// `snapshot.tasks` plus any immediate zombie stop effects from `ReportObservation`.
fn build_worker_directives(
    ca_key_pem: &str,
    stacks: &StacksRuntimeState,
    machine_id: &str,
    zombie_stops: &[(String, String, u64, u32)],
) -> Vec<WorkerDirective> {
    let snap = &stacks.snapshot;
    let mut directives = Vec::new();
    let mut emitted_stop_keys: BTreeSet<(String, String)> = BTreeSet::new();

    for task in snap.tasks.values() {
        if task.machine_id != machine_id {
            continue;
        }
        // 1. Active task requested to stop, OR unfenced Lost task on a returning node -> StopTask.
        if (task.is_active() && task.stop_requested)
            || (task.state == TaskState::Lost && !task.fenced)
        {
            let drain_timeout_secs = if task.state == TaskState::Lost {
                5
            } else {
                snap.stacks
                    .get(&task.stack)
                    .and_then(|rec| rec.revisions.get(&task.revision))
                    .and_then(|sp| sp.services.get(&task.service))
                    .map_or(30, |svc| svc.update.drain_timeout_secs)
            };
            emitted_stop_keys.insert((task.task_id.clone(), task.attempt_id.clone()));
            directives.push(WorkerDirective::StopTask {
                task_id: task.task_id.clone(),
                attempt_id: task.attempt_id.clone(),
                generation: task.generation,
                drain_timeout_secs,
            });
            continue;
        }

        // 2. Active `Assigned` task (not yet reported Starting/Running, not draining) -> DispatchTask.
        //    Level-triggered: automatically redelivered if a previous sync response was dropped,
        //    always carries current `snap.epoch`, and never dispatches fenced/terminal tasks.
        if task.state == TaskState::Assigned && !task.stop_requested && !task.stop_pending_drain {
            let Some(svc_spec) = snap
                .stacks
                .get(&task.stack)
                .and_then(|rec| rec.revisions.get(&task.revision))
                .and_then(|sp| sp.services.get(&task.service))
            else {
                continue;
            };

            let mut secrets_b64 = BTreeMap::new();
            let mut secret_error = false;
            for sref in &task.pinned_secrets {
                let Some(enc) = stacks
                    .encrypted_secrets
                    .get(&sref.name)
                    .and_then(|vers| vers.get(&sref.version))
                else {
                    secret_error = true;
                    break;
                };
                if enc.digest != sref.digest {
                    secret_error = true;
                    break;
                }
                match decrypt_secret(ca_key_pem, &sref.name, enc) {
                    Ok(bytes) => {
                        secrets_b64.insert(sref.name.clone(), B64.encode(bytes));
                    }
                    Err(_) => {
                        secret_error = true;
                        break;
                    }
                }
            }
            if secret_error {
                // Never brick the worker's heartbeat or other tasks if one task's secret is corrupt.
                continue;
            }

            let assignment = Assignment {
                protocol_version: PROTOCOL_VERSION,
                task_id: task.task_id.clone(),
                attempt_id: task.attempt_id.clone(),
                stack: task.stack.clone(),
                service: task.service.clone(),
                revision: task.revision,
                generation: task.generation,
                epoch: snap.epoch,
                spec: svc_spec.clone(),
                devices: task.gpu_cdi_ids.clone(),
                secrets: task.pinned_secrets.clone(),
                lease_secs: task.stateful.then_some(DEFAULT_STATEFUL_LEASE_SECS),
            };
            directives.push(WorkerDirective::DispatchTask {
                assignment: Box::new(assignment),
                secrets_b64,
            });
        }
    }

    // 3. Immediate zombie stops emitted when a worker reports a live container on an
    //    already-terminal task.
    for (task_id, attempt_id, generation, drain_timeout_secs) in zombie_stops {
        if emitted_stop_keys.insert((task_id.clone(), attempt_id.clone())) {
            directives.push(WorkerDirective::StopTask {
                task_id: task_id.clone(),
                attempt_id: attempt_id.clone(),
                generation: *generation,
                drain_timeout_secs: *drain_timeout_secs,
            });
        }
    }

    directives
}

/// Retains every secret version that is either latest or still pinned by a retained stack
/// revision or an active/unfenced task; prunes older unreferenced ciphertexts.
fn gc_unreferenced_secret_versions(stacks: &mut StacksRuntimeState) {
    let mut keep: BTreeSet<(String, u64)> = BTreeSet::new();
    for (name, meta) in &stacks.snapshot.secrets {
        keep.insert((name.clone(), meta.version));
    }
    for rec in stacks.snapshot.stacks.values() {
        for pins in rec.revision_secrets.values() {
            for sref in pins.values() {
                keep.insert((sref.name.clone(), sref.version));
            }
        }
    }
    for task in stacks.snapshot.tasks.values() {
        if task.is_active() || (task.state == TaskState::Lost && !task.fenced) {
            for sref in &task.pinned_secrets {
                keep.insert((sref.name.clone(), sref.version));
            }
        }
    }
    stacks.encrypted_secrets.retain(|name, versions| {
        versions.retain(|ver, _| keep.contains(&(name.clone(), *ver)));
        !versions.is_empty()
    });
}

fn translate_input_for_migration(input: ComposeInput) -> MigrationReport {
    if let Some(spec) = input.spec {
        return match spec.validate() {
            Ok(()) => MigrationReport {
                spec: Some(spec),
                diagnostics: Vec::new(),
                secret_candidates: Vec::new(),
            },
            Err(e) => MigrationReport {
                spec: None,
                diagnostics: vec![Diagnostic::error(
                    "<validation>",
                    "phase1_invariant_violation",
                    e.to_string(),
                    "Fix the reported Phase 1 StackSpec invariant violation.",
                )],
                secret_candidates: Vec::new(),
            },
        };
    }
    let Some(yaml) = input.compose_yaml else {
        return MigrationReport {
            spec: None,
            diagnostics: vec![Diagnostic::error(
                "<root>",
                "missing_compose_input",
                "request must provide either `compose_yaml` or `spec`",
                "Pass a Docker Compose YAML document in `compose_yaml`.",
            )],
            secret_candidates: Vec::new(),
        };
    };
    let opts = TranslateOptions {
        stack_name: input.stack_name,
        env: input.env,
        profiles: input.profiles,
    };
    analyze_migration(&yaml, &opts)
}

fn active_spec_for_stack(rec: &StackRecord) -> Option<&StackSpec> {
    if rec.active_revision == 0 {
        return None;
    }
    rec.revisions.get(&rec.active_revision)
}

fn rolling_spec_for_stack(rec: &StackRecord) -> Option<&StackSpec> {
    rec.rolling_revision.and_then(|r| rec.revisions.get(&r))
}

fn summarize_stack(snap: &ClusterSnapshot, rec: &StackRecord) -> StackSummary {
    let target_rev = rec.rolling_revision.unwrap_or(rec.active_revision);
    let spec = rolling_spec_for_stack(rec).or_else(|| active_spec_for_stack(rec));
    let (services_count, desired_replicas, domains) = match spec {
        Some(s) => {
            let desired: u32 = s
                .services
                .iter()
                .map(|(svc_name, svc): (&String, &ServiceSpec)| {
                    if svc.schedule.is_some() {
                        0
                    } else {
                        rec.effective_replicas(target_rev, svc_name)
                    }
                })
                .sum();
            let mut doms: Vec<String> = s
                .services
                .values()
                .flat_map(|svc| svc.domains.iter().map(|d| d.host.clone()))
                .collect();
            doms.sort();
            doms.dedup();
            (s.services.len(), desired, doms)
        }
        None => (0, 0, Vec::new()),
    };
    // Only count tasks confirmed `Running` and not stopping (never count `Assigned`/`Starting`/`Draining`).
    let running_tasks = snap
        .tasks
        .values()
        .filter(|t| t.stack == rec.name && t.state == TaskState::Running && !t.stop_requested)
        .count();
    StackSummary {
        name: rec.name.clone(),
        active_revision: rec.active_revision,
        latest_revision: rec.latest_revision(),
        rolling_revision: rec.rolling_revision,
        status: rec.status,
        services_count,
        running_tasks,
        desired_replicas,
        domains,
    }
}

/// Spawns the background Kiri Stacks periodic tick thread (`STACKS_TICK_INTERVAL`).
pub fn spawn_stacks_tick_loop(store: Arc<FleetStore>) {
    let _ = std::thread::Builder::new()
        .name("kiri-stacks-tick".to_owned())
        .spawn(move || {
            loop {
                std::thread::sleep(STACKS_TICK_INTERVAL);
                let _ = store.stacks_tick(now_epoch_ms());
            }
        });
}

impl FleetStore {
    fn resolve_idempotency_key(&self, provided: Option<String>, op: &str, now_ms: u64) -> String {
        if let Some(k) = provided
            && !k.trim().is_empty()
        {
            return k.trim().to_owned();
        }
        let mut r = [0u8; 8];
        let _ = self.rng.fill(&mut r);
        let rand_u64 = u64::from_le_bytes(r);
        format!("{op}-{now_ms}-{rand_u64:016x}")
    }

    /// Lists all deployed Kiri Stacks with service, task, and domain summaries.
    pub fn stacks_list(&self) -> StacksListResponse {
        let stacks_guard = self.lock_stacks();
        let snap = &stacks_guard.snapshot;
        let stacks = snap
            .stacks
            .values()
            .map(|rec| summarize_stack(snap, rec))
            .collect();
        StacksListResponse {
            stacks,
            route_generation: snap.route_generation,
            acked_route_generation: snap.acked_route_generation,
            nodes_count: snap.nodes.len(),
            epoch: snap.epoch,
        }
    }

    /// Returns detailed state for a single stack, or `None` if not found.
    /// When `include_secret_digests` is `false` (Viewer role), redacts all `SecretRef.digest`
    /// fields in `stack.revision_secrets` and `tasks[].pinned_secrets`, and masks all service
    /// `env` values in `stack.revisions`, `active_spec`, and `rolling_spec`.
    pub fn stack_detail(
        &self,
        name: &str,
        include_secret_digests: bool,
    ) -> Option<StackDetailResponse> {
        let stacks_guard = self.lock_stacks();
        let snap = &stacks_guard.snapshot;
        let mut rec = snap.stacks.get(name)?.clone();
        let mut tasks: Vec<TaskRecord> = snap
            .tasks
            .values()
            .filter(|t| t.stack == name)
            .cloned()
            .collect();
        if !include_secret_digests {
            for spec in rec.revisions.values_mut() {
                for svc in spec.services.values_mut() {
                    for val in svc.env.values_mut() {
                        *val = "[REDACTED]".to_owned();
                    }
                }
            }
            for pins in rec.revision_secrets.values_mut() {
                for sref in pins.values_mut() {
                    sref.digest.clear();
                }
            }
            for task in &mut tasks {
                for sref in &mut task.pinned_secrets {
                    sref.digest.clear();
                }
            }
        }
        let active_spec = active_spec_for_stack(&rec).cloned();
        let rolling_spec = rolling_spec_for_stack(&rec).cloned();
        let events: Vec<DeploymentEvent> = stacks_guard
            .recent_events
            .iter()
            .filter(|e| e.stack == name)
            .cloned()
            .collect();
        let routes = PublishedRouteTable {
            generation: snap.route_generation,
            acked_generation: snap.acked_route_generation,
            routes: snap
                .published_routes
                .iter()
                .filter(|r| r.stack == name)
                .cloned()
                .collect(),
        };
        Some(StackDetailResponse {
            stack: rec,
            active_spec,
            rolling_spec,
            tasks,
            events,
            routes,
        })
    }

    /// Returns all Stacks worker nodes currently registered via heartbeats.
    pub fn stacks_nodes(&self) -> Vec<NodeInfo> {
        let stacks_guard = self.lock_stacks();
        stacks_guard.snapshot.nodes.values().cloned().collect()
    }

    /// Returns the authoritative current published route table.
    pub fn stacks_routes(&self) -> PublishedRouteTable {
        let stacks_guard = self.lock_stacks();
        let snap = &stacks_guard.snapshot;
        PublishedRouteTable {
            generation: snap.route_generation,
            acked_generation: snap.acked_route_generation,
            routes: snap.published_routes.clone(),
        }
    }

    /// Pure migration analysis for a Compose file without mutating control-plane state.
    pub fn stacks_migrate(&self, input: ComposeInput) -> StackMigrateResponse {
        let report = translate_input_for_migration(input);
        StackMigrateResponse {
            deployable: report.is_deployable(),
            rendered_yaml: report.spec.as_ref().map(render_compose_yaml),
            spec: report.spec,
            diagnostics: report.diagnostics,
            secret_candidates: report.secret_candidates,
        }
    }

    /// Dry-run rollout plan comparing a Compose file or [`StackSpec`] against live cluster state
    /// (validating secrets, domain ownership, retired revisions, rotated secrets, and capacity).
    pub fn stacks_plan(&self, input: ComposeInput) -> StackPlanResponse {
        let report = translate_input_for_migration(input);
        if !report.is_deployable() {
            return StackPlanResponse {
                deployable: false,
                spec: None,
                plan: None,
                diagnostics: report.diagnostics,
                secret_candidates: report.secret_candidates,
            };
        }
        let spec = report.spec.expect("deployable report has spec");
        let stacks_guard = self.lock_stacks();
        let snap = &stacks_guard.snapshot;
        let current = snap.stacks.get(&spec.name);
        let mut diagnostics = report.diagnostics;

        let mut plan = match compute_plan(current, &spec) {
            Ok(p) => p,
            Err(err) => {
                diagnostics.push(Diagnostic::error(
                    "<validation>",
                    "phase1_invariant_violation",
                    err.to_string(),
                    "Fix the reported Phase 1 StackSpec invariant violation.",
                ));
                return StackPlanResponse {
                    deployable: false,
                    spec: None,
                    plan: None,
                    diagnostics,
                    secret_candidates: report.secret_candidates,
                };
            }
        };

        // Honor monotonic revision numbers across stack remove + recreate.
        if current.is_none()
            && let Some(&retired) = snap.retired_stack_revisions.get(&spec.name)
        {
            plan.next_revision = retired + 1;
        }

        // Upgrade `Noop` or `Scale` services to `Update` when any referenced secret has been
        // rotated since the active revision was pinned (deploy will roll out replacement tasks).
        if let Some(rec) = current
            && let Some(active_pins) = rec.revision_secrets.get(&rec.active_revision)
        {
            for (svc_name, svc_spec) in &spec.services {
                if matches!(
                    plan.services.get(svc_name),
                    Some(ServicePlanAction::Noop | ServicePlanAction::Scale)
                ) {
                    let secret_rotated = svc_spec.secrets.iter().any(|sname| {
                        let pinned = active_pins.get(sname);
                        let live = snap.secrets.get(sname);
                        match (pinned, live) {
                            (Some(p), Some(l)) => p.version != l.version || p.digest != l.digest,
                            (None, Some(_)) => true,
                            _ => false,
                        }
                    });
                    if secret_rotated {
                        plan.services
                            .insert(svc_name.clone(), ServicePlanAction::Update);
                    }
                }
            }
        }

        // Dry-run against a cloned state machine to validate missing secrets, domain conflicts,
        // and placement capacity accurately before the user runs `deploy`.
        let now_ms = now_epoch_ms();
        let mut sim_err: Option<ApplyError> = None;
        match InMemoryStateMachine::from_snapshot_same_epoch(snap.clone()) {
            Ok(mut sim) => {
                if let Err(err) = sim.apply(
                    now_ms,
                    Command::DeployStack {
                        idempotency_key: format!("plan-dryrun-{now_ms}"),
                        expected_revision: None,
                        spec: spec.clone(),
                    },
                ) {
                    sim_err = Some(err);
                }
            }
            Err(err) => sim_err = Some(err),
        }

        if let Some(err) = sim_err {
            let (path, code, hint) = match &err {
                ApplyError::SecretNotFound(s) => (
                    format!("secrets.{s}"),
                    "missing_secret",
                    format!("Create the secret first with `kirictl stack secret set {s} --from-stdin`."),
                ),
                ApplyError::DomainConflict { host, .. } => (
                    format!("domains.{host}"),
                    "domain_conflict",
                    "Choose a unique domain host or remove the conflicting stack first.".to_owned(),
                ),
                ApplyError::InsufficientCapacity { service, .. } => (
                    format!("services.{service}"),
                    "insufficient_capacity",
                    "Approve healthy worker nodes with sufficient CPU, memory, GPUs, and matching labels."
                        .to_owned(),
                ),
                _ => (
                    "<cluster>".to_owned(),
                    "deploy_precheck_failed",
                    "Resolve the cluster pre-check error before deploying.".to_owned(),
                ),
            };
            diagnostics.push(Diagnostic::error(path, code, err.to_string(), hint));
            return StackPlanResponse {
                deployable: false,
                spec: Some(spec),
                plan: Some(plan),
                diagnostics,
                secret_candidates: report.secret_candidates,
            };
        }

        StackPlanResponse {
            deployable: true,
            spec: Some(spec),
            plan: Some(plan),
            diagnostics,
            secret_candidates: report.secret_candidates,
        }
    }

    /// Deploys or updates a stack from Compose YAML or a normalized [`StackSpec`].
    pub fn stacks_deploy(
        &self,
        actor: &str,
        req: StackDeployRequest,
    ) -> Result<StackDeployResponse, (u16, String)> {
        let (spec, diagnostics, secret_candidates) = if let Some(spec) = req.input.spec {
            spec.validate().map_err(|e| (400, e.to_string()))?;
            (spec, Vec::new(), Vec::new())
        } else if let Some(yaml) = req.input.compose_yaml {
            let opts = TranslateOptions {
                stack_name: req.input.stack_name,
                env: req.input.env,
                profiles: req.input.profiles,
            };
            match translate_compose(&yaml, &opts) {
                Ok(res) => (res.spec, res.diagnostics, res.secret_candidates),
                Err(ComposeError::Unsupported { diagnostics }) => {
                    let summary: Vec<String> = diagnostics
                        .iter()
                        .take(5)
                        .map(|d| format!("{} ({}): {}", d.path, d.code, d.message))
                        .collect();
                    return Err((
                        400,
                        format!(
                            "compose translation failed with {} blocking error(s): {}",
                            diagnostics.len(),
                            summary.join("; ")
                        ),
                    ));
                }
                Err(err) => return Err((400, err.to_string())),
            }
        } else {
            return Err((
                400,
                "request must provide either `compose_yaml` or `spec`".to_owned(),
            ));
        };

        let now_ms = now_epoch_ms();
        let stack_name = spec.name.clone();
        let idempotency_key = self.resolve_idempotency_key(req.idempotency_key, "deploy", now_ms);
        let expected_revision = req.expected_revision;

        let (stack_rec, tasks, effects_count) = self.update_stacks_cas_audited(|stacks| {
            let prev_snap = stacks.snapshot.clone();
            let effects = apply_core_command(
                stacks,
                now_ms,
                Command::DeployStack {
                    idempotency_key: idempotency_key.clone(),
                    expected_revision,
                    spec: spec.clone(),
                },
            )
            .map_err(map_apply_err)?;
            let changed = stacks.snapshot != prev_snap || !effects.is_empty();
            let was_replay = !changed;

            let Some(stack_rec) = stacks.snapshot.stacks.get(&stack_name).cloned() else {
                return Err((
                    409,
                    format!(
                        "idempotency key was already applied for stack {stack_name:?}, which has since been removed"
                    ),
                ));
            };
            let tasks: Vec<TaskRecord> = stacks
                .snapshot
                .tasks
                .values()
                .filter(|t| t.stack == stack_name)
                .cloned()
                .collect();
            let audit = (!was_replay).then(|| AuditEvent {
                epoch_secs: now_ms / 1_000,
                actor: actor.to_owned(),
                action: "stack.deploy".to_owned(),
                target: stack_name.clone(),
                detail: format!(
                    "latest_revision={} status={:?}",
                    stack_rec.latest_revision(),
                    stack_rec.status
                ),
            });
            Ok((changed, audit, (stack_rec, tasks, effects.len())))
        })?;

        Ok(StackDeployResponse {
            stack: stack_rec,
            tasks,
            diagnostics,
            secret_candidates,
            effects_count,
        })
    }

    /// Scales one service inside a stack to `replicas`.
    pub fn stacks_scale(
        &self,
        actor: &str,
        stack: &str,
        service: &str,
        replicas: u32,
        idempotency_key: Option<String>,
    ) -> Result<StackActionResponse, (u16, String)> {
        let now_ms = now_epoch_ms();
        let idempotency_key = self.resolve_idempotency_key(idempotency_key, "scale", now_ms);
        self.apply_stack_command(
            now_ms,
            actor,
            "stack.scale",
            stack,
            format!("service={service} replicas={replicas}"),
            Command::ScaleService {
                idempotency_key,
                stack: stack.to_owned(),
                service: service.to_owned(),
                replicas,
            },
            Some(stack),
        )
    }

    /// Rolls a stack back to a previous revision (or the latest healthy previous revision).
    pub fn stacks_rollback(
        &self,
        actor: &str,
        stack: &str,
        target_revision: Option<u64>,
        idempotency_key: Option<String>,
    ) -> Result<StackActionResponse, (u16, String)> {
        let now_ms = now_epoch_ms();
        let idempotency_key = self.resolve_idempotency_key(idempotency_key, "rollback", now_ms);
        self.apply_stack_command(
            now_ms,
            actor,
            "stack.rollback",
            stack,
            format!("target_revision={target_revision:?}"),
            Command::RollbackStack {
                idempotency_key,
                stack: stack.to_owned(),
                target_revision,
            },
            Some(stack),
        )
    }

    /// Removes a stack and drains all of its tasks and routes.
    pub fn stacks_remove(
        &self,
        actor: &str,
        stack: &str,
        idempotency_key: Option<String>,
    ) -> Result<StackActionResponse, (u16, String)> {
        let now_ms = now_epoch_ms();
        let idempotency_key = self.resolve_idempotency_key(idempotency_key, "remove", now_ms);
        self.apply_stack_command(
            now_ms,
            actor,
            "stack.remove",
            stack,
            "removed stack".to_owned(),
            Command::RemoveStack {
                idempotency_key,
                stack: stack.to_owned(),
            },
            Some(stack),
        )
    }

    /// Cordons or uncordons a Stacks worker node.
    pub fn stacks_set_node_cordon(
        &self,
        actor: &str,
        machine_id: &str,
        cordoned: bool,
    ) -> Result<StackActionResponse, (u16, String)> {
        let now_ms = now_epoch_ms();
        self.apply_stack_command(
            now_ms,
            actor,
            if cordoned {
                "stack.node.cordon"
            } else {
                "stack.node.uncordon"
            },
            machine_id,
            format!("cordoned={cordoned}"),
            Command::CordonNode {
                machine_id: machine_id.to_owned(),
                cordoned,
            },
            None,
        )
    }

    /// Explicitly confirms an unreachable node is fenced (releasing stateful volume/GPU locks).
    pub fn stacks_confirm_node_fenced(
        &self,
        actor: &str,
        machine_id: &str,
    ) -> Result<StackActionResponse, (u16, String)> {
        let now_ms = now_epoch_ms();
        self.apply_stack_command(
            now_ms,
            actor,
            "stack.node.fence",
            machine_id,
            "operator confirmed node fenced".to_owned(),
            Command::ConfirmNodeFenced {
                machine_id: machine_id.to_owned(),
            },
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_stack_command(
        &self,
        now_ms: u64,
        actor: &str,
        audit_action: &str,
        audit_target: &str,
        audit_detail: String,
        cmd: Command,
        return_stack: Option<&str>,
    ) -> Result<StackActionResponse, (u16, String)> {
        let (stack, effects_count) = self.update_stacks_cas_audited(|stacks| {
            let prev_snap = stacks.snapshot.clone();
            let effects = apply_core_command(stacks, now_ms, cmd.clone()).map_err(map_apply_err)?;
            let changed = stacks.snapshot != prev_snap || !effects.is_empty();
            let stack = return_stack.and_then(|s| stacks.snapshot.stacks.get(s).cloned());
            let audit = changed.then(|| AuditEvent {
                epoch_secs: now_ms / 1_000,
                actor: actor.to_owned(),
                action: audit_action.to_owned(),
                target: audit_target.to_owned(),
                detail: audit_detail.clone(),
            });
            Ok((changed, audit, (stack, effects.len())))
        })?;

        Ok(StackActionResponse {
            ok: true,
            stack,
            effects_count,
        })
    }

    /// Lists secret metadata (never returns secret values or ciphertexts; omits digests for Viewers).
    pub fn stacks_list_secrets(&self, include_digest: bool) -> Vec<SecretMetadata> {
        let stacks_guard = self.lock_stacks();
        stacks_guard
            .snapshot
            .secrets
            .iter()
            .map(|(name, meta)| {
                let enc = stacks_guard
                    .encrypted_secrets
                    .get(name)
                    .and_then(|vers| vers.get(&meta.version));
                SecretMetadata {
                    name: name.clone(),
                    digest: include_digest.then(|| meta.digest.clone()),
                    version: meta.version,
                    byte_len: enc.map_or(0, |r| r.byte_len),
                    updated_at_ms: enc.map_or(0, |r| r.updated_at_ms),
                }
            })
            .collect()
    }

    /// Encrypts and upserts a named Kiri Stacks secret (AES-256-GCM at rest).
    pub fn stacks_put_secret(
        &self,
        actor: &str,
        name: &str,
        plaintext: &[u8],
    ) -> Result<SecretMetadata, (u16, String)> {
        validate_secret_name(name).map_err(|e| (400, e.to_string()))?;
        if plaintext.is_empty() {
            return Err((400, "secret value must not be empty".to_owned()));
        }
        if plaintext.len() > MAX_SECRET_VALUE_BYTES {
            return Err((
                400,
                format!("secret value exceeds maximum size of {MAX_SECRET_VALUE_BYTES} bytes"),
            ));
        }

        let now_ms = now_epoch_ms();
        let digest_str = sha256_secret_digest(plaintext);

        let next_version = self.update_stacks_cas_audited(|stacks| {
            let next_version = stacks
                .snapshot
                .secrets
                .get(name)
                .map_or(1, |m| m.version.saturating_add(1));
            let (nonce_b64, ciphertext_b64) =
                encrypt_secret(&self.ca_key_pem, &self.rng, name, next_version, plaintext)
                    .map_err(|e| (500, e))?;

            // Insert encrypted version BEFORE applying so GC retains it.
            stacks
                .encrypted_secrets
                .entry(name.to_owned())
                .or_default()
                .insert(
                    next_version,
                    EncryptedSecretRecord {
                        digest: digest_str.clone(),
                        version: next_version,
                        byte_len: plaintext.len(),
                        updated_at_ms: now_ms,
                        nonce_b64,
                        ciphertext_b64,
                    },
                );
            apply_core_command(
                stacks,
                now_ms,
                Command::PutSecret {
                    name: name.to_owned(),
                    digest: digest_str.clone(),
                },
            )
            .map_err(map_apply_err)?;
            let audit = AuditEvent {
                epoch_secs: now_ms / 1_000,
                actor: actor.to_owned(),
                action: "stack.secret.set".to_owned(),
                target: name.to_owned(),
                detail: format!("version={next_version} bytes={}", plaintext.len()),
            };
            Ok((true, Some(audit), next_version))
        })?;

        Ok(SecretMetadata {
            name: name.to_owned(),
            digest: Some(digest_str),
            version: next_version,
            byte_len: plaintext.len(),
            updated_at_ms: now_ms,
        })
    }

    /// Deletes an unreferenced Kiri Stacks secret (fails with 409 if any stack references it).
    pub fn stacks_delete_secret(&self, actor: &str, name: &str) -> Result<(), (u16, String)> {
        let now_ms = now_epoch_ms();
        self.update_stacks_cas_audited(|stacks| {
            apply_core_command(
                stacks,
                now_ms,
                Command::DeleteSecret {
                    name: name.to_owned(),
                },
            )
            .map_err(map_apply_err)?;
            let audit = AuditEvent {
                epoch_secs: now_ms / 1_000,
                actor: actor.to_owned(),
                action: "stack.secret.delete".to_owned(),
                target: name.to_owned(),
                detail: "deleted".to_owned(),
            };
            Ok((true, Some(audit), ()))
        })?;
        Ok(())
    }

    /// Processes a machine-authenticated worker sync (heartbeat + task observations + per-edge
    /// route acknowledgement) and returns level-triggered directives synthesized from
    /// `snapshot.tasks` with pinned secrets scoped strictly to this worker's `Assigned` tasks.
    pub fn stacks_worker_sync(
        &self,
        machine_id: &str,
        req: WorkerSyncRequest,
    ) -> Result<WorkerSyncResponse, (u16, String)> {
        let now_ms = now_epoch_ms();

        if let Some(hb) = &req.heartbeat
            && !hb.machine_id.is_empty()
            && hb.machine_id != machine_id
        {
            return Err((
                403,
                format!(
                    "heartbeat machine_id {:?} does not match authenticated machine {:?}",
                    hb.machine_id, machine_id
                ),
            ));
        }

        self.update_stacks_cas(|stacks| {
            // Check the CAS-protected Stacks revocation tombstone FIRST so a cross-replica
            // revocation linearizes strictly against any in-flight worker sync.
            if stacks.revoked_nodes.contains(machine_id) {
                return Err((
                    403,
                    "forbidden: machine has been revoked and cannot sync Kiri Stacks".to_owned(),
                ));
            }
            // Re-verify machine approval inside the CAS critical section (syncing fresh Fleet
            // state on Postgres) and read strictly operator-assigned labels and the authoritative
            // Fleet mesh IP (never trust worker-asserted labels or arbitrary IPs).
            let (approved_active, fleet_labels, fleet_arch, fleet_mesh_ip) = {
                let fleet_data = self.lock_state();
                match fleet_data.machines.get(machine_id) {
                    Some(stored) => {
                        let ok = !matches!(
                            stored.machine.state,
                            MachineState::Pending | MachineState::Revoked
                        );
                        (
                            ok,
                            stored.operator_labels.clone(),
                            stored.machine.arch.clone(),
                            stored.machine.mesh_ip.trim().to_owned(),
                        )
                    }
                    None => (false, BTreeMap::new(), String::new(), String::new()),
                }
            };
            if !approved_active {
                return Err((
                    403,
                    "forbidden: machine must be approved and active to sync Kiri Stacks".to_owned(),
                ));
            }

            let mut changed = false;
            let mut zombie_stops: Vec<(String, String, u64, u32)> = Vec::new();
            let mut force_send_routes = false;
            let explicit_non_edge = req.heartbeat.as_ref().is_some_and(|hb| !hb.edge_proxy);

            if let Some(hb) = req.heartbeat.clone() {
                let mut arch = hb.arch;
                if arch.trim().is_empty() && !fleet_arch.trim().is_empty() {
                    arch = fleet_arch;
                }
                let lease_ttl_ms = hb
                    .lease_ttl_ms
                    .unwrap_or(DEFAULT_WORKER_LEASE_TTL_MS)
                    .clamp(MIN_WORKER_LEASE_TTL_MS, MAX_WORKER_LEASE_TTL_MS);
                let node = NodeInfo {
                    machine_id: machine_id.to_owned(),
                    approved: true,
                    // Operator cordon status is enforced authoritatively inside `kiri-stacks-core`.
                    cordoned: false,
                    healthy: hb.healthy,
                    lease_expires_at_ms: now_ms.saturating_add(lease_ttl_ms),
                    arch,
                    // Strictly operator-assigned Fleet labels only (never trust worker-asserted labels).
                    labels: fleet_labels,
                    cpu_millicores_total: hb.cpu_millicores_total,
                    memory_mib_total: hb.memory_mib_total,
                    gpus: hb.gpus,
                };
                apply_core_command(stacks, now_ms, Command::UpsertNode(node))
                    .map_err(map_apply_err)?;
                if hb.edge_proxy {
                    stacks
                        .edge_acked_generations
                        .entry(machine_id.to_owned())
                        .or_insert(0);
                } else {
                    // Explicit `edge_proxy: false` always drops this node from the edge quorum
                    // and supersedes any stale `edge_ack_generation` in the same request. If no
                    // active edge proxies remain, route cutover waits safely until one joins.
                    stacks.edge_acked_generations.remove(machine_id);
                }
                changed = true;
            }

            let authoritative_mesh_ip = kiri_stacks_proto::parse_routable_mesh_ip(&fleet_mesh_ip);
            for mut observation in req.observations.clone() {
                // Validate worker-reported mesh_ip against canonical routable IP rules and the
                // machine's enrolled Fleet mesh IP so a compromised worker cannot inject IMDS,
                // loopback, another node's IP, or malformed strings into edge route tables.
                if let Some(reported) = observation.mesh_ip.take() {
                    if let Some(parsed) = kiri_stacks_proto::parse_routable_mesh_ip(&reported)
                        && authoritative_mesh_ip.is_none_or(|expected| expected == parsed)
                    {
                        observation.mesh_ip = Some(parsed.to_string());
                    } else {
                        eprintln!(
                            "stacks: ignored unverified observation mesh_ip {:?} from machine {}",
                            reported, machine_id
                        );
                    }
                }
                let prev_snap = stacks.snapshot.clone();
                let effs = apply_core_command(
                    stacks,
                    now_ms,
                    Command::ReportObservation {
                        machine_id: machine_id.to_owned(),
                        observation,
                    },
                )
                .map_err(map_apply_err)?;
                for eff in &effs {
                    if let Effect::StopTask {
                        machine_id: mid,
                        task_id,
                        attempt_id,
                        drain_timeout_secs,
                    } = eff
                        && mid == machine_id
                    {
                        let gen_num = stacks
                            .snapshot
                            .tasks
                            .get(task_id)
                            .map_or(0, |t| t.generation);
                        zombie_stops.push((
                            task_id.clone(),
                            attempt_id.clone(),
                            gen_num,
                            *drain_timeout_secs,
                        ));
                    }
                }
                if stacks.snapshot != prev_snap || !effs.is_empty() {
                    changed = true;
                }
            }

            if !explicit_non_edge
                && let Some(ack_gen) = req.edge_ack_generation
                && let Some(entry) = stacks.edge_acked_generations.get_mut(machine_id)
            {
                if ack_gen > stacks.snapshot.route_generation {
                    // Active edge is ahead (e.g. after a DB restore): do NOT fail the sync;
                    // reset its ack to 0 and push the authoritative route table so it converges.
                    *entry = 0;
                    force_send_routes = true;
                    changed = true;
                } else if ack_gen > *entry {
                    *entry = ack_gen;
                    changed = true;
                }
            }

            let prev_acks = stacks.edge_acked_generations.clone();
            if reconcile_edge_acks(stacks, now_ms).map_err(map_apply_err)?
                || stacks.edge_acked_generations != prev_acks
            {
                changed = true;
            }

            let directives =
                build_worker_directives(&self.ca_key_pem, stacks, machine_id, &zombie_stops);

            let route_table = if force_send_routes
                || stacks.snapshot.route_generation != req.last_seen_route_generation
            {
                Some(PublishedRouteTable {
                    generation: stacks.snapshot.route_generation,
                    acked_generation: stacks.snapshot.acked_route_generation,
                    routes: stacks.snapshot.published_routes.clone(),
                })
            } else {
                None
            };

            Ok((
                changed,
                WorkerSyncResponse {
                    epoch: stacks.snapshot.epoch,
                    directives,
                    route_table,
                    server_time_ms: now_ms,
                },
            ))
        })
    }

    /// Advances the Stacks reconciler clock (`Command::Tick`), synchronizing Fleet machine
    /// approval/revocation and pruning dead edge nodes from route acknowledgements.
    pub fn stacks_tick(&self, now_ms: u64) -> Result<usize, String> {
        self.update_stacks_cas(|stacks| {
            if stacks.snapshot.stacks.is_empty() && stacks.snapshot.nodes.is_empty() {
                return Ok((false, 0));
            }
            let prev_snap = stacks.snapshot.clone();
            let prev_acks = stacks.edge_acked_generations.clone();

            // Propagate Fleet machine approval/revocation into Stacks nodes before Tick.
            {
                let fleet_data = self.lock_state();
                for (mid, node) in &mut stacks.snapshot.nodes {
                    let approved_active = fleet_data.machines.get(mid).is_some_and(|stored| {
                        !matches!(
                            stored.machine.state,
                            MachineState::Pending | MachineState::Revoked
                        )
                    });
                    if !approved_active {
                        node.approved = false;
                    }
                }
            }

            let effects = apply_core_command(stacks, now_ms, Command::Tick)
                .map_err(|e| (500, e.to_string()))?;
            let _ = reconcile_edge_acks(stacks, now_ms).map_err(|e| (500, e.to_string()))?;

            let changed = stacks.snapshot != prev_snap
                || stacks.edge_acked_generations != prev_acks
                || !effects.is_empty();
            Ok((changed, effects.len()))
        })
        .map_err(|(_, msg)| msg)
    }
}
