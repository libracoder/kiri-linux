//! Kiri Stacks control-plane integration inside `kiri-fleetd`.
//!
//! Persists the deterministic [`ClusterSnapshot`] reconciler, AES-256-GCM encrypted versioned
//! secrets, bounded per-worker directive outboxes, and redacted deployment events atomically
//! inside `FleetStore` (supporting both embedded SQLite WAL and optional PostgreSQL HA backends).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use kiri_node_proto::fleet::MachineState;
use kiri_stacks_compose::{
    ComposeError, Diagnostic, MigrationReport, SecretCandidate, TranslateOptions,
    analyze_migration, translate_compose,
};
use kiri_stacks_core::{
    ApplyError, ClusterSnapshot, Command, Effect, InMemoryStateMachine, RolloutStatus, StackPlan,
    StackRecord, StackStateMachine, TaskRecord, compute_plan,
};
use kiri_stacks_proto::{
    Assignment, DeploymentEvent, GpuDevice, NodeInfo, PublishedRoute, ServiceSpec, StackSpec,
    TaskObservation, TaskState, validate_secret_name,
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

/// Maximum queued directives per worker node outbox.
const MAX_OUTBOX_PER_NODE: usize = 512;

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

/// AES-256-GCM encrypted secret stored in `FleetStateData` (never plaintext on disk).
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
    pub digest: String,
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

/// Persisted directive queued for a worker node (secret plaintext is NEVER stored here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum QueuedWorkerDirective {
    DispatchTask(Box<Assignment>),
    StopTask {
        task_id: String,
        attempt_id: String,
        drain_timeout_secs: u32,
    },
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
        drain_timeout_secs: u32,
    },
}

/// Persisted Kiri Stacks control-plane runtime state stored inside `FleetStateData`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StacksRuntimeState {
    #[serde(default = "default_cluster_snapshot")]
    pub(crate) snapshot: ClusterSnapshot,
    /// Encrypted secret versions keyed by `name -> version -> record`.
    /// Retaining versions pinned by active/retained stack revisions guarantees rollbacks can
    /// decrypt the exact secret version pinned when that revision was deployed.
    #[serde(default)]
    pub(crate) encrypted_secrets: BTreeMap<String, BTreeMap<u64, EncryptedSecretRecord>>,
    #[serde(default)]
    pub(crate) node_outboxes: BTreeMap<String, Vec<QueuedWorkerDirective>>,
    #[serde(default)]
    pub(crate) recent_events: Vec<DeploymentEvent>,
}

impl Default for StacksRuntimeState {
    fn default() -> Self {
        Self {
            snapshot: default_cluster_snapshot(),
            encrypted_secrets: BTreeMap::new(),
            node_outboxes: BTreeMap::new(),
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
    /// Worker-reported labels (overridden by operator-assigned Fleet machine labels).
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
    /// Populated when the control plane's `route_generation` exceeds `last_seen_route_generation`.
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
    enqueue_effects(stacks, &effects);
    gc_unreferenced_secret_versions(stacks);
    Ok(effects)
}

fn enqueue_effects(stacks: &mut StacksRuntimeState, effects: &[Effect]) {
    for eff in effects {
        match eff {
            Effect::DispatchAssignment {
                machine_id,
                assignment,
            } => {
                let box_list = stacks.node_outboxes.entry(machine_id.clone()).or_default();
                box_list.retain(|existing| {
                    !matches!(
                        existing,
                        QueuedWorkerDirective::DispatchTask(a)
                            if a.task_id == assignment.task_id
                                && a.attempt_id == assignment.attempt_id
                    )
                });
                box_list.push(QueuedWorkerDirective::DispatchTask(assignment.clone()));
                if box_list.len() > MAX_OUTBOX_PER_NODE {
                    let excess = box_list.len() - MAX_OUTBOX_PER_NODE;
                    box_list.drain(0..excess);
                }
            }
            Effect::StopTask {
                machine_id,
                task_id,
                attempt_id,
                drain_timeout_secs,
            } => {
                let box_list = stacks.node_outboxes.entry(machine_id.clone()).or_default();
                // Cancel any undispatched start or duplicate stop for this exact attempt.
                box_list.retain(|existing| match existing {
                    QueuedWorkerDirective::DispatchTask(a) => {
                        !(a.task_id == *task_id && a.attempt_id == *attempt_id)
                    }
                    QueuedWorkerDirective::StopTask {
                        task_id: tid,
                        attempt_id: aid,
                        ..
                    } => !(tid == task_id && aid == attempt_id),
                });
                box_list.push(QueuedWorkerDirective::StopTask {
                    task_id: task_id.clone(),
                    attempt_id: attempt_id.clone(),
                    drain_timeout_secs: *drain_timeout_secs,
                });
                if box_list.len() > MAX_OUTBOX_PER_NODE {
                    let excess = box_list.len() - MAX_OUTBOX_PER_NODE;
                    box_list.drain(0..excess);
                }
            }
            Effect::PublishRouteGeneration { .. } => {
                // `snapshot.route_generation` and `snapshot.published_routes` carry the
                // authoritative latest route table; workers pull it when their generation lags.
            }
            Effect::EmitEvent(ev) => {
                stacks.recent_events.push(ev.clone());
                if stacks.recent_events.len() > MAX_STACK_EVENTS {
                    let excess = stacks.recent_events.len() - MAX_STACK_EVENTS;
                    stacks.recent_events.drain(0..excess);
                }
            }
        }
    }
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
    let running_tasks = snap
        .tasks
        .values()
        .filter(|t| t.stack == rec.name && t.is_active())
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
    fn resolve_idempotency_key(
        &self,
        provided: Option<String>,
        op: &str,
        target: &str,
        now_ms: u64,
    ) -> String {
        if let Some(k) = provided
            && !k.trim().is_empty()
        {
            return k.trim().to_owned();
        }
        let mut r = [0u8; 8];
        let _ = self.rng.fill(&mut r);
        let rand_u64 = u64::from_le_bytes(r);
        format!("{op}-{target}-{now_ms}-{rand_u64:016x}")
    }

    /// Lists all deployed Kiri Stacks with service, task, and domain summaries.
    pub fn stacks_list(&self) -> StacksListResponse {
        let data = self.lock_state();
        let snap = &data.stacks.snapshot;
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
    pub fn stack_detail(&self, name: &str) -> Option<StackDetailResponse> {
        let data = self.lock_state();
        let snap = &data.stacks.snapshot;
        let rec = snap.stacks.get(name)?.clone();
        let active_spec = active_spec_for_stack(&rec).cloned();
        let rolling_spec = rolling_spec_for_stack(&rec).cloned();
        let tasks: Vec<TaskRecord> = snap
            .tasks
            .values()
            .filter(|t| t.stack == name)
            .cloned()
            .collect();
        let events: Vec<DeploymentEvent> = data
            .stacks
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
        let data = self.lock_state();
        data.stacks.snapshot.nodes.values().cloned().collect()
    }

    /// Returns the authoritative current published route table.
    pub fn stacks_routes(&self) -> PublishedRouteTable {
        let data = self.lock_state();
        let snap = &data.stacks.snapshot;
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
            spec: report.spec,
            diagnostics: report.diagnostics,
            secret_candidates: report.secret_candidates,
        }
    }

    /// Dry-run rollout plan comparing a Compose file or [`StackSpec`] against live stack state.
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
        let data = self.lock_state();
        let current = data.stacks.snapshot.stacks.get(&spec.name);
        match compute_plan(current, &spec) {
            Ok(plan) => StackPlanResponse {
                deployable: true,
                spec: Some(spec),
                plan: Some(plan),
                diagnostics: report.diagnostics,
                secret_candidates: report.secret_candidates,
            },
            Err(err) => {
                let mut diagnostics = report.diagnostics;
                diagnostics.push(Diagnostic::error(
                    "<validation>",
                    "phase1_invariant_violation",
                    err.to_string(),
                    "Fix the reported Phase 1 StackSpec invariant violation.",
                ));
                StackPlanResponse {
                    deployable: false,
                    spec: None,
                    plan: None,
                    diagnostics,
                    secret_candidates: report.secret_candidates,
                }
            }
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
        let idempotency_key =
            self.resolve_idempotency_key(req.idempotency_key, "deploy", &stack_name, now_ms);

        let mut data = self.lock_state();
        let mut next_stacks = data.stacks.clone();
        let effects = apply_core_command(
            &mut next_stacks,
            now_ms,
            Command::DeployStack {
                idempotency_key,
                expected_revision: req.expected_revision,
                spec,
            },
        )
        .map_err(map_apply_err)?;

        let mut next_data = data.clone();
        next_data.stacks = next_stacks;
        self.persist_locked(&next_data)
            .map_err(|e| (500, format!("failed to persist stack deploy: {e}")))?;

        let stack_rec = next_data
            .stacks
            .snapshot
            .stacks
            .get(&stack_name)
            .cloned()
            .ok_or_else(|| (500, "deployed stack missing from state".to_owned()))?;
        let tasks: Vec<TaskRecord> = next_data
            .stacks
            .snapshot
            .tasks
            .values()
            .filter(|t| t.stack == stack_name)
            .cloned()
            .collect();

        data.stacks = next_data.stacks;
        self.append_audit_locked(
            &mut data,
            actor,
            "stack.deploy",
            &stack_name,
            format!(
                "latest_revision={} status={:?}",
                stack_rec.latest_revision(),
                stack_rec.status
            ),
        );

        Ok(StackDeployResponse {
            stack: stack_rec,
            tasks,
            diagnostics,
            secret_candidates,
            effects_count: effects.len(),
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
        let idempotency_key = self.resolve_idempotency_key(idempotency_key, "scale", stack, now_ms);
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
        let idempotency_key =
            self.resolve_idempotency_key(idempotency_key, "rollback", stack, now_ms);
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
        let idempotency_key =
            self.resolve_idempotency_key(idempotency_key, "remove", stack, now_ms);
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
        let mut data = self.lock_state();
        let mut next_stacks = data.stacks.clone();
        let effects = apply_core_command(&mut next_stacks, now_ms, cmd).map_err(map_apply_err)?;

        let mut next_data = data.clone();
        next_data.stacks = next_stacks;
        self.persist_locked(&next_data)
            .map_err(|e| (500, format!("failed to persist stack command: {e}")))?;

        let stack = return_stack.and_then(|s| next_data.stacks.snapshot.stacks.get(s).cloned());
        data.stacks = next_data.stacks;
        self.append_audit_locked(&mut data, actor, audit_action, audit_target, audit_detail);

        Ok(StackActionResponse {
            ok: true,
            stack,
            effects_count: effects.len(),
        })
    }

    /// Lists secret metadata (never returns secret values or ciphertexts).
    pub fn stacks_list_secrets(&self) -> Vec<SecretMetadata> {
        let data = self.lock_state();
        data.stacks
            .snapshot
            .secrets
            .iter()
            .map(|(name, meta)| {
                let enc = data
                    .stacks
                    .encrypted_secrets
                    .get(name)
                    .and_then(|vers| vers.get(&meta.version));
                SecretMetadata {
                    name: name.clone(),
                    digest: meta.digest.clone(),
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
        let mut data = self.lock_state();
        let next_version = data
            .stacks
            .snapshot
            .secrets
            .get(name)
            .map_or(1, |m| m.version.saturating_add(1));
        let (nonce_b64, ciphertext_b64) =
            encrypt_secret(&self.ca_key_pem, &self.rng, name, next_version, plaintext)
                .map_err(|e| (500, e))?;

        let mut next_stacks = data.stacks.clone();
        // Insert the encrypted version BEFORE running `apply_core_command` so GC keeps it.
        next_stacks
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
            &mut next_stacks,
            now_ms,
            Command::PutSecret {
                name: name.to_owned(),
                digest: digest_str.clone(),
            },
        )
        .map_err(map_apply_err)?;

        let mut next_data = data.clone();
        next_data.stacks = next_stacks;
        self.persist_locked(&next_data)
            .map_err(|e| (500, format!("failed to persist secret: {e}")))?;

        data.stacks = next_data.stacks;
        self.append_audit_locked(
            &mut data,
            actor,
            "stack.secret.set",
            name,
            format!("version={next_version} bytes={}", plaintext.len()),
        );

        Ok(SecretMetadata {
            name: name.to_owned(),
            digest: digest_str,
            version: next_version,
            byte_len: plaintext.len(),
            updated_at_ms: now_ms,
        })
    }

    /// Deletes an unreferenced Kiri Stacks secret (fails with 409 if any stack references it).
    pub fn stacks_delete_secret(&self, actor: &str, name: &str) -> Result<(), (u16, String)> {
        let now_ms = now_epoch_ms();
        let mut data = self.lock_state();
        let mut next_stacks = data.stacks.clone();
        apply_core_command(
            &mut next_stacks,
            now_ms,
            Command::DeleteSecret {
                name: name.to_owned(),
            },
        )
        .map_err(map_apply_err)?;

        let mut next_data = data.clone();
        next_data.stacks = next_stacks;
        self.persist_locked(&next_data)
            .map_err(|e| (500, format!("failed to persist secret deletion: {e}")))?;

        data.stacks = next_data.stacks;
        self.append_audit_locked(&mut data, actor, "stack.secret.delete", name, "deleted");
        Ok(())
    }

    /// Processes a machine-authenticated worker sync (heartbeat + task observations + edge ack)
    /// and returns pending directives with decrypted secrets scoped strictly to that worker's tasks.
    pub fn stacks_worker_sync(
        &self,
        machine_id: &str,
        req: WorkerSyncRequest,
    ) -> Result<WorkerSyncResponse, (u16, String)> {
        let now_ms = now_epoch_ms();
        let mut data = self.lock_state();
        let mut next_stacks = data.stacks.clone();
        let mut changed = false;

        if let Some(hb) = req.heartbeat {
            if !hb.machine_id.is_empty() && hb.machine_id != machine_id {
                return Err((
                    403,
                    format!(
                        "heartbeat machine_id {:?} does not match authenticated machine {:?}",
                        hb.machine_id, machine_id
                    ),
                ));
            }
            let fleet_machine = data.machines.get(machine_id).map(|m| &m.machine);
            let mut merged_labels = hb.labels;
            let mut arch = hb.arch;
            if let Some(fm) = fleet_machine {
                // Operator-assigned Fleet labels always take precedence over worker-reported labels.
                for (k, v) in &fm.labels {
                    merged_labels.insert(k.clone(), v.clone());
                }
                if arch.trim().is_empty() && !fm.arch.trim().is_empty() {
                    arch = fm.arch.clone();
                }
            }
            let lease_ttl_ms = hb
                .lease_ttl_ms
                .unwrap_or(DEFAULT_WORKER_LEASE_TTL_MS)
                .clamp(MIN_WORKER_LEASE_TTL_MS, MAX_WORKER_LEASE_TTL_MS);
            let node = NodeInfo {
                machine_id: machine_id.to_owned(),
                // Caller already verified machine credentials + approved active Fleet state.
                approved: true,
                // Operator cordon status is enforced authoritatively inside `kiri-stacks-core`.
                cordoned: false,
                healthy: hb.healthy,
                lease_expires_at_ms: now_ms.saturating_add(lease_ttl_ms),
                arch,
                labels: merged_labels,
                cpu_millicores_total: hb.cpu_millicores_total,
                memory_mib_total: hb.memory_mib_total,
                gpus: hb.gpus,
            };
            apply_core_command(&mut next_stacks, now_ms, Command::UpsertNode(node))
                .map_err(map_apply_err)?;
            changed = true;
        }

        for observation in req.observations {
            let prev_snap = next_stacks.snapshot.clone();
            let effs = apply_core_command(
                &mut next_stacks,
                now_ms,
                Command::ReportObservation {
                    machine_id: machine_id.to_owned(),
                    observation,
                },
            )
            .map_err(map_apply_err)?;
            if next_stacks.snapshot != prev_snap || !effs.is_empty() {
                changed = true;
            }
        }

        if let Some(route_generation) = req.edge_ack_generation {
            let prev_snap = next_stacks.snapshot.clone();
            let effs = apply_core_command(
                &mut next_stacks,
                now_ms,
                Command::AckRouteGeneration { route_generation },
            )
            .map_err(map_apply_err)?;
            if next_stacks.snapshot != prev_snap || !effs.is_empty() {
                changed = true;
            }
        }

        let queued = next_stacks
            .node_outboxes
            .remove(machine_id)
            .unwrap_or_default();
        if !queued.is_empty() {
            changed = true;
        }

        // Hydrate decrypted secrets strictly for tasks assigned to this authenticated worker,
        // verifying the exact pinned `(name, version, digest)`.
        let mut directives = Vec::with_capacity(queued.len());
        for item in queued {
            match item {
                QueuedWorkerDirective::DispatchTask(assignment) => {
                    let mut secrets_b64 = BTreeMap::new();
                    for sref in &assignment.secrets {
                        let enc = next_stacks
                            .encrypted_secrets
                            .get(&sref.name)
                            .and_then(|vers| vers.get(&sref.version))
                            .ok_or_else(|| {
                                (
                                    500,
                                    format!(
                                        "encrypted payload missing for pinned secret {:?} v{}",
                                        sref.name, sref.version
                                    ),
                                )
                            })?;
                        if enc.digest != sref.digest {
                            return Err((
                                500,
                                format!(
                                    "digest mismatch for pinned secret {:?} v{}",
                                    sref.name, sref.version
                                ),
                            ));
                        }
                        let bytes = decrypt_secret(&self.ca_key_pem, &sref.name, enc)
                            .map_err(|e| (500, e))?;
                        secrets_b64.insert(sref.name.clone(), B64.encode(bytes));
                    }
                    directives.push(WorkerDirective::DispatchTask {
                        assignment,
                        secrets_b64,
                    });
                }
                QueuedWorkerDirective::StopTask {
                    task_id,
                    attempt_id,
                    drain_timeout_secs,
                } => directives.push(WorkerDirective::StopTask {
                    task_id,
                    attempt_id,
                    drain_timeout_secs,
                }),
            }
        }

        let route_table = if next_stacks.snapshot.route_generation > req.last_seen_route_generation
        {
            Some(PublishedRouteTable {
                generation: next_stacks.snapshot.route_generation,
                acked_generation: next_stacks.snapshot.acked_route_generation,
                routes: next_stacks.snapshot.published_routes.clone(),
            })
        } else {
            None
        };

        let epoch = next_stacks.snapshot.epoch;
        if changed {
            let mut next_data = data.clone();
            next_data.stacks = next_stacks;
            self.persist_locked(&next_data)
                .map_err(|e| (500, format!("failed to persist worker sync: {e}")))?;
            data.stacks = next_data.stacks;
        }

        Ok(WorkerSyncResponse {
            epoch,
            directives,
            route_table,
            server_time_ms: now_ms,
        })
    }

    /// Advances the Stacks reconciler clock (`Command::Tick`), also revoking any Fleet machine
    /// that is no longer approved/active, persisting only if state or outboxes changed.
    pub fn stacks_tick(&self, now_ms: u64) -> Result<usize, String> {
        let mut data = self.lock_state();
        if data.stacks.snapshot.stacks.is_empty() && data.stacks.snapshot.nodes.is_empty() {
            return Ok(0);
        }
        let mut next_stacks = data.stacks.clone();
        // Propagate Fleet machine revocations into Stacks node approval before running Tick.
        for (mid, node) in &mut next_stacks.snapshot.nodes {
            if let Some(stored) = data.machines.get(mid) {
                let approved_active = matches!(
                    stored.machine.state,
                    MachineState::Free | MachineState::Running | MachineState::Upgrading
                );
                if !approved_active {
                    node.approved = false;
                }
            }
        }

        let effects = apply_core_command(&mut next_stacks, now_ms, Command::Tick)
            .map_err(|e| e.to_string())?;
        let state_changed = next_stacks.snapshot != data.stacks.snapshot || !effects.is_empty();
        if !state_changed {
            return Ok(0);
        }

        let mut next_data = data.clone();
        next_data.stacks = next_stacks;
        self.persist_locked(&next_data)
            .map_err(|e| format!("failed to persist stacks tick: {e}"))?;
        data.stacks = next_data.stacks;
        Ok(effects.len())
    }
}
