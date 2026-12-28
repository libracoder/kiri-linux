//! Deterministic scheduling, reconciliation, and rollout state machine for Kiri Stacks.
//!
//! Pure logic only: zero wall-clock reads, zero filesystem or network I/O, and
//! strictly deterministic tie-breaking (`BTreeMap` / `BTreeSet` ordered by IDs).
//! Phase 1 drives this inside `kiri-fleetd`'s SQLite transactions; Phase 2 can
//! plug Raft consensus underneath the exact same `StackStateMachine` trait.

use std::collections::{BTreeMap, BTreeSet};

use kiri_stacks_proto::{
    Assignment, ConcurrencyPolicy, DeploymentEvent, DomainSpec, EventKind, FailureAction,
    GpuDevice, GpuRequirement, HealthState, MAX_REPLICAS, NodeInfo, PROTOCOL_VERSION,
    PublishedRoute, RouteBackend, SecretRef, ServiceSpec, SpreadStrategy, StackSpec,
    TaskObservation, TaskState, UpdateOrder, ValidationError, check_protocol_version,
    cron_matches_utc_minute, default_protocol_version, is_specific_gpu_cdi_id,
    validate_secret_digest, validate_secret_name,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default lease seconds attached to stateful assignments for worker fencing.
pub const DEFAULT_STATEFUL_LEASE_SECS: u32 = 30;

/// Maximum diagnostic log lines persisted per deployment event.
const MAX_EVENT_LOG_LINES: usize = 50;

/// Maximum UTF-8 bytes persisted per diagnostic log line or error string.
const MAX_EVENT_LINE_BYTES: usize = 512;

/// Maximum retained terminal (unlocked) task records in state snapshots.
const MAX_TERMINAL_TASKS: usize = 256;

/// Maximum retained idempotency records in state snapshots.
const MAX_IDEMPOTENCY_KEYS: usize = 4096;

/// Maximum historical revisions retained per stack (excluding active/previous/rolling).
const MAX_RETAINED_REVISIONS: usize = 20;

/// Maximum time a task may stay in `TaskState::Starting` (image pull / container creation)
/// before the rollout readiness watchdog considers it stalled.
const IMAGE_PULL_DEADLINE_MS: u64 = 300_000;

/// Minimum continuous healthy duration after the most recent steady-state failure before
/// crash-loop backoff resets back to zero.
const CRASH_BACKOFF_RESET_STABLE_MS: u64 = 30_000;

/// Per-service steady-state crash-loop backoff state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CrashBackoffState {
    /// Consecutive steady-state failures observed without sustained stability.
    pub consecutive_failures: u32,
    /// Earliest timestamp (epoch ms) at which a background respawn may be dispatched.
    pub next_allowed_spawn_ms: u64,
    /// Timestamp (epoch ms) of the most recent steady-state failure.
    pub last_failure_at_ms: u64,
    /// Timestamp (epoch ms) when the service continuously reached full desired ready capacity.
    #[serde(default)]
    pub stable_since_ms: Option<u64>,
}

/// Error returned when a command cannot be applied to the state machine.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApplyError {
    /// Spec, node, digest, or protocol version failed validation.
    #[error("validation failed: {0}")]
    Validation(#[from] ValidationError),
    /// Optimistic concurrency conflict (maps to HTTP 409).
    #[error("revision conflict for stack {stack:?}: expected {expected}, current is {current}")]
    RevisionConflict {
        /// Stack name.
        stack: String,
        /// Caller's expected revision.
        expected: u64,
        /// Authoritative current latest revision.
        current: u64,
    },
    /// Same idempotency key reused with a different command or payload.
    #[error("idempotency key {key:?} was already used with a different command payload")]
    IdempotencyConflict {
        /// Conflicting idempotency key.
        key: String,
    },
    /// Public domain hostname is already claimed by another deployed stack.
    #[error("domain {host:?} is already claimed by stack {existing_stack:?}")]
    DomainConflict {
        /// Conflicting hostname.
        host: String,
        /// Stack currently owning the hostname.
        existing_stack: String,
    },
    /// Route generation acknowledgement refers to an unpublished future generation.
    #[error(
        "cannot acknowledge unpublished route generation {acked} (latest published is {current})"
    )]
    InvalidRouteGeneration {
        /// Acknowledged generation from caller.
        acked: u64,
        /// Latest published generation.
        current: u64,
    },
    /// Referenced stack does not exist.
    #[error("stack {0:?} not found")]
    StackNotFound(String),
    /// Referenced service does not exist in stack.
    #[error("service {service:?} not found in stack {stack:?}")]
    ServiceNotFound {
        /// Stack name.
        stack: String,
        /// Service name.
        service: String,
    },
    /// Referenced secret has not been created yet.
    #[error("secret {0:?} is not defined in this cluster")]
    SecretNotFound(String),
    /// Requested scale count violates declared bounds.
    #[error(
        "cannot scale {stack}/{service} to {requested}: allowed bounds are {min}..={max} (or 0 to suspend)"
    )]
    ScaleOutOfBounds {
        /// Stack name.
        stack: String,
        /// Service name.
        service: String,
        /// Requested replica count.
        requested: u32,
        /// Configured minimum.
        min: u32,
        /// Configured maximum.
        max: u32,
    },
    /// No previous revision exists to roll back to.
    #[error("stack {stack:?} has no revision {target} to roll back to")]
    RollbackUnavailable {
        /// Stack name.
        stack: String,
        /// Requested target revision.
        target: u64,
    },
    /// Cluster lacks eligible worker capacity (CPU, RAM, labels, or exclusive GPUs).
    #[error("insufficient capacity to place {stack}/{service}: {reason}")]
    InsufficientCapacity {
        /// Stack name.
        stack: String,
        /// Service name.
        service: String,
        /// Specific capacity failure reason.
        reason: String,
    },
    /// Referenced node does not exist.
    #[error("node {0:?} not found")]
    NodeNotFound(String),
}

/// Authoritative input commands applied to [`StackStateMachine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Command {
    /// Register or update a worker node's health, lease, and hardware inventory.
    UpsertNode(NodeInfo),
    /// Mark a worker node cordoned or uncordoned (operator override preserved across heartbeats).
    CordonNode {
        /// Fleet machine ID.
        machine_id: String,
        /// True to pause new scheduling onto this node.
        cordoned: bool,
    },
    /// Confirm that an offline/lost node has been externally fenced (powered off or isolated),
    /// releasing its `Lost` GPU and writable volume locks.
    ConfirmNodeFenced {
        /// Fleet machine ID.
        machine_id: String,
    },
    /// Advance logical time to expire stale leases, enforce readiness deadlines,
    /// close monitoring windows, and trigger due cron jobs.
    Tick,
    /// Create or rotate a secret version (stores digest/version only, never plaintext).
    PutSecret {
        /// Secret name.
        name: String,
        /// Content digest (`sha256:<64 lowercase hex>`).
        digest: String,
    },
    /// Deploy or update a declarative stack.
    DeployStack {
        /// Client idempotency key (non-empty).
        idempotency_key: String,
        /// Optional optimistic concurrency revision check against `latest_revision`.
        expected_revision: Option<u64>,
        /// Target stack specification.
        spec: StackSpec,
    },
    /// Scale a single non-scheduled service manually within its configured bounds.
    ScaleService {
        /// Client idempotency key (non-empty).
        idempotency_key: String,
        /// Stack name.
        stack: String,
        /// Service name.
        service: String,
        /// Desired replica count.
        replicas: u32,
    },
    /// Manually roll a stack back to a previous revision (defaults to `previous_revision` or `active - 1`).
    RollbackStack {
        /// Client idempotency key (non-empty).
        idempotency_key: String,
        /// Stack name.
        stack: String,
        /// Optional explicit target revision.
        target_revision: Option<u64>,
    },
    /// Remove a stack and stop all its tasks.
    RemoveStack {
        /// Client idempotency key (non-empty).
        idempotency_key: String,
        /// Stack name.
        stack: String,
    },
    /// Process a worker's observed task state.
    ReportObservation {
        /// Reporting worker machine ID.
        machine_id: String,
        /// Observed task attempt state.
        observation: TaskObservation,
    },
    /// Acknowledge that `kiri-edge` has activated a published route generation.
    AckRouteGeneration {
        /// Activated generation number (must be `<= route_generation`).
        route_generation: u64,
    },
}

/// Side effects emitted by [`StackStateMachine::apply`] for the host controller to execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Dispatch a container assignment to a worker.
    DispatchAssignment {
        /// Target worker machine ID.
        machine_id: String,
        /// Authoritative assignment payload.
        assignment: Box<Assignment>,
    },
    /// Request graceful drain and stop of a task attempt on a worker.
    StopTask {
        /// Target worker machine ID.
        machine_id: String,
        /// Task identifier.
        task_id: String,
        /// Attempt identifier.
        attempt_id: String,
        /// Connection drain timeout in seconds.
        drain_timeout_secs: u32,
    },
    /// Publish a new atomic routing snapshot to `kiri-edge`.
    PublishRouteGeneration {
        /// Monotonically increasing route generation.
        generation: u64,
        /// Complete active public route table.
        routes: Vec<PublishedRoute>,
    },
    /// Append a structured audit/deployment event.
    EmitEvent(DeploymentEvent),
}

/// High-level rollout status of a stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RolloutStatus {
    /// All services are converged on `active_revision`.
    Steady,
    /// Transitioning from `active_revision` to `rolling_revision`.
    RollingOut,
    /// Rollout paused due to failure with `FailureAction::Pause`.
    Paused,
    /// Automatically or manually rolled back to `active_revision`.
    RolledBack,
    /// Initial deployment failed with no previous stable revision to restore.
    Failed,
}

/// Persisted record for one deployed stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackRecord {
    /// Stack name.
    pub name: String,
    /// Latest committed stable revision number (0 if initial deploy has not converged yet).
    pub active_revision: u64,
    /// Previous stable revision available for rollback.
    pub previous_revision: Option<u64>,
    /// Revision currently being rolled out, if any.
    pub rolling_revision: Option<u64>,
    /// Current rollout status.
    pub status: RolloutStatus,
    /// Route generation that must be acknowledged before completing cutover.
    pub pending_route_generation: Option<u64>,
    /// Post-cutover monitoring window deadline in UTC milliseconds.
    #[serde(default)]
    pub monitoring_until_ms: Option<u64>,
    /// Logical UTC timestamp (ms) when the current rollout last made forward progress.
    #[serde(default)]
    pub rollout_started_at_ms: Option<u64>,
    /// Immutable history of specs keyed by revision number.
    pub revisions: BTreeMap<u64, StackSpec>,
    /// Immutable secret versions pinned at deployment time per revision.
    #[serde(default)]
    pub revision_secrets: BTreeMap<u64, BTreeMap<String, SecretRef>>,
    /// Manual scale overrides for `active_revision` (preserved across failed rollouts).
    #[serde(default)]
    pub service_replica_overrides: BTreeMap<String, u32>,
    /// Manual scale overrides saved for `previous_revision` (restored on monitoring-window rollback).
    #[serde(default)]
    pub previous_replica_overrides: BTreeMap<String, u32>,
    /// Manual scale overrides for `rolling_revision` (promoted on convergence, dropped on rollback).
    #[serde(default)]
    pub rolling_replica_overrides: BTreeMap<String, u32>,
}

impl StackRecord {
    /// Highest revision number ever allocated for this stack.
    pub fn latest_revision(&self) -> u64 {
        self.revisions
            .keys()
            .next_back()
            .copied()
            .unwrap_or(self.active_revision)
    }

    /// Desired replica count for `service` under `revision`, honoring manual scale overrides.
    pub fn effective_replicas(&self, revision: u64, service: &str) -> u32 {
        if self.rolling_revision == Some(revision) {
            if let Some(&override_count) = self.rolling_replica_overrides.get(service) {
                return override_count;
            }
        } else if self.active_revision == revision
            && let Some(&override_count) = self.service_replica_overrides.get(service)
        {
            return override_count;
        }
        self.revisions
            .get(&revision)
            .and_then(|s| s.services.get(service))
            .map_or(0, |s| s.replicas)
    }
}

/// Persisted record for one scheduled task instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRecord {
    /// Stable task identifier.
    pub task_id: String,
    /// Attempt identifier.
    pub attempt_id: String,
    /// Stack name.
    pub stack: String,
    /// Service name.
    pub service: String,
    /// Stack revision this task was created under.
    pub revision: u64,
    /// Assigned worker machine ID.
    pub machine_id: String,
    /// Monotonic assignment generation.
    pub generation: u64,
    /// Reserved CPU in millicores.
    pub cpu_millicores: u32,
    /// Reserved memory in MiB.
    pub memory_mib: u64,
    /// Reserved physical GPU IDs on `machine_id`.
    pub gpu_physical_ids: Vec<String>,
    /// Qualified CDI device IDs passed to the worker.
    pub gpu_cdi_ids: Vec<String>,
    /// Writable named persistent volumes mounted by this task.
    #[serde(default)]
    pub writable_volumes: Vec<String>,
    /// Versioned secret references pinned onto this task assignment.
    #[serde(default)]
    pub pinned_secrets: Vec<SecretRef>,
    /// Whether this task holds a writable node-pinned persistent volume.
    pub stateful: bool,
    /// True if this task was spawned as a one-shot scheduled cron job run.
    #[serde(default)]
    pub scheduled_run: bool,
    /// Logical UTC timestamp (ms) when this task was assigned.
    #[serde(default)]
    pub created_at_ms: u64,
    /// Logical UTC timestamp (ms) of last forward lifecycle progress (Assigned -> Starting -> Running).
    #[serde(default)]
    pub last_progress_at_ms: u64,
    /// Latest observed lifecycle state.
    pub state: TaskState,
    /// Latest observed health state.
    pub health: HealthState,
    /// Observed container mesh IP address.
    pub mesh_ip: Option<String>,
    /// True once a stop command has been emitted for this task.
    pub stop_requested: bool,
    /// True when this task must be stopped as soon as edge routes drain (persists across heartbeats).
    #[serde(default)]
    pub stop_pending_drain: bool,
    /// True once a `Lost` task's termination or node fencing has been confirmed.
    #[serde(default)]
    pub fenced: bool,
}

impl TaskRecord {
    /// True if this task is in a non-terminal lifecycle state (`Assigned`, `Starting`, `Running`, `Draining`).
    pub const fn is_active(&self) -> bool {
        !self.state.is_terminal()
    }

    /// True if this task currently holds compute (CPU/RAM) reservations.
    pub const fn holds_reservation(&self) -> bool {
        self.is_active()
    }

    /// True if this task holds an exclusive GPU lock on its assigned node.
    /// Remains locked across `Lost` until the worker confirms termination or the node is fenced.
    pub const fn holds_gpu_lock(&self) -> bool {
        self.is_active() || (matches!(self.state, TaskState::Lost) && !self.fenced)
    }

    /// True if this task holds exclusive writer locks on its `writable_volumes`.
    /// Remains locked across `Draining` and unfenced `Lost` to prevent split-brain writes.
    pub const fn holds_volume_lock(&self) -> bool {
        self.is_active() || (matches!(self.state, TaskState::Lost) && !self.fenced)
    }

    /// True if this task is running, not draining/pending-drain, and passing its readiness probe.
    pub fn is_ready(&self, has_healthcheck: bool) -> bool {
        if self.state != TaskState::Running || self.stop_requested || self.stop_pending_drain {
            return false;
        }
        if has_healthcheck {
            self.health == HealthState::Healthy
        } else {
            self.health != HealthState::Unhealthy
        }
    }

    /// True if this task can receive routed ingress traffic (ready with a known mesh IP).
    pub fn is_routable(&self, has_healthcheck: bool) -> bool {
        self.is_ready(has_healthcheck) && self.mesh_ip.is_some()
    }
}

/// Secret metadata tracked by the manager (no plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMeta {
    /// Secret name.
    pub name: String,
    /// Monotonically increasing version.
    pub version: u64,
    /// Content digest (`sha256:<64 lowercase hex>`).
    pub digest: String,
}

/// Recorded idempotency entry storing sequence order and canonical command fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyEntry {
    /// Monotonic insertion sequence for deterministic bounded pruning.
    pub seq: u64,
    /// SHA-256 digest of the canonical command payload.
    pub fingerprint: String,
}

/// Complete serializable snapshot of the state machine for restart/Raft recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSnapshot {
    /// Snapshot and protocol schema version (`PROTOCOL_VERSION`).
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u32,
    /// Monotonic manager epoch for split-brain fencing.
    pub epoch: u64,
    /// Next task sequence ID.
    pub next_task_seq: u64,
    /// Next assignment generation.
    pub next_generation: u64,
    /// Next idempotency sequence number.
    #[serde(default = "default_seq_one")]
    pub next_idempotency_seq: u64,
    /// Latest published route generation.
    pub route_generation: u64,
    /// Latest acknowledged route generation from `kiri-edge`.
    pub acked_route_generation: u64,
    /// Most recently published route table (at `route_generation`).
    #[serde(default)]
    pub published_routes: Vec<PublishedRoute>,
    /// Most recently acknowledged route table (at `acked_route_generation`).
    #[serde(default)]
    pub acked_routes: Vec<PublishedRoute>,
    /// Unacknowledged published route tables keyed by generation.
    #[serde(default)]
    pub unacked_route_tables: BTreeMap<u64, Vec<PublishedRoute>>,
    /// Registered worker nodes keyed by `machine_id`.
    pub nodes: BTreeMap<String, NodeInfo>,
    /// Nodes explicitly cordoned by operator `CordonNode` (preserved across heartbeats).
    #[serde(default)]
    pub operator_cordoned_nodes: BTreeSet<String>,
    /// Secret metadata keyed by secret name.
    pub secrets: BTreeMap<String, SecretMeta>,
    /// Stacks keyed by stack name.
    pub stacks: BTreeMap<String, StackRecord>,
    /// Highest revision ever allocated for previously removed stacks so revisions stay monotonic.
    #[serde(default)]
    pub retired_stack_revisions: BTreeMap<String, u64>,
    /// Tasks keyed by `task_id`.
    pub tasks: BTreeMap<String, TaskRecord>,
    /// Applied idempotency keys mapped to their command fingerprint.
    pub idempotency_keys: BTreeMap<String, IdempotencyEntry>,
    /// Last triggered UTC epoch minute per `"stack/service"` scheduled job.
    #[serde(default)]
    pub last_scheduled_minute: BTreeMap<String, u64>,
    /// Pending `ConcurrencyPolicy::Replace` cron runs waiting for the previous run to terminate.
    #[serde(default)]
    pub pending_cron_runs: BTreeMap<String, u64>,
    /// Authoritative current owner stack per claimed public domain host.
    #[serde(default)]
    pub domain_owners: BTreeMap<String, String>,
    /// Per `"stack/service"` steady-state crash-loop backoff state.
    #[serde(default)]
    pub service_crash_backoff: BTreeMap<String, CrashBackoffState>,
}

const fn default_seq_one() -> u64 {
    1
}

/// Preview diff produced by [`compute_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackPlan {
    /// Stack name.
    pub stack: String,
    /// Current active revision (0 if new stack or no converged revision).
    pub current_revision: u64,
    /// Proposed next revision that `DeployStack` will allocate.
    pub next_revision: u64,
    /// Per-service planned action.
    pub services: BTreeMap<String, ServicePlanAction>,
}

/// Planned change for a single service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServicePlanAction {
    /// Service will be created for the first time.
    Create,
    /// Service specification changed and will roll out.
    Update,
    /// Only replica count changed.
    Scale,
    /// Service is unchanged.
    Noop,
    /// Service was removed from the stack spec and will be stopped.
    Remove,
}

/// Computes a deterministic preview plan without mutating state.
pub fn compute_plan(
    current: Option<&StackRecord>,
    proposed: &StackSpec,
) -> Result<StackPlan, ValidationError> {
    proposed.validate()?;
    let (cur_rev, next_rev, cur_spec) = match current {
        Some(rec) => (
            rec.active_revision,
            rec.latest_revision() + 1,
            rec.revisions.get(&rec.active_revision),
        ),
        None => (0, 1, None),
    };

    let mut services = BTreeMap::new();
    for (name, new_svc) in &proposed.services {
        let action = match cur_spec.and_then(|s| s.services.get(name)) {
            None => ServicePlanAction::Create,
            Some(old_svc) => {
                let effective_old_replicas =
                    current.map_or(old_svc.replicas, |r| r.effective_replicas(cur_rev, name));
                let mut old_effective = old_svc.clone();
                old_effective.replicas = effective_old_replicas;
                if &old_effective == new_svc {
                    ServicePlanAction::Noop
                } else {
                    old_effective.replicas = new_svc.replicas;
                    if &old_effective == new_svc {
                        ServicePlanAction::Scale
                    } else {
                        ServicePlanAction::Update
                    }
                }
            }
        };
        services.insert(name.clone(), action);
    }

    if let Some(old_spec) = cur_spec {
        for name in old_spec.services.keys() {
            if !proposed.services.contains_key(name) {
                services.insert(name.clone(), ServicePlanAction::Remove);
            }
        }
    }

    Ok(StackPlan {
        stack: proposed.name.clone(),
        current_revision: cur_rev,
        next_revision: next_rev,
        services,
    })
}

/// Deterministic state machine contract for Kiri Stacks.
pub trait StackStateMachine {
    /// Applies one authoritative command at logical timestamp `now_ms`,
    /// returning the deterministic side effects to dispatch.
    fn apply(&mut self, now_ms: u64, command: Command) -> Result<Vec<Effect>, ApplyError>;

    /// Returns a complete serializable snapshot of current cluster state.
    fn snapshot(&self) -> ClusterSnapshot;
}

/// Pure in-memory implementation of [`StackStateMachine`].
#[derive(Debug, Clone)]
pub struct InMemoryStateMachine {
    state: ClusterSnapshot,
}

impl Default for InMemoryStateMachine {
    fn default() -> Self {
        Self::new(1)
    }
}

impl InMemoryStateMachine {
    /// Creates an empty state machine starting at manager `epoch`.
    pub fn new(epoch: u64) -> Self {
        Self {
            state: ClusterSnapshot {
                protocol_version: PROTOCOL_VERSION,
                epoch: epoch.max(1),
                next_task_seq: 1,
                next_generation: 1,
                next_idempotency_seq: 1,
                route_generation: 0,
                acked_route_generation: 0,
                published_routes: Vec::new(),
                acked_routes: Vec::new(),
                unacked_route_tables: BTreeMap::new(),
                nodes: BTreeMap::new(),
                operator_cordoned_nodes: BTreeSet::new(),
                secrets: BTreeMap::new(),
                stacks: BTreeMap::new(),
                retired_stack_revisions: BTreeMap::new(),
                tasks: BTreeMap::new(),
                idempotency_keys: BTreeMap::new(),
                last_scheduled_minute: BTreeMap::new(),
                pending_cron_runs: BTreeMap::new(),
                domain_owners: BTreeMap::new(),
                service_crash_backoff: BTreeMap::new(),
            },
        }
    }

    /// Restores a state machine from a persisted [`ClusterSnapshot`], validating its
    /// protocol version and incrementing `epoch`.
    pub fn try_from_snapshot(mut snapshot: ClusterSnapshot) -> Result<Self, ApplyError> {
        check_protocol_version(snapshot.protocol_version)?;
        snapshot.epoch = snapshot.epoch.saturating_add(1);
        Ok(Self { state: snapshot })
    }

    /// Restores a state machine from a persisted [`ClusterSnapshot`], incrementing `epoch`.
    /// Panics if `snapshot.protocol_version != PROTOCOL_VERSION`; prefer [`Self::try_from_snapshot`].
    pub fn from_snapshot(snapshot: ClusterSnapshot) -> Self {
        Self::try_from_snapshot(snapshot).expect("snapshot protocol version mismatch")
    }

    /// Returns a read-only view of the current state.
    pub fn state(&self) -> &ClusterSnapshot {
        &self.state
    }

    fn check_idempotency(&self, key: &str, fingerprint: &str) -> Result<bool, ApplyError> {
        if key.trim().is_empty() || key.len() > 256 || key.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ApplyError::Validation(ValidationError::InvalidField {
                kind: "idempotency_key",
                message: "must be 1 to 256 printable characters".to_owned(),
            }));
        }
        if let Some(entry) = self.state.idempotency_keys.get(key) {
            if entry.fingerprint == fingerprint {
                return Ok(true);
            }
            return Err(ApplyError::IdempotencyConflict {
                key: key.to_owned(),
            });
        }
        Ok(false)
    }

    fn record_idempotency(&mut self, key: String, fingerprint: String) {
        let seq = self.state.next_idempotency_seq;
        self.state.next_idempotency_seq = self.state.next_idempotency_seq.saturating_add(1);
        self.state
            .idempotency_keys
            .insert(key, IdempotencyEntry { seq, fingerprint });
        while self.state.idempotency_keys.len() > MAX_IDEMPOTENCY_KEYS {
            if let Some(oldest_key) = self
                .state
                .idempotency_keys
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone())
            {
                self.state.idempotency_keys.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    fn resolve_current_secrets(
        &self,
        names: &[String],
    ) -> Result<BTreeMap<String, SecretRef>, ApplyError> {
        let mut refs = BTreeMap::new();
        for name in names {
            let meta = self
                .state
                .secrets
                .get(name)
                .ok_or_else(|| ApplyError::SecretNotFound(name.clone()))?;
            refs.insert(
                name.clone(),
                SecretRef {
                    name: meta.name.clone(),
                    version: meta.version,
                    digest: meta.digest.clone(),
                },
            );
        }
        Ok(refs)
    }

    fn resolve_revision_secrets(
        &self,
        stack_name: &str,
        revision: u64,
        names: &[String],
    ) -> Result<Vec<SecretRef>, ApplyError> {
        let pinned = self
            .state
            .stacks
            .get(stack_name)
            .and_then(|s| s.revision_secrets.get(&revision));
        let mut refs = Vec::with_capacity(names.len());
        for name in names {
            if let Some(secret_ref) = pinned.and_then(|m| m.get(name)) {
                refs.push(secret_ref.clone());
            } else {
                let meta = self
                    .state
                    .secrets
                    .get(name)
                    .ok_or_else(|| ApplyError::SecretNotFound(name.clone()))?;
                refs.push(SecretRef {
                    name: meta.name.clone(),
                    version: meta.version,
                    digest: meta.digest.clone(),
                });
            }
        }
        Ok(refs)
    }

    fn is_volume_locked(&self, stack: &str, volume: &str) -> bool {
        self.state.tasks.values().any(|t| {
            t.stack == stack
                && t.holds_volume_lock()
                && t.writable_volumes.iter().any(|v| v == volume)
        })
    }

    fn any_writable_volume_locked(&self, stack: &str, spec: &ServiceSpec) -> Option<String> {
        spec.writable_volume_names()
            .into_iter()
            .find(|vol| self.is_volume_locked(stack, vol))
    }

    fn used_resources_excluding(
        &self,
        machine_id: &str,
        exclude_stack: Option<&str>,
        exclude_service: Option<&str>,
        retained_stack_services: Option<&BTreeSet<String>>,
    ) -> (u32, u64, BTreeSet<String>, BTreeSet<String>) {
        let mut cpu = 0u32;
        let mut mem = 0u64;
        let mut gpus_phys = BTreeSet::new();
        let mut gpus_cdi = BTreeSet::new();
        for task in self.state.tasks.values() {
            if task.machine_id != machine_id {
                continue;
            }
            if let Some(ex_stack) = exclude_stack
                && task.stack == ex_stack
            {
                let is_same_service = exclude_service == Some(task.service.as_str());
                let is_removed_service =
                    retained_stack_services.is_some_and(|kept| !kept.contains(&task.service));
                if is_same_service || is_removed_service {
                    continue;
                }
            }
            if task.holds_reservation() {
                cpu = cpu.saturating_add(task.cpu_millicores);
                mem = mem.saturating_add(task.memory_mib);
            }
            if task.holds_gpu_lock() {
                for g in &task.gpu_physical_ids {
                    gpus_phys.insert(g.clone());
                }
                for c in &task.gpu_cdi_ids {
                    gpus_cdi.insert(c.clone());
                }
            }
        }
        (cpu, mem, gpus_phys, gpus_cdi)
    }

    fn used_resources(&self, machine_id: &str) -> (u32, u64, BTreeSet<String>, BTreeSet<String>) {
        self.used_resources_excluding(machine_id, None, None, None)
    }

    fn gpu_device_matches(dev: &GpuDevice, req: &GpuRequirement) -> bool {
        if !dev.hooks_free || dev.vfio_bound {
            return false;
        }
        if dev.physical_id.trim().is_empty() || !is_specific_gpu_cdi_id(&dev.cdi_id) {
            return false;
        }
        if dev.vendor != req.vendor {
            return false;
        }
        if let Some(model) = &req.model
            && dev.model != *model
        {
            return false;
        }
        if let Some(min_vram) = req.min_vram_mib {
            match dev.vram_mib {
                Some(v) if v >= min_vram => {}
                _ => return false,
            }
        }
        true
    }

    fn select_gpus(
        node: &NodeInfo,
        req: &GpuRequirement,
        reserved_phys: &BTreeSet<String>,
        reserved_cdi: &BTreeSet<String>,
    ) -> Option<(Vec<String>, Vec<String>)> {
        let mut seen_physical = BTreeSet::new();
        let mut seen_cdi = BTreeSet::new();
        let mut chosen_phys = Vec::new();
        let mut chosen_cdi = Vec::new();

        // Sort deterministically by physical_id then cdi_id.
        let mut candidates: Vec<_> = node.gpus.iter().collect();
        candidates.sort_by(|a, b| {
            a.physical_id
                .cmp(&b.physical_id)
                .then_with(|| a.cdi_id.cmp(&b.cdi_id))
        });

        for dev in candidates {
            if !Self::gpu_device_matches(dev, req) {
                continue;
            }
            if reserved_phys.contains(&dev.physical_id)
                || reserved_cdi.contains(&dev.cdi_id)
                || !seen_physical.insert(dev.physical_id.clone())
                || !seen_cdi.insert(dev.cdi_id.clone())
            {
                continue;
            }
            chosen_phys.push(dev.physical_id.clone());
            chosen_cdi.push(dev.cdi_id.clone());
            if chosen_phys.len() == req.count as usize {
                return Some((chosen_phys, chosen_cdi));
            }
        }
        None
    }

    /// Verifies that at least one currently eligible node can host `spec` once `(stack_name, svc_name)`'s
    /// own old tasks and any services removed/renamed in the incoming deploy are stopped
    /// (accounting for CPU, RAM, and GPUs held by all other stacks and kept sibling services).
    fn can_structurally_place(
        &self,
        now_ms: u64,
        stack_name: &str,
        svc_name: &str,
        spec: &ServiceSpec,
        retained_stack_services: &BTreeSet<String>,
    ) -> bool {
        let req_cpu = spec.resources.cpu_millicores.unwrap_or(0);
        let req_mem = spec.resources.memory_mib.unwrap_or(0);
        for node in self.state.nodes.values() {
            if !node.approved
                || !node.healthy
                || node.cordoned
                || node.lease_expires_at_ms <= now_ms
            {
                continue;
            }
            if let Some(pin) = &spec.placement.node
                && node.machine_id != *pin
            {
                continue;
            }
            if let Some(arch) = &spec.arch
                && node.arch != *arch
            {
                continue;
            }
            if !spec
                .placement
                .labels
                .iter()
                .all(|(k, v)| node.labels.get(k) == Some(v))
            {
                continue;
            }
            let (used_cpu, used_mem, reserved_phys, reserved_cdi) = self.used_resources_excluding(
                &node.machine_id,
                Some(stack_name),
                Some(svc_name),
                Some(retained_stack_services),
            );
            if used_cpu.saturating_add(req_cpu) > node.cpu_millicores_total
                || used_mem.saturating_add(req_mem) > node.memory_mib_total
            {
                continue;
            }
            if let Some(gpu_req) = &spec.gpu
                && Self::select_gpus(node, gpu_req, &reserved_phys, &reserved_cdi).is_none()
            {
                continue;
            }
            return true;
        }
        false
    }

    fn choose_node(
        &self,
        now_ms: u64,
        stack: &str,
        service: &str,
        spec: &ServiceSpec,
        existing_counts_by_node: &BTreeMap<String, usize>,
        existing_counts_by_label: &BTreeMap<Option<String>, usize>,
    ) -> Result<(String, Vec<String>, Vec<String>), ApplyError> {
        let req_cpu = spec.resources.cpu_millicores.unwrap_or(0);
        let req_mem = spec.resources.memory_mib.unwrap_or(0);

        struct ScoredCandidate {
            spread_score: usize,
            node_count: usize,
            machine_id: String,
            phys_gpus: Vec<String>,
            cdi_gpus: Vec<String>,
        }

        let mut scored: Vec<ScoredCandidate> = Vec::new();

        for node in self.state.nodes.values() {
            if !node.approved
                || !node.healthy
                || node.cordoned
                || node.lease_expires_at_ms <= now_ms
            {
                continue;
            }
            if let Some(pin) = &spec.placement.node
                && node.machine_id != *pin
            {
                continue;
            }
            if let Some(arch) = &spec.arch
                && node.arch != *arch
            {
                continue;
            }
            if !spec
                .placement
                .labels
                .iter()
                .all(|(k, v)| node.labels.get(k) == Some(v))
            {
                continue;
            }

            let (used_cpu, used_mem, reserved_phys, reserved_cdi) =
                self.used_resources(&node.machine_id);
            if used_cpu.saturating_add(req_cpu) > node.cpu_millicores_total {
                continue;
            }
            if used_mem.saturating_add(req_mem) > node.memory_mib_total {
                continue;
            }

            let (phys_gpus, cdi_gpus) = if let Some(gpu_req) = &spec.gpu {
                match Self::select_gpus(node, gpu_req, &reserved_phys, &reserved_cdi) {
                    Some(pair) => pair,
                    None => continue,
                }
            } else {
                (Vec::new(), Vec::new())
            };

            let node_count = *existing_counts_by_node.get(&node.machine_id).unwrap_or(&0);
            let spread_score = match &spec.placement.spread {
                Some(SpreadStrategy::Label { key }) => {
                    let bucket = node.labels.get(key).cloned();
                    *existing_counts_by_label.get(&bucket).unwrap_or(&0)
                }
                Some(SpreadStrategy::Node) | None => node_count,
            };

            scored.push(ScoredCandidate {
                spread_score,
                node_count,
                machine_id: node.machine_id.clone(),
                phys_gpus,
                cdi_gpus,
            });
        }

        // Deterministic sort: lowest spread bucket, lowest node count, lexicographic machine_id.
        scored.sort_by(|a, b| {
            a.spread_score
                .cmp(&b.spread_score)
                .then_with(|| a.node_count.cmp(&b.node_count))
                .then_with(|| a.machine_id.cmp(&b.machine_id))
        });

        if let Some(best) = scored.into_iter().next() {
            Ok((best.machine_id, best.phys_gpus, best.cdi_gpus))
        } else {
            let reason = if spec.gpu.is_some() {
                "no eligible healthy worker with required hook-free GPU capacity".to_owned()
            } else if let Some(pin) = &spec.placement.node {
                format!("pinned node {pin:?} is unavailable or lacks capacity")
            } else {
                "no eligible healthy worker meets placement and resource constraints".to_owned()
            };
            Err(ApplyError::InsufficientCapacity {
                stack: stack.to_owned(),
                service: service.to_owned(),
                reason,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_task(
        &mut self,
        now_ms: u64,
        stack: &str,
        service: &str,
        revision: u64,
        spec: &ServiceSpec,
        scheduled_run: bool,
        effects: &mut Vec<Effect>,
    ) -> Result<String, ApplyError> {
        // Hard single-writer defense-in-depth gate: never dispatch a second writable volume holder.
        if let Some(locked_vol) = self.any_writable_volume_locked(stack, spec) {
            return Err(ApplyError::InsufficientCapacity {
                stack: stack.to_owned(),
                service: service.to_owned(),
                reason: format!(
                    "writable volume {locked_vol:?} is still locked by an active or unfenced task"
                ),
            });
        }

        let secrets = self.resolve_revision_secrets(stack, revision, &spec.secrets)?;

        let mut counts_by_node: BTreeMap<String, usize> = BTreeMap::new();
        let mut counts_by_label: BTreeMap<Option<String>, usize> = BTreeMap::new();
        for t in self.state.tasks.values() {
            if t.stack == stack
                && t.service == service
                && t.holds_reservation()
                && !t.stop_requested
                && self.task_matches_service_revision(stack, service, revision, t)
            {
                *counts_by_node.entry(t.machine_id.clone()).or_insert(0) += 1;
                if let Some(SpreadStrategy::Label { key }) = &spec.placement.spread {
                    let bucket = self
                        .state
                        .nodes
                        .get(&t.machine_id)
                        .and_then(|n| n.labels.get(key).cloned());
                    *counts_by_label.entry(bucket).or_insert(0) += 1;
                }
            }
        }

        let (machine_id, gpu_physical_ids, gpu_cdi_ids) = self.choose_node(
            now_ms,
            stack,
            service,
            spec,
            &counts_by_node,
            &counts_by_label,
        )?;

        let seq = self.state.next_task_seq;
        self.state.next_task_seq += 1;
        let generation = self.state.next_generation;
        self.state.next_generation += 1;

        let task_id = format!("{stack}-{service}-r{revision}-{seq}");
        let attempt_id = format!("{task_id}-a1");
        let writable_volumes = spec.writable_volume_names();
        let stateful = !writable_volumes.is_empty();

        let assignment = Assignment {
            protocol_version: PROTOCOL_VERSION,
            task_id: task_id.clone(),
            attempt_id: attempt_id.clone(),
            stack: stack.to_owned(),
            service: service.to_owned(),
            revision,
            generation,
            epoch: self.state.epoch,
            spec: spec.clone(),
            devices: gpu_cdi_ids.clone(),
            secrets: secrets.clone(),
            lease_secs: stateful.then_some(DEFAULT_STATEFUL_LEASE_SECS),
        };

        let record = TaskRecord {
            task_id: task_id.clone(),
            attempt_id,
            stack: stack.to_owned(),
            service: service.to_owned(),
            revision,
            machine_id: machine_id.clone(),
            generation,
            cpu_millicores: spec.resources.cpu_millicores.unwrap_or(0),
            memory_mib: spec.resources.memory_mib.unwrap_or(0),
            gpu_physical_ids,
            gpu_cdi_ids,
            writable_volumes,
            pinned_secrets: secrets,
            stateful,
            scheduled_run,
            created_at_ms: now_ms,
            last_progress_at_ms: now_ms,
            state: TaskState::Assigned,
            health: HealthState::Unknown,
            mesh_ip: None,
            stop_requested: false,
            stop_pending_drain: false,
            fenced: false,
        };

        self.state.tasks.insert(task_id.clone(), record);
        effects.push(Effect::DispatchAssignment {
            machine_id,
            assignment: Box::new(assignment),
        });
        Ok(task_id)
    }

    fn emit_stop_for_task(
        &mut self,
        task_id: &str,
        drain_timeout_secs: u32,
        effects: &mut Vec<Effect>,
    ) {
        if let Some(task) = self.state.tasks.get_mut(task_id)
            && task.is_active()
            && !task.stop_requested
        {
            task.stop_requested = true;
            task.state = TaskState::Draining;
            effects.push(Effect::StopTask {
                machine_id: task.machine_id.clone(),
                task_id: task.task_id.clone(),
                attempt_id: task.attempt_id.clone(),
                drain_timeout_secs,
            });
        }
    }

    fn emit_stop_for_tasks(
        &mut self,
        task_ids: &[String],
        drain_timeout_secs: u32,
        effects: &mut Vec<Effect>,
    ) {
        for id in task_ids {
            self.emit_stop_for_task(id, drain_timeout_secs, effects);
        }
    }

    /// True if `task` satisfies the container specification and secret versions of
    /// `(stack_name, service, target_rev)`. Unchanged services (`Noop` or pure `Scale`)
    /// stay compatible across revisions so healthy containers are never unnecessarily restarted.
    fn task_matches_service_revision(
        &self,
        stack_name: &str,
        service: &str,
        target_rev: u64,
        task: &TaskRecord,
    ) -> bool {
        if task.stack != stack_name || task.service != service {
            return false;
        }
        if task.revision == target_rev {
            return true;
        }
        let Some(stack) = self.state.stacks.get(stack_name) else {
            return false;
        };
        let (Some(task_svc), Some(target_svc)) = (
            stack
                .revisions
                .get(&task.revision)
                .and_then(|s| s.services.get(service)),
            stack
                .revisions
                .get(&target_rev)
                .and_then(|s| s.services.get(service)),
        ) else {
            return false;
        };
        let mut a = task_svc.clone();
        let mut b = target_svc.clone();
        a.replicas = 0;
        b.replicas = 0;
        if a != b {
            return false;
        }
        // Check pinned secret versions match as well.
        let target_secrets = stack.revision_secrets.get(&target_rev);
        for secret_name in &target_svc.secrets {
            let expected = target_secrets.and_then(|m| m.get(secret_name));
            let actual = task.pinned_secrets.iter().find(|r| r.name == *secret_name);
            if expected != actual {
                return false;
            }
        }
        true
    }

    fn is_target_revision_all_ready(&self, stack: &StackRecord, target_rev: u64) -> bool {
        let Some(target_spec) = stack.revisions.get(&target_rev) else {
            return false;
        };
        for (svc_name, svc_spec) in &target_spec.services {
            if svc_spec.schedule.is_some() {
                continue;
            }
            let desired = stack.effective_replicas(target_rev, svc_name) as usize;
            let has_hc = svc_spec.healthcheck.is_some();
            let requires_mesh = !svc_spec.domains.is_empty();
            let ready_count = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(&stack.name, svc_name, target_rev, t)
                        && if requires_mesh {
                            t.is_routable(has_hc)
                        } else {
                            t.is_ready(has_hc)
                        }
                })
                .count();
            if ready_count < desired {
                return false;
            }
        }
        true
    }

    fn task_in_routes(routes: &[PublishedRoute], task_id: &str) -> bool {
        routes
            .iter()
            .any(|r| r.backends.iter().any(|b| b.task_id == task_id))
    }

    fn task_still_routed_by_edge(&self, task_id: &str) -> bool {
        Self::task_in_routes(&self.state.acked_routes, task_id)
            || Self::task_in_routes(&self.state.published_routes, task_id)
            || self
                .state
                .unacked_route_tables
                .values()
                .any(|tbl| Self::task_in_routes(tbl, task_id))
    }

    fn sync_domain_owners(&mut self) {
        // Retain existing owners whose active/rolling revision still declares that host.
        self.state.domain_owners.retain(|host, owner| {
            self.state.stacks.get(owner).is_some_and(|s| {
                [Some(s.active_revision), s.rolling_revision]
                    .into_iter()
                    .flatten()
                    .filter(|&r| r > 0)
                    .filter_map(|r| s.revisions.get(&r))
                    .any(|spec| {
                        spec.services
                            .values()
                            .flat_map(|svc| svc.domains.iter())
                            .any(|d| d.host == *host)
                    })
            })
        });
        // Assign any unclaimed domain from active/rolling stacks deterministically.
        for stack in self.state.stacks.values() {
            for rev in [Some(stack.active_revision), stack.rolling_revision]
                .into_iter()
                .flatten()
                .filter(|&r| r > 0)
            {
                if let Some(spec) = stack.revisions.get(&rev) {
                    for domain in spec.services.values().flat_map(|svc| svc.domains.iter()) {
                        self.state
                            .domain_owners
                            .entry(domain.host.clone())
                            .or_insert_with(|| stack.name.clone());
                    }
                }
            }
        }
    }

    /// Computes the set of old-revision task IDs that must stop BEFORE replacement tasks can
    /// start (`StopFirst` or writable-volume conflict), honoring `parallelism`.
    fn stop_first_tasks_to_drain(&self, stack: &StackRecord, target_rev: u64) -> BTreeSet<String> {
        let mut to_drain = BTreeSet::new();
        let Some(target_spec) = stack.revisions.get(&target_rev) else {
            return to_drain;
        };
        let target_writable_vols: BTreeSet<String> = target_spec
            .services
            .values()
            .flat_map(ServiceSpec::writable_volume_names)
            .collect();

        // Any active obsolete task holding a writable volume needed by a service in target_spec.
        for t in self.state.tasks.values() {
            if t.stack == stack.name
                && t.is_active()
                && !t.stop_requested
                && !t.scheduled_run
                && !self.task_matches_service_revision(&stack.name, &t.service, target_rev, t)
                && t.writable_volumes
                    .iter()
                    .any(|v| target_writable_vols.contains(v))
            {
                to_drain.insert(t.task_id.clone());
            }
        }

        // 1. For each StopFirst service, drain up to `parallelism` of its OWN old tasks at a time,
        //    accounting for draining old tasks, vacant slots, and unready replacement tasks so at
        //    most `parallelism` replicas are unavailable at once.
        for (svc_name, svc_spec) in &target_spec.services {
            if svc_spec.schedule.is_some() || svc_spec.update.order != UpdateOrder::StopFirst {
                continue;
            }
            let desired = stack.effective_replicas(target_rev, svc_name) as usize;
            let parallelism = svc_spec.update.parallelism.max(1) as usize;
            let has_hc = svc_spec.healthcheck.is_some();
            let requires_mesh = !svc_spec.domains.is_empty();
            let mut old_active: Vec<&TaskRecord> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack.name
                        && t.service == *svc_name
                        && t.is_active()
                        && !self.task_matches_service_revision(&stack.name, svc_name, target_rev, t)
                })
                .collect();
            let old_draining_count = old_active.iter().filter(|t| t.stop_requested).count();
            let old_undrained_count = old_active.len().saturating_sub(old_draining_count);
            let new_active: Vec<&TaskRecord> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(&stack.name, svc_name, target_rev, t)
                        && t.is_active()
                        && !t.stop_requested
                })
                .collect();
            let new_active_count = new_active.len();
            let new_unready_count = new_active
                .iter()
                .filter(|t| {
                    if requires_mesh {
                        !t.is_routable(has_hc)
                    } else {
                        !t.is_ready(has_hc)
                    }
                })
                .count();
            let vacant_slots =
                desired.saturating_sub(old_active.len().saturating_add(new_active_count));
            let in_flight = old_draining_count
                .saturating_add(new_unready_count)
                .saturating_add(vacant_slots);
            let budget = if desired == 0 {
                old_undrained_count
            } else {
                parallelism
                    .saturating_sub(in_flight)
                    .min(old_undrained_count)
            };
            old_active.retain(|t| !t.stop_requested);
            old_active.sort_by(|a, b| a.task_id.cmp(&b.task_id));
            for t in old_active.into_iter().take(budget) {
                to_drain.insert(t.task_id.clone());
            }
        }

        // 2. For any StopFirst service in `target_spec` that actually has an open slot to fill
        //    right now (`new_active + own_old_active < desired`), check whether an eligible
        //    healthy node fits it once ONLY tasks already stopping (`stop_requested` or in
        //    `to_drain`) release their resources. Only if NO eligible node fits:
        //      a) first try draining bottleneck removed / scaled-to-zero service tasks on an
        //         eligible node where freeing them unblocks placement;
        //      b) if no removed/zeroed service can unblock it AND `svc_name` has no tasks
        //         currently in flight (scale-up with per-replica downsizing where `vacant_slots`
        //         exhausted `parallelism`, e.g. 1x4000m -> 2x2000m or 1x2GPU -> 2x1GPU), drain
        //         the bottleneck own old task(s) on the first eligible node where freeing them fits.
        let retained_services: BTreeSet<String> = target_spec
            .services
            .iter()
            .filter(|(name, svc)| {
                svc.schedule.is_some() || stack.effective_replicas(target_rev, name) > 0
            })
            .map(|(name, _)| name.clone())
            .collect();
        for (svc_name, svc_spec) in &target_spec.services {
            if svc_spec.schedule.is_some() || svc_spec.update.order != UpdateOrder::StopFirst {
                continue;
            }
            let desired = stack.effective_replicas(target_rev, svc_name) as usize;
            if desired == 0 {
                continue;
            }
            let has_hc = svc_spec.healthcheck.is_some();
            let requires_mesh = !svc_spec.domains.is_empty();
            let new_active_tasks: Vec<&TaskRecord> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(&stack.name, svc_name, target_rev, t)
                        && t.is_active()
                        && !t.stop_requested
                })
                .collect();
            let new_active = new_active_tasks.len();
            let own_old_tasks: Vec<&TaskRecord> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack.name
                        && t.service == *svc_name
                        && t.is_active()
                        && !self.task_matches_service_revision(&stack.name, svc_name, target_rev, t)
                })
                .collect();
            let own_old_active = own_old_tasks.len();
            // Skip if no open slot exists to spawn into right now (matches `open_slots` in
            // `reconcile_stack` so healthy removed services are never drained unnecessarily).
            if new_active.saturating_add(own_old_active) >= desired {
                continue;
            }
            let req_cpu = svc_spec.resources.cpu_millicores.unwrap_or(0);
            let req_mem = svc_spec.resources.memory_mib.unwrap_or(0);
            let eligible_nodes: Vec<&NodeInfo> = self
                .state
                .nodes
                .values()
                .filter(|node| {
                    node.approved
                        && node.healthy
                        && !node.cordoned
                        && svc_spec
                            .placement
                            .node
                            .as_ref()
                            .is_none_or(|pin| node.machine_id == *pin)
                        && svc_spec.arch.as_ref().is_none_or(|arch| node.arch == *arch)
                        && svc_spec
                            .placement
                            .labels
                            .iter()
                            .all(|(k, v)| node.labels.get(k) == Some(v))
                })
                .collect();

            let used_after_stopping =
                |draining: &BTreeSet<String>,
                 machine_id: &str,
                 also_exclude_removed: bool,
                 also_exclude_own_old: bool|
                 -> (u32, u64, BTreeSet<String>, BTreeSet<String>) {
                    let mut cpu = 0u32;
                    let mut mem = 0u64;
                    let mut gpus_phys = BTreeSet::new();
                    let mut gpus_cdi = BTreeSet::new();
                    for task in self.state.tasks.values() {
                        if task.machine_id != machine_id {
                            continue;
                        }
                        let is_obsolete = task.stack == stack.name
                            && !self.task_matches_service_revision(
                                &stack.name,
                                &task.service,
                                target_rev,
                                task,
                            );
                        let is_stopping_same_stack = task.stack == stack.name
                            && task.is_active()
                            && !task.scheduled_run
                            && (task.stop_requested || draining.contains(&task.task_id));
                        let is_removed_or_zeroed = also_exclude_removed
                            && task.stack == stack.name
                            && task.is_active()
                            && !task.scheduled_run
                            && !retained_services.contains(&task.service);
                        let is_own_old = also_exclude_own_old
                            && is_obsolete
                            && task.service == *svc_name
                            && task.is_active();
                        if is_stopping_same_stack || is_removed_or_zeroed || is_own_old {
                            continue;
                        }
                        if task.holds_reservation() {
                            cpu = cpu.saturating_add(task.cpu_millicores);
                            mem = mem.saturating_add(task.memory_mib);
                        }
                        if task.holds_gpu_lock() {
                            for g in &task.gpu_physical_ids {
                                gpus_phys.insert(g.clone());
                            }
                            for c in &task.gpu_cdi_ids {
                                gpus_cdi.insert(c.clone());
                            }
                        }
                    }
                    (cpu, mem, gpus_phys, gpus_cdi)
                };

            let fits_on_node = |node: &NodeInfo,
                                used_cpu: u32,
                                used_mem: u64,
                                reserved_phys: &BTreeSet<String>,
                                reserved_cdi: &BTreeSet<String>| {
                if used_cpu.saturating_add(req_cpu) > node.cpu_millicores_total
                    || used_mem.saturating_add(req_mem) > node.memory_mib_total
                {
                    return false;
                }
                if let Some(gpu_req) = &svc_spec.gpu
                    && Self::select_gpus(node, gpu_req, reserved_phys, reserved_cdi).is_none()
                {
                    return false;
                }
                true
            };

            let fits_after_own_stopping = eligible_nodes.iter().any(|node| {
                let (u_cpu, u_mem, r_phys, r_cdi) =
                    used_after_stopping(&to_drain, &node.machine_id, false, false);
                fits_on_node(node, u_cpu, u_mem, &r_phys, &r_cdi)
            });
            if fits_after_own_stopping {
                continue;
            }

            // Selects an inclusion-minimal subset of `candidates` on `node` whose removal makes
            // `svc_spec` fit. Each candidate is `(task, is_own)`. Ordering puts removed/zeroed
            // tasks before own tasks, higher deficit coverage (including matching GPU devices)
            // first, and unrouted tasks before routed tasks; reverse pruning then drops any
            // unneeded task (dropping excess own tasks and smaller/non-matching tasks first).
            let select_minimal_drain_on_node = |node: &NodeInfo,
                                                candidates: Vec<(&TaskRecord, bool)>,
                                                base_draining: &BTreeSet<String>|
             -> Option<(usize, Vec<String>)> {
                let (base_cpu, base_mem, base_phys, base_cdi) =
                    used_after_stopping(base_draining, &node.machine_id, false, false);
                if fits_on_node(node, base_cpu, base_mem, &base_phys, &base_cdi) {
                    return Some((0, Vec::new()));
                }

                let mut seen_ids = BTreeSet::new();
                let mut filtered: Vec<(&TaskRecord, bool)> = candidates
                    .into_iter()
                    .filter(|(t, _)| {
                        !base_draining.contains(&t.task_id) && seen_ids.insert(t.task_id.as_str())
                    })
                    .collect();
                if filtered.is_empty() {
                    return None;
                }

                let mut trial = base_draining.clone();
                for (t, _) in &filtered {
                    trial.insert(t.task_id.clone());
                }
                let (all_cpu, all_mem, all_phys, all_cdi) =
                    used_after_stopping(&trial, &node.machine_id, false, false);
                if !fits_on_node(node, all_cpu, all_mem, &all_phys, &all_cdi) {
                    return None;
                }

                let cpu_deficit = base_cpu
                    .saturating_add(req_cpu)
                    .saturating_sub(node.cpu_millicores_total);
                let mem_deficit = base_mem
                    .saturating_add(req_mem)
                    .saturating_sub(node.memory_mib_total);
                let gpu_deficit: usize = if let Some(gpu_req) = &svc_spec.gpu {
                    if Self::select_gpus(node, gpu_req, &base_phys, &base_cdi).is_some() {
                        0
                    } else {
                        let mut free_phys = BTreeSet::new();
                        let mut free_cdi = BTreeSet::new();
                        let mut free_matching = 0usize;
                        for dev in &node.gpus {
                            if Self::gpu_device_matches(dev, gpu_req)
                                && !base_phys.contains(&dev.physical_id)
                                && !base_cdi.contains(&dev.cdi_id)
                                && free_phys.insert(dev.physical_id.as_str())
                                && free_cdi.insert(dev.cdi_id.as_str())
                            {
                                free_matching += 1;
                            }
                        }
                        (gpu_req.count as usize)
                            .saturating_sub(free_matching)
                            .max(1)
                    }
                } else {
                    0
                };

                let score_task = |t: &TaskRecord| -> u128 {
                    let mut score = 0u128;
                    if cpu_deficit > 0 && t.cpu_millicores > 0 {
                        score += (t.cpu_millicores.min(cpu_deficit) as u128) * 1_000_000
                            / (cpu_deficit as u128);
                    }
                    if mem_deficit > 0 && t.memory_mib > 0 {
                        score += (t.memory_mib.min(mem_deficit) as u128) * 1_000_000
                            / (mem_deficit as u128);
                    }
                    if gpu_deficit > 0
                        && let Some(gpu_req) = &svc_spec.gpu
                    {
                        let mut seen_phys = BTreeSet::new();
                        let mut seen_cdi = BTreeSet::new();
                        let mut matching = 0usize;
                        for dev in &node.gpus {
                            if Self::gpu_device_matches(dev, gpu_req)
                                && (t.gpu_physical_ids.contains(&dev.physical_id)
                                    || t.gpu_cdi_ids.contains(&dev.cdi_id))
                                && seen_phys.insert(dev.physical_id.as_str())
                                && seen_cdi.insert(dev.cdi_id.as_str())
                            {
                                matching += 1;
                            }
                        }
                        if matching > 0 {
                            score += (matching.min(gpu_deficit) as u128) * 1_000_000
                                / (gpu_deficit as u128);
                        }
                    }
                    score
                };

                filtered.sort_by(|(a, a_own), (b, b_own)| {
                    a_own
                        .cmp(b_own)
                        .then_with(|| score_task(b).cmp(&score_task(a)))
                        .then_with(|| {
                            self.task_still_routed_by_edge(&a.task_id)
                                .cmp(&self.task_still_routed_by_edge(&b.task_id))
                        })
                        .then_with(|| a.task_id.cmp(&b.task_id))
                });

                for (t, _) in filtered.iter().rev() {
                    trial.remove(&t.task_id);
                    let (u_cpu, u_mem, r_phys, r_cdi) =
                        used_after_stopping(&trial, &node.machine_id, false, false);
                    if !fits_on_node(node, u_cpu, u_mem, &r_phys, &r_cdi) {
                        trial.insert(t.task_id.clone());
                    }
                }

                let mut own_drained = 0usize;
                let mut chosen = Vec::new();
                for (t, is_own) in filtered {
                    if trial.contains(&t.task_id) {
                        if is_own {
                            own_drained += 1;
                        }
                        chosen.push(t.task_id.clone());
                    }
                }
                Some((own_drained, chosen))
            };

            let removed_candidates_on_node = |machine_id: &str| -> Vec<(&TaskRecord, bool)> {
                let mut v: Vec<(&TaskRecord, bool)> = self
                    .state
                    .tasks
                    .values()
                    .filter(|t| {
                        t.stack == stack.name
                            && t.machine_id == machine_id
                            && t.is_active()
                            && !t.stop_requested
                            && !t.scheduled_run
                            && !retained_services.contains(&t.service)
                    })
                    .map(|t| (t, false))
                    .collect();
                v.sort_by(|(a, _), (b, _)| a.task_id.cmp(&b.task_id));
                v
            };

            let own_candidates_on_node = |machine_id: &str| -> Vec<(&TaskRecord, bool)> {
                let mut v: Vec<(&TaskRecord, bool)> = own_old_tasks
                    .iter()
                    .copied()
                    .filter(|t| t.machine_id == machine_id && !t.stop_requested)
                    .map(|t| (t, true))
                    .collect();
                v.sort_by(|(a, _), (b, _)| a.task_id.cmp(&b.task_id));
                v
            };

            // (a) Pick the eligible node where freeing removed/zeroed-service tasks makes
            //     `svc_spec` fit with the fewest drained tasks.
            if let Some(best_ids) = eligible_nodes
                .iter()
                .filter_map(|node| {
                    let cands = removed_candidates_on_node(&node.machine_id);
                    select_minimal_drain_on_node(node, cands, &to_drain)
                        .map(|(_, ids)| (ids.len(), node.machine_id.as_str(), ids))
                })
                .min_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)))
                .map(|(_, _, ids)| ids)
            {
                to_drain.extend(best_ids);
                continue;
            }

            // (b) Fallback for self-blocking StopFirst scale-ups with per-replica downsizing
            //     (e.g. 4x1000m -> 5x800m or 2x2GPU -> 3x1GPU with `parallelism=1`): if nothing
            //     is in flight for `svc_name`, pick the eligible node needing the fewest own old
            //     task drains until 1 replacement fits.
            let has_own_in_flight = own_old_tasks
                .iter()
                .any(|t| t.stop_requested || to_drain.contains(&t.task_id))
                || new_active_tasks.iter().any(|t| {
                    if requires_mesh {
                        !t.is_routable(has_hc)
                    } else {
                        !t.is_ready(has_hc)
                    }
                });
            if !has_own_in_flight {
                if let Some(best_ids) = eligible_nodes
                    .iter()
                    .filter_map(|node| {
                        let cands = own_candidates_on_node(&node.machine_id);
                        select_minimal_drain_on_node(node, cands, &to_drain)
                            .map(|(_, ids)| (ids.len(), node.machine_id.as_str(), ids))
                    })
                    .min_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)))
                    .map(|(_, _, ids)| ids)
                {
                    to_drain.extend(best_ids);
                    continue;
                }

                // (c) 2D rebalancing fallback: freeing BOTH removed/zeroed sibling tasks AND own
                //     old tasks on an eligible node unblocks placement (e.g. own task blocks CPU
                //     while removed sibling blocks RAM or GPU). Solve in one combined minimal pass
                //     and prefer the node with fewest own drains, then fewest total drains.
                if let Some(best_ids) = eligible_nodes
                    .iter()
                    .filter_map(|node| {
                        let mut combined = removed_candidates_on_node(&node.machine_id);
                        combined.extend(own_candidates_on_node(&node.machine_id));
                        select_minimal_drain_on_node(node, combined, &to_drain).map(
                            |(own_drained, ids)| {
                                (own_drained, ids.len(), node.machine_id.as_str(), ids)
                            },
                        )
                    })
                    .min_by(|a, b| {
                        a.0.cmp(&b.0)
                            .then_with(|| a.1.cmp(&b.1))
                            .then_with(|| a.2.cmp(b.2))
                    })
                    .map(|(_, _, _, ids)| ids)
                {
                    to_drain.extend(best_ids);
                }
            }
        }
        to_drain
    }

    fn build_published_routes(&self) -> Vec<PublishedRoute> {
        let mut routes = Vec::new();
        let mut emitted_hosts = BTreeSet::new();

        for stack in self.state.stacks.values() {
            let rolling_cutover = match (stack.status, stack.rolling_revision) {
                (RolloutStatus::RollingOut, Some(target_rev))
                    if self.is_target_revision_all_ready(stack, target_rev) =>
                {
                    Some(target_rev)
                }
                _ => None,
            };

            let route_rev = if let Some(target_rev) = rolling_cutover {
                target_rev
            } else if stack.active_revision > 0 {
                stack.active_revision
            } else {
                continue;
            };

            let Some(spec) = stack.revisions.get(&route_rev) else {
                continue;
            };

            let stop_first_draining = match (stack.status, stack.rolling_revision) {
                (RolloutStatus::RollingOut, Some(r)) if rolling_cutover.is_none() => {
                    self.stop_first_tasks_to_drain(stack, r)
                }
                (RolloutStatus::RolledBack, _) if stack.active_revision > 0 => {
                    self.stop_first_tasks_to_drain(stack, stack.active_revision)
                }
                _ => BTreeSet::new(),
            };

            for (svc_name, svc_spec) in &spec.services {
                if svc_spec.domains.is_empty() {
                    continue;
                }
                let desired = stack.effective_replicas(route_rev, svc_name) as usize;
                let has_hc = svc_spec.healthcheck.is_some();

                for domain in &svc_spec.domains {
                    // Never emit duplicate hosts across stacks (e.g. if another stack claimed a
                    // dropped host during monitoring before a rollback).
                    if let Some(owner) = self.state.domain_owners.get(&domain.host)
                        && owner != &stack.name
                    {
                        continue;
                    }
                    if !emitted_hosts.insert(domain.host.clone()) {
                        continue;
                    }

                    let domain_host_compatible = |candidate: &DomainSpec| {
                        candidate.host == domain.host
                            && candidate.tls == domain.tls
                            && candidate.proxy_protocol == domain.proxy_protocol
                    };

                    let mut chosen: Vec<&TaskRecord> = if desired == 0 {
                        Vec::new()
                    } else {
                        let target_ready: Vec<&TaskRecord> = self
                            .state
                            .tasks
                            .values()
                            .filter(|t| {
                                self.task_matches_service_revision(
                                    &stack.name,
                                    svc_name,
                                    route_rev,
                                    t,
                                ) && t.is_routable(has_hc)
                                    && !stop_first_draining.contains(&t.task_id)
                            })
                            .collect();

                        if rolling_cutover == Some(route_rev) {
                            // Cutover: route to up to `desired` ready target tasks.
                            let mut sorted = target_ready;
                            sorted.sort_by(|a, b| a.task_id.cmp(&b.task_id));
                            sorted.truncate(desired);
                            sorted
                        } else if matches!(
                            stack.status,
                            RolloutStatus::RollingOut | RolloutStatus::Paused
                        ) && let Some(rolling_rev) = stack.rolling_revision
                        {
                            let rolling_svc_matches_domain = stack
                                .revisions
                                .get(&rolling_rev)
                                .and_then(|s| s.services.get(svc_name))
                                .filter(|rs| rs.domains.iter().any(&domain_host_compatible));

                            let mut old_only: Vec<&TaskRecord> = self
                                .state
                                .tasks
                                .values()
                                .filter(|t| {
                                    t.stack == stack.name
                                        && t.service == *svc_name
                                        && !stop_first_draining.contains(&t.task_id)
                                        && !self.task_matches_service_revision(
                                            &stack.name,
                                            svc_name,
                                            rolling_rev,
                                            t,
                                        )
                                        && stack
                                            .revisions
                                            .get(&t.revision)
                                            .and_then(|s| s.services.get(svc_name))
                                            .is_some_and(|task_svc| {
                                                task_svc.domains.iter().any(&domain_host_compatible)
                                                    && t.is_routable(task_svc.healthcheck.is_some())
                                            })
                                })
                                .collect();
                            old_only.sort_by(|a, b| {
                                a.revision
                                    .cmp(&b.revision)
                                    .then_with(|| a.task_id.cmp(&b.task_id))
                            });

                            if let Some(rolling_svc) = rolling_svc_matches_domain {
                                let new_hc = rolling_svc.healthcheck.is_some();
                                let rolling_desired =
                                    stack.effective_replicas(rolling_rev, svc_name) as usize;
                                let mut new_ready: Vec<&TaskRecord> = self
                                    .state
                                    .tasks
                                    .values()
                                    .filter(|t| {
                                        self.task_matches_service_revision(
                                            &stack.name,
                                            svc_name,
                                            rolling_rev,
                                            t,
                                        ) && t.is_routable(new_hc)
                                    })
                                    .collect();
                                new_ready.sort_by(|a, b| a.task_id.cmp(&b.task_id));

                                // Before any new task is ready, preserve active_revision's current
                                // capacity (`desired`). While paused, cap strictly to `desired`
                                // (keeping lowest generation/id first, matching scale-down eviction).
                                // During active rollout with ready new tasks, blend toward `rolling_desired`.
                                if stack.status == RolloutStatus::Paused {
                                    let mut combined: Vec<&TaskRecord> = new_ready;
                                    combined.extend(old_only);
                                    combined.sort_by(|a, b| {
                                        a.generation
                                            .cmp(&b.generation)
                                            .then_with(|| a.task_id.cmp(&b.task_id))
                                    });
                                    combined.truncate(desired);
                                    combined
                                } else {
                                    let blend_cap = if new_ready.is_empty() {
                                        desired
                                    } else {
                                        rolling_desired
                                    };
                                    let keep_old = blend_cap.saturating_sub(new_ready.len());
                                    let mut blended: Vec<&TaskRecord> =
                                        old_only.into_iter().rev().take(keep_old).collect();
                                    blended.extend(new_ready.into_iter().take(blend_cap));
                                    blended
                                }
                            } else if stack.status == RolloutStatus::Paused {
                                old_only.sort_by(|a, b| {
                                    a.generation
                                        .cmp(&b.generation)
                                        .then_with(|| a.task_id.cmp(&b.task_id))
                                });
                                old_only.into_iter().take(desired).collect()
                            } else {
                                // Rolling revision changed TLS/proxy-protocol or removed this host;
                                // keep healthy tasks from active and superseded revisions serving
                                // until full cutover.
                                old_only.into_iter().rev().take(desired).collect()
                            }
                        } else if stack.status == RolloutStatus::RolledBack
                            && target_ready.len() < desired
                        {
                            // During rollback recovery, keep healthy non-draining tasks from other
                            // revisions serving when their own revision declared a compatible host
                            // (each backend uses its own revision's port) and passes its own probe.
                            let mut fallback_healthy: Vec<&TaskRecord> = self
                                .state
                                .tasks
                                .values()
                                .filter(|t| {
                                    t.stack == stack.name
                                        && t.service == *svc_name
                                        && !stop_first_draining.contains(&t.task_id)
                                        && !self.task_matches_service_revision(
                                            &stack.name,
                                            svc_name,
                                            route_rev,
                                            t,
                                        )
                                        && stack
                                            .revisions
                                            .get(&t.revision)
                                            .and_then(|s| s.services.get(svc_name))
                                            .is_some_and(|task_svc| {
                                                task_svc.domains.iter().any(&domain_host_compatible)
                                                    && t.is_routable(task_svc.healthcheck.is_some())
                                            })
                                })
                                .collect();
                            fallback_healthy.sort_by(|a, b| a.task_id.cmp(&b.task_id));
                            let need = desired.saturating_sub(target_ready.len());
                            let mut blended = target_ready;
                            blended.extend(fallback_healthy.into_iter().take(need));
                            blended
                        } else {
                            // Steady state: cap to `desired` by dropping the exact excess tasks
                            // that `pick_tasks_to_stop` will retire so scale-down drains routes first.
                            let mut steady = target_ready;
                            if steady.len() > desired {
                                let excess = steady.len() - desired;
                                let drop_ids: BTreeSet<String> = self
                                    .pick_tasks_to_stop(
                                        &stack.name,
                                        svc_name,
                                        route_rev,
                                        has_hc,
                                        excess,
                                    )
                                    .into_iter()
                                    .collect();
                                steady.retain(|t| !drop_ids.contains(&t.task_id));
                            }
                            steady
                        }
                    };
                    chosen.sort_by(|a, b| a.task_id.cmp(&b.task_id));

                    let backends = chosen
                        .iter()
                        .filter_map(|t| {
                            let backend_port = stack
                                .revisions
                                .get(&t.revision)
                                .and_then(|s| s.services.get(svc_name))
                                .and_then(|ts| {
                                    ts.domains.iter().find(|d| domain_host_compatible(d))
                                })
                                .map_or(domain.port, |d| d.port);
                            t.mesh_ip.as_ref().map(|ip| RouteBackend {
                                task_id: t.task_id.clone(),
                                machine_id: t.machine_id.clone(),
                                address: ip.clone(),
                                port: backend_port,
                            })
                        })
                        .collect();
                    routes.push(PublishedRoute {
                        stack: stack.name.clone(),
                        service: svc_name.clone(),
                        domain: domain.clone(),
                        backends,
                    });
                }
            }
        }
        routes
    }

    fn sync_routes(
        &mut self,
        now_ms: u64,
        stack_name: &str,
        revision: u64,
        effects: &mut Vec<Effect>,
    ) -> Option<u64> {
        let desired = self.build_published_routes();
        if desired == self.state.published_routes {
            return None;
        }
        self.state.route_generation += 1;
        let generation = self.state.route_generation;
        self.state.published_routes = desired.clone();
        self.state
            .unacked_route_tables
            .insert(generation, desired.clone());
        effects.push(Effect::PublishRouteGeneration {
            generation,
            routes: desired,
        });
        effects.push(Effect::EmitEvent(DeploymentEvent {
            timestamp_ms: now_ms,
            stack: stack_name.to_owned(),
            service: None,
            revision,
            kind: EventKind::RoutesPublished,
            message: format!("published route generation {generation}"),
            exit_code: None,
            last_logs: Vec::new(),
        }));
        Some(generation)
    }

    /// Selects `count` task IDs to stop for scale-down, preferring unready tasks,
    /// nodes with higher replica concentration, and newer generations.
    fn pick_tasks_to_stop(
        &self,
        stack: &str,
        service: &str,
        revision: u64,
        has_hc: bool,
        count: usize,
    ) -> Vec<String> {
        let mut node_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut candidates: Vec<&TaskRecord> = self
            .state
            .tasks
            .values()
            .filter(|t| {
                self.task_matches_service_revision(stack, service, revision, t)
                    && t.is_active()
                    && !t.stop_requested
            })
            .collect();
        for t in &candidates {
            *node_counts.entry(t.machine_id.clone()).or_insert(0) += 1;
        }
        candidates.sort_by(|a, b| {
            a.is_ready(has_hc)
                .cmp(&b.is_ready(has_hc))
                .then_with(|| {
                    let ca = node_counts.get(&a.machine_id).copied().unwrap_or(0);
                    let cb = node_counts.get(&b.machine_id).copied().unwrap_or(0);
                    cb.cmp(&ca)
                })
                .then_with(|| b.generation.cmp(&a.generation))
                .then_with(|| b.task_id.cmp(&a.task_id))
        });
        candidates
            .into_iter()
            .take(count)
            .map(|t| t.task_id.clone())
            .collect()
    }

    /// Reconciles one stack toward its desired state.
    /// `strict_scope` controls whether capacity errors propagate as `Err`:
    /// `None` = best-effort background reconcile, `Some(None)` = all services strict (`DeployStack`),
    /// `Some(Some(svc))` = only `svc` strict (`ScaleService` scale-up).
    fn reconcile_stack(
        &mut self,
        now_ms: u64,
        stack_name: &str,
        strict_scope: Option<Option<&str>>,
        effects: &mut Vec<Effect>,
    ) -> Result<(), ApplyError> {
        let Some(stack) = self.state.stacks.get(stack_name).cloned() else {
            return Ok(());
        };

        // Failed initial stacks (no stable active revision) do not auto-spawn tasks,
        // and finish stopping any tasks once edge routes have drained.
        if stack.status == RolloutStatus::Failed {
            self.sync_routes(now_ms, stack_name, stack.active_revision, effects);
            let unrouted_failed: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.is_active()
                        && !t.stop_requested
                        && !t.scheduled_run
                        && !self.task_still_routed_by_edge(&t.task_id)
                })
                .map(|t| t.task_id.clone())
                .collect();
            self.emit_stop_for_tasks(&unrouted_failed, 5, effects);
            return Ok(());
        }

        // Paused stacks do NOT spawn rolling_revision tasks, but DO stop unhealthy/pending-drain
        // tasks once unrouted (even on initial deploy with active_revision == 0), honor manual
        // scale-down across both active and rolling tasks, heal active_revision if serving capacity
        // drops below desired, and keep routes synchronized.
        if stack.status == RolloutStatus::Paused {
            self.sync_routes(now_ms, stack_name, stack.active_revision, effects);
            let unhealthy_active: Vec<(String, u32)> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.is_active()
                        && !t.stop_requested
                        && (t.stop_pending_drain
                            || (t.state == TaskState::Running
                                && t.health == HealthState::Unhealthy))
                        && !self.task_still_routed_by_edge(&t.task_id)
                })
                .map(|t| {
                    let drain = stack
                        .revisions
                        .get(&t.revision)
                        .and_then(|sp| sp.services.get(&t.service))
                        .map_or(5, |s| s.update.drain_timeout_secs);
                    (t.task_id.clone(), drain)
                })
                .collect();
            for (id, drain) in unhealthy_active {
                self.emit_stop_for_task(&id, drain, effects);
            }

            if stack.active_revision == 0
                && let Some(rolling_rev) = stack.rolling_revision
                && let Some(rolling_spec) = stack.revisions.get(&rolling_rev).cloned()
            {
                // Initial Paused deployment: never spawn new tasks, but honor manual scale-down.
                for (svc_name, svc_spec) in &rolling_spec.services {
                    if svc_spec.schedule.is_some() {
                        continue;
                    }
                    let desired = stack.effective_replicas(rolling_rev, svc_name) as usize;
                    let requires_mesh = !svc_spec.domains.is_empty();
                    let mut live_ids: Vec<String> = self
                        .state
                        .tasks
                        .values()
                        .filter(|t| {
                            t.stack == stack_name
                                && t.service == *svc_name
                                && t.is_active()
                                && !t.stop_requested
                                && !t.scheduled_run
                        })
                        .map(|t| t.task_id.clone())
                        .collect();
                    if live_ids.len() > desired {
                        let excess = live_ids.len() - desired;
                        let has_hc = svc_spec.healthcheck.is_some();
                        live_ids.sort_by(|a_id, b_id| {
                            let a_routed = self.task_still_routed_by_edge(a_id);
                            let b_routed = self.task_still_routed_by_edge(b_id);
                            let a_ready = self
                                .state
                                .tasks
                                .get(a_id)
                                .is_some_and(|t| t.is_ready(has_hc));
                            let b_ready = self
                                .state
                                .tasks
                                .get(b_id)
                                .is_some_and(|t| t.is_ready(has_hc));
                            let a_gen = self.state.tasks.get(a_id).map_or(0, |t| t.generation);
                            let b_gen = self.state.tasks.get(b_id).map_or(0, |t| t.generation);
                            a_routed
                                .cmp(&b_routed)
                                .then_with(|| a_ready.cmp(&b_ready))
                                .then_with(|| b_gen.cmp(&a_gen))
                                .then_with(|| b_id.cmp(a_id))
                        });
                        let mut stopped_count = 0usize;
                        for id in live_ids {
                            if stopped_count >= excess {
                                break;
                            }
                            if !requires_mesh || !self.task_still_routed_by_edge(&id) {
                                self.emit_stop_for_task(
                                    &id,
                                    svc_spec.update.drain_timeout_secs,
                                    effects,
                                );
                                stopped_count += 1;
                            }
                        }
                    }
                }
            } else if stack.active_revision > 0
                && let Some(active_spec) = stack.revisions.get(&stack.active_revision).cloned()
            {
                for (svc_name, svc_spec) in &active_spec.services {
                    if svc_spec.schedule.is_some() {
                        continue;
                    }
                    let desired =
                        stack.effective_replicas(stack.active_revision, svc_name) as usize;
                    let requires_mesh = !svc_spec.domains.is_empty();

                    // Honor manual scale-to-0 across all revisions of the service.
                    if desired == 0 {
                        let all_service_active: Vec<String> = self
                            .state
                            .tasks
                            .values()
                            .filter(|t| {
                                t.stack == stack_name
                                    && t.service == *svc_name
                                    && t.is_active()
                                    && !t.stop_requested
                                    && !t.scheduled_run
                                    && !self.task_still_routed_by_edge(&t.task_id)
                            })
                            .map(|t| t.task_id.clone())
                            .collect();
                        for id in all_service_active {
                            self.emit_stop_for_task(
                                &id,
                                svc_spec.update.drain_timeout_secs,
                                effects,
                            );
                        }
                        continue;
                    }

                    // Compute ONE unified serving-capacity set used by BOTH scale-down and healing:
                    // active_revision live tasks + domain-compatible ready rolling_revision tasks.
                    // Using one set guarantees healing can never trigger an eviction of its own task.
                    let mut serving_ids: Vec<String> = self
                        .state
                        .tasks
                        .values()
                        .filter(|t| {
                            self.task_matches_service_revision(
                                stack_name,
                                svc_name,
                                stack.active_revision,
                                t,
                            ) && t.is_active()
                                && !t.stop_requested
                                && !t.stop_pending_drain
                                && t.health != HealthState::Unhealthy
                        })
                        .map(|t| t.task_id.clone())
                        .collect();

                    if let Some(r) = stack.rolling_revision
                        && let Some(rolling_svc) = stack
                            .revisions
                            .get(&r)
                            .and_then(|s| s.services.get(svc_name))
                    {
                        let domains_compatible = svc_spec.domains.iter().all(|ad| {
                            rolling_svc.domains.iter().any(|rd| {
                                rd.host == ad.host
                                    && rd.tls == ad.tls
                                    && rd.proxy_protocol == ad.proxy_protocol
                            })
                        });
                        if domains_compatible {
                            let rolling_hc = rolling_svc.healthcheck.is_some();
                            serving_ids.extend(
                                self.state
                                    .tasks
                                    .values()
                                    .filter(|t| {
                                        !self.task_matches_service_revision(
                                            stack_name,
                                            svc_name,
                                            stack.active_revision,
                                            t,
                                        ) && self.task_matches_service_revision(
                                            stack_name, svc_name, r, t,
                                        ) && t.is_ready(rolling_hc)
                                    })
                                    .map(|t| t.task_id.clone()),
                            );
                        }
                    }

                    if serving_ids.len() > desired {
                        let excess = serving_ids.len() - desired;
                        serving_ids.sort_by(|a_id, b_id| {
                            let a_routed = self.task_still_routed_by_edge(a_id);
                            let b_routed = self.task_still_routed_by_edge(b_id);
                            let a_task = self.state.tasks.get(a_id);
                            let b_task = self.state.tasks.get(b_id);
                            let a_ready = a_task.is_some_and(|t| {
                                let hc = stack
                                    .revisions
                                    .get(&t.revision)
                                    .and_then(|sp| sp.services.get(svc_name))
                                    .is_some_and(|s| s.healthcheck.is_some());
                                t.is_ready(hc)
                            });
                            let b_ready = b_task.is_some_and(|t| {
                                let hc = stack
                                    .revisions
                                    .get(&t.revision)
                                    .and_then(|sp| sp.services.get(svc_name))
                                    .is_some_and(|s| s.healthcheck.is_some());
                                t.is_ready(hc)
                            });
                            let a_gen = a_task.map_or(0, |t| t.generation);
                            let b_gen = b_task.map_or(0, |t| t.generation);
                            a_routed
                                .cmp(&b_routed)
                                .then_with(|| a_ready.cmp(&b_ready))
                                .then_with(|| b_gen.cmp(&a_gen))
                                .then_with(|| b_id.cmp(a_id))
                        });
                        let mut stopped_count = 0usize;
                        for id in serving_ids {
                            if stopped_count >= excess {
                                break;
                            }
                            if !requires_mesh || !self.task_still_routed_by_edge(&id) {
                                self.emit_stop_for_task(
                                    &id,
                                    svc_spec.update.drain_timeout_secs,
                                    effects,
                                );
                                stopped_count += 1;
                            }
                        }
                        continue;
                    }

                    let backoff_key = format!("{stack_name}/{svc_name}");
                    let in_crash_backoff = self
                        .state
                        .service_crash_backoff
                        .get(&backoff_key)
                        .is_some_and(|b| now_ms < b.next_allowed_spawn_ms);
                    if in_crash_backoff {
                        continue;
                    }
                    let effective_live = serving_ids.len();
                    if effective_live < desired
                        && self
                            .any_writable_volume_locked(stack_name, svc_spec)
                            .is_none()
                    {
                        for _ in effective_live..desired {
                            if self
                                .spawn_task(
                                    now_ms,
                                    stack_name,
                                    svc_name,
                                    stack.active_revision,
                                    svc_spec,
                                    false,
                                    effects,
                                )
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
            self.sync_routes(now_ms, stack_name, stack.active_revision, effects);
            return Ok(());
        }

        let target_rev = match (stack.status, stack.rolling_revision) {
            (RolloutStatus::RollingOut, Some(rev)) => rev,
            _ => {
                if stack.active_revision == 0 {
                    self.sync_routes(now_ms, stack_name, 0, effects);
                    return Ok(());
                }
                stack.active_revision
            }
        };

        let Some(target_spec) = stack.revisions.get(&target_rev).cloned() else {
            return Ok(());
        };
        let is_rolling =
            stack.status == RolloutStatus::RollingOut && stack.rolling_revision == Some(target_rev);
        let mut published_gen: Option<u64> = None;

        // 1. Stop obsolete tasks (superseded revisions, removed services, StopFirst waves honoring
        //    parallelism, or Rollback cleanup once replacement capacity is ready).
        let is_rolled_back = stack.status == RolloutStatus::RolledBack;
        let stop_first_wave = if is_rolling || is_rolled_back {
            self.stop_first_tasks_to_drain(&stack, target_rev)
        } else {
            BTreeSet::new()
        };

        // For StopFirst routed services (both forward rollouts and rollbacks), sync routes first
        // so tasks in `stop_first_wave` are removed from `published_routes` before stopping them.
        if !stop_first_wave.is_empty()
            && let Some(g) = self.sync_routes(now_ms, stack_name, target_rev, effects)
        {
            published_gen = Some(g);
        }

        let obsolete_to_stop: Vec<(String, u32)> = self
            .state
            .tasks
            .values()
            .filter(|t| {
                t.stack == stack_name
                    && t.is_active()
                    && !t.stop_requested
                    && !t.scheduled_run
                    && !self.task_matches_service_revision(stack_name, &t.service, target_rev, t)
                    && {
                        if stop_first_wave.contains(&t.task_id) {
                            true
                        } else if is_rolling {
                            if target_spec.services.contains_key(&t.service) {
                                let is_active_rev_service = stack.active_revision > 0
                                    && self.task_matches_service_revision(
                                        stack_name,
                                        &t.service,
                                        stack.active_revision,
                                        t,
                                    );
                                if is_active_rev_service {
                                    t.stop_pending_drain
                                        || (t.state == TaskState::Running
                                            && t.health == HealthState::Unhealthy)
                                } else {
                                    // Keep healthy superseded tasks serving until wave retirement
                                    // or cutover, while immediately retiring unready ones.
                                    let task_hc = stack
                                        .revisions
                                        .get(&t.revision)
                                        .and_then(|s| s.services.get(&t.service))
                                        .is_some_and(|s| s.healthcheck.is_some());
                                    !t.is_ready(task_hc)
                                }
                            } else {
                                true
                            }
                        } else if is_rolled_back {
                            // During rollback recovery:
                            // - Removed services are stopped immediately (once unrouted).
                            // - StopFirst/volume services are drained strictly via stop_first_wave
                            //   (or immediately if unready).
                            // - StartFirst services keep healthy fallback tasks alive and retire
                            //   them one-for-one in Step 2 as active_revision replacements come up.
                            let Some(svc_spec) = target_spec.services.get(&t.service) else {
                                return true;
                            };
                            let task_hc = stack
                                .revisions
                                .get(&t.revision)
                                .and_then(|s| s.services.get(&t.service))
                                .is_some_and(|s| s.healthcheck.is_some());
                            if !t.is_ready(task_hc) {
                                true
                            } else if svc_spec.update.order == UpdateOrder::StopFirst
                                || svc_spec.has_writable_volume()
                            {
                                false
                            } else {
                                let desired =
                                    stack.effective_replicas(target_rev, &t.service) as usize;
                                desired == 0
                            }
                        } else {
                            true
                        }
                    }
            })
            .map(|t| {
                let drain = target_spec
                    .services
                    .get(&t.service)
                    .map_or(30, |s| s.update.drain_timeout_secs);
                (t.task_id.clone(), drain)
            })
            .collect();

        for (id, drain) in obsolete_to_stop {
            if !self.task_still_routed_by_edge(&id) {
                self.emit_stop_for_task(&id, drain, effects);
            }
        }

        // 2. Reconcile each non-scheduled service's desired vs actual replica count.
        for (svc_name, svc_spec) in &target_spec.services {
            if svc_spec.schedule.is_some() {
                continue;
            }
            let desired = stack.effective_replicas(target_rev, svc_name) as usize;
            let has_hc = svc_spec.healthcheck.is_some();
            let requires_mesh = !svc_spec.domains.is_empty();
            let strict_this_svc = match strict_scope {
                Some(None) => true,
                Some(Some(s)) => s == svc_name,
                None => false,
            };

            let compatible_undrained: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                        && t.is_active()
                        && !t.stop_requested
                        && !t.stop_pending_drain
                        && t.health != HealthState::Unhealthy
                })
                .map(|t| t.task_id.clone())
                .collect();

            // Stop any unhealthy or pending-drain tasks (including carry-over tasks during a
            // sibling service rollout) as soon as edge routes no longer reference them.
            let pending_or_unhealthy: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                        && t.is_active()
                        && !t.stop_requested
                        && (t.stop_pending_drain
                            || (t.state == TaskState::Running
                                && t.health == HealthState::Unhealthy))
                        && !self.task_still_routed_by_edge(&t.task_id)
                })
                .map(|t| t.task_id.clone())
                .collect();
            for id in pending_or_unhealthy {
                self.emit_stop_for_task(&id, svc_spec.update.drain_timeout_secs, effects);
            }

            let old_active_same_svc: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.service == *svc_name
                        && t.is_active()
                        && !self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                })
                .map(|t| t.task_id.clone())
                .collect();

            let old_undrained_same_svc: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.service == *svc_name
                        && t.is_active()
                        && !t.stop_requested
                        && !self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                })
                .map(|t| t.task_id.clone())
                .collect();

            // Excess compatible replicas (scale-down): remove from routes first, then stop once unrouted.
            if compatible_undrained.len() > desired {
                if requires_mesh
                    && let Some(g) = self.sync_routes(now_ms, stack_name, target_rev, effects)
                {
                    published_gen = Some(g);
                }
                let excess = compatible_undrained.len() - desired;
                let to_stop =
                    self.pick_tasks_to_stop(stack_name, svc_name, target_rev, has_hc, excess);
                for id in to_stop {
                    if !requires_mesh || !self.task_still_routed_by_edge(&id) {
                        self.emit_stop_for_task(&id, svc_spec.update.drain_timeout_secs, effects);
                    }
                }
                continue;
            }

            if desired == 0 {
                continue;
            }

            // Never spawn a second writer if any writable volume is currently locked.
            if self
                .any_writable_volume_locked(stack_name, svc_spec)
                .is_some()
            {
                continue;
            }

            // Respect steady-state crash-loop backoff during background reconciliation.
            let backoff_key = format!("{stack_name}/{svc_name}");
            let in_crash_backoff = strict_scope.is_none()
                && !is_rolling
                && self
                    .state
                    .service_crash_backoff
                    .get(&backoff_key)
                    .is_some_and(|b| now_ms < b.next_allowed_spawn_ms);

            // StopFirst only spawns into slots vacated by stopped old tasks (`old_active + new < desired`).
            // If obsolete tasks or scaled-down/draining sibling services in the same stack are
            // still freeing capacity that `can_structurally_place` already verified will be
            // available, defer spawning until their stop completes instead of failing the deploy.
            if svc_spec.update.order == UpdateOrder::StopFirst {
                if !in_crash_backoff {
                    let has_capacity_freeing_same_stack =
                        self.state.tasks.values().any(|t| {
                            t.stack == stack_name
                                && t.is_active()
                                && !t.scheduled_run
                                && (t.stop_requested
                                    || !self.task_matches_service_revision(
                                        stack_name, &t.service, target_rev, t,
                                    ))
                        }) || target_spec.services.iter().any(|(other_svc, other_spec)| {
                            if other_spec.schedule.is_some() {
                                return false;
                            }
                            let other_desired =
                                stack.effective_replicas(target_rev, other_svc) as usize;
                            let other_active = self
                                .state
                                .tasks
                                .values()
                                .filter(|t| {
                                    t.stack == stack_name
                                        && t.service == *other_svc
                                        && t.is_active()
                                        && !t.scheduled_run
                                })
                                .count();
                            other_active > other_desired
                        });
                    let open_slots = desired.saturating_sub(old_active_same_svc.len());
                    let current_new = compatible_undrained.len();
                    if current_new < open_slots {
                        for _ in current_new..open_slots {
                            match self.spawn_task(
                                now_ms, stack_name, svc_name, target_rev, svc_spec, false, effects,
                            ) {
                                Ok(_) => {}
                                Err(ApplyError::InsufficientCapacity { .. })
                                    if has_capacity_freeing_same_stack =>
                                {
                                    break;
                                }
                                Err(err) if strict_this_svc => return Err(err),
                                Err(_) => break,
                            }
                        }
                    }
                }
                continue;
            }

            // Wave-by-wave surge cap honoring UpdatePolicy::parallelism (including domain changes).
            let domains_changed = is_rolling
                && stack.active_revision > 0
                && stack
                    .revisions
                    .get(&stack.active_revision)
                    .and_then(|s| s.services.get(svc_name))
                    .is_some_and(|old_svc| old_svc.domains != svc_spec.domains);
            let parallelism = svc_spec.update.parallelism.max(1) as usize;
            let new_ready_now = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                        && if requires_mesh {
                            t.is_routable(has_hc)
                        } else {
                            t.is_ready(has_hc)
                        }
                })
                .count();
            let allowed_new = if is_rolling && !old_undrained_same_svc.is_empty() {
                if domains_changed {
                    desired.min(new_ready_now.saturating_add(parallelism))
                } else {
                    desired.min(
                        desired
                            .saturating_sub(old_undrained_same_svc.len())
                            .saturating_add(parallelism),
                    )
                }
            } else {
                desired
            };

            let current_new = compatible_undrained.len();
            if !in_crash_backoff && current_new < allowed_new {
                for _ in current_new..allowed_new {
                    match self.spawn_task(
                        now_ms, stack_name, svc_name, target_rev, svc_spec, false, effects,
                    ) {
                        Ok(_) => {}
                        Err(err) if strict_this_svc => return Err(err),
                        Err(_) => break,
                    }
                }
            }

            // During multi-replica StartFirst rollouts AND rollback recovery, retire old tasks
            // one-for-one as target replacements become ready (preferring unrouted/unready old
            // tasks first and never stopping a task still referenced by kiri-edge).
            if (is_rolling || is_rolled_back)
                && svc_spec.update.order == UpdateOrder::StartFirst
                && !domains_changed
                && !old_undrained_same_svc.is_empty()
            {
                let new_ready = self
                    .state
                    .tasks
                    .values()
                    .filter(|t| {
                        self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                            && if requires_mesh {
                                t.is_routable(has_hc)
                            } else {
                                t.is_ready(has_hc)
                            }
                    })
                    .count();
                let surplus = (old_undrained_same_svc.len() + new_ready).saturating_sub(desired);
                if surplus > 0 && new_ready > 0 {
                    if requires_mesh
                        && let Some(g) = self.sync_routes(now_ms, stack_name, target_rev, effects)
                    {
                        published_gen = Some(g);
                    }
                    let mut retire = old_undrained_same_svc;
                    retire.sort_by(|a_id, b_id| {
                        let a_routed = self.task_still_routed_by_edge(a_id);
                        let b_routed = self.task_still_routed_by_edge(b_id);
                        let a_ready = self
                            .state
                            .tasks
                            .get(a_id)
                            .is_some_and(|t| t.is_ready(has_hc));
                        let b_ready = self
                            .state
                            .tasks
                            .get(b_id)
                            .is_some_and(|t| t.is_ready(has_hc));
                        a_routed
                            .cmp(&b_routed)
                            .then_with(|| a_ready.cmp(&b_ready))
                            .then_with(|| b_id.cmp(a_id))
                    });
                    let mut retired_count = 0usize;
                    for id in retire {
                        if retired_count >= surplus {
                            break;
                        }
                        if !requires_mesh || !self.task_still_routed_by_edge(&id) {
                            self.emit_stop_for_task(
                                &id,
                                svc_spec.update.drain_timeout_secs,
                                effects,
                            );
                            retired_count += 1;
                        }
                    }
                    if retired_count > 0 && !in_crash_backoff {
                        let updated_old_undrained = self
                            .state
                            .tasks
                            .values()
                            .filter(|t| {
                                t.stack == stack_name
                                    && t.service == *svc_name
                                    && t.is_active()
                                    && !t.stop_requested
                                    && !self.task_matches_service_revision(
                                        stack_name, svc_name, target_rev, t,
                                    )
                            })
                            .count();
                        let next_allowed = if is_rolling {
                            desired.min(
                                desired
                                    .saturating_sub(updated_old_undrained)
                                    .saturating_add(parallelism),
                            )
                        } else {
                            desired
                        };
                        let now_new = self
                            .state
                            .tasks
                            .values()
                            .filter(|t| {
                                self.task_matches_service_revision(
                                    stack_name, svc_name, target_rev, t,
                                ) && t.is_active()
                                    && !t.stop_requested
                            })
                            .count();
                        for _ in now_new..next_allowed {
                            if self
                                .spawn_task(
                                    now_ms, stack_name, svc_name, target_rev, svc_spec, false,
                                    effects,
                                )
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        }

        // 3. Always keep published routes synchronized with current state.
        if let Some(g) = self.sync_routes(now_ms, stack_name, target_rev, effects) {
            published_gen = Some(g);
        }

        // 4. Check rollout cutover & convergence.
        if !is_rolling {
            return Ok(());
        }

        if !self.is_target_revision_all_ready(&stack, target_rev) {
            return Ok(());
        }

        if let Some(new_gen) = published_gen {
            if let Some(rec) = self.state.stacks.get_mut(stack_name) {
                rec.pending_route_generation = Some(new_gen);
            }
            return Ok(());
        }

        // Wait for any pending route generation acknowledgement before retiring routed tasks.
        if let Some(pending_gen) = self
            .state
            .stacks
            .get(stack_name)
            .and_then(|r| r.pending_route_generation)
            && self.state.acked_route_generation < pending_gen
        {
            return Ok(());
        }

        let remaining_old: Vec<(String, u32)> = self
            .state
            .tasks
            .values()
            .filter(|t| {
                t.stack == stack_name
                    && t.is_active()
                    && !t.stop_requested
                    && !t.scheduled_run
                    && !self.task_matches_service_revision(stack_name, &t.service, target_rev, t)
            })
            .map(|t| {
                let drain = target_spec
                    .services
                    .get(&t.service)
                    .map_or(30, |s| s.update.drain_timeout_secs);
                (t.task_id.clone(), drain)
            })
            .collect();

        // Hard safety gate: never emit StopTask for a task still referenced by kiri-edge!
        if remaining_old
            .iter()
            .any(|(id, _)| self.task_still_routed_by_edge(id))
        {
            return Ok(());
        }

        for (id, drain) in remaining_old {
            self.emit_stop_for_task(&id, drain, effects);
        }

        let max_monitor_secs = target_spec
            .services
            .values()
            .filter(|s| s.schedule.is_none())
            .map(|s| s.update.monitor_secs)
            .max()
            .unwrap_or(0);

        if let Some(rec) = self.state.stacks.get_mut(stack_name) {
            let had_prev = rec.active_revision > 0 && rec.active_revision != target_rev;
            if had_prev {
                rec.previous_revision = Some(rec.active_revision);
            }
            rec.active_revision = target_rev;
            rec.rolling_revision = None;
            rec.pending_route_generation = None;
            rec.rollout_started_at_ms = None;
            rec.previous_replica_overrides = std::mem::replace(
                &mut rec.service_replica_overrides,
                std::mem::take(&mut rec.rolling_replica_overrides),
            );
            rec.status = RolloutStatus::Steady;
            rec.monitoring_until_ms = if had_prev && max_monitor_secs > 0 {
                Some(now_ms.saturating_add(u64::from(max_monitor_secs) * 1000))
            } else {
                None
            };
        }

        // Sync domain ownership & routes after promotion and prune stale history.
        self.sync_domain_owners();
        self.sync_routes(now_ms, stack_name, target_rev, effects);
        self.prune_stack_revisions(stack_name);

        effects.push(Effect::EmitEvent(DeploymentEvent {
            timestamp_ms: now_ms,
            stack: stack_name.to_owned(),
            service: None,
            revision: target_rev,
            kind: EventKind::DeployCompleted,
            message: format!("stack {stack_name:?} converged on revision {target_rev}"),
            exit_code: None,
            last_logs: Vec::new(),
        }));
        Ok(())
    }

    fn reconcile_all_stacks(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        let names: Vec<String> = self.state.stacks.keys().cloned().collect();
        for name in names {
            let _ = self.reconcile_stack(now_ms, &name, None, effects);
        }
        // Finish stopping any orphaned tasks from removed stacks once edge routes have drained.
        let orphaned: Vec<String> = self
            .state
            .tasks
            .values()
            .filter(|t| {
                t.is_active()
                    && !t.stop_requested
                    && !self.state.stacks.contains_key(&t.stack)
                    && !self.task_still_routed_by_edge(&t.task_id)
            })
            .map(|t| t.task_id.clone())
            .collect();
        self.emit_stop_for_tasks(&orphaned, 30, effects);
        self.dispatch_pending_cron_runs(now_ms, effects);
        // If all stacks were removed, ensure empty route table is published.
        if self.state.stacks.is_empty() && !self.state.published_routes.is_empty() {
            self.sync_routes(now_ms, "", 0, effects);
        }
        self.prune_terminal_tasks();
    }

    fn trigger_auto_rollback(
        &mut self,
        now_ms: u64,
        stack_name: &str,
        failed_service: &str,
        failed_rev: u64,
        obs: &TaskObservation,
        effects: &mut Vec<Effect>,
    ) {
        let Some(stack) = self.state.stacks.get(stack_name).cloned() else {
            return;
        };
        // Guard against duplicate or stale failures for a revision that is no longer rolling or
        // actively monitored (prevents double-timeouts from wiping out the healthy stable revision).
        let is_active_rolling =
            stack.status == RolloutStatus::RollingOut && stack.rolling_revision == Some(failed_rev);
        let is_active_monitored = stack.status == RolloutStatus::Steady
            && stack.active_revision == failed_rev
            && stack.previous_revision.is_some()
            && stack.monitoring_until_ms.is_some_and(|u| now_ms < u);
        if !is_active_rolling && !is_active_monitored {
            return;
        }

        let failure_action = stack
            .revisions
            .get(&failed_rev)
            .and_then(|s| s.services.get(failed_service))
            .map_or(FailureAction::Rollback, |s| s.update.failure_action);

        let sanitized_logs = sanitize_logs(&obs.last_logs);
        let sanitized_err = obs.error.as_deref().map(sanitize_diagnostic_line);

        // Mark the triggering active task `stop_pending_drain` so later Unknown heartbeats
        // cannot revive it (for both Pause and Rollback paths).
        if !obs.task_id.is_empty()
            && let Some(t) = self.state.tasks.get_mut(&obs.task_id)
            && t.is_active()
            && !t.stop_requested
        {
            t.stop_pending_drain = true;
        }

        if failure_action == FailureAction::Pause {
            if let Some(rec) = self.state.stacks.get_mut(stack_name) {
                rec.status = RolloutStatus::Paused;
            }
            // Withdraw any failed/unhealthy backend from published routes immediately, then stop
            // the triggering task if kiri-edge no longer references it.
            self.sync_routes(now_ms, stack_name, failed_rev, effects);
            if !obs.task_id.is_empty() && !self.task_still_routed_by_edge(&obs.task_id) {
                self.emit_stop_for_task(&obs.task_id, 5, effects);
            }
            effects.push(Effect::EmitEvent(DeploymentEvent {
                timestamp_ms: now_ms,
                stack: stack_name.to_owned(),
                service: Some(failed_service.to_owned()),
                revision: failed_rev,
                kind: EventKind::RolloutPaused,
                message: sanitized_err
                    .unwrap_or_else(|| "replacement failed; rollout paused".to_owned()),
                exit_code: obs.exit_code,
                last_logs: sanitized_logs,
            }));
            return;
        }

        let fallback_rev = if is_active_rolling {
            (stack.active_revision > 0).then_some(stack.active_revision)
        } else {
            stack.previous_revision
        };

        let Some(fb) = fallback_rev else {
            // Initial deploy (rev 1) failed: withdraw routes FIRST so routed backends drain
            // before stopping, and never roll back rev 1 to itself.
            if let Some(rec) = self.state.stacks.get_mut(stack_name) {
                rec.rolling_revision = None;
                rec.pending_route_generation = None;
                rec.monitoring_until_ms = None;
                rec.rollout_started_at_ms = None;
                rec.rolling_replica_overrides.clear();
                rec.status = RolloutStatus::Failed;
            }
            self.sync_domain_owners();
            self.sync_routes(now_ms, stack_name, failed_rev, effects);
            let stop_ids: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.is_active()
                        && !t.stop_requested
                        && !t.scheduled_run
                        && !self.task_still_routed_by_edge(&t.task_id)
                })
                .map(|t| t.task_id.clone())
                .collect();
            self.emit_stop_for_tasks(&stop_ids, 5, effects);
            self.prune_stack_revisions(stack_name);
            effects.push(Effect::EmitEvent(DeploymentEvent {
                timestamp_ms: now_ms,
                stack: stack_name.to_owned(),
                service: Some(failed_service.to_owned()),
                revision: failed_rev,
                kind: EventKind::DeployFailed,
                message: format!(
                    "initial revision {failed_rev} failed on {failed_service} ({}); no previous revision to restore",
                    sanitized_err.as_deref().unwrap_or(if obs.oom_killed {
                        "OOMKilled"
                    } else {
                        "unhealthy or exited"
                    })
                ),
                exit_code: obs.exit_code,
                last_logs: sanitized_logs,
            }));
            return;
        };

        // Always stop the specific unhealthy/failed triggering task if still running and unrouted.
        if !obs.task_id.is_empty()
            && self
                .state
                .tasks
                .get(&obs.task_id)
                .is_some_and(|t| t.is_active() && !t.stop_requested)
            && !self.task_still_routed_by_edge(&obs.task_id)
        {
            self.emit_stop_for_task(&obs.task_id, 5, effects);
        }

        if let Some(rec) = self.state.stacks.get_mut(stack_name) {
            rec.active_revision = fb;
            rec.rolling_revision = None;
            rec.pending_route_generation = None;
            rec.monitoring_until_ms = None;
            rec.rollout_started_at_ms = None;
            rec.rolling_replica_overrides.clear();
            if is_active_monitored {
                rec.service_replica_overrides = std::mem::take(&mut rec.previous_replica_overrides);
            }
            rec.status = RolloutStatus::RolledBack;
        }

        self.sync_domain_owners();
        // Reconcile immediately: keeps healthy stateless fallback backends serving until `fb`
        // replacements are ready, stops unready/StopFirst/GPU/volume tasks (without dropping
        // locks early), republishes routes back to `fb`, and prunes old failed revisions.
        let _ = self.reconcile_stack(now_ms, stack_name, None, effects);
        self.prune_stack_revisions(stack_name);

        effects.push(Effect::EmitEvent(DeploymentEvent {
            timestamp_ms: now_ms,
            stack: stack_name.to_owned(),
            service: Some(failed_service.to_owned()),
            revision: fb,
            kind: EventKind::AutoRollback,
            message: format!(
                "revision {failed_rev} failed on {failed_service} ({}); reverted to revision {fb}",
                sanitized_err.as_deref().unwrap_or(if obs.oom_killed {
                    "OOMKilled"
                } else {
                    "unhealthy or exited"
                })
            ),
            exit_code: obs.exit_code,
            last_logs: sanitized_logs,
        }));
    }

    fn start_rollout(
        &mut self,
        now_ms: u64,
        spec: StackSpec,
        expected_revision: Option<u64>,
        pinned_secret_override: Option<BTreeMap<String, SecretRef>>,
        effects: &mut Vec<Effect>,
    ) -> Result<u64, ApplyError> {
        spec.validate()?;

        // Check cross-stack domain uniqueness against authoritative domain ownership.
        for domain in spec.services.values().flat_map(|s| s.domains.iter()) {
            if let Some(owner) = self.state.domain_owners.get(&domain.host)
                && owner != &spec.name
                && self.state.stacks.contains_key(owner)
            {
                return Err(ApplyError::DomainConflict {
                    host: domain.host.clone(),
                    existing_stack: owner.clone(),
                });
            }
        }

        // Pre-check structural placement for StopFirst / writable-volume services before stopping
        // any healthy running revision (prevents permanent outage from unplaceable specs).
        // Services scaled to replicas == 0 in the incoming spec free their resources too.
        let retained_stack_services: BTreeSet<String> = spec
            .services
            .iter()
            .filter(|(_, s)| s.schedule.is_some() || s.replicas > 0)
            .map(|(name, _)| name.clone())
            .collect();
        for (svc_name, svc_spec) in &spec.services {
            if svc_spec.schedule.is_none()
                && svc_spec.replicas > 0
                && (svc_spec.update.order == UpdateOrder::StopFirst
                    || svc_spec.has_writable_volume())
                && !self.can_structurally_place(
                    now_ms,
                    &spec.name,
                    svc_name,
                    svc_spec,
                    &retained_stack_services,
                )
            {
                return Err(ApplyError::InsufficientCapacity {
                    stack: spec.name.clone(),
                    service: svc_name.clone(),
                    reason: if let Some(pin) = &svc_spec.placement.node {
                        format!("pinned node {pin:?} is unavailable or does not exist")
                    } else {
                        "no eligible healthy worker can host this stop-first service".to_owned()
                    },
                });
            }
        }

        // Resolve or use pinned secret versions for every secret referenced in this stack.
        let mut rev_secrets = BTreeMap::new();
        for svc in spec.services.values() {
            if let Some(ref override_map) = pinned_secret_override {
                for name in &svc.secrets {
                    if let Some(r) = override_map.get(name) {
                        rev_secrets.insert(name.clone(), r.clone());
                    } else {
                        let resolved = self.resolve_current_secrets(std::slice::from_ref(name))?;
                        rev_secrets.extend(resolved);
                    }
                }
            } else {
                let resolved = self.resolve_current_secrets(&svc.secrets)?;
                rev_secrets.extend(resolved);
            }
        }

        let existing = self.state.stacks.get(&spec.name).cloned();
        let latest_rev = existing
            .as_ref()
            .map(StackRecord::latest_revision)
            .or_else(|| self.state.retired_stack_revisions.get(&spec.name).copied())
            .unwrap_or(0);

        if let Some(exp) = expected_revision
            && exp != latest_rev
        {
            return Err(ApplyError::RevisionConflict {
                stack: spec.name.clone(),
                expected: exp,
                current: latest_rev,
            });
        }

        let next_rev = latest_rev + 1;
        let mut revisions = existing
            .as_ref()
            .map_or_else(BTreeMap::new, |s| s.revisions.clone());
        revisions.insert(next_rev, spec.clone());

        let mut revision_secrets = existing
            .as_ref()
            .map_or_else(BTreeMap::new, |s| s.revision_secrets.clone());
        revision_secrets.insert(next_rev, rev_secrets);

        let stack_record = StackRecord {
            name: spec.name.clone(),
            active_revision: existing.as_ref().map_or(0, |s| s.active_revision),
            previous_revision: existing.as_ref().and_then(|s| s.previous_revision),
            rolling_revision: Some(next_rev),
            status: RolloutStatus::RollingOut,
            pending_route_generation: None,
            monitoring_until_ms: None,
            rollout_started_at_ms: Some(now_ms),
            revisions,
            revision_secrets,
            service_replica_overrides: existing
                .as_ref()
                .map_or_else(BTreeMap::new, |s| s.service_replica_overrides.clone()),
            previous_replica_overrides: existing
                .as_ref()
                .map_or_else(BTreeMap::new, |s| s.previous_replica_overrides.clone()),
            rolling_replica_overrides: BTreeMap::new(),
        };
        let stack_prefix = format!("{}/", spec.name);
        self.state
            .service_crash_backoff
            .retain(|k, _| !k.starts_with(&stack_prefix));
        self.state.stacks.insert(spec.name.clone(), stack_record);
        self.state.retired_stack_revisions.remove(&spec.name);
        self.sync_domain_owners();

        effects.push(Effect::EmitEvent(DeploymentEvent {
            timestamp_ms: now_ms,
            stack: spec.name.clone(),
            service: None,
            revision: next_rev,
            kind: EventKind::DeployStarted,
            message: format!("starting deployment of {:?} revision {next_rev}", spec.name),
            exit_code: None,
            last_logs: Vec::new(),
        }));

        self.reconcile_stack(now_ms, &spec.name, Some(None), effects)?;
        Ok(next_rev)
    }

    fn dispatch_pending_cron_runs(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        let pending: Vec<(String, u64)> = self
            .state
            .pending_cron_runs
            .iter()
            .map(|(k, &m)| (k.clone(), m))
            .collect();
        for (key, epoch_minute) in pending {
            let Some((stack_name, svc_name)) = key.split_once('/') else {
                self.state.pending_cron_runs.remove(&key);
                continue;
            };
            let Some(stack) = self.state.stacks.get(stack_name).cloned() else {
                self.state.pending_cron_runs.remove(&key);
                continue;
            };
            if !matches!(
                stack.status,
                RolloutStatus::Steady | RolloutStatus::RolledBack
            ) {
                continue;
            }
            let rev = stack.active_revision;
            if rev == 0 {
                self.state.pending_cron_runs.remove(&key);
                continue;
            }
            let Some(svc_spec) = stack
                .revisions
                .get(&rev)
                .and_then(|s| s.services.get(svc_name))
                .cloned()
            else {
                self.state.pending_cron_runs.remove(&key);
                continue;
            };
            if svc_spec.schedule.is_none() {
                self.state.pending_cron_runs.remove(&key);
                continue;
            }
            let any_unconfirmed = self.state.tasks.values().any(|t| {
                t.stack == stack_name
                    && t.service == svc_name
                    && t.scheduled_run
                    && (t.is_active() || (t.state == TaskState::Lost && !t.fenced))
            });
            if any_unconfirmed
                || self
                    .any_writable_volume_locked(stack_name, &svc_spec)
                    .is_some()
            {
                continue;
            }
            if self
                .spawn_task(now_ms, stack_name, svc_name, rev, &svc_spec, true, effects)
                .is_ok()
            {
                self.state.pending_cron_runs.remove(&key);
                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    stack: stack_name.to_owned(),
                    service: Some(svc_name.to_owned()),
                    revision: rev,
                    kind: EventKind::ScheduledRunStarted,
                    message: format!("dispatched scheduled run at UTC minute {epoch_minute}"),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
            }
        }
    }

    fn trigger_scheduled_jobs(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        let epoch_minute = now_ms / 60_000;
        let candidates: Vec<(String, String, u64, ServiceSpec)> = self
            .state
            .stacks
            .values()
            .filter(|s| {
                s.active_revision > 0
                    && matches!(s.status, RolloutStatus::Steady | RolloutStatus::RolledBack)
            })
            .flat_map(|s| {
                s.revisions
                    .get(&s.active_revision)
                    .into_iter()
                    .flat_map(move |spec| {
                        spec.services.iter().filter_map(move |(svc_name, svc)| {
                            svc.schedule.as_ref().map(|_| {
                                (
                                    s.name.clone(),
                                    svc_name.clone(),
                                    s.active_revision,
                                    svc.clone(),
                                )
                            })
                        })
                    })
            })
            .collect();

        for (stack_name, svc_name, rev, svc_spec) in candidates {
            let Some(sched) = &svc_spec.schedule else {
                continue;
            };
            let key = format!("{stack_name}/{svc_name}");
            if self.state.last_scheduled_minute.get(&key) == Some(&epoch_minute) {
                continue;
            }
            if cron_matches_utc_minute(&sched.cron, epoch_minute) != Ok(true) {
                continue;
            }
            self.state
                .last_scheduled_minute
                .insert(key.clone(), epoch_minute);

            let active_runs: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.service == svc_name
                        && t.scheduled_run
                        && t.is_active()
                })
                .map(|t| t.task_id.clone())
                .collect();
            let has_unfenced_lost_run = self.state.tasks.values().any(|t| {
                t.stack == stack_name
                    && t.service == svc_name
                    && t.scheduled_run
                    && t.state == TaskState::Lost
                    && !t.fenced
            });

            if !active_runs.is_empty() || has_unfenced_lost_run {
                match sched.concurrency {
                    ConcurrencyPolicy::Forbid => continue,
                    ConcurrencyPolicy::Replace => {
                        self.emit_stop_for_tasks(
                            &active_runs,
                            svc_spec.update.drain_timeout_secs,
                            effects,
                        );
                        // Wait for confirmed termination or fencing before dispatching replacement.
                        self.state.pending_cron_runs.insert(key, epoch_minute);
                        continue;
                    }
                }
            }

            if self
                .spawn_task(
                    now_ms,
                    &stack_name,
                    &svc_name,
                    rev,
                    &svc_spec,
                    true,
                    effects,
                )
                .is_ok()
            {
                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    stack: stack_name,
                    service: Some(svc_name),
                    revision: rev,
                    kind: EventKind::ScheduledRunStarted,
                    message: format!("dispatched scheduled run at UTC minute {epoch_minute}"),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
            }
        }
        self.dispatch_pending_cron_runs(now_ms, effects);
    }

    fn prune_terminal_tasks(&mut self) {
        let mut removable: Vec<(u64, String)> = self
            .state
            .tasks
            .values()
            .filter(|t| !t.holds_reservation() && !t.holds_gpu_lock() && !t.holds_volume_lock())
            .map(|t| (t.generation, t.task_id.clone()))
            .collect();
        if removable.len() <= MAX_TERMINAL_TASKS {
            return;
        }
        removable.sort_by_key(|(g, _)| *g);
        let to_drop = removable.len() - MAX_TERMINAL_TASKS;
        for (_, id) in removable.into_iter().take(to_drop) {
            self.state.tasks.remove(&id);
        }
    }

    fn prune_stack_revisions(&mut self, stack_name: &str) {
        let active_task_revs: BTreeSet<u64> = self
            .state
            .tasks
            .values()
            .filter(|t| t.stack == stack_name && t.is_active())
            .map(|t| t.revision)
            .collect();
        let Some(stack) = self.state.stacks.get_mut(stack_name) else {
            return;
        };
        if stack.revisions.len() <= MAX_RETAINED_REVISIONS {
            return;
        }
        let latest = stack.latest_revision();
        let mut keep = active_task_revs;
        keep.insert(latest);
        if stack.active_revision > 0 {
            keep.insert(stack.active_revision);
        }
        if let Some(p) = stack.previous_revision {
            keep.insert(p);
        }
        if let Some(r) = stack.rolling_revision {
            keep.insert(r);
        }
        let all_revs: Vec<u64> = stack.revisions.keys().copied().collect();
        let drop_budget = all_revs.len().saturating_sub(MAX_RETAINED_REVISIONS);
        let mut dropped = 0;
        for rev in all_revs {
            if dropped >= drop_budget {
                break;
            }
            if !keep.contains(&rev) {
                stack.revisions.remove(&rev);
                stack.revision_secrets.remove(&rev);
                dropped += 1;
            }
        }
    }

    fn apply_inner(&mut self, now_ms: u64, command: Command) -> Result<Vec<Effect>, ApplyError> {
        let mut effects = Vec::new();

        match command {
            Command::UpsertNode(mut node) => {
                node.validate()?;
                let machine_id = node.machine_id.clone();
                if self.state.operator_cordoned_nodes.contains(&machine_id) {
                    node.cordoned = true;
                }
                let node_returned_healthy =
                    node.approved && node.healthy && node.lease_expires_at_ms > now_ms;
                self.state.nodes.insert(machine_id.clone(), node);

                // If a node returns healthy, instruct it to stop any previously Lost unfenced
                // zombie tasks so it confirms termination and releases GPU/volume locks safely.
                if node_returned_healthy {
                    let zombie_stops: Vec<(String, String)> = self
                        .state
                        .tasks
                        .values()
                        .filter(|t| {
                            t.machine_id == machine_id && t.state == TaskState::Lost && !t.fenced
                        })
                        .map(|t| (t.task_id.clone(), t.attempt_id.clone()))
                        .collect();
                    for (task_id, attempt_id) in zombie_stops {
                        effects.push(Effect::StopTask {
                            machine_id: machine_id.clone(),
                            task_id,
                            attempt_id,
                            drain_timeout_secs: 5,
                        });
                    }
                }
                self.reconcile_all_stacks(now_ms, &mut effects);
            }

            Command::CordonNode {
                machine_id,
                cordoned,
            } => {
                let node = self
                    .state
                    .nodes
                    .get_mut(&machine_id)
                    .ok_or_else(|| ApplyError::NodeNotFound(machine_id.clone()))?;
                node.cordoned = cordoned;
                if cordoned {
                    self.state.operator_cordoned_nodes.insert(machine_id);
                } else {
                    self.state.operator_cordoned_nodes.remove(&machine_id);
                    self.reconcile_all_stacks(now_ms, &mut effects);
                }
            }

            Command::ConfirmNodeFenced { machine_id } => {
                if !self.state.nodes.contains_key(&machine_id) {
                    return Err(ApplyError::NodeNotFound(machine_id));
                }
                if let Some(node) = self.state.nodes.get_mut(&machine_id) {
                    node.healthy = false;
                }
                for task in self.state.tasks.values_mut() {
                    if task.machine_id == machine_id {
                        if task.is_active() {
                            task.state = TaskState::Lost;
                        }
                        if task.state == TaskState::Lost {
                            task.fenced = true;
                        }
                    }
                }
                self.reconcile_all_stacks(now_ms, &mut effects);
            }

            Command::Tick => {
                // 1. Close expired post-cutover monitoring windows.
                for stack in self.state.stacks.values_mut() {
                    if stack.monitoring_until_ms.is_some_and(|u| now_ms >= u) {
                        stack.monitoring_until_ms = None;
                    }
                }

                // 2. Fence tasks on ANY node whose lease expired or whose approval was revoked,
                //    even if `node.healthy` was already false.
                let nodes_to_fence: Vec<String> = self
                    .state
                    .nodes
                    .values()
                    .filter(|n| !n.approved || n.lease_expires_at_ms <= now_ms)
                    .map(|n| n.machine_id.clone())
                    .collect();

                for machine_id in nodes_to_fence {
                    if let Some(n) = self.state.nodes.get_mut(&machine_id) {
                        n.healthy = false;
                    }
                    let affected: Vec<(String, String, u64, bool)> = self
                        .state
                        .tasks
                        .values_mut()
                        .filter(|t| t.machine_id == machine_id && t.is_active())
                        .map(|t| {
                            t.state = TaskState::Lost;
                            (t.stack.clone(), t.service.clone(), t.revision, t.stateful)
                        })
                        .collect();

                    for (stack, service, rev, stateful) in affected {
                        effects.push(Effect::EmitEvent(DeploymentEvent {
                            timestamp_ms: now_ms,
                            stack,
                            service: Some(service),
                            revision: rev,
                            kind: EventKind::NodeFenced,
                            message: if stateful {
                                format!(
                                    "node {machine_id} lease expired; stateful task fenced and NOT rescheduled to prevent split-brain"
                                )
                            } else {
                                format!(
                                    "node {machine_id} lease expired; task marked lost and reconciled"
                                )
                            },
                            exit_code: None,
                            last_logs: Vec::new(),
                        }));
                    }
                }

                // 3. Enforce readiness deadlines for rolling-out tasks (including compatible
                //    carry-over tasks and missing mesh_ip on routed services). NEVER release
                //    volume/GPU locks early: request StopTask so locks stay held until confirmed.
                let timed_out: Vec<(String, String, String, u64)> = self
                    .state
                    .tasks
                    .values()
                    .filter_map(|t| {
                        if !t.is_active()
                            || t.stop_requested
                            || t.stop_pending_drain
                            || t.scheduled_run
                        {
                            return None;
                        }
                        let stack = self.state.stacks.get(&t.stack)?;
                        if stack.status != RolloutStatus::RollingOut {
                            return None;
                        }
                        let rolling_rev = stack.rolling_revision?;
                        if !self.task_matches_service_revision(&t.stack, &t.service, rolling_rev, t)
                        {
                            return None;
                        }
                        let svc = stack
                            .revisions
                            .get(&rolling_rev)?
                            .services
                            .get(&t.service)?;
                        let has_hc = svc.healthcheck.is_some();
                        let ready = if !svc.domains.is_empty() {
                            t.is_routable(has_hc)
                        } else {
                            t.is_ready(has_hc)
                        };
                        if ready {
                            return None;
                        }
                        let deadline_ms = match t.state {
                            TaskState::Starting => {
                                IMAGE_PULL_DEADLINE_MS.max(readiness_deadline_ms(svc))
                            }
                            _ => readiness_deadline_ms(svc),
                        };
                        let mut progress_ts = t.last_progress_at_ms.max(t.created_at_ms);
                        if t.revision != rolling_rev
                            && let Some(rollout_ts) = stack.rollout_started_at_ms
                        {
                            progress_ts = progress_ts.max(rollout_ts);
                        }
                        if now_ms >= progress_ts.saturating_add(deadline_ms) {
                            Some((
                                t.task_id.clone(),
                                t.stack.clone(),
                                t.service.clone(),
                                rolling_rev,
                            ))
                        } else {
                            None
                        }
                    })
                    .collect();

                // Mark EVERY timed-out task `stop_pending_drain = true` first so later Unknown
                // heartbeats cannot revive it and simultaneous timeouts all drain cleanly once
                // unrouted (never emitting StopTask while kiri-edge still references the task).
                for (task_id, _, _, _) in &timed_out {
                    if let Some(t) = self.state.tasks.get_mut(task_id) {
                        t.stop_pending_drain = true;
                        if t.state == TaskState::Running {
                            t.health = HealthState::Unhealthy;
                        }
                    }
                }

                for (task_id, stack_name, svc_name, rolling_rev) in timed_out {
                    let still_rolling = self.state.stacks.get(&stack_name).is_some_and(|s| {
                        s.status == RolloutStatus::RollingOut
                            && s.rolling_revision == Some(rolling_rev)
                    });
                    if !still_rolling {
                        if !self.task_still_routed_by_edge(&task_id) {
                            self.emit_stop_for_task(&task_id, 5, &mut effects);
                        }
                        continue;
                    }
                    let synthetic_obs = TaskObservation {
                        task_id,
                        attempt_id: String::new(),
                        generation: 0,
                        container_id: None,
                        mesh_ip: None,
                        state: TaskState::Draining,
                        health: HealthState::Unhealthy,
                        exit_code: None,
                        oom_killed: false,
                        error: Some("readiness deadline exceeded".to_owned()),
                        last_logs: Vec::new(),
                    };
                    self.trigger_auto_rollback(
                        now_ms,
                        &stack_name,
                        &svc_name,
                        rolling_rev,
                        &synthetic_obs,
                        &mut effects,
                    );
                }

                // 3b. Rollout-level stall deadline: rolls back only when no forward rollout
                //     progress has happened for at least `max(300s, service readiness deadline)`.
                let stalled_rollouts: Vec<(String, String, u64)> = self
                    .state
                    .stacks
                    .values()
                    .filter_map(|s| {
                        if s.status != RolloutStatus::RollingOut {
                            return None;
                        }
                        let rolling_rev = s.rolling_revision?;
                        let last_progress = s.rollout_started_at_ms?;
                        let sp = s.revisions.get(&rolling_rev)?;
                        let max_svc_deadline = sp
                            .services
                            .values()
                            .filter(|svc| svc.schedule.is_none())
                            .map(|svc| {
                                IMAGE_PULL_DEADLINE_MS
                                    .max(readiness_deadline_ms(svc))
                                    .saturating_add(u64::from(svc.update.drain_timeout_secs) * 1000)
                            })
                            .max()
                            .unwrap_or(300_000)
                            .max(300_000);
                        if now_ms >= last_progress.saturating_add(max_svc_deadline) {
                            // Prefer attributing the stall to an unconverged non-scheduled service.
                            let svc_name = sp
                                .services
                                .iter()
                                .find(|(name, svc)| {
                                    if svc.schedule.is_some() {
                                        return false;
                                    }
                                    let desired = s.effective_replicas(rolling_rev, name) as usize;
                                    let has_hc = svc.healthcheck.is_some();
                                    let requires_mesh = !svc.domains.is_empty();
                                    let ready = self
                                        .state
                                        .tasks
                                        .values()
                                        .filter(|t| {
                                            self.task_matches_service_revision(
                                                &s.name,
                                                name,
                                                rolling_rev,
                                                t,
                                            ) && if requires_mesh {
                                                t.is_routable(has_hc)
                                            } else {
                                                t.is_ready(has_hc)
                                            }
                                        })
                                        .count();
                                    ready < desired
                                })
                                .or_else(|| {
                                    sp.services.iter().find(|(_, svc)| svc.schedule.is_none())
                                })
                                .or_else(|| sp.services.iter().next())
                                .map_or_else(|| "stack".to_owned(), |(name, _)| name.clone());
                            Some((s.name.clone(), svc_name, rolling_rev))
                        } else {
                            None
                        }
                    })
                    .collect();

                for (stack_name, svc_name, rolling_rev) in stalled_rollouts {
                    let synthetic_obs = TaskObservation {
                        task_id: String::new(),
                        attempt_id: String::new(),
                        generation: 0,
                        container_id: None,
                        mesh_ip: None,
                        state: TaskState::Failed,
                        health: HealthState::Unhealthy,
                        exit_code: None,
                        oom_killed: false,
                        error: Some("rollout deadline exceeded".to_owned()),
                        last_logs: Vec::new(),
                    };
                    self.trigger_auto_rollback(
                        now_ms,
                        &stack_name,
                        &svc_name,
                        rolling_rev,
                        &synthetic_obs,
                        &mut effects,
                    );
                }

                // 4. Clear crash-loop backoffs for services that have remained at full desired
                //    ready capacity for at least CRASH_BACKOFF_RESET_STABLE_MS, then reconcile.
                self.maybe_clear_stabilized_backoffs(now_ms);
                self.reconcile_all_stacks(now_ms, &mut effects);
                self.trigger_scheduled_jobs(now_ms, &mut effects);
            }

            Command::PutSecret { name, digest } => {
                validate_secret_name(&name)?;
                validate_secret_digest(&digest)?;
                let next_ver = self.state.secrets.get(&name).map_or(1, |m| m.version + 1);
                self.state.secrets.insert(
                    name.clone(),
                    SecretMeta {
                        name,
                        version: next_ver,
                        digest,
                    },
                );
            }

            Command::DeployStack {
                idempotency_key,
                expected_revision,
                spec,
            } => {
                let fp = command_fingerprint("DeployStack", &(&expected_revision, &spec));
                if self.check_idempotency(&idempotency_key, &fp)? {
                    return Ok(Vec::new());
                }
                self.start_rollout(now_ms, spec, expected_revision, None, &mut effects)?;
                self.record_idempotency(idempotency_key, fp);
            }

            Command::ScaleService {
                idempotency_key,
                stack,
                service,
                replicas,
            } => {
                let fp = command_fingerprint("ScaleService", &(&stack, &service, replicas));
                if self.check_idempotency(&idempotency_key, &fp)? {
                    return Ok(Vec::new());
                }
                if replicas > MAX_REPLICAS {
                    return Err(ApplyError::Validation(ValidationError::InvalidService {
                        service,
                        message: format!("replicas ({replicas}) exceeds maximum ({MAX_REPLICAS})"),
                    }));
                }
                let stack_rec = self
                    .state
                    .stacks
                    .get(&stack)
                    .cloned()
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                let target_rev = match (stack_rec.status, stack_rec.rolling_revision) {
                    (RolloutStatus::RollingOut, Some(rev)) => rev,
                    (RolloutStatus::Paused, Some(rev)) if stack_rec.active_revision == 0 => rev,
                    _ => stack_rec.active_revision,
                };
                let spec = stack_rec
                    .revisions
                    .get(&target_rev)
                    .cloned()
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                let svc_spec =
                    spec.services
                        .get(&service)
                        .ok_or_else(|| ApplyError::ServiceNotFound {
                            stack: stack.clone(),
                            service: service.clone(),
                        })?;

                if svc_spec.schedule.is_some() {
                    return Err(ApplyError::Validation(ValidationError::InvalidService {
                        service,
                        message: "scheduled jobs cannot be manually scaled".to_owned(),
                    }));
                }
                if let Some(bounds) = svc_spec.scale
                    && replicas != 0
                    && (replicas < bounds.min || replicas > bounds.max)
                {
                    return Err(ApplyError::ScaleOutOfBounds {
                        stack,
                        service,
                        requested: replicas,
                        min: bounds.min,
                        max: bounds.max,
                    });
                }
                if svc_spec.has_writable_volume() && replicas > 1 {
                    return Err(ApplyError::Validation(ValidationError::InvalidService {
                        service,
                        message:
                            "services with writable persistent volumes cannot exceed 1 replica"
                                .to_owned(),
                    }));
                }

                // Store scale override without mutating immutable revision specs.
                self.state
                    .service_crash_backoff
                    .remove(&format!("{stack}/{service}"));
                let prev_desired = stack_rec.effective_replicas(target_rev, &service);
                if let Some(rec) = self.state.stacks.get_mut(&stack) {
                    if (rec.status == RolloutStatus::RollingOut
                        || (rec.status == RolloutStatus::Paused && rec.active_revision == 0))
                        && rec.rolling_revision == Some(target_rev)
                    {
                        rec.rolling_replica_overrides
                            .insert(service.clone(), replicas);
                    } else {
                        rec.service_replica_overrides
                            .insert(service.clone(), replicas);
                    }
                }

                // Only enforce strict capacity on the scaled service when scaling up;
                // scaling down to free capacity must never be blocked by another service.
                let strict_scope = (replicas > prev_desired).then_some(Some(service.as_str()));
                self.reconcile_stack(now_ms, &stack, strict_scope, &mut effects)?;

                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    stack,
                    service: Some(service.clone()),
                    revision: target_rev,
                    kind: EventKind::ServiceScaled,
                    message: format!("scaled {service} to {replicas} replica(s)"),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
                self.record_idempotency(idempotency_key, fp);
            }

            Command::RollbackStack {
                idempotency_key,
                stack,
                target_revision,
            } => {
                let fp = command_fingerprint("RollbackStack", &(&stack, &target_revision));
                if self.check_idempotency(&idempotency_key, &fp)? {
                    return Ok(Vec::new());
                }
                let stack_rec = self
                    .state
                    .stacks
                    .get(&stack)
                    .cloned()
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                let target = target_revision
                    .or(stack_rec.previous_revision)
                    .unwrap_or_else(|| stack_rec.active_revision.saturating_sub(1));
                let target_spec = stack_rec.revisions.get(&target).cloned().ok_or_else(|| {
                    ApplyError::RollbackUnavailable {
                        stack: stack.clone(),
                        target,
                    }
                })?;
                let target_secrets = stack_rec.revision_secrets.get(&target).cloned();

                let next_rev = self.start_rollout(
                    now_ms,
                    target_spec,
                    Some(stack_rec.latest_revision()),
                    target_secrets,
                    &mut effects,
                )?;
                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    stack,
                    service: None,
                    revision: next_rev,
                    kind: EventKind::ManualRollback,
                    message: format!(
                        "manual rollback from revision {} to spec of revision {target} (new revision {next_rev})",
                        stack_rec.active_revision
                    ),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
                self.record_idempotency(idempotency_key, fp);
            }

            Command::RemoveStack {
                idempotency_key,
                stack,
            } => {
                let fp = command_fingerprint("RemoveStack", &stack);
                if self.check_idempotency(&idempotency_key, &fp)? {
                    return Ok(Vec::new());
                }
                let removed = self
                    .state
                    .stacks
                    .remove(&stack)
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                self.state
                    .retired_stack_revisions
                    .insert(stack.clone(), removed.latest_revision());
                let prefix = format!("{stack}/");
                self.state
                    .pending_cron_runs
                    .retain(|k, _| !k.starts_with(&prefix));
                self.state
                    .service_crash_backoff
                    .retain(|k, _| !k.starts_with(&prefix));
                self.sync_domain_owners();
                // Withdraw routes FIRST so routed backends wait for edge ack before stopping.
                self.sync_routes(now_ms, &stack, removed.active_revision, &mut effects);
                let ids: Vec<String> = self
                    .state
                    .tasks
                    .values()
                    .filter(|t| {
                        t.stack == stack
                            && t.is_active()
                            && !t.stop_requested
                            && !self.task_still_routed_by_edge(&t.task_id)
                    })
                    .map(|t| t.task_id.clone())
                    .collect();
                self.emit_stop_for_tasks(&ids, 30, &mut effects);
                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    stack,
                    service: None,
                    revision: removed.active_revision,
                    kind: EventKind::StackRemoved,
                    message: "stack removed".to_owned(),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
                self.record_idempotency(idempotency_key, fp);
            }

            Command::ReportObservation {
                machine_id,
                observation,
            } => {
                let Some(existing) = self.state.tasks.get(&observation.task_id).cloned() else {
                    return Ok(Vec::new());
                };
                // Strict generation equality and node/attempt match.
                if existing.machine_id != machine_id
                    || existing.attempt_id != observation.attempt_id
                    || observation.generation != existing.generation
                {
                    return Ok(Vec::new());
                }

                // Terminal states are FINAL and can NEVER be resurrected.
                if existing.state.is_terminal() {
                    if existing.state == TaskState::Lost
                        && !existing.fenced
                        && matches!(observation.state, TaskState::Stopped | TaskState::Failed)
                    {
                        if let Some(task) = self.state.tasks.get_mut(&observation.task_id) {
                            task.fenced = true;
                        }
                        self.reconcile_all_stacks(now_ms, &mut effects);
                    } else if !observation.state.is_terminal() {
                        // Zombie container still running on worker after terminal state: kill it!
                        effects.push(Effect::StopTask {
                            machine_id,
                            task_id: existing.task_id,
                            attempt_id: existing.attempt_id,
                            drain_timeout_secs: 5,
                        });
                    }
                    return Ok(effects);
                }

                // Before mutating task state, check whether the service had already achieved
                // CRASH_BACKOFF_RESET_STABLE_MS of continuous full readiness up to `now_ms`,
                // so a crash after >= 30s uptime without an intervening Tick resets backoff first.
                if !existing.stop_requested && !existing.scheduled_run {
                    self.maybe_clear_service_backoff(now_ms, &existing.stack, &existing.service);
                }

                // Once stop_requested, do not regress Draining back to Running/Starting/Assigned.
                let next_state = if existing.stop_requested && !observation.state.is_terminal() {
                    TaskState::Draining
                } else {
                    observation.state
                };

                let prev_health_before_obs = existing.health;
                let mut forward_rollout_progress = false;
                if let Some(task) = self.state.tasks.get_mut(&observation.task_id) {
                    let prev_state = task.state;
                    let prev_health = task.health;
                    task.state = next_state;
                    task.health = observation.health;
                    // Track forward lifecycle progress so slow image pulls (Assigned -> Starting)
                    // and healthy multi-wave rollouts do not prematurely trip deadlines.
                    if matches!(
                        (prev_state, next_state),
                        (
                            TaskState::Assigned,
                            TaskState::Starting | TaskState::Running
                        ) | (TaskState::Starting, TaskState::Running)
                    ) {
                        task.last_progress_at_ms = now_ms;
                        forward_rollout_progress = true;
                    }
                    if prev_health != HealthState::Healthy
                        && observation.health == HealthState::Healthy
                        && next_state == TaskState::Running
                    {
                        forward_rollout_progress = true;
                    }
                    if prev_health == HealthState::Healthy
                        && observation.health != HealthState::Healthy
                        && next_state == TaskState::Running
                    {
                        // Reset readiness clock on regression out of Healthy so carry-over or
                        // previously healthy tasks get a full deadline window instead of expiring
                        // instantaneously on the next Tick.
                        task.last_progress_at_ms = now_ms;
                    }
                    if existing.stop_requested && next_state.is_terminal() {
                        forward_rollout_progress = true;
                    }
                    if let Some(ip) = &observation.mesh_ip
                        && !ip.trim().is_empty()
                    {
                        task.mesh_ip = Some(ip.trim().to_owned());
                    }
                }

                let stack_name = existing.stack;
                let svc_name = existing.service;
                let task_rev = existing.revision;
                let stop_requested = existing.stop_requested;
                let scheduled_run = existing.scheduled_run;

                if forward_rollout_progress
                    && let Some(rec) = self.state.stacks.get_mut(&stack_name)
                    && rec.status == RolloutStatus::RollingOut
                {
                    rec.rollout_started_at_ms = Some(now_ms);
                }

                // Clear crash-loop backoff ONLY once the entire service has been at full desired
                // ready capacity for at least CRASH_BACKOFF_RESET_STABLE_MS since the last failure.
                if !stop_requested && !scheduled_run {
                    self.maybe_clear_service_backoff(now_ms, &stack_name, &svc_name);
                }

                // Scheduled one-shot jobs exiting cleanly require no respawn or rollback.
                if scheduled_run {
                    self.reconcile_all_stacks(now_ms, &mut effects);
                    return Ok(effects);
                }

                let is_unexpected_exit = !stop_requested && observation.state == TaskState::Stopped;
                let is_failure = !stop_requested
                    && (observation.state == TaskState::Failed
                        || observation.oom_killed
                        || is_unexpected_exit
                        || (observation.state == TaskState::Running
                            && observation.health == HealthState::Unhealthy));

                let (is_rolling_target, in_monitor_window) = self
                    .state
                    .stacks
                    .get(&stack_name)
                    .map_or((false, false), |s| {
                        let rolling = s.status == RolloutStatus::RollingOut
                            && s.rolling_revision == Some(task_rev);
                        let monitoring = s.status == RolloutStatus::Steady
                            && s.active_revision == task_rev
                            && s.previous_revision.is_some()
                            && s.monitoring_until_ms.is_some_and(|u| now_ms < u);
                        (rolling, monitoring)
                    });

                if is_failure && (is_rolling_target || in_monitor_window) {
                    self.trigger_auto_rollback(
                        now_ms,
                        &stack_name,
                        &svc_name,
                        task_rev,
                        &observation,
                        &mut effects,
                    );
                } else if is_failure {
                    let repeated_unhealthy_heartbeat = observation.state == TaskState::Running
                        && observation.health == HealthState::Unhealthy
                        && prev_health_before_obs == HealthState::Unhealthy;

                    if !repeated_unhealthy_heartbeat {
                        // Record exponential crash-loop backoff (immediate on 1st failure, then
                        // 1s, 2s, 4s, ..., capped at 60s) so crash loops cannot flood dispatches.
                        let backoff_key = format!("{stack_name}/{svc_name}");
                        let prev_count = self
                            .state
                            .service_crash_backoff
                            .get(&backoff_key)
                            .map_or(0, |b| b.consecutive_failures);
                        let next_count = prev_count.saturating_add(1);
                        let delay_ms = if next_count <= 1 {
                            0
                        } else {
                            (1000u64 << (next_count - 2).min(6)).min(60_000)
                        };
                        self.state.service_crash_backoff.insert(
                            backoff_key,
                            CrashBackoffState {
                                consecutive_failures: next_count,
                                next_allowed_spawn_ms: now_ms.saturating_add(delay_ms),
                                last_failure_at_ms: now_ms,
                                stable_since_ms: None,
                            },
                        );
                    }

                    // Mark pending-drain and withdraw unhealthy task from routes FIRST so routed
                    // backends wait for edge acknowledgement before stopping, preventing drops.
                    if observation.state == TaskState::Running {
                        if let Some(t) = self.state.tasks.get_mut(&observation.task_id) {
                            t.stop_pending_drain = true;
                        }
                        self.sync_routes(now_ms, &stack_name, task_rev, &mut effects);
                        if !self.task_still_routed_by_edge(&observation.task_id) {
                            self.emit_stop_for_task(&observation.task_id, 5, &mut effects);
                        }
                    }
                    if !repeated_unhealthy_heartbeat {
                        let sanitized_logs = sanitize_logs(&observation.last_logs);
                        let sanitized_err =
                            observation.error.as_deref().map(sanitize_diagnostic_line);
                        effects.push(Effect::EmitEvent(DeploymentEvent {
                            timestamp_ms: now_ms,
                            stack: stack_name.clone(),
                            service: Some(svc_name),
                            revision: task_rev,
                            kind: EventKind::TaskReplaced,
                            message: sanitized_err.unwrap_or_else(|| {
                                if is_unexpected_exit {
                                    "steady-state task exited unexpectedly; reconciling replacement"
                                        .to_owned()
                                } else if observation.oom_killed {
                                    "steady-state task OOMKilled; reconciling replacement"
                                        .to_owned()
                                } else {
                                    "steady-state task unhealthy or failed; reconciling replacement"
                                        .to_owned()
                                }
                            }),
                            exit_code: observation.exit_code,
                            last_logs: sanitized_logs,
                        }));
                    }
                    self.reconcile_all_stacks(now_ms, &mut effects);
                } else {
                    self.reconcile_all_stacks(now_ms, &mut effects);
                }
            }

            Command::AckRouteGeneration { route_generation } => {
                if route_generation > self.state.route_generation {
                    return Err(ApplyError::InvalidRouteGeneration {
                        acked: route_generation,
                        current: self.state.route_generation,
                    });
                }
                if route_generation > self.state.acked_route_generation {
                    let prev_acked_gen = self.state.acked_route_generation;
                    let prev_acked = self.state.acked_routes.clone();
                    self.state.acked_route_generation = route_generation;
                    if let Some(table) = self.state.unacked_route_tables.remove(&route_generation) {
                        self.state.acked_routes = table;
                    }
                    self.state
                        .unacked_route_tables
                        .retain(|&g, _| g > route_generation);
                    // Only advance a rolling stack's stall timer if THIS ack first crossed its
                    // pending route generation or THIS stack's acknowledged routes actually changed.
                    let new_acked = &self.state.acked_routes;
                    for rec in self.state.stacks.values_mut() {
                        let crossed_pending = rec
                            .pending_route_generation
                            .is_some_and(|pg| pg > prev_acked_gen && pg <= route_generation);
                        if rec
                            .pending_route_generation
                            .is_some_and(|pg| pg <= route_generation)
                        {
                            rec.pending_route_generation = None;
                        }
                        if rec.status != RolloutStatus::RollingOut {
                            continue;
                        }
                        let routes_changed = prev_acked
                            .iter()
                            .filter(|r| r.stack == rec.name)
                            .ne(new_acked.iter().filter(|r| r.stack == rec.name));
                        if crossed_pending || routes_changed {
                            rec.rollout_started_at_ms = Some(now_ms);
                        }
                    }
                }
                self.reconcile_all_stacks(now_ms, &mut effects);
            }
        }

        Ok(effects)
    }

    fn maybe_clear_service_backoff(&mut self, now_ms: u64, stack_name: &str, svc_name: &str) {
        let key = format!("{stack_name}/{svc_name}");
        if !self.state.service_crash_backoff.contains_key(&key) {
            return;
        }
        let Some(stack) = self.state.stacks.get(stack_name) else {
            self.state.service_crash_backoff.remove(&key);
            return;
        };
        let rev = stack.active_revision;
        if rev == 0 {
            return;
        }
        let Some(svc_spec) = stack
            .revisions
            .get(&rev)
            .and_then(|sp| sp.services.get(svc_name))
        else {
            self.state.service_crash_backoff.remove(&key);
            return;
        };
        let desired = stack.effective_replicas(rev, svc_name) as usize;
        if desired == 0 {
            self.state.service_crash_backoff.remove(&key);
            return;
        }
        let has_hc = svc_spec.healthcheck.is_some();
        let ready_count = self
            .state
            .tasks
            .values()
            .filter(|t| {
                self.task_matches_service_revision(stack_name, svc_name, rev, t)
                    && t.is_ready(has_hc)
            })
            .count();
        if ready_count < desired {
            if let Some(b) = self.state.service_crash_backoff.get_mut(&key) {
                b.stable_since_ms = None;
            }
            return;
        }
        let should_clear = if let Some(b) = self.state.service_crash_backoff.get_mut(&key) {
            match b.stable_since_ms {
                None => {
                    b.stable_since_ms = Some(now_ms);
                    false
                }
                Some(since) => now_ms >= since.saturating_add(CRASH_BACKOFF_RESET_STABLE_MS),
            }
        } else {
            false
        };
        if should_clear {
            self.state.service_crash_backoff.remove(&key);
        }
    }

    fn maybe_clear_stabilized_backoffs(&mut self, now_ms: u64) {
        let keys: Vec<String> = self.state.service_crash_backoff.keys().cloned().collect();
        for key in keys {
            if let Some((stack_name, svc_name)) = key.split_once('/') {
                self.maybe_clear_service_backoff(now_ms, stack_name, svc_name);
            }
        }
    }
}

impl StackStateMachine for InMemoryStateMachine {
    fn apply(&mut self, now_ms: u64, command: Command) -> Result<Vec<Effect>, ApplyError> {
        let backup = self.state.clone();
        match self.apply_inner(now_ms, command) {
            Ok(effects) => Ok(effects),
            Err(err) => {
                self.state = backup;
                Err(err)
            }
        }
    }

    fn snapshot(&self) -> ClusterSnapshot {
        self.state.clone()
    }
}

fn readiness_deadline_ms(svc: &ServiceSpec) -> u64 {
    if let Some(hc) = &svc.healthcheck {
        let secs = u64::from(hc.start_period_secs)
            .saturating_add(u64::from(hc.interval_secs).saturating_mul(u64::from(hc.retries)))
            .saturating_add(u64::from(hc.timeout_secs))
            .max(30);
        secs.saturating_mul(1000)
    } else {
        60_000
    }
}

fn sanitize_logs(lines: &[String]) -> Vec<String> {
    let start = lines.len().saturating_sub(MAX_EVENT_LOG_LINES);
    lines[start..]
        .iter()
        .map(|l| sanitize_diagnostic_line(l))
        .collect()
}

/// Best-effort defense-in-depth sanitizer for container diagnostic log lines and errors.
/// Strips ANSI escape sequences and control characters, redacts common credential patterns
/// in O(1) stack space, and truncates to `MAX_EVENT_LINE_BYTES` at a UTF-8 char boundary.
fn sanitize_diagnostic_line(raw: &str) -> String {
    const MAX_REDACTION_SCAN_BYTES: usize = 8 * 1024;
    let mut cleaned = String::with_capacity(raw.len().min(MAX_EVENT_LINE_BYTES * 2));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        // Strip ANSI CSI escape sequences such as `\x1b[31m`.
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if ch.is_control() || ch.is_whitespace() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
        if cleaned.len() >= MAX_REDACTION_SCAN_BYTES {
            break;
        }
    }
    let redacted = redact_secret_patterns(&cleaned);
    truncate_utf8_bytes(&redacted, MAX_EVENT_LINE_BYTES)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn is_sensitive_key(raw: &str) -> bool {
    let trimmed = raw
        .trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | '\\' | '-' | '{' | '}' | '[' | ']' | '(' | ')' | ',' | ':' | ';'
            )
        })
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.contains("password")
        || trimmed.contains("passwd")
        || trimmed.contains("passphrase")
        || trimmed.contains("secret")
        || trimmed.contains("token")
        || trimmed.contains("api_key")
        || trimmed.contains("apikey")
        || trimmed.contains("api-key")
        || trimmed.contains("auth_key")
        || trimmed.contains("auth-key")
        || trimmed.contains("credential")
        || trimmed.contains("private_key")
        || trimmed.contains("private-key")
        || trimmed.contains("access_key")
        || trimmed.contains("access-key")
        || trimmed.ends_with("_pass")
        || trimmed.ends_with("-pass")
        || trimmed == "pass"
        || trimmed == "pwd"
        || trimmed.ends_with("_pwd")
        || trimmed.ends_with("-pwd")
        || trimmed == "authorization"
        || trimmed == "proxy-authorization"
        || trimmed == "cookie"
        || trimmed == "set-cookie"
        || trimmed == "auth"
}

fn is_auth_scheme(raw: &str) -> bool {
    matches!(
        raw.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '\\'))
            .to_ascii_lowercase()
            .as_str(),
        "bearer" | "basic" | "token" | "digest"
    )
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let authority_start = scheme_pos + 3;
        out.push_str(&rest[..authority_start]);
        let after = &rest[authority_start..];
        let token_end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}'))
            .unwrap_or(after.len());
        let url_body = &after[..token_end];
        let authority_end = url_body.find(['/', '?', '#']).unwrap_or(url_body.len());
        let authority = &url_body[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&url_body[at_pos + 1..]);
        } else if let Some(at_pos) = url_body.rfind('@')
            && !url_body[..at_pos].contains('?')
            && url_body[..at_pos].contains(':')
        {
            // Also handles raw `/` or `#` inside URL passwords (`postgres://user:p/secret@host/db`).
            out.push_str("[REDACTED]@");
            out.push_str(&url_body[at_pos + 1..]);
        } else {
            out.push_str(url_body);
        }
        rest = &after[token_end..];
    }
    out.push_str(rest);
    out
}

/// Scans an optional `(` / `{` / `[` delimited or quote-delimited secret value iteratively
/// (strictly O(1) stack space) and emits `[REDACTED]` into `out`.
fn consume_and_redact_value(
    s: &str,
    mut start: usize,
    out: &mut String,
    structured_ctx: bool,
) -> usize {
    let bytes = s.as_bytes();
    if start >= bytes.len() {
        return start;
    }

    // Iteratively peel leading auth-scheme keywords (e.g. `Bearer`, `Basic`, `Token`, `Digest`)
    // without recursion so untrusted input cannot trigger stack overflow.
    loop {
        if start >= bytes.len() {
            return start;
        }
        if is_key_char(bytes[start]) {
            let mut word_end = start;
            while word_end < bytes.len() && is_key_char(bytes[word_end]) {
                word_end += 1;
            }
            let word = &s[start..word_end];
            if is_auth_scheme(word) {
                let mut ws_end = word_end;
                while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
                    ws_end += 1;
                }
                if ws_end > word_end && ws_end < bytes.len() {
                    out.push_str(word);
                    out.push_str(&s[word_end..ws_end]);
                    // For `Digest ...` header parameters, redact the remainder of the header.
                    if word.eq_ignore_ascii_case("digest") {
                        out.push_str("[REDACTED]");
                        return bytes.len();
                    }
                    start = ws_end;
                    continue;
                }
            }
        }
        break;
    }

    if start >= bytes.len() {
        return start;
    }

    // 1. Escaped quotes with 1+ backslashes (e.g. `\"...\"` or `\\\"...\\\"`, including escaped
    //    quotes inside the value and unterminated strings).
    if bytes[start] == b'\\' {
        let mut bs = 0usize;
        while start + bs < bytes.len() && bytes[start + bs] == b'\\' {
            bs += 1;
        }
        if start + bs < bytes.len() && bytes[start + bs] == b'"' {
            let open_delim = &s[start..start + bs + 1];
            let mut k = start + bs + 1;
            while k < bytes.len() {
                if bytes[k] == b'\\' {
                    let mut run = 0usize;
                    while k + run < bytes.len() && bytes[k + run] == b'\\' {
                        run += 1;
                    }
                    if k + run < bytes.len() && bytes[k + run] == b'"' {
                        if run == bs {
                            out.push_str(open_delim);
                            out.push_str("[REDACTED]");
                            out.push_str(open_delim);
                            return k + run + 1;
                        }
                        k += run + 1;
                        continue;
                    }
                    k += run;
                    continue;
                }
                k += 1;
            }
            out.push_str(open_delim);
            out.push_str("[REDACTED]");
            return bytes.len();
        }
    }

    // 2. Standard quoted strings (`"..."`, `'...'`, `` `...` ``), including doubled quotes
    //    (`'it''secret'`), trailing glued tokens (`""secret`), and unterminated quotes.
    if matches!(bytes[start], b'"' | b'\'' | b'`') {
        let quote = bytes[start];
        let mut k = start + 1;
        let mut escaped = false;
        while k < bytes.len() {
            if escaped {
                escaped = false;
            } else if bytes[k] == b'\\' {
                escaped = true;
            } else if bytes[k] == quote {
                let next = k + 1;
                if next < bytes.len()
                    && !bytes[next].is_ascii_whitespace()
                    && !matches!(bytes[next], b',' | b'}' | b']' | b')' | b';' | b'&')
                {
                    // Continue consuming glued/doubled-quote suffix (`'it''x'`, `""x`).
                    k = next;
                    continue;
                }
                out.push(quote as char);
                out.push_str("[REDACTED]");
                out.push(quote as char);
                return next;
            }
            k += 1;
        }
        out.push(quote as char);
        out.push_str("[REDACTED]");
        return bytes.len();
    }

    // 3. Nested structured values (`[...]`, `{...}`, `$(...)`, `(...)`) consumed iteratively.
    let bracket_start =
        if bytes[start] == b'$' && start + 1 < bytes.len() && bytes[start + 1] == b'(' {
            Some((start + 1, b'(', b')'))
        } else if bytes[start] == b'[' {
            Some((start, b'[', b']'))
        } else if bytes[start] == b'{' {
            Some((start, b'{', b'}'))
        } else if bytes[start] == b'(' {
            Some((start, b'(', b')'))
        } else {
            None
        };
    if let Some((b_idx, open_b, close_b)) = bracket_start {
        let mut depth = 1usize;
        let mut k = b_idx + 1;
        let mut in_quote: Option<u8> = None;
        let mut escaped = false;
        while k < bytes.len() && depth > 0 {
            let b = bytes[k];
            if let Some(q) = in_quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    in_quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                in_quote = Some(b);
            } else if b == open_b {
                depth += 1;
            } else if b == close_b {
                depth -= 1;
            }
            k += 1;
        }
        out.push_str("[REDACTED]");
        return k;
    }

    // 4. Unquoted scalar value: in structured JSON/dict contexts stop at `,` / `}` / `]`, while
    //    in bare `key=val` tokens keep `,` / `;` / `)` inside the value so `password=abc,secret`
    //    and `password=)secret` are redacted in full.
    let end = s[start..]
        .find(|c: char| {
            c.is_whitespace()
                || if structured_ctx {
                    matches!(c, '&' | ',' | '}' | ']' | ')' | ';' | '"' | '\'' | '\\')
                } else {
                    matches!(c, '&' | '}' | ']' | '"' | '\'' | '\\')
                }
        })
        .map_or(bytes.len(), |rel| start + rel);
    out.push_str("[REDACTED]");
    end
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// Scans an optional separator (`=`, `:`, `=>`, `:=`, `: =>`) starting at `s[pos..]`.
/// Returns the byte index after the separator and any trailing whitespace, if present.
fn consume_key_value_separator(s: &str, mut j: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if j >= bytes.len() {
        return None;
    }
    let mut consumed = false;
    if bytes[j] == b':' {
        j += 1;
        consumed = true;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b'=' {
            j += 1;
            if j < bytes.len() && bytes[j] == b'>' {
                j += 1;
            }
        }
    } else if bytes[j] == b'=' {
        j += 1;
        consumed = true;
        if j < bytes.len() && bytes[j] == b'>' {
            j += 1;
        }
    }
    if !consumed {
        return None;
    }
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    Some(j)
}

fn redact_secret_patterns(input: &str) -> String {
    const MAX_QUOTED_KEY_BYTES: usize = 256;
    let s = redact_url_credentials(input);
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;

    while i < bytes.len() {
        // 1. Escaped-JSON key with 1..=15 backslashes (`\"key\"` or `\\\"key\\\"`).
        //    Always advances past the full backslash run on mismatch so worst-case time is O(N).
        if bytes[i] == b'\\' {
            let mut bs = 0usize;
            while i + bs < bytes.len() && bytes[i + bs] == b'\\' {
                bs += 1;
            }
            if bs <= 15 && i + bs < bytes.len() && bytes[i + bs] == b'"' {
                let key_start = i + bs + 1;
                let scan_limit = (key_start + MAX_QUOTED_KEY_BYTES).min(bytes.len());
                let mut k = key_start;
                let mut found_end = None;
                while k < scan_limit {
                    if bytes[k] == b'\\' {
                        let mut run = 0usize;
                        while k + run < bytes.len() && bytes[k + run] == b'\\' {
                            run += 1;
                        }
                        if run == bs && k + run < bytes.len() && bytes[k + run] == b'"' {
                            found_end = Some((k, k + run + 1));
                            break;
                        }
                        k += run;
                        continue;
                    }
                    k += 1;
                }
                if let Some((key_end, after_key)) = found_end {
                    let key = &s[key_start..key_end];
                    if is_sensitive_key(key)
                        && let Some(val_start) = consume_key_value_separator(&s, after_key)
                    {
                        out.push_str(&s[i..val_start]);
                        i = consume_and_redact_value(&s, val_start, &mut out, true);
                        continue;
                    }
                }
            }
            out.push_str(&s[i..i + bs]);
            i += bs;
            continue;
        }

        // 2. Quoted key (`"key"`, `'key'`, or `` `key` ``) followed by `:`, `=`, `=>`, or `:=`.
        //    Key search is bounded to MAX_QUOTED_KEY_BYTES so worst-case time is strictly O(N).
        if matches!(bytes[i], b'"' | b'\'' | b'`') {
            let q = bytes[i];
            let key_start = i + 1;
            let scan_limit = (key_start + MAX_QUOTED_KEY_BYTES).min(bytes.len());
            if let Some(rel_end) = bytes[key_start..scan_limit].iter().position(|&b| b == q) {
                let key_end = key_start + rel_end;
                let key = &s[key_start..key_end];
                if is_sensitive_key(key)
                    && let Some(val_start) = consume_key_value_separator(&s, key_end + 1)
                {
                    out.push_str(&s[i..val_start]);
                    i = consume_and_redact_value(&s, val_start, &mut out, true);
                    continue;
                }
            }
        }

        // 3. Bare identifier, CLI flag, auth scheme, or known secret prefix at a word boundary.
        let at_boundary = i == 0 || !is_key_char(bytes[i - 1]);
        if at_boundary && is_key_char(bytes[i]) {
            let mut end = i;
            while end < bytes.len() && is_key_char(bytes[end]) {
                end += 1;
            }
            let word = &s[i..end];
            let lower = word.to_ascii_lowercase();

            // Known standalone token prefixes (sk-, ghp_, github_pat_, xoxb-).
            if lower.starts_with("sk-")
                || lower.starts_with("ghp_")
                || lower.starts_with("github_pat_")
                || lower.starts_with("xoxb-")
            {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }

            // Key followed by separator (`=`, `:`, `=>`, `:=`), braces (`AuthToken{secret}`),
            // or whitespace value (`--password "two words"`, `passwd secret`).
            if is_sensitive_key(word) {
                if let Some(val_start) = consume_key_value_separator(&s, end) {
                    out.push_str(&s[i..val_start]);
                    if matches!(
                        lower.as_str(),
                        "cookie" | "set-cookie" | "authorization" | "proxy-authorization"
                    ) && val_start < bytes.len()
                        && !is_auth_scheme(
                            s[val_start..]
                                .split(|c: char| c.is_whitespace() || c == ':')
                                .next()
                                .unwrap_or(""),
                        )
                    {
                        out.push_str("[REDACTED]");
                        i = bytes.len();
                    } else {
                        i = consume_and_redact_value(&s, val_start, &mut out, false);
                    }
                    continue;
                }
                if end < bytes.len() && matches!(bytes[end], b'{' | b'[' | b'(') {
                    out.push_str(word);
                    i = consume_and_redact_value(&s, end, &mut out, true);
                    continue;
                }
                let mut j = end;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if (word.starts_with('-') || matches!(lower.as_str(), "passwd" | "password"))
                    && j > end
                    && j < bytes.len()
                {
                    out.push_str(&s[i..j]);
                    i = consume_and_redact_value(&s, j, &mut out, false);
                    continue;
                }
            }

            // Auth scheme followed by `:` or whitespace + credential (`Bearer  x`, `Token x`).
            if is_auth_scheme(word) {
                let mut j = end;
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    out.push_str(&s[i..j]);
                    i = consume_and_redact_value(&s, j, &mut out, false);
                    continue;
                }
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j > end && j < bytes.len() {
                    out.push_str(&s[i..j]);
                    if lower == "digest" {
                        out.push_str("[REDACTED]");
                        i = bytes.len();
                    } else {
                        i = consume_and_redact_value(&s, j, &mut out, false);
                    }
                    continue;
                }
            }

            out.push_str(word);
            i = end;
            continue;
        }

        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn command_fingerprint<T: Serialize>(tag: &str, payload: &T) -> String {
    let json = serde_json::to_string(payload).unwrap_or_default();
    let mut bytes = Vec::with_capacity(tag.len() + 1 + json.len());
    bytes.extend_from_slice(tag.as_bytes());
    bytes.push(b':');
    bytes.extend_from_slice(json.as_bytes());
    let digest = sha256_bytes(&bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Pure, dependency-free FIPS 180-4 SHA-256 for deterministic command fingerprinting.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_stacks_proto::{
        DomainSpec, GpuDevice, GpuVendor, HealthProbe, HealthcheckSpec, PlacementSpec,
        ResourceSpec, ScaleBounds, ScheduleSpec, TlsMode, UpdatePolicy, VolumeMount,
    };

    fn digest_hex(ch: char) -> String {
        format!("sha256:{}", ch.to_string().repeat(64))
    }

    fn worker(id: &str, labels: &[(&str, &str)], gpus: Vec<GpuDevice>) -> NodeInfo {
        NodeInfo {
            machine_id: id.to_owned(),
            approved: true,
            cordoned: false,
            healthy: true,
            lease_expires_at_ms: 60_000,
            arch: "amd64".to_owned(),
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            cpu_millicores_total: 4000,
            memory_mib_total: 8192,
            gpus,
        }
    }

    fn api_service(image: &str, replicas: u32) -> ServiceSpec {
        ServiceSpec {
            image: image.to_owned(),
            entrypoint: Vec::new(),
            command: Vec::new(),
            env: BTreeMap::new(),
            expose: vec![8080],
            secrets: Vec::new(),
            volumes: Vec::new(),
            labels: BTreeMap::new(),
            replicas,
            domains: vec![DomainSpec {
                host: "api.example.com".to_owned(),
                port: 8080,
                tls: TlsMode::Auto,
                proxy_protocol: false,
            }],
            healthcheck: Some(HealthcheckSpec {
                probe: HealthProbe::Http {
                    path: "/healthz".to_owned(),
                    port: 8080,
                },
                interval_secs: 5,
                timeout_secs: 2,
                retries: 3,
                start_period_secs: 5,
            }),
            gpu: None,
            placement: PlacementSpec {
                node: None,
                labels: BTreeMap::new(),
                spread: Some(SpreadStrategy::Node),
            },
            scale: Some(ScaleBounds { min: 1, max: 6 }),
            schedule: None,
            update: UpdatePolicy::default(),
            resources: ResourceSpec {
                cpu_millicores: Some(500),
                memory_mib: Some(512),
            },
            arch: Some("amd64".to_owned()),
        }
    }

    fn stack_with(name: &str, svc_name: &str, svc: ServiceSpec) -> StackSpec {
        let mut services = BTreeMap::new();
        services.insert(svc_name.to_owned(), svc);
        StackSpec {
            name: name.to_owned(),
            services,
            volumes: BTreeSet::new(),
            secrets: BTreeSet::new(),
        }
    }

    #[test]
    fn spreads_replicas_across_three_workers_and_recovers_on_node_loss() {
        let mut sm = InMemoryStateMachine::new(1);
        for id in ["km-a", "km-b", "km-c"] {
            sm.apply(1_000, Command::UpsertNode(worker(id, &[], Vec::new())))
                .unwrap();
        }

        let effects = sm
            .apply(
                1_000,
                Command::DeployStack {
                    idempotency_key: "dep-1".to_owned(),
                    expected_revision: None,
                    spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:1.0", 3)),
                },
            )
            .unwrap();

        let dispatched_nodes: BTreeSet<String> = effects
            .iter()
            .filter_map(|e| match e {
                Effect::DispatchAssignment { machine_id, .. } => Some(machine_id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            dispatched_nodes.len(),
            3,
            "3 replicas must spread across 3 nodes"
        );

        let tasks: Vec<TaskRecord> = sm.state().tasks.values().cloned().collect();
        let mut last_gen = None;
        for t in tasks {
            let effs = sm
                .apply(
                    2_000,
                    Command::ReportObservation {
                        machine_id: t.machine_id,
                        observation: TaskObservation {
                            task_id: t.task_id,
                            attempt_id: t.attempt_id,
                            generation: t.generation,
                            container_id: Some("cid".to_owned()),
                            mesh_ip: Some("10.44.0.10".to_owned()),
                            state: TaskState::Running,
                            health: HealthState::Healthy,
                            exit_code: None,
                            oom_killed: false,
                            error: None,
                            last_logs: Vec::new(),
                        },
                    },
                )
                .unwrap();
            for e in effs {
                if let Effect::PublishRouteGeneration { generation, .. } = e {
                    last_gen = Some(generation);
                }
            }
        }
        sm.apply(
            2_500,
            Command::AckRouteGeneration {
                route_generation: last_gen.expect("routes published"),
            },
        )
        .unwrap();
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);

        for id in ["km-a", "km-b"] {
            let mut n = worker(id, &[], Vec::new());
            n.lease_expires_at_ms = 120_000;
            sm.apply(50_000, Command::UpsertNode(n)).unwrap();
        }
        let tick_effs = sm.apply(61_000, Command::Tick).unwrap();
        let rescheduled: Vec<&String> = tick_effs
            .iter()
            .filter_map(|e| match e {
                Effect::DispatchAssignment { machine_id, .. } => Some(machine_id),
                _ => None,
            })
            .collect();
        assert_eq!(
            rescheduled.len(),
            1,
            "lost stateless replica must reschedule"
        );
        assert_ne!(rescheduled[0], "km-c");
    }

    #[test]
    fn start_first_rollout_waits_for_route_ack_before_draining_old_tasks() {
        let mut sm = InMemoryStateMachine::new(1);
        sm.apply(1_000, Command::UpsertNode(worker("km-a", &[], Vec::new())))
            .unwrap();

        sm.apply(
            1_000,
            Command::DeployStack {
                idempotency_key: "v1".to_owned(),
                expected_revision: None,
                spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:1.0", 1)),
            },
        )
        .unwrap();
        let v1_task = sm.state().tasks.values().next().unwrap().clone();
        let effs = sm
            .apply(
                2_000,
                Command::ReportObservation {
                    machine_id: "km-a".to_owned(),
                    observation: TaskObservation {
                        task_id: v1_task.task_id.clone(),
                        attempt_id: v1_task.attempt_id.clone(),
                        generation: v1_task.generation,
                        container_id: Some("c1".to_owned()),
                        mesh_ip: Some("10.44.0.11".to_owned()),
                        state: TaskState::Running,
                        health: HealthState::Healthy,
                        exit_code: None,
                        oom_killed: false,
                        error: None,
                        last_logs: Vec::new(),
                    },
                },
            )
            .unwrap();
        let gen1 = effs
            .iter()
            .find_map(|e| match e {
                Effect::PublishRouteGeneration { generation, .. } => Some(*generation),
                _ => None,
            })
            .unwrap();
        sm.apply(
            2_100,
            Command::AckRouteGeneration {
                route_generation: gen1,
            },
        )
        .unwrap();

        let v2_effs = sm
            .apply(
                3_000,
                Command::DeployStack {
                    idempotency_key: "v2".to_owned(),
                    expected_revision: Some(1),
                    spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:2.0", 1)),
                },
            )
            .unwrap();
        assert!(!v2_effs.iter().any(|e| matches!(e, Effect::StopTask { .. })));

        let v2_task = sm
            .state()
            .tasks
            .values()
            .find(|t| t.revision == 2)
            .unwrap()
            .clone();
        let hc_effs = sm
            .apply(
                4_000,
                Command::ReportObservation {
                    machine_id: "km-a".to_owned(),
                    observation: TaskObservation {
                        task_id: v2_task.task_id.clone(),
                        attempt_id: v2_task.attempt_id.clone(),
                        generation: v2_task.generation,
                        container_id: Some("c2".to_owned()),
                        mesh_ip: Some("10.44.0.12".to_owned()),
                        state: TaskState::Running,
                        health: HealthState::Healthy,
                        exit_code: None,
                        oom_killed: false,
                        error: None,
                        last_logs: Vec::new(),
                    },
                },
            )
            .unwrap();
        assert!(!hc_effs.iter().any(|e| matches!(e, Effect::StopTask { .. })));
        let gen2 = hc_effs
            .iter()
            .find_map(|e| match e {
                Effect::PublishRouteGeneration { generation, routes } => {
                    assert_eq!(routes[0].backends[0].address, "10.44.0.12");
                    Some(*generation)
                }
                _ => None,
            })
            .unwrap();

        let ack_effs = sm
            .apply(
                4_500,
                Command::AckRouteGeneration {
                    route_generation: gen2,
                },
            )
            .unwrap();
        assert!(ack_effs.iter().any(|e| matches!(
            e,
            Effect::StopTask { task_id, .. } if task_id == &v1_task.task_id
        )));
        assert_eq!(sm.state().stacks["shop"].active_revision, 2);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);
    }

    #[test]
    fn unhealthy_replacement_triggers_auto_rollback_with_logs_and_exit_code() {
        let mut sm = InMemoryStateMachine::new(1);
        sm.apply(1_000, Command::UpsertNode(worker("km-a", &[], Vec::new())))
            .unwrap();

        sm.apply(
            1_000,
            Command::DeployStack {
                idempotency_key: "v1".to_owned(),
                expected_revision: None,
                spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:1.0", 1)),
            },
        )
        .unwrap();
        let v1_task = sm.state().tasks.values().next().unwrap().clone();
        sm.apply(
            2_000,
            Command::ReportObservation {
                machine_id: "km-a".to_owned(),
                observation: TaskObservation {
                    task_id: v1_task.task_id.clone(),
                    attempt_id: v1_task.attempt_id.clone(),
                    generation: v1_task.generation,
                    container_id: Some("c1".to_owned()),
                    mesh_ip: Some("10.44.0.11".to_owned()),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                },
            },
        )
        .unwrap();
        sm.apply(
            2_100,
            Command::AckRouteGeneration {
                route_generation: 1,
            },
        )
        .unwrap();

        sm.apply(
            3_000,
            Command::DeployStack {
                idempotency_key: "v2-bad".to_owned(),
                expected_revision: Some(1),
                spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:2.0-bad", 1)),
            },
        )
        .unwrap();
        let v2_task = sm
            .state()
            .tasks
            .values()
            .find(|t| t.revision == 2)
            .unwrap()
            .clone();

        let rb_effs = sm
            .apply(
                4_000,
                Command::ReportObservation {
                    machine_id: "km-a".to_owned(),
                    observation: TaskObservation {
                        task_id: v2_task.task_id,
                        attempt_id: v2_task.attempt_id,
                        generation: v2_task.generation,
                        container_id: Some("c2".to_owned()),
                        mesh_ip: None,
                        state: TaskState::Failed,
                        health: HealthState::Unhealthy,
                        exit_code: Some(137),
                        oom_killed: true,
                        error: Some("container OOMKilled".to_owned()),
                        last_logs: vec![
                            "fatal: out of memory".to_owned(),
                            "password=supersecret".to_owned(),
                        ],
                    },
                },
            )
            .unwrap();

        assert_eq!(sm.state().stacks["shop"].active_revision, 1);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::RolledBack);
        let rb_event = rb_effs
            .iter()
            .find_map(|e| match e {
                Effect::EmitEvent(ev) if ev.kind == EventKind::AutoRollback => Some(ev),
                _ => None,
            })
            .expect("auto rollback event emitted");
        assert_eq!(rb_event.exit_code, Some(137));
        assert_eq!(
            rb_event.last_logs,
            vec![
                "fatal: out of memory".to_owned(),
                "password=[REDACTED]".to_owned(),
            ]
        );
        assert_eq!(sm.state().tasks[&v1_task.task_id].state, TaskState::Running);
    }

    #[test]
    fn exclusive_hook_free_gpu_reservation_blocks_double_booking_and_all_alias() {
        let mut sm = InMemoryStateMachine::new(1);
        let gpu_node = worker(
            "km-gpu-1",
            &[("pool", "gpu")],
            vec![
                GpuDevice {
                    physical_id: "0000:01:00.0".to_owned(),
                    cdi_id: "nvidia.com/gpu=hooked".to_owned(),
                    vendor: GpuVendor::Nvidia,
                    model: "NVIDIA RTX 6000 Ada".to_owned(),
                    vram_mib: Some(49_140),
                    hooks_free: false,
                    vfio_bound: false,
                },
                // Aggregate alias sorting before "gpu0" must be explicitly ignored.
                GpuDevice {
                    physical_id: "0000:02:00.0".to_owned(),
                    cdi_id: "nvidia.com/gpu=all".to_owned(),
                    vendor: GpuVendor::Nvidia,
                    model: "NVIDIA RTX 6000 Ada".to_owned(),
                    vram_mib: Some(49_140),
                    hooks_free: true,
                    vfio_bound: false,
                },
                GpuDevice {
                    physical_id: "0000:02:00.0".to_owned(),
                    cdi_id: "nvidia.com/gpu=gpu0".to_owned(),
                    vendor: GpuVendor::Nvidia,
                    model: "NVIDIA RTX 6000 Ada".to_owned(),
                    vram_mib: Some(49_140),
                    hooks_free: true,
                    vfio_bound: false,
                },
            ],
        );
        sm.apply(1_000, Command::UpsertNode(gpu_node)).unwrap();

        let mut inf = api_service("ghcr.io/shop/llm:1.0", 1);
        inf.domains.clear();
        inf.scale = None;
        inf.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: None,
            min_vram_mib: Some(24_576),
            count: 1,
        });

        let effs = sm
            .apply(
                1_000,
                Command::DeployStack {
                    idempotency_key: "gpu-1".to_owned(),
                    expected_revision: None,
                    spec: stack_with("llm-a", "infer", inf.clone()),
                },
            )
            .unwrap();
        let assigned_devs = effs
            .iter()
            .find_map(|e| match e {
                Effect::DispatchAssignment { assignment, .. } => Some(assignment.devices.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(assigned_devs, vec!["nvidia.com/gpu=gpu0".to_owned()]);

        let err = sm
            .apply(
                1_500,
                Command::DeployStack {
                    idempotency_key: "gpu-2".to_owned(),
                    expected_revision: None,
                    spec: stack_with("llm-b", "infer", inf),
                },
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::InsufficientCapacity { .. }));
    }

    #[test]
    fn stateful_service_is_fenced_and_never_rescheduled_on_partition() {
        let mut sm = InMemoryStateMachine::new(1);
        sm.apply(1_000, Command::UpsertNode(worker("km-db", &[], Vec::new())))
            .unwrap();
        sm.apply(
            1_000,
            Command::UpsertNode(worker("km-other", &[], Vec::new())),
        )
        .unwrap();

        let mut db = api_service("postgres:17", 1);
        db.domains.clear();
        db.scale = None;
        db.placement.node = Some("km-db".to_owned());
        db.update.order = UpdateOrder::StopFirst;
        db.volumes.push(VolumeMount {
            volume: "pgdata".to_owned(),
            target: "/var/lib/postgresql/data".to_owned(),
            read_only: false,
        });
        let mut stack = stack_with("dbstack", "db", db);
        stack.volumes.insert("pgdata".to_owned());

        sm.apply(
            1_000,
            Command::DeployStack {
                idempotency_key: "db-1".to_owned(),
                expected_revision: None,
                spec: stack,
            },
        )
        .unwrap();

        let mut other = worker("km-other", &[], Vec::new());
        other.lease_expires_at_ms = 120_000;
        sm.apply(50_000, Command::UpsertNode(other)).unwrap();

        let tick_effs = sm.apply(61_000, Command::Tick).unwrap();
        assert!(
            !tick_effs
                .iter()
                .any(|e| matches!(e, Effect::DispatchAssignment { .. })),
            "stateful pinned volume task must NEVER be rescheduled onto another node"
        );
        assert!(tick_effs.iter().any(|e| matches!(
            e,
            Effect::EmitEvent(ev) if ev.kind == EventKind::NodeFenced
        )));
    }

    #[test]
    fn enforces_scale_bounds_revision_conflict_and_snapshot_roundtrip() {
        let mut sm = InMemoryStateMachine::new(1);
        sm.apply(1_000, Command::UpsertNode(worker("km-a", &[], Vec::new())))
            .unwrap();
        sm.apply(
            1_000,
            Command::PutSecret {
                name: "db-pass".to_owned(),
                digest: digest_hex('a'),
            },
        )
        .unwrap();

        let mut svc = api_service("ghcr.io/shop/api:1.0", 1);
        svc.secrets.push("db-pass".to_owned());
        let mut spec = stack_with("shop", "api", svc);
        spec.secrets.insert("db-pass".to_owned());

        sm.apply(
            1_000,
            Command::DeployStack {
                idempotency_key: "d1".to_owned(),
                expected_revision: None,
                spec: spec.clone(),
            },
        )
        .unwrap();

        let conflict = sm
            .apply(
                1_100,
                Command::DeployStack {
                    idempotency_key: "d2".to_owned(),
                    expected_revision: Some(99),
                    spec,
                },
            )
            .unwrap_err();
        assert!(matches!(conflict, ApplyError::RevisionConflict { .. }));

        let err = sm
            .apply(
                1_200,
                Command::ScaleService {
                    idempotency_key: "s1".to_owned(),
                    stack: "shop".to_owned(),
                    service: "api".to_owned(),
                    replicas: 10,
                },
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::ScaleOutOfBounds { .. }));

        let snap = sm.snapshot();
        let json = serde_json::to_string(&snap).unwrap();
        let mut restored_snap: ClusterSnapshot = serde_json::from_str(&json).unwrap();
        let restored = InMemoryStateMachine::try_from_snapshot(restored_snap.clone()).unwrap();
        assert_eq!(restored.state().epoch, 2);
        assert_eq!(restored.state().secrets["db-pass"].version, 1);

        // Incompatible protocol version must fail cleanly.
        restored_snap.protocol_version = 999;
        assert!(InMemoryStateMachine::try_from_snapshot(restored_snap).is_err());
    }

    #[test]
    fn stop_first_waits_for_old_stop_and_idempotency_replays_cleanly() {
        let mut sm = InMemoryStateMachine::new(1);
        sm.apply(1_000, Command::UpsertNode(worker("km-db", &[], Vec::new())))
            .unwrap();

        let mut db_v1 = api_service("postgres:16", 1);
        db_v1.domains.clear();
        db_v1.scale = None;
        db_v1.placement.node = Some("km-db".to_owned());
        db_v1.update.order = UpdateOrder::StopFirst;
        db_v1.volumes.push(VolumeMount {
            volume: "pgdata".to_owned(),
            target: "/var/lib/postgresql/data".to_owned(),
            read_only: false,
        });
        let mut s1 = stack_with("dbstack", "db", db_v1.clone());
        s1.volumes.insert("pgdata".to_owned());

        let first = sm
            .apply(
                1_000,
                Command::DeployStack {
                    idempotency_key: "same-key".to_owned(),
                    expected_revision: None,
                    spec: s1.clone(),
                },
            )
            .unwrap();
        assert!(!first.is_empty());

        let replay = sm
            .apply(
                1_100,
                Command::DeployStack {
                    idempotency_key: "same-key".to_owned(),
                    expected_revision: None,
                    spec: s1,
                },
            )
            .unwrap();
        assert!(replay.is_empty());
        assert_eq!(sm.state().tasks.len(), 1);

        let t1 = sm.state().tasks.values().next().unwrap().clone();
        sm.apply(
            1_500,
            Command::ReportObservation {
                machine_id: "km-db".to_owned(),
                observation: TaskObservation {
                    task_id: t1.task_id.clone(),
                    attempt_id: t1.attempt_id.clone(),
                    generation: t1.generation,
                    container_id: Some("pg1".to_owned()),
                    mesh_ip: Some("10.44.0.20".to_owned()),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                },
            },
        )
        .unwrap();

        let mut db_v2 = db_v1;
        db_v2.image = "postgres:17".to_owned();
        let mut s2 = stack_with("dbstack", "db", db_v2);
        s2.volumes.insert("pgdata".to_owned());

        let plan = compute_plan(sm.state().stacks.get("dbstack"), &s2).unwrap();
        assert_eq!(plan.services["db"], ServicePlanAction::Update);

        let upd = sm
            .apply(
                2_000,
                Command::DeployStack {
                    idempotency_key: "db-v2".to_owned(),
                    expected_revision: Some(1),
                    spec: s2,
                },
            )
            .unwrap();
        assert!(upd.iter().any(|e| matches!(e, Effect::StopTask { .. })));
        assert!(
            !upd.iter()
                .any(|e| matches!(e, Effect::DispatchAssignment { .. }))
        );

        let after_stop = sm
            .apply(
                2_500,
                Command::ReportObservation {
                    machine_id: "km-db".to_owned(),
                    observation: TaskObservation {
                        task_id: t1.task_id,
                        attempt_id: t1.attempt_id,
                        generation: t1.generation,
                        container_id: Some("pg1".to_owned()),
                        mesh_ip: None,
                        state: TaskState::Stopped,
                        health: HealthState::Unknown,
                        exit_code: Some(0),
                        oom_killed: false,
                        error: None,
                        last_logs: Vec::new(),
                    },
                },
            )
            .unwrap();
        assert!(after_stop.iter().any(|e| matches!(
            e,
            Effect::DispatchAssignment { assignment, .. } if assignment.revision == 2
        )));
    }

    #[test]
    fn scheduled_cron_job_fires_once_per_minute_and_honors_concurrency() {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = worker("km-a", &[], Vec::new());
        n.lease_expires_at_ms = 10_000_000;
        sm.apply(1_000, Command::UpsertNode(n)).unwrap();

        let mut job = api_service("ghcr.io/shop/backup:1.0", 0);
        job.domains.clear();
        job.scale = None;
        job.schedule = Some(ScheduleSpec {
            cron: "0 2 * * *".to_owned(),
            concurrency: ConcurrencyPolicy::Forbid,
        });
        sm.apply(
            1_000,
            Command::DeployStack {
                idempotency_key: "cron-1".to_owned(),
                expected_revision: None,
                spec: stack_with("ops", "backup", job),
            },
        )
        .unwrap();

        // 02:00 UTC = epoch minute 120 = 7_200_000 ms
        let t_due = 120 * 60_000;
        let e1 = sm.apply(t_due, Command::Tick).unwrap();
        assert_eq!(
            e1.iter()
                .filter(|e| matches!(e, Effect::DispatchAssignment { .. }))
                .count(),
            1
        );

        // Second Tick in the same UTC minute must NOT double-fire.
        let e2 = sm.apply(t_due + 15_000, Command::Tick).unwrap();
        assert!(
            !e2.iter()
                .any(|e| matches!(e, Effect::DispatchAssignment { .. }))
        );

        // Next day 02:00 UTC while first run is STILL active: Forbid skips overlap.
        let next_day = (120 + 24 * 60) * 60_000;
        let mut n2 = worker("km-a", &[], Vec::new());
        n2.lease_expires_at_ms = next_day + 120_000;
        sm.apply(next_day - 1_000, Command::UpsertNode(n2)).unwrap();
        let e3 = sm.apply(next_day, Command::Tick).unwrap();
        assert!(
            !e3.iter()
                .any(|e| matches!(e, Effect::DispatchAssignment { .. }))
        );

        // Clean exit of scheduled run does NOT respawn it immediately.
        let job_task = sm.state().tasks.values().next().unwrap().clone();
        let e4 = sm
            .apply(
                next_day + 5_000,
                Command::ReportObservation {
                    machine_id: "km-a".to_owned(),
                    observation: TaskObservation {
                        task_id: job_task.task_id,
                        attempt_id: job_task.attempt_id,
                        generation: job_task.generation,
                        container_id: Some("j1".to_owned()),
                        mesh_ip: None,
                        state: TaskState::Stopped,
                        health: HealthState::Unknown,
                        exit_code: Some(0),
                        oom_killed: false,
                        error: None,
                        last_logs: Vec::new(),
                    },
                },
            )
            .unwrap();
        assert!(
            !e4.iter()
                .any(|e| matches!(e, Effect::DispatchAssignment { .. }))
        );
    }
}
