use std::collections::{BTreeMap, BTreeSet};

use kiri_stacks_proto::{
    Assignment, DeploymentEvent, HealthState, NodeInfo, PublishedRoute, SecretRef, StackSpec,
    TaskObservation, TaskState, ValidationError, default_protocol_version,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default lease seconds attached to stateful assignments for worker fencing.
pub const DEFAULT_STATEFUL_LEASE_SECS: u32 = 30;

/// Maximum diagnostic log lines persisted per deployment event.
pub(crate) const MAX_EVENT_LOG_LINES: usize = 50;

/// Maximum UTF-8 bytes persisted per diagnostic log line or error string.
pub(crate) const MAX_EVENT_LINE_BYTES: usize = 512;

/// Maximum retained terminal (unlocked) task records in state snapshots.
pub(crate) const MAX_TERMINAL_TASKS: usize = 256;

/// Maximum retained idempotency records in state snapshots.
pub(crate) const MAX_IDEMPOTENCY_KEYS: usize = 4096;

/// Maximum historical revisions retained per stack (excluding active/previous/rolling).
pub(crate) const MAX_RETAINED_REVISIONS: usize = 20;

/// Maximum time a task may stay in `TaskState::Starting` (image pull / container creation)
/// before the rollout readiness watchdog considers it stalled.
pub(crate) const IMAGE_PULL_DEADLINE_MS: u64 = 300_000;

/// Minimum continuous healthy duration after the most recent steady-state failure before
/// crash-loop backoff resets back to zero.
pub(crate) const CRASH_BACKOFF_RESET_STABLE_MS: u64 = 30_000;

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
    /// Secret cannot be deleted while referenced by an existing stack revision or active task.
    #[error("secret {secret:?} is still referenced by stack {stack:?}")]
    SecretInUse {
        /// Secret name.
        secret: String,
        /// Referencing stack name.
        stack: String,
    },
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
    /// Delete an unreferenced secret from cluster metadata.
    DeleteSecret {
        /// Secret name.
        name: String,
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
    /// Exclusive host TCP ports reserved by this task on `machine_id`.
    #[serde(default)]
    pub reserved_ports: Vec<u16>,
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
