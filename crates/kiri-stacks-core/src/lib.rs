//! Deterministic scheduling, reconciliation, and rollout state machine for Kiri Stacks.
//!
//! Pure logic only: zero wall-clock reads, zero filesystem or network I/O, and
//! strictly deterministic tie-breaking (`BTreeMap` / `BTreeSet` ordered by IDs).
//! Phase 1 drives this inside `kiri-fleetd`'s SQLite transactions; Phase 2 can
//! plug Raft consensus underneath the exact same `StackStateMachine` trait.

use std::collections::{BTreeMap, BTreeSet};

use kiri_stacks_proto::{
    Assignment, DeploymentEvent, EventKind, FailureAction, GpuRequirement, HealthState, NodeInfo,
    PublishedRoute, RouteBackend, SecretRef, ServiceSpec, SpreadStrategy, StackSpec,
    TaskObservation, TaskState, UpdateOrder, ValidationError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default lease seconds attached to stateful assignments for worker fencing.
pub const DEFAULT_STATEFUL_LEASE_SECS: u32 = 30;

/// Error returned when a command cannot be applied to the state machine.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApplyError {
    /// Spec failed validation.
    #[error("validation failed: {0}")]
    Validation(#[from] ValidationError),
    /// Optimistic concurrency conflict (maps to HTTP 409).
    #[error("revision conflict for stack {stack:?}: expected {expected}, current is {current}")]
    RevisionConflict {
        /// Stack name.
        stack: String,
        /// Caller's expected revision.
        expected: u64,
        /// Authoritative current revision.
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
    #[error("cannot scale {stack}/{service} to {requested}: allowed bounds are {min}..={max} (or 0 to suspend)")]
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
    /// Mark a worker node cordoned or uncordoned.
    CordonNode {
        /// Fleet machine ID.
        machine_id: String,
        /// True to pause new scheduling onto this node.
        cordoned: bool,
    },
    /// Advance logical time to expire stale worker leases and fence lost tasks.
    Tick,
    /// Create or rotate a secret version (stores digest/version only, never plaintext).
    PutSecret {
        /// Secret name.
        name: String,
        /// Content digest (`sha256:...`).
        digest: String,
    },
    /// Deploy or update a declarative stack.
    DeployStack {
        /// Client idempotency key.
        idempotency_key: String,
        /// Optional optimistic concurrency revision check.
        expected_revision: Option<u64>,
        /// Target stack specification.
        spec: StackSpec,
    },
    /// Scale a single service manually within its configured bounds.
    ScaleService {
        /// Client idempotency key.
        idempotency_key: String,
        /// Stack name.
        stack: String,
        /// Service name.
        service: String,
        /// Desired replica count.
        replicas: u32,
    },
    /// Manually roll a stack back to a previous revision (defaults to `current - 1`).
    RollbackStack {
        /// Client idempotency key.
        idempotency_key: String,
        /// Stack name.
        stack: String,
        /// Optional explicit target revision.
        target_revision: Option<u64>,
    },
    /// Remove a stack and stop all its tasks.
    RemoveStack {
        /// Client idempotency key.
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
        /// Activated generation number.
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
    /// Transitioning from `previous_revision` to `target_revision`.
    RollingOut,
    /// Rollout paused due to failure with `FailureAction::Pause`.
    Paused,
    /// Automatically or manually rolled back to `active_revision`.
    RolledBack,
}

/// Persisted record for one deployed stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackRecord {
    /// Stack name.
    pub name: String,
    /// Latest committed revision number (starts at 1).
    pub active_revision: u64,
    /// Previous stable revision available for automatic rollback.
    pub previous_revision: Option<u64>,
    /// Revision currently being rolled out, if any.
    pub rolling_revision: Option<u64>,
    /// Current rollout status.
    pub status: RolloutStatus,
    /// Route generation that must be acknowledged before draining old start-first tasks.
    pub pending_route_generation: Option<u64>,
    /// Immutable history of specs keyed by revision number.
    pub revisions: BTreeMap<u64, StackSpec>,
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
    /// Stack revision this task belongs to.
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
    /// Whether this task holds a writable node-pinned persistent volume.
    pub stateful: bool,
    /// Latest observed lifecycle state.
    pub state: TaskState,
    /// Latest observed health state.
    pub health: HealthState,
    /// Observed container mesh IP address.
    pub mesh_ip: Option<String>,
    /// True once a stop command has been emitted for this task.
    pub stop_requested: bool,
}

impl TaskRecord {
    /// True if this task currently holds cluster compute/GPU reservations.
    pub fn holds_reservation(&self) -> bool {
        !matches!(
            self.state,
            TaskState::Stopped | TaskState::Failed | TaskState::Lost
        )
    }

    /// True if this task is ready to receive routed traffic.
    pub fn is_ready(&self, has_healthcheck: bool) -> bool {
        if self.state != TaskState::Running || self.stop_requested {
            return false;
        }
        if has_healthcheck {
            self.health == HealthState::Healthy
        } else {
            self.health != HealthState::Unhealthy
        }
    }
}

/// Secret metadata tracked by the manager (no plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMeta {
    /// Secret name.
    pub name: String,
    /// Monotonically increasing version.
    pub version: u64,
    /// Content digest (`sha256:...`).
    pub digest: String,
}

/// Complete serializable snapshot of the state machine for restart/Raft recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSnapshot {
    /// Monotonic manager epoch for split-brain fencing.
    pub epoch: u64,
    /// Next task sequence ID.
    pub next_task_seq: u64,
    /// Next assignment generation.
    pub next_generation: u64,
    /// Latest published route generation.
    pub route_generation: u64,
    /// Latest acknowledged route generation from `kiri-edge`.
    pub acked_route_generation: u64,
    /// Registered worker nodes keyed by `machine_id`.
    pub nodes: BTreeMap<String, NodeInfo>,
    /// Secret metadata keyed by secret name.
    pub secrets: BTreeMap<String, SecretMeta>,
    /// Stacks keyed by stack name.
    pub stacks: BTreeMap<String, StackRecord>,
    /// Tasks keyed by `task_id`.
    pub tasks: BTreeMap<String, TaskRecord>,
    /// Applied idempotency keys.
    pub idempotency_keys: BTreeSet<String>,
}

/// Preview diff produced by [`compute_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackPlan {
    /// Stack name.
    pub stack: String,
    /// Current revision (0 if new stack).
    pub current_revision: u64,
    /// Proposed next revision.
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
pub fn compute_plan(current: Option<&StackRecord>, proposed: &StackSpec) -> Result<StackPlan, ValidationError> {
    proposed.validate()?;
    let (cur_rev, cur_spec) = match current {
        Some(rec) => (rec.active_revision, rec.revisions.get(&rec.active_revision)),
        None => (0, None),
    };

    let mut services = BTreeMap::new();
    for (name, new_svc) in &proposed.services {
        let action = match cur_spec.and_then(|s| s.services.get(name)) {
            None => ServicePlanAction::Create,
            Some(old_svc) if old_svc == new_svc => ServicePlanAction::Noop,
            Some(old_svc) => {
                let mut old_without_replicas = old_svc.clone();
                old_without_replicas.replicas = new_svc.replicas;
                if &old_without_replicas == new_svc {
                    ServicePlanAction::Scale
                } else {
                    ServicePlanAction::Update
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
        next_revision: cur_rev + 1,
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
                epoch: epoch.max(1),
                next_task_seq: 1,
                next_generation: 1,
                route_generation: 0,
                acked_route_generation: 0,
                nodes: BTreeMap::new(),
                secrets: BTreeMap::new(),
                stacks: BTreeMap::new(),
                tasks: BTreeMap::new(),
                idempotency_keys: BTreeSet::new(),
            },
        }
    }

    /// Restores a state machine from a persisted [`ClusterSnapshot`], incrementing `epoch`.
    pub fn from_snapshot(mut snapshot: ClusterSnapshot) -> Self {
        snapshot.epoch = snapshot.epoch.saturating_add(1);
        Self { state: snapshot }
    }

    /// Returns a read-only view of the current state.
    pub fn state(&self) -> &ClusterSnapshot {
        &self.state
    }

    fn resolve_secrets(&self, names: &[String]) -> Result<Vec<SecretRef>, ApplyError> {
        let mut refs = Vec::with_capacity(names.len());
        for name in names {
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
        Ok(refs)
    }

    fn used_resources(&self, machine_id: &str) -> (u32, u64, BTreeSet<String>) {
        let mut cpu = 0u32;
        let mut mem = 0u64;
        let mut gpus = BTreeSet::new();
        for task in self.state.tasks.values() {
            if task.machine_id == machine_id && task.holds_reservation() {
                cpu = cpu.saturating_add(task.cpu_millicores);
                mem = mem.saturating_add(task.memory_mib);
                for g in &task.gpu_physical_ids {
                    gpus.insert(g.clone());
                }
            }
        }
        (cpu, mem, gpus)
    }

    fn select_gpus(
        node: &NodeInfo,
        req: &GpuRequirement,
        reserved: &BTreeSet<String>,
    ) -> Option<(Vec<String>, Vec<String>)> {
        let mut seen_physical = BTreeSet::new();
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
            if !dev.hooks_free || dev.vfio_bound {
                continue;
            }
            if dev.vendor != req.vendor {
                continue;
            }
            if let Some(model) = &req.model
                && dev.model != *model
            {
                continue;
            }
            if let Some(min_vram) = req.min_vram_mib {
                match dev.vram_mib {
                    Some(v) if v >= min_vram => {}
                    _ => continue,
                }
            }
            if reserved.contains(&dev.physical_id) || !seen_physical.insert(dev.physical_id.clone()) {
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

    fn choose_node(
        &self,
        now_ms: u64,
        stack: &str,
        service: &str,
        spec: &ServiceSpec,
        existing_counts_by_node: &BTreeMap<String, usize>,
        existing_counts_by_label: &BTreeMap<String, usize>,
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
            if !node.approved || !node.healthy || node.cordoned || node.lease_expires_at_ms <= now_ms {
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

            let (used_cpu, used_mem, reserved_gpus) = self.used_resources(&node.machine_id);
            if used_cpu.saturating_add(req_cpu) > node.cpu_millicores_total {
                continue;
            }
            if used_mem.saturating_add(req_mem) > node.memory_mib_total {
                continue;
            }

            let (phys_gpus, cdi_gpus) = if let Some(gpu_req) = &spec.gpu {
                match Self::select_gpus(node, gpu_req, &reserved_gpus) {
                    Some(pair) => pair,
                    None => continue,
                }
            } else {
                (Vec::new(), Vec::new())
            };

            let node_count = *existing_counts_by_node.get(&node.machine_id).unwrap_or(&0);
            let spread_score = match &spec.placement.spread {
                Some(SpreadStrategy::Label { key }) => node
                    .labels
                    .get(key)
                    .and_then(|v| existing_counts_by_label.get(v))
                    .copied()
                    .unwrap_or(0),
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

    fn spawn_task(
        &mut self,
        now_ms: u64,
        stack: &str,
        service: &str,
        revision: u64,
        spec: &ServiceSpec,
        effects: &mut Vec<Effect>,
    ) -> Result<(), ApplyError> {
        let secrets = self.resolve_secrets(&spec.secrets)?;

        let mut counts_by_node: BTreeMap<String, usize> = BTreeMap::new();
        let mut counts_by_label: BTreeMap<String, usize> = BTreeMap::new();
        for t in self.state.tasks.values() {
            if t.stack == stack && t.service == service && t.revision == revision && t.holds_reservation() {
                *counts_by_node.entry(t.machine_id.clone()).or_insert(0) += 1;
                if let Some(SpreadStrategy::Label { key }) = &spec.placement.spread
                    && let Some(node) = self.state.nodes.get(&t.machine_id)
                    && let Some(val) = node.labels.get(key)
                {
                    *counts_by_label.entry(val.clone()).or_insert(0) += 1;
                }
            }
        }

        let (machine_id, gpu_physical_ids, gpu_cdi_ids) =
            self.choose_node(now_ms, stack, service, spec, &counts_by_node, &counts_by_label)?;

        let seq = self.state.next_task_seq;
        self.state.next_task_seq += 1;
        let generation = self.state.next_generation;
        self.state.next_generation += 1;

        let task_id = format!("{stack}-{service}-r{revision}-{seq}");
        let attempt_id = format!("{task_id}-a1");
        let stateful = spec.has_writable_volume();

        let assignment = Assignment {
            task_id: task_id.clone(),
            attempt_id: attempt_id.clone(),
            stack: stack.to_owned(),
            service: service.to_owned(),
            revision,
            generation,
            epoch: self.state.epoch,
            spec: spec.clone(),
            devices: gpu_cdi_ids.clone(),
            secrets,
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
            stateful,
            state: TaskState::Assigned,
            health: HealthState::Unknown,
            mesh_ip: None,
            stop_requested: false,
        };

        self.state.tasks.insert(task_id, record);
        effects.push(Effect::DispatchAssignment {
            machine_id,
            assignment: Box::new(assignment),
        });
        Ok(())
    }

    fn emit_stop_for_tasks(
        &mut self,
        task_ids: &[String],
        drain_timeout_secs: u32,
        effects: &mut Vec<Effect>,
    ) {
        for id in task_ids {
            if let Some(task) = self.state.tasks.get_mut(id)
                && task.holds_reservation()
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
    }

    fn build_published_routes(&self) -> Vec<PublishedRoute> {
        let mut routes = Vec::new();
        for stack in self.state.stacks.values() {
            // During rollout, once all target-revision tasks for a service are ready, route to
            // the target revision; otherwise continue routing to active_revision.
            let target_rev = stack.rolling_revision.unwrap_or(stack.active_revision);
            let Some(active_spec) = stack.revisions.get(&stack.active_revision) else {
                continue;
            };
            let routing_spec = stack
                .revisions
                .get(&target_rev)
                .unwrap_or(active_spec);

            for (svc_name, svc_spec) in &routing_spec.services {
                if svc_spec.domains.is_empty() {
                    continue;
                }
                let has_hc = svc_spec.healthcheck.is_some();

                let mut target_ready: Vec<&TaskRecord> = self
                    .state
                    .tasks
                    .values()
                    .filter(|t| {
                        t.stack == stack.name
                            && t.service == *svc_name
                            && t.revision == target_rev
                            && t.is_ready(has_hc)
                    })
                    .collect();

                let chosen_tasks: Vec<&TaskRecord> =
                    if target_ready.len() >= svc_spec.replicas as usize && svc_spec.replicas > 0 {
                        target_ready.sort_by(|a, b| a.task_id.cmp(&b.task_id));
                        target_ready
                    } else {
                        let mut fallback: Vec<&TaskRecord> = self
                            .state
                            .tasks
                            .values()
                            .filter(|t| {
                                t.stack == stack.name
                                    && t.service == *svc_name
                                    && t.revision == stack.active_revision
                                    && t.is_ready(
                                        active_spec
                                            .services
                                            .get(svc_name)
                                            .is_some_and(|s| s.healthcheck.is_some()),
                                    )
                            })
                            .collect();
                        fallback.sort_by(|a, b| a.task_id.cmp(&b.task_id));
                        fallback
                    };

                for domain in &svc_spec.domains {
                    let backends = chosen_tasks
                        .iter()
                        .map(|t| RouteBackend {
                            task_id: t.task_id.clone(),
                            machine_id: t.machine_id.clone(),
                            address: t
                                .mesh_ip
                                .clone()
                                .unwrap_or_else(|| format!("node:{}", t.machine_id)),
                            port: domain.port,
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

    fn publish_routes(&mut self, now_ms: u64, stack_name: &str, revision: u64, effects: &mut Vec<Effect>) -> u64 {
        self.state.route_generation += 1;
        let generation = self.state.route_generation;
        let routes = self.build_published_routes();
        effects.push(Effect::PublishRouteGeneration {
            generation,
            routes,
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
        generation
    }

    fn reconcile_stack_rollout(&mut self, now_ms: u64, stack_name: &str, effects: &mut Vec<Effect>) -> Result<(), ApplyError> {
        let Some(stack) = self.state.stacks.get(stack_name).cloned() else {
            return Ok(());
        };
        let Some(target_rev) = stack.rolling_revision else {
            return Ok(());
        };
        if stack.status != RolloutStatus::RollingOut {
            return Ok(());
        }
        let Some(target_spec) = stack.revisions.get(&target_rev).cloned() else {
            return Ok(());
        };

        // For StopFirst services: once old tasks have stopped, spawn replacements.
        for (svc_name, svc_spec) in &target_spec.services {
            if svc_spec.schedule.is_some() || svc_spec.replicas == 0 {
                continue;
            }
            if svc_spec.update.order == UpdateOrder::StopFirst {
                let old_active = self.state.tasks.values().any(|t| {
                    t.stack == stack_name
                        && t.service == *svc_name
                        && t.revision != target_rev
                        && t.holds_reservation()
                });
                let new_active = self
                    .state
                    .tasks
                    .values()
                    .filter(|t| {
                        t.stack == stack_name
                            && t.service == *svc_name
                            && t.revision == target_rev
                            && t.holds_reservation()
                    })
                    .count();
                if !old_active && new_active < svc_spec.replicas as usize {
                    for _ in new_active..svc_spec.replicas as usize {
                        self.spawn_task(now_ms, stack_name, svc_name, target_rev, svc_spec, effects)?;
                    }
                }
            }
        }

        // Check if every non-scheduled service has all desired target_rev tasks ready.
        let mut all_ready = true;
        for (svc_name, svc_spec) in &target_spec.services {
            if svc_spec.schedule.is_some() {
                continue;
            }
            let has_hc = svc_spec.healthcheck.is_some();
            let ready_count = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.service == *svc_name
                        && t.revision == target_rev
                        && t.is_ready(has_hc)
                })
                .count();
            if ready_count < svc_spec.replicas as usize {
                all_ready = false;
                break;
            }
        }

        if !all_ready {
            return Ok(());
        }

        let has_domains = target_spec.services.values().any(|s| !s.domains.is_empty());
        if has_domains {
            match stack.pending_route_generation {
                None => {
                    let generation = self.publish_routes(now_ms, stack_name, target_rev, effects);
                    if let Some(rec) = self.state.stacks.get_mut(stack_name) {
                        rec.pending_route_generation = Some(generation);
                    }
                    // Wait for AckRouteGeneration before stopping old tasks.
                    return Ok(());
                }
                Some(pending_gen) if self.state.acked_route_generation < pending_gen => {
                    return Ok(());
                }
                Some(_) => {}
            }
        }

        // Route generation acknowledged (or no public domains): stop old revision tasks & finalize.
        let old_task_ids: Vec<(String, u32)> = self
            .state
            .tasks
            .values()
            .filter(|t| t.stack == stack_name && t.revision != target_rev && t.holds_reservation() && !t.stop_requested)
            .map(|t| {
                let drain = target_spec
                    .services
                    .get(&t.service)
                    .map_or(30, |s| s.update.drain_timeout_secs);
                (t.task_id.clone(), drain)
            })
            .collect();

        for (id, drain) in old_task_ids {
            self.emit_stop_for_tasks(&[id], drain, effects);
        }

        if let Some(rec) = self.state.stacks.get_mut(stack_name) {
            if rec.active_revision != target_rev {
                rec.previous_revision = Some(rec.active_revision);
                rec.active_revision = target_rev;
            }
            rec.rolling_revision = None;
            rec.pending_route_generation = None;
            rec.status = RolloutStatus::Steady;
        }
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
        let failure_action = stack
            .revisions
            .get(&failed_rev)
            .and_then(|s| s.services.get(failed_service))
            .map_or(FailureAction::Rollback, |s| s.update.failure_action);

        if failure_action == FailureAction::Pause {
            if let Some(rec) = self.state.stacks.get_mut(stack_name) {
                rec.status = RolloutStatus::Paused;
            }
            effects.push(Effect::EmitEvent(DeploymentEvent {
                timestamp_ms: now_ms,
                stack: stack_name.to_owned(),
                service: Some(failed_service.to_owned()),
                revision: failed_rev,
                kind: EventKind::RolloutPaused,
                message: obs
                    .error
                    .clone()
                    .unwrap_or_else(|| "replacement failed; rollout paused".to_owned()),
                exit_code: obs.exit_code,
                last_logs: obs.last_logs.clone(),
            }));
            return;
        }

        // Stop any other tasks from the failed revision.
        let failed_ids: Vec<String> = self
            .state
            .tasks
            .values()
            .filter(|t| t.stack == stack_name && t.revision == failed_rev && t.holds_reservation())
            .map(|t| t.task_id.clone())
            .collect();
        self.emit_stop_for_tasks(&failed_ids, 5, effects);

        let fallback_rev = stack.active_revision;
        if let Some(rec) = self.state.stacks.get_mut(stack_name) {
            rec.rolling_revision = None;
            rec.pending_route_generation = None;
            rec.status = RolloutStatus::RolledBack;
        }

        // If a StopFirst service had already stopped its previous revision task, restart it.
        if let Some(fallback_spec) = stack.revisions.get(&fallback_rev).cloned() {
            for (svc_name, svc_spec) in &fallback_spec.services {
                if svc_spec.schedule.is_some() {
                    continue;
                }
                let alive = self
                    .state
                    .tasks
                    .values()
                    .filter(|t| {
                        t.stack == stack_name
                            && t.service == *svc_name
                            && t.revision == fallback_rev
                            && t.holds_reservation()
                    })
                    .count();
                for _ in alive..svc_spec.replicas as usize {
                    let _ = self.spawn_task(now_ms, stack_name, svc_name, fallback_rev, svc_spec, effects);
                }
            }
        }

        effects.push(Effect::EmitEvent(DeploymentEvent {
            timestamp_ms: now_ms,
            stack: stack_name.to_owned(),
            service: Some(failed_service.to_owned()),
            revision: fallback_rev,
            kind: EventKind::AutoRollback,
            message: format!(
                "revision {failed_rev} failed on {failed_service} ({}); reverted to revision {fallback_rev}",
                obs.error.as_deref().unwrap_or(if obs.oom_killed {
                    "OOMKilled"
                } else {
                    "unhealthy or exited"
                })
            ),
            exit_code: obs.exit_code,
            last_logs: obs.last_logs.clone(),
        }));
    }
}

impl StackStateMachine for InMemoryStateMachine {
    fn apply(&mut self, now_ms: u64, command: Command) -> Result<Vec<Effect>, ApplyError> {
        let mut effects = Vec::new();

        match command {
            Command::UpsertNode(node) => {
                self.state.nodes.insert(node.machine_id.clone(), node);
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
            }

            Command::Tick => {
                let expired_nodes: Vec<String> = self
                    .state
                    .nodes
                    .values()
                    .filter(|n| n.healthy && n.lease_expires_at_ms <= now_ms)
                    .map(|n| n.machine_id.clone())
                    .collect();

                for machine_id in expired_nodes {
                    if let Some(n) = self.state.nodes.get_mut(&machine_id) {
                        n.healthy = false;
                    }
                    let affected: Vec<(String, String, u64, bool)> = self
                        .state
                        .tasks
                        .values_mut()
                        .filter(|t| t.machine_id == machine_id && t.holds_reservation())
                        .map(|t| {
                            t.state = TaskState::Lost;
                            (t.stack.clone(), t.service.clone(), t.revision, t.stateful)
                        })
                        .collect();

                    let mut touched_stacks = BTreeSet::new();
                    for (stack, service, rev, stateful) in affected {
                        touched_stacks.insert((stack.clone(), rev));
                        effects.push(Effect::EmitEvent(DeploymentEvent {
                            timestamp_ms: now_ms,
                            stack: stack.clone(),
                            service: Some(service.clone()),
                            revision: rev,
                            kind: EventKind::NodeFenced,
                            message: if stateful {
                                format!(
                                    "node {machine_id} lease expired; stateful task fenced and NOT rescheduled to prevent split-brain"
                                )
                            } else {
                                format!("node {machine_id} lease expired; rescheduling stateless replica")
                            },
                            exit_code: None,
                            last_logs: Vec::new(),
                        }));

                        // Stateless tasks reschedule automatically; stateful tasks stay fenced!
                        if !stateful
                            && let Some(stack_rec) = self.state.stacks.get(&stack).cloned()
                            && (stack_rec.active_revision == rev || stack_rec.rolling_revision == Some(rev))
                            && let Some(svc_spec) =
                                stack_rec.revisions.get(&rev).and_then(|s| s.services.get(&service))
                        {
                            let _ = self.spawn_task(now_ms, &stack, &service, rev, svc_spec, &mut effects);
                        }
                    }

                    for (stack, rev) in touched_stacks {
                        if self
                            .state
                            .stacks
                            .get(&stack)
                            .and_then(|s| s.revisions.get(&rev))
                            .is_some_and(|spec| spec.services.values().any(|svc| !svc.domains.is_empty()))
                        {
                            self.publish_routes(now_ms, &stack, rev, &mut effects);
                        }
                    }
                }
            }

            Command::PutSecret { name, digest } => {
                kiri_stacks_proto::validate_name("secret", &name)?;
                let next_ver = self
                    .state
                    .secrets
                    .get(&name)
                    .map_or(1, |m| m.version + 1);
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
                if self.state.idempotency_keys.contains(&idempotency_key) {
                    return Ok(Vec::new());
                }
                spec.validate()?;

                // Validate all referenced secrets exist up front (atomic pre-check).
                for svc in spec.services.values() {
                    let _ = self.resolve_secrets(&svc.secrets)?;
                }

                let existing = self.state.stacks.get(&spec.name).cloned();
                let current_rev = existing.as_ref().map_or(0, |s| s.active_revision);
                if let Some(exp) = expected_revision
                    && exp != current_rev
                {
                    return Err(ApplyError::RevisionConflict {
                        stack: spec.name.clone(),
                        expected: exp,
                        current: current_rev,
                    });
                }

                let next_rev = existing
                    .as_ref()
                    .map_or(1, |s| s.revisions.keys().next_back().copied().unwrap_or(0) + 1);

                // Clone state for atomic rollback if capacity scheduling fails partway through.
                let backup = self.state.clone();
                let deploy_result: Result<(), ApplyError> = (|| {
                    let mut revisions = existing
                        .as_ref()
                        .map_or_else(BTreeMap::new, |s| s.revisions.clone());
                    revisions.insert(next_rev, spec.clone());

                    let is_initial = existing.is_none();
                    let stack_record = StackRecord {
                        name: spec.name.clone(),
                        active_revision: if is_initial { next_rev } else { current_rev },
                        previous_revision: existing.as_ref().and_then(|s| s.previous_revision),
                        rolling_revision: Some(next_rev),
                        status: RolloutStatus::RollingOut,
                        pending_route_generation: None,
                        revisions,
                    };
                    self.state.stacks.insert(spec.name.clone(), stack_record);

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

                    for (svc_name, svc_spec) in &spec.services {
                        if svc_spec.schedule.is_some() || svc_spec.replicas == 0 {
                            continue;
                        }
                        if !is_initial && svc_spec.update.order == UpdateOrder::StopFirst {
                            let old_ids: Vec<String> = self
                                .state
                                .tasks
                                .values()
                                .filter(|t| {
                                    t.stack == spec.name
                                        && t.service == *svc_name
                                        && t.revision != next_rev
                                        && t.holds_reservation()
                                })
                                .map(|t| t.task_id.clone())
                                .collect();
                            if !old_ids.is_empty() {
                                self.emit_stop_for_tasks(
                                    &old_ids,
                                    svc_spec.update.drain_timeout_secs,
                                    &mut effects,
                                );
                                continue;
                            }
                        }

                        for _ in 0..svc_spec.replicas {
                            self.spawn_task(now_ms, &spec.name, svc_name, next_rev, svc_spec, &mut effects)?;
                        }
                    }

                    // If all services have 0 replicas (suspended or scheduled-only), converge now.
                    self.reconcile_stack_rollout(now_ms, &spec.name, &mut effects)?;
                    Ok(())
                })();

                if let Err(err) = deploy_result {
                    self.state = backup;
                    return Err(err);
                }

                self.state.idempotency_keys.insert(idempotency_key);
            }

            Command::ScaleService {
                idempotency_key,
                stack,
                service,
                replicas,
            } => {
                if self.state.idempotency_keys.contains(&idempotency_key) {
                    return Ok(Vec::new());
                }
                let stack_rec = self
                    .state
                    .stacks
                    .get(&stack)
                    .cloned()
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                let rev = stack_rec.active_revision;
                let mut spec = stack_rec
                    .revisions
                    .get(&rev)
                    .cloned()
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                let svc_spec = spec
                    .services
                    .get_mut(&service)
                    .ok_or_else(|| ApplyError::ServiceNotFound {
                        stack: stack.clone(),
                        service: service.clone(),
                    })?;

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
                        message: "services with writable persistent volumes cannot exceed 1 replica"
                            .to_owned(),
                    }));
                }

                svc_spec.replicas = replicas;
                let updated_svc = svc_spec.clone();
                let backup = self.state.clone();

                let scale_result: Result<(), ApplyError> = (|| {
                    if let Some(rec) = self.state.stacks.get_mut(&stack) {
                        rec.revisions.insert(rev, spec.clone());
                    }

                    let mut active_ids: Vec<String> = self
                        .state
                        .tasks
                        .values()
                        .filter(|t| {
                            t.stack == stack
                                && t.service == service
                                && t.revision == rev
                                && t.holds_reservation()
                                && !t.stop_requested
                        })
                        .map(|t| t.task_id.clone())
                        .collect();
                    active_ids.sort();

                    let current_count = active_ids.len() as u32;
                    if replicas > current_count {
                        for _ in current_count..replicas {
                            self.spawn_task(now_ms, &stack, &service, rev, &updated_svc, &mut effects)?;
                        }
                    } else if replicas < current_count {
                        let to_stop: Vec<String> = active_ids
                            .into_iter()
                            .skip(replicas as usize)
                            .collect();
                        self.emit_stop_for_tasks(
                            &to_stop,
                            updated_svc.update.drain_timeout_secs,
                            &mut effects,
                        );
                        if !updated_svc.domains.is_empty() {
                            self.publish_routes(now_ms, &stack, rev, &mut effects);
                        }
                    }

                    effects.push(Effect::EmitEvent(DeploymentEvent {
                        timestamp_ms: now_ms,
                        stack: stack.clone(),
                        service: Some(service.clone()),
                        revision: rev,
                        kind: EventKind::ServiceScaled,
                        message: format!("scaled {stack}/{service} to {replicas} replica(s)"),
                        exit_code: None,
                        last_logs: Vec::new(),
                    }));
                    Ok(())
                })();

                if let Err(err) = scale_result {
                    self.state = backup;
                    return Err(err);
                }
                self.state.idempotency_keys.insert(idempotency_key);
            }

            Command::RollbackStack {
                idempotency_key,
                stack,
                target_revision,
            } => {
                if self.state.idempotency_keys.contains(&idempotency_key) {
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

                let next_rev = stack_rec.revisions.keys().next_back().copied().unwrap_or(0) + 1;
                let mut deploy_effects = self.apply(
                    now_ms,
                    Command::DeployStack {
                        idempotency_key: format!("rollback-internal:{idempotency_key}"),
                        expected_revision: Some(stack_rec.active_revision),
                        spec: target_spec,
                    },
                )?;
                effects.append(&mut deploy_effects);
                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    stack,
                    service: None,
                    revision: next_rev,
                    kind: EventKind::ManualRollback,
                    message: format!("manual rollback from revision {} to spec of revision {target} (new revision {next_rev})", stack_rec.active_revision),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
                self.state.idempotency_keys.insert(idempotency_key);
            }

            Command::RemoveStack {
                idempotency_key,
                stack,
            } => {
                if self.state.idempotency_keys.contains(&idempotency_key) {
                    return Ok(Vec::new());
                }
                let removed = self
                    .state
                    .stacks
                    .remove(&stack)
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                let ids: Vec<String> = self
                    .state
                    .tasks
                    .values()
                    .filter(|t| t.stack == stack && t.holds_reservation())
                    .map(|t| t.task_id.clone())
                    .collect();
                self.emit_stop_for_tasks(&ids, 30, &mut effects);
                self.publish_routes(now_ms, &stack, removed.active_revision, &mut effects);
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
                self.state.idempotency_keys.insert(idempotency_key);
            }

            Command::ReportObservation {
                machine_id,
                observation,
            } => {
                let Some(task) = self.state.tasks.get_mut(&observation.task_id) else {
                    return Ok(Vec::new());
                };
                // Fence stale worker observations from mismatched nodes, attempts, or generations.
                if task.machine_id != machine_id
                    || task.attempt_id != observation.attempt_id
                    || observation.generation < task.generation
                {
                    return Ok(Vec::new());
                }

                let prev_state = task.state;
                task.state = observation.state;
                task.health = observation.health;
                if observation.mesh_ip.is_some() {
                    task.mesh_ip = observation.mesh_ip.clone();
                }

                let stack_name = task.stack.clone();
                let svc_name = task.service.clone();
                let task_rev = task.revision;
                let stop_requested = task.stop_requested;
                let stateful = task.stateful;

                let is_failure = !stop_requested
                    && (observation.state == TaskState::Failed
                        || observation.oom_killed
                        || (observation.state == TaskState::Running
                            && observation.health == HealthState::Unhealthy));

                let is_rolling_target = self
                    .state
                    .stacks
                    .get(&stack_name)
                    .is_some_and(|s| s.status == RolloutStatus::RollingOut && s.rolling_revision == Some(task_rev));

                if is_failure && is_rolling_target {
                    self.trigger_auto_rollback(
                        now_ms,
                        &stack_name,
                        &svc_name,
                        task_rev,
                        &observation,
                        &mut effects,
                    );
                } else if is_failure && !stateful && prev_state != TaskState::Failed {
                    // Steady-state stateless crash recovery: spawn a replacement.
                    if let Some(svc_spec) = self
                        .state
                        .stacks
                        .get(&stack_name)
                        .and_then(|s| s.revisions.get(&task_rev))
                        .and_then(|sp| sp.services.get(&svc_name))
                        .cloned()
                    {
                        let _ = self.spawn_task(now_ms, &stack_name, &svc_name, task_rev, &svc_spec, &mut effects);
                        if !svc_spec.domains.is_empty() {
                            self.publish_routes(now_ms, &stack_name, task_rev, &mut effects);
                        }
                    }
                } else {
                    self.reconcile_stack_rollout(now_ms, &stack_name, &mut effects)?;
                }
            }

            Command::AckRouteGeneration { route_generation } => {
                if route_generation > self.state.acked_route_generation {
                    self.state.acked_route_generation = route_generation;
                }
                let rolling_stacks: Vec<String> = self
                    .state
                    .stacks
                    .values()
                    .filter(|s| s.status == RolloutStatus::RollingOut && s.pending_route_generation.is_some())
                    .map(|s| s.name.clone())
                    .collect();
                for name in rolling_stacks {
                    self.reconcile_stack_rollout(now_ms, &name, &mut effects)?;
                }
            }
        }

        Ok(effects)
    }

    fn snapshot(&self) -> ClusterSnapshot {
        self.state.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_stacks_proto::{
        DomainSpec, GpuDevice, GpuVendor, HealthProbe, HealthcheckSpec, PlacementSpec,
        ResourceSpec, ScaleBounds, TlsMode, UpdatePolicy, VolumeMount,
    };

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
        assert_eq!(dispatched_nodes.len(), 3, "3 replicas must spread across 3 nodes");

        // Mark all 3 healthy and ack route generation.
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

        // Renew km-a and km-b leases, let km-c expire at t=61_000.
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
        assert_eq!(rescheduled.len(), 1, "lost stateless replica must reschedule");
        assert_ne!(rescheduled[0], "km-c");
    }

    #[test]
    fn start_first_rollout_waits_for_route_ack_before_draining_old_tasks() {
        let mut sm = InMemoryStateMachine::new(1);
        sm.apply(1_000, Command::UpsertNode(worker("km-a", &[], Vec::new())))
            .unwrap();

        // Deploy v1 and converge.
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
        sm.apply(2_100, Command::AckRouteGeneration { route_generation: gen1 })
            .unwrap();

        // Deploy v2 (StartFirst): v1 must NOT be stopped yet.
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

        // v2 becomes healthy -> publishes gen2, STILL must not stop v1 before ack.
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

        // Now ack gen2 -> v1 drains and stack converges on rev 2.
        let ack_effs = sm
            .apply(4_500, Command::AckRouteGeneration { route_generation: gen2 })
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

        // Deploy v1 and converge.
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
        sm.apply(2_100, Command::AckRouteGeneration { route_generation: 1 })
            .unwrap();

        // Deploy broken v2.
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
                        last_logs: vec!["fatal: out of memory".to_owned()],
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
        assert_eq!(rb_event.last_logs, vec!["fatal: out of memory".to_owned()]);
        // Old v1 task must still be running cleanly.
        assert_eq!(sm.state().tasks[&v1_task.task_id].state, TaskState::Running);
    }

    #[test]
    fn exclusive_hook_free_gpu_reservation_blocks_double_booking_and_hooked_specs() {
        let mut sm = InMemoryStateMachine::new(1);
        let gpu_node = worker(
            "km-gpu-1",
            &[("pool", "gpu")],
            vec![
                // Ineligible: hooks_free = false (must be skipped!)
                GpuDevice {
                    physical_id: "0000:01:00.0".to_owned(),
                    cdi_id: "nvidia.com/gpu=hooked".to_owned(),
                    vendor: GpuVendor::Nvidia,
                    model: "NVIDIA RTX 6000 Ada".to_owned(),
                    vram_mib: Some(49_140),
                    hooks_free: false,
                    vfio_bound: false,
                },
                // Eligible hook-free GPU
                GpuDevice {
                    physical_id: "0000:02:00.0".to_owned(),
                    cdi_id: "nvidia.com/gpu=0".to_owned(),
                    vendor: GpuVendor::Nvidia,
                    model: "NVIDIA RTX 6000 Ada".to_owned(),
                    vram_mib: Some(49_140),
                    hooks_free: true,
                    vfio_bound: false,
                },
                // Alias pointing to the SAME physical_id (must be deduplicated!)
                GpuDevice {
                    physical_id: "0000:02:00.0".to_owned(),
                    cdi_id: "nvidia.com/gpu=all".to_owned(),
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

        // First GPU stack succeeds and claims nvidia.com/gpu=0.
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
        assert_eq!(assigned_devs, vec!["nvidia.com/gpu=0".to_owned()]);

        // Second GPU stack MUST fail with InsufficientCapacity (no double-booking the same physical GPU!).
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
        sm.apply(1_000, Command::UpsertNode(worker("km-other", &[], Vec::new())))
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

        // Keep km-other alive, let km-db lease expire.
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
                digest: "sha256:aaa".to_owned(),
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

        // Stale expected revision must fail with RevisionConflict.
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

        // Scale above max=6 must fail.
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

        // Snapshot JSON round-trip increments epoch cleanly.
        let snap = sm.snapshot();
        let json = serde_json::to_string(&snap).unwrap();
        let restored_snap: ClusterSnapshot = serde_json::from_str(&json).unwrap();
        let restored = InMemoryStateMachine::from_snapshot(restored_snap);
        assert_eq!(restored.state().epoch, 2);
        assert_eq!(restored.state().secrets["db-pass"].version, 1);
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

        // Replaying the same idempotency_key is a clean no-op.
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

        // Converge v1.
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

        // Update to postgres:17 (StopFirst): must stop v1 first and NOT spawn v2 yet.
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
        assert!(!upd.iter().any(|e| matches!(e, Effect::DispatchAssignment { .. })));

        // Once v1 reports Stopped, v2 is dispatched cleanly.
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
}
