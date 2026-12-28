use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    DomainSpec, GpuVendor, ServiceSpec, ValidationError, default_protocol_version,
    validate::validate_token_str,
};

/// Physical GPU inventory reported by a worker from static hook-free CDI specs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuDevice {
    /// Stable physical identity (PCI bus address or GPU UUID) for deduplication.
    pub physical_id: String,
    /// Qualified CDI device identifier (e.g. `nvidia.com/gpu=0`).
    pub cdi_id: String,
    /// GPU vendor.
    pub vendor: GpuVendor,
    /// Human-readable GPU model string.
    pub model: String,
    /// Reported VRAM in MiB (None if unknown).
    #[serde(default)]
    pub vram_mib: Option<u64>,
    /// Must be true for Kiri to schedule onto this device (no CDI host hooks).
    pub hooks_free: bool,
    /// True if the device is bound to `vfio-pci` (ineligible for container scheduling).
    #[serde(default)]
    pub vfio_bound: bool,
}

/// Worker node capacity, health, and scheduling eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Unique Fleet machine ID.
    pub machine_id: String,
    /// Whether the machine is approved in the Fleet.
    pub approved: bool,
    /// Whether scheduling of new tasks is paused on this machine.
    #[serde(default)]
    pub cordoned: bool,
    /// Whether the node's engine and agent health probes are passing.
    pub healthy: bool,
    /// Monotonic UTC timestamp (ms) when this node's lease expires.
    pub lease_expires_at_ms: u64,
    /// CPU architecture (e.g. `amd64`, `arm64`).
    pub arch: String,
    /// Operator-assigned labels (e.g. `region`, `pool`, `zone`).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Total allocatable CPU in millicores.
    pub cpu_millicores_total: u32,
    /// Total allocatable memory in MiB.
    pub memory_mib_total: u64,
    /// Physical GPUs advertised by this worker.
    #[serde(default)]
    pub gpus: Vec<GpuDevice>,
}

impl NodeInfo {
    /// Validates basic node identity and inventory invariants.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !validate_token_str(&self.machine_id, 128) {
            return Err(ValidationError::InvalidField {
                kind: "machine_id",
                message: "must be a non-empty identifier without whitespace or control characters"
                    .to_owned(),
            });
        }
        if !validate_token_str(&self.arch, 64) {
            return Err(ValidationError::InvalidField {
                kind: "arch",
                message: "must be a non-empty identifier without whitespace or control characters"
                    .to_owned(),
            });
        }
        Ok(())
    }
}

/// Versioned secret reference delivered to a worker (never embeds plaintext in specs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef {
    /// Secret name.
    pub name: String,
    /// Monotonically increasing secret version.
    pub version: u64,
    /// Content digest (`sha256:<64 hex>`).
    pub digest: String,
}

/// Authoritative task assignment sent from manager to worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
    /// Wire protocol version (`PROTOCOL_VERSION`).
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u32,
    /// Stable task identifier.
    pub task_id: String,
    /// Unique attempt identifier for this execution.
    pub attempt_id: String,
    /// Stack name.
    pub stack: String,
    /// Service name.
    pub service: String,
    /// Stack revision being realized.
    pub revision: u64,
    /// Monotonic assignment generation for deduplication and fencing.
    pub generation: u64,
    /// Monotonic manager epoch for split-brain fencing.
    pub epoch: u64,
    /// Container specification.
    pub spec: ServiceSpec,
    /// Exact qualified CDI device IDs reserved for this task (e.g. `nvidia.com/gpu=0`).
    #[serde(default)]
    pub devices: Vec<String>,
    /// Versioned secret references to mount via tmpfs.
    #[serde(default)]
    pub secrets: Vec<SecretRef>,
    /// Optional lease duration in seconds for stateful fencing.
    #[serde(default)]
    pub lease_secs: Option<u32>,
}

/// Lifecycle state observed by a worker for a task attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskState {
    /// Scheduled on a worker, awaiting launch acknowledgement.
    Assigned,
    /// Image pull or container creation in progress.
    Starting,
    /// Container is running.
    Running,
    /// Container is draining connections prior to shutdown.
    Draining,
    /// Container exited cleanly after stop request or job completion.
    Stopped,
    /// Container crashed, failed startup, or failed healthchecks.
    Failed,
    /// Worker lease expired before termination could be confirmed.
    Lost,
}

impl TaskState {
    /// True if this state is terminal (`Stopped`, `Failed`, or `Lost`).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed | Self::Lost)
    }
}

/// Health status reported by a worker for a running container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HealthState {
    /// No probe result yet or within `start_period_secs`.
    #[default]
    Unknown,
    /// Readiness probe passing (or no healthcheck configured and container is running).
    Healthy,
    /// Readiness probe failed past retry threshold.
    Unhealthy,
}

/// Observed state reported by a worker back to the manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskObservation {
    /// Task identifier.
    pub task_id: String,
    /// Attempt identifier.
    pub attempt_id: String,
    /// Assignment generation being reported.
    pub generation: u64,
    /// Local container ID once created.
    #[serde(default)]
    pub container_id: Option<String>,
    /// Observed mesh IP address once running.
    #[serde(default)]
    pub mesh_ip: Option<String>,
    /// Observed lifecycle state.
    pub state: TaskState,
    /// Observed health status.
    #[serde(default)]
    pub health: HealthState,
    /// Container exit code if exited.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Whether the kernel OOM killer terminated the container.
    #[serde(default)]
    pub oom_killed: bool,
    /// Optional failure reason.
    #[serde(default)]
    pub error: Option<String>,
    /// Trailing container log lines captured on failure for rollback diagnostics.
    #[serde(default)]
    pub last_logs: Vec<String>,
}

/// Backend target published to `kiri-edge` for a route generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteBackend {
    /// Task identifier.
    pub task_id: String,
    /// Worker machine hosting the backend.
    pub machine_id: String,
    /// Container mesh IP address.
    pub address: String,
    /// Target port.
    pub port: u16,
}

/// Public ingress route published to `kiri-edge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedRoute {
    /// Stack name.
    pub stack: String,
    /// Service name.
    pub service: String,
    /// Domain specification.
    pub domain: DomainSpec,
    /// Healthy backend endpoints for this route generation.
    pub backends: Vec<RouteBackend>,
}

/// Structured audit/deployment event emitted by the state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentEvent {
    /// Timestamp in UTC milliseconds.
    pub timestamp_ms: u64,
    /// Stack name.
    pub stack: String,
    /// Optional service name.
    #[serde(default)]
    pub service: Option<String>,
    /// Stack revision associated with this event.
    pub revision: u64,
    /// Event severity/kind.
    pub kind: EventKind,
    /// Human-readable message.
    pub message: String,
    /// Optional failing container exit code.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Optional trailing log lines from a failed replacement.
    #[serde(default)]
    pub last_logs: Vec<String>,
}

/// Structured deployment event category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    /// Deployment started for a new revision.
    DeployStarted,
    /// New route generation published to ingress.
    RoutesPublished,
    /// Deployment completed cleanly.
    DeployCompleted,
    /// Initial revision failed with no prior stable revision.
    DeployFailed,
    /// Rollout failed and automatically reverted to the previous revision.
    AutoRollback,
    /// Rollout paused on failure per policy.
    RolloutPaused,
    /// Manual rollback requested.
    ManualRollback,
    /// Service scaled manually.
    ServiceScaled,
    /// Steady-state task failed or exited unexpectedly and is being replaced.
    TaskReplaced,
    /// Scheduled cron job run dispatched.
    ScheduledRunStarted,
    /// Worker lease expired and tasks were fenced.
    NodeFenced,
    /// Stack removed.
    StackRemoved,
}
