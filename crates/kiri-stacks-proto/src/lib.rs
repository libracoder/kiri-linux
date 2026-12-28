//! Versioned protocol types and validation primitives for Kiri Stacks.
//!
//! Kept intentionally small and portable (Serde types and pure validation only,
//! with zero database, TLS, or OS dependencies) so both `kiri-linux` and the
//! cross-platform `kiri` client share one canonical contract.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current Kiri Stacks wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Validation error for Stacks specifications and identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    /// An identifier (stack, service, volume, or secret name) is invalid.
    #[error("invalid {kind} name {value:?}: {reason}")]
    InvalidName {
        /// Logical kind of identifier.
        kind: &'static str,
        /// The rejected value.
        value: String,
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A domain hostname is invalid.
    #[error("invalid domain host {host:?}: {reason}")]
    InvalidHost {
        /// The rejected host string.
        host: String,
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A semantic constraint on a service or stack failed.
    #[error("service {service:?}: {message}")]
    InvalidService {
        /// Service name.
        service: String,
        /// Human-readable explanation.
        message: String,
    },
    /// A stack-level constraint failed.
    #[error("invalid stack {stack:?}: {message}")]
    InvalidStack {
        /// Stack name.
        stack: String,
        /// Human-readable explanation.
        message: String,
    },
}

/// Validates a DNS-label compatible name (`a-z`, `0-9`, `-`, 1..=63 chars).
pub fn validate_name(kind: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.is_empty() || value.len() > 63 {
        return Err(ValidationError::InvalidName {
            kind,
            value: value.to_owned(),
            reason: "must be 1 to 63 characters",
        });
    }
    let bytes = value.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return Err(ValidationError::InvalidName {
            kind,
            value: value.to_owned(),
            reason: "must not start or end with '-'",
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ValidationError::InvalidName {
            kind,
            value: value.to_owned(),
            reason: "must contain only lowercase ASCII letters, digits, and '-'",
        });
    }
    Ok(())
}

/// Validates a public hostname (ASCII DNS labels separated by `.`).
pub fn validate_host(host: &str) -> Result<(), ValidationError> {
    if host.is_empty() || host.len() > 253 {
        return Err(ValidationError::InvalidHost {
            host: host.to_owned(),
            reason: "must be 1 to 253 characters",
        });
    }
    if host.starts_with('.') || host.ends_with('.') || !host.contains('.') {
        return Err(ValidationError::InvalidHost {
            host: host.to_owned(),
            reason: "must be a dot-separated hostname without leading or trailing dots",
        });
    }
    for label in host.split('.') {
        validate_name("host label", label).map_err(|_| ValidationError::InvalidHost {
            host: host.to_owned(),
            reason: "each label must be 1 to 63 lowercase ASCII letters, digits, or '-'",
        })?;
    }
    Ok(())
}

/// Validates a standard 5-field UTC cron expression (`min hour dom month dow`).
pub fn validate_cron_5field(expr: &str) -> Result<(), &'static str> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return Err("cron expression must have exactly 5 whitespace-separated fields");
    }
    let ranges = [(0u32, 59u32), (0, 23), (1, 31), (1, 12), (0, 7)];
    for (field, (min, max)) in fields.iter().zip(ranges) {
        if field.is_empty() {
            return Err("cron field cannot be empty");
        }
        for part in field.split(',') {
            let (base, step) = match part.split_once('/') {
                Some((b, s)) => {
                    let step_num: u32 = s.parse().map_err(|_| "invalid cron step")?;
                    if step_num == 0 || step_num > max.max(1) {
                        return Err("cron step out of range");
                    }
                    (b, Some(step_num))
                }
                None => (part, None),
            };
            if base == "*" {
                continue;
            }
            if let Some((start_s, end_s)) = base.split_once('-') {
                let start: u32 = start_s.parse().map_err(|_| "invalid cron range start")?;
                let end: u32 = end_s.parse().map_err(|_| "invalid cron range end")?;
                if start < min || end > max || start > end {
                    return Err("cron range out of bounds");
                }
            } else {
                let val: u32 = base.parse().map_err(|_| "invalid cron value")?;
                if val < min || val > max {
                    return Err("cron value out of bounds");
                }
                if step.is_some() {
                    return Err("cron step requires '*' or a range");
                }
            }
        }
    }
    Ok(())
}

/// Normalized declarative stack specification submitted by a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackSpec {
    /// Stack name (DNS-label safe).
    pub name: String,
    /// Services keyed by service name.
    pub services: BTreeMap<String, ServiceSpec>,
    /// Named persistent volumes declared by the stack.
    #[serde(default)]
    pub volumes: BTreeSet<String>,
    /// External secrets referenced by services in this stack.
    #[serde(default)]
    pub secrets: BTreeSet<String>,
}

impl StackSpec {
    /// Validates the full stack specification against Phase 1 safety invariants.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_name("stack", &self.name)?;
        if self.services.is_empty() {
            return Err(ValidationError::InvalidStack {
                stack: self.name.clone(),
                message: "stack must declare at least one service".to_owned(),
            });
        }
        for vol in &self.volumes {
            validate_name("volume", vol)?;
        }
        for secret in &self.secrets {
            validate_name("secret", secret)?;
        }

        let mut claimed_hosts = BTreeSet::new();
        for (svc_name, svc) in &self.services {
            validate_name("service", svc_name)?;
            svc.validate(svc_name, &self.volumes, &self.secrets)?;
            for domain in &svc.domains {
                if !claimed_hosts.insert(domain.host.clone()) {
                    return Err(ValidationError::InvalidStack {
                        stack: self.name.clone(),
                        message: format!("duplicate domain host {:?} across services", domain.host),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Specification for one service within a stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSpec {
    /// OCI image reference (digest-pinned before worker dispatch).
    pub image: String,
    /// Optional container entrypoint override.
    #[serde(default)]
    pub entrypoint: Vec<String>,
    /// Optional container command arguments.
    #[serde(default)]
    pub command: Vec<String>,
    /// Environment variables passed into the container.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Ports exposed inside the Fleet mesh.
    #[serde(default)]
    pub expose: Vec<u16>,
    /// Secret names mounted as read-only tmpfs files under `/run/secrets/<name>`.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Persistent volume mounts.
    #[serde(default)]
    pub volumes: Vec<VolumeMount>,
    /// Arbitrary service metadata labels.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Desired replica count (0 suspends the service).
    #[serde(default = "default_replicas")]
    pub replicas: u32,
    /// Public HTTP/HTTPS domains routed by `kiri-edge`.
    #[serde(default)]
    pub domains: Vec<DomainSpec>,
    /// Readiness healthcheck used to gate rolling updates.
    #[serde(default)]
    pub healthcheck: Option<HealthcheckSpec>,
    /// Optional exclusive whole-GPU request resolved via hook-free CDI.
    #[serde(default)]
    pub gpu: Option<GpuRequirement>,
    /// Placement constraints and spreading preferences.
    #[serde(default)]
    pub placement: PlacementSpec,
    /// Permitted manual scaling bounds.
    #[serde(default)]
    pub scale: Option<ScaleBounds>,
    /// Optional cron schedule (marks this service as a scheduled job).
    #[serde(default)]
    pub schedule: Option<ScheduleSpec>,
    /// Rolling update and rollback policy.
    #[serde(default)]
    pub update: UpdatePolicy,
    /// CPU and memory reservations.
    #[serde(default)]
    pub resources: ResourceSpec,
    /// Optional target architecture (defaults to worker architecture match when omitted).
    #[serde(default)]
    pub arch: Option<String>,
}

const fn default_replicas() -> u32 {
    1
}

impl ServiceSpec {
    /// Returns true if this service mounts any writable persistent volume.
    pub fn has_writable_volume(&self) -> bool {
        self.volumes.iter().any(|v| !v.read_only)
    }

    /// Validates service fields against Phase 1 safety invariants.
    pub fn validate(
        &self,
        service: &str,
        declared_volumes: &BTreeSet<String>,
        declared_secrets: &BTreeSet<String>,
    ) -> Result<(), ValidationError> {
        let err = |msg: String| ValidationError::InvalidService {
            service: service.to_owned(),
            message: msg,
        };

        if self.image.trim().is_empty()
            || self.image.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(err("image must be non-empty without whitespace or control characters".to_owned()));
        }

        for key in self.env.keys() {
            if key.is_empty() || key.contains(['=', '\0', '\n', '\r']) {
                return Err(err(format!("invalid environment key {key:?}")));
            }
        }

        for secret in &self.secrets {
            validate_name("secret", secret)?;
            if !declared_secrets.contains(secret) {
                return Err(err(format!("secret {secret:?} is not declared in stack secrets")));
            }
        }

        for vol in &self.volumes {
            validate_name("volume", &vol.volume)?;
            if !declared_volumes.contains(&vol.volume) {
                return Err(err(format!("volume {:?} is not declared in stack volumes", vol.volume)));
            }
            if !vol.target.starts_with('/') || vol.target.contains('\0') {
                return Err(err(format!("volume mount target {:?} must be an absolute path", vol.target)));
            }
        }

        for domain in &self.domains {
            validate_host(&domain.host)?;
            if domain.port == 0 {
                return Err(err(format!("domain {:?} target port must be non-zero", domain.host)));
            }
        }

        if let Some(hc) = &self.healthcheck {
            if hc.interval_secs == 0 || hc.timeout_secs == 0 || hc.retries == 0 {
                return Err(err("healthcheck interval, timeout, and retries must be positive".to_owned()));
            }
            match &hc.probe {
                HealthProbe::Http { path, port } => {
                    if !path.starts_with('/') || *port == 0 {
                        return Err(err("http healthcheck requires a '/' path and non-zero port".to_owned()));
                    }
                }
                HealthProbe::Tcp { port } => {
                    if *port == 0 {
                        return Err(err("tcp healthcheck requires a non-zero port".to_owned()));
                    }
                }
                HealthProbe::Exec { command } => {
                    if command.is_empty() {
                        return Err(err("exec healthcheck requires a non-empty command".to_owned()));
                    }
                }
            }
        }

        if let Some(gpu) = &self.gpu {
            if gpu.count == 0 {
                return Err(err("gpu.count must be at least 1".to_owned()));
            }
            if let Some(vram) = gpu.min_vram_mib
                && vram == 0
            {
                return Err(err("gpu.min_vram_mib must be positive when set".to_owned()));
            }
        }

        if let Some(bounds) = &self.scale {
            if bounds.min > bounds.max {
                return Err(err(format!(
                    "scale.min ({}) must not exceed scale.max ({})",
                    bounds.min, bounds.max
                )));
            }
            if self.replicas != 0 && (self.replicas < bounds.min || self.replicas > bounds.max) {
                return Err(err(format!(
                    "replicas ({}) must be 0 or within scale bounds {}..={}",
                    self.replicas, bounds.min, bounds.max
                )));
            }
        }

        if let Some(sched) = &self.schedule {
            validate_cron_5field(&sched.cron).map_err(|r| err(r.to_owned()))?;
            if !self.domains.is_empty() {
                return Err(err("scheduled jobs cannot declare public domains".to_owned()));
            }
            if self.scale.is_some() {
                return Err(err("scheduled jobs cannot declare scale bounds".to_owned()));
            }
            if self.replicas > 1 {
                return Err(err("scheduled jobs cannot declare replicas > 1".to_owned()));
            }
        }

        if self.update.parallelism == 0 {
            return Err(err("update.parallelism must be at least 1".to_owned()));
        }

        if self.has_writable_volume() {
            if self.placement.node.is_none() {
                return Err(err(
                    "services with writable persistent volumes must pin placement.node in Phase 1"
                        .to_owned(),
                ));
            }
            if self.replicas > 1 {
                return Err(err(
                    "services with writable persistent volumes cannot run more than 1 replica in Phase 1"
                        .to_owned(),
                ));
            }
            if self.update.order != UpdateOrder::StopFirst {
                return Err(err(
                    "services with writable persistent volumes must use update.order = stop-first"
                        .to_owned(),
                ));
            }
        }

        Ok(())
    }
}

/// Persistent volume mount inside a service container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMount {
    /// Named volume declared in `StackSpec::volumes`.
    pub volume: String,
    /// Absolute container mount path.
    pub target: String,
    /// Whether the mount is read-only.
    #[serde(default)]
    pub read_only: bool,
}

/// Public HTTP/HTTPS ingress route for a service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainSpec {
    /// Public hostname routed to this service.
    pub host: String,
    /// Container target port.
    pub port: u16,
    /// TLS mode (`auto` issues/renews via ACME; `off` serves plain HTTP).
    #[serde(default)]
    pub tls: TlsMode,
    /// Whether to send PROXY protocol v2 headers to the backend.
    #[serde(default)]
    pub proxy_protocol: bool,
}

/// TLS behavior on a public domain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// Automatic ACME certificate issuance and renewal.
    #[default]
    Auto,
    /// Plain HTTP without TLS termination.
    Off,
}

/// Readiness healthcheck definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthcheckSpec {
    /// Probe mechanism.
    pub probe: HealthProbe,
    /// Seconds between probe attempts.
    #[serde(default = "default_hc_interval")]
    pub interval_secs: u32,
    /// Seconds before a probe attempt times out.
    #[serde(default = "default_hc_timeout")]
    pub timeout_secs: u32,
    /// Consecutive failures before marking unhealthy.
    #[serde(default = "default_hc_retries")]
    pub retries: u32,
    /// Grace period after container start before failures count.
    #[serde(default)]
    pub start_period_secs: u32,
}

const fn default_hc_interval() -> u32 {
    5
}
const fn default_hc_timeout() -> u32 {
    2
}
const fn default_hc_retries() -> u32 {
    3
}

/// Health probe variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum HealthProbe {
    /// HTTP GET expecting a 2xx response.
    Http {
        /// Request path starting with `/`.
        path: String,
        /// Container port.
        port: u16,
    },
    /// TCP connect check.
    Tcp {
        /// Container port.
        port: u16,
    },
    /// Command executed inside the container expecting exit 0.
    Exec {
        /// Command and arguments.
        command: Vec<String>,
    },
}

/// Supported GPU vendors for hook-free CDI scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GpuVendor {
    /// NVIDIA GPU (`nvidia.com/gpu`).
    Nvidia,
    /// AMD GPU (`amd.com/gpu`).
    Amd,
    /// Intel GPU (`intel.com/gpu`).
    Intel,
}

/// Exclusive whole-GPU scheduling requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuRequirement {
    /// Required GPU vendor.
    pub vendor: GpuVendor,
    /// Optional exact GPU model match.
    #[serde(default)]
    pub model: Option<String>,
    /// Optional minimum VRAM per device in MiB.
    #[serde(default)]
    pub min_vram_mib: Option<u64>,
    /// Number of exclusive physical GPUs required per replica.
    #[serde(default = "default_gpu_count")]
    pub count: u32,
}

const fn default_gpu_count() -> u32 {
    1
}

/// Placement constraints and spread preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementSpec {
    /// Pin to one exact machine ID.
    #[serde(default)]
    pub node: Option<String>,
    /// Exact-match node label requirements (logical AND).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Optional spreading preference across eligible nodes.
    #[serde(default)]
    pub spread: Option<SpreadStrategy>,
}

/// Spreading preference across eligible workers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "kebab-case")]
pub enum SpreadStrategy {
    /// Prefer distinct machines.
    Node,
    /// Prefer distinct values of the given node label key (e.g. `zone`).
    Label {
        /// Node label key.
        key: String,
    },
}

/// Permitted manual scaling bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaleBounds {
    /// Minimum non-zero replica count.
    pub min: u32,
    /// Maximum replica count.
    pub max: u32,
}

/// Scheduled job configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleSpec {
    /// Five-field UTC cron expression.
    pub cron: String,
    /// Behavior if a previous run is still active.
    #[serde(default)]
    pub concurrency: ConcurrencyPolicy,
}

/// Overlap behavior for scheduled jobs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConcurrencyPolicy {
    /// Skip the new run if a previous run is still active.
    #[default]
    Forbid,
    /// Stop the active run before starting the new one.
    Replace,
}

/// Rolling deployment and rollback policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePolicy {
    /// Whether replacements start before old tasks stop.
    #[serde(default)]
    pub order: UpdateOrder,
    /// Maximum tasks rolled simultaneously.
    #[serde(default = "default_parallelism")]
    pub parallelism: u32,
    /// Seconds to observe a new healthy task before considering the step stable.
    #[serde(default = "default_monitor_secs")]
    pub monitor_secs: u32,
    /// Seconds to drain in-flight connections before stopping an old task.
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_secs: u32,
    /// Action when a replacement fails healthchecks or crashes.
    #[serde(default)]
    pub failure_action: FailureAction,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            order: UpdateOrder::StartFirst,
            parallelism: default_parallelism(),
            monitor_secs: default_monitor_secs(),
            drain_timeout_secs: default_drain_secs(),
            failure_action: FailureAction::Rollback,
        }
    }
}

const fn default_parallelism() -> u32 {
    1
}
const fn default_monitor_secs() -> u32 {
    30
}
const fn default_drain_secs() -> u32 {
    30
}

/// Ordering for replacing a running task.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateOrder {
    /// Start and verify the replacement before draining and stopping the old task.
    #[default]
    StartFirst,
    /// Stop the old task before starting the replacement (required for writable pinned volumes).
    StopFirst,
}

/// Rollout failure behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailureAction {
    /// Automatically revert to the previous healthy stack revision.
    #[default]
    Rollback,
    /// Halt rollout without reverting so an operator can inspect the failure.
    Pause,
}

/// Compute resource reservation per replica.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSpec {
    /// Reserved CPU in millicores (1000 = 1 vCPU).
    #[serde(default)]
    pub cpu_millicores: Option<u32>,
    /// Reserved RAM in MiB.
    #[serde(default)]
    pub memory_mib: Option<u64>,
}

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

/// Versioned secret reference delivered to a worker (never embeds plaintext in specs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef {
    /// Secret name.
    pub name: String,
    /// Monotonically increasing secret version.
    pub version: u64,
    /// Content digest (`sha256:...`) for integrity verification.
    pub digest: String,
}

/// Authoritative task assignment sent from manager to worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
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
    /// Container mesh IP address (or node address).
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
    /// Rollout failed and automatically reverted to the previous revision.
    AutoRollback,
    /// Rollout paused on failure per policy.
    RolloutPaused,
    /// Manual rollback requested.
    ManualRollback,
    /// Service scaled manually.
    ServiceScaled,
    /// Worker lease expired and tasks were fenced.
    NodeFenced,
    /// Stack removed.
    StackRemoved,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_service() -> ServiceSpec {
        ServiceSpec {
            image: "ghcr.io/example/api:1.0.0".to_owned(),
            entrypoint: Vec::new(),
            command: Vec::new(),
            env: BTreeMap::new(),
            expose: vec![8080],
            secrets: Vec::new(),
            volumes: Vec::new(),
            labels: BTreeMap::new(),
            replicas: 2,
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
                start_period_secs: 10,
            }),
            gpu: None,
            placement: PlacementSpec::default(),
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

    #[test]
    fn validates_clean_stack_and_roundtrips_json() {
        let mut services = BTreeMap::new();
        services.insert("api".to_owned(), minimal_service());
        let stack = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes: BTreeSet::new(),
            secrets: BTreeSet::new(),
        };
        stack.validate().expect("valid stack");

        let json = serde_json::to_string(&stack).expect("serialize");
        let parsed: StackSpec = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, stack);
    }

    #[test]
    fn rejects_writable_volume_without_node_pin_or_stop_first() {
        let mut db = minimal_service();
        db.domains.clear();
        db.scale = None;
        db.replicas = 1;
        db.volumes.push(VolumeMount {
            volume: "pgdata".to_owned(),
            target: "/var/lib/postgresql/data".to_owned(),
            read_only: false,
        });

        let mut services = BTreeMap::new();
        services.insert("db".to_owned(), db.clone());
        let mut volumes = BTreeSet::new();
        volumes.insert("pgdata".to_owned());

        let unpinned = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes: volumes.clone(),
            secrets: BTreeSet::new(),
        };
        let err = unpinned.validate().unwrap_err().to_string();
        assert!(err.contains("placement.node"), "unexpected error: {err}");

        // Pin node, still StartFirst -> must fail.
        db.placement.node = Some("km-db-1".to_owned());
        let mut services = BTreeMap::new();
        services.insert("db".to_owned(), db.clone());
        let start_first = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes: volumes.clone(),
            secrets: BTreeSet::new(),
        };
        let err = start_first.validate().unwrap_err().to_string();
        assert!(err.contains("stop-first"), "unexpected error: {err}");

        // Switch to StopFirst -> valid.
        db.update.order = UpdateOrder::StopFirst;
        let mut services = BTreeMap::new();
        services.insert("db".to_owned(), db);
        let valid = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes,
            secrets: BTreeSet::new(),
        };
        valid.validate().expect("pinned stop-first volume must validate");
    }

    #[test]
    fn rejects_duplicate_domains_and_bad_cron() {
        let mut s1 = minimal_service();
        let s2 = minimal_service();
        let mut services = BTreeMap::new();
        services.insert("api".to_owned(), s1.clone());
        services.insert("web".to_owned(), s2);
        let dup = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes: BTreeSet::new(),
            secrets: BTreeSet::new(),
        };
        assert!(dup.validate().unwrap_err().to_string().contains("duplicate domain"));

        s1.domains.clear();
        s1.scale = None;
        s1.replicas = 0;
        s1.schedule = Some(ScheduleSpec {
            cron: "99 * * * *".to_owned(),
            concurrency: ConcurrencyPolicy::Forbid,
        });
        let mut services = BTreeMap::new();
        services.insert("cleanup".to_owned(), s1.clone());
        let bad_cron = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes: BTreeSet::new(),
            secrets: BTreeSet::new(),
        };
        assert!(bad_cron.validate().is_err());

        s1.schedule = Some(ScheduleSpec {
            cron: "0 2 * * *".to_owned(),
            concurrency: ConcurrencyPolicy::Forbid,
        });
        let mut services = BTreeMap::new();
        services.insert("cleanup".to_owned(), s1);
        let good_cron = StackSpec {
            name: "shop".to_owned(),
            services,
            volumes: BTreeSet::new(),
            secrets: BTreeSet::new(),
        };
        good_cron.validate().expect("valid cron");
    }
}
