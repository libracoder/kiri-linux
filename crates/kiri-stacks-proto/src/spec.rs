use crate::{
    MAX_REPLICAS, ValidationError, validate::validate_token_str, validate_cron_5field,
    validate_host, validate_image_ref, validate_name, validate_secret_name,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Normalized declarative stack specification submitted by a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
            validate_secret_name(secret)?;
        }

        let mut claimed_hosts = BTreeSet::new();
        let mut writable_volumes: BTreeMap<String, String> = BTreeMap::new();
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
            for vol in &svc.volumes {
                if !vol.read_only
                    && let Some(prev_svc) =
                        writable_volumes.insert(vol.volume.clone(), svc_name.clone())
                {
                    return Err(ValidationError::InvalidStack {
                        stack: self.name.clone(),
                        message: format!(
                            "writable volume {:?} cannot be mounted by both {:?} and {:?} (single-writer invariant)",
                            vol.volume, prev_svc, svc_name
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Specification for one service within a stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Ephemeral in-memory tmpfs mount paths inside the container.
    #[serde(default)]
    pub tmpfs: Vec<String>,
    /// Extra `/etc/hosts` mappings (`hostname:ip`).
    #[serde(default)]
    pub extra_hosts: Vec<String>,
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

    /// Returns the deduplicated list of writable volume names mounted by this service.
    pub fn writable_volume_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for vol in &self.volumes {
            if !vol.read_only {
                names.insert(vol.volume.clone());
            }
        }
        names.into_iter().collect()
    }

    /// Returns the exclusive host TCP ports this service requires on its assigned node
    /// (routed domain target ports plus any HTTP/TCP healthcheck port).
    pub fn required_host_ports(&self) -> BTreeSet<u16> {
        let mut ports: BTreeSet<u16> = self.domains.iter().map(|d| d.port).collect();
        if let Some(hc) = &self.healthcheck {
            match &hc.probe {
                HealthProbe::Http { port, .. } | HealthProbe::Tcp { port } => {
                    ports.insert(*port);
                }
                HealthProbe::Exec { .. } => {}
            }
        }
        ports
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

        validate_image_ref(&self.image).map_err(|r| err(r.to_owned()))?;

        if self.entrypoint.iter().any(|a| a.contains('\0')) {
            return Err(err(
                "entrypoint arguments must not contain NUL bytes".to_owned()
            ));
        }
        if self.command.iter().any(|a| a.contains('\0')) {
            return Err(err(
                "command arguments must not contain NUL bytes".to_owned()
            ));
        }

        if self.replicas > MAX_REPLICAS {
            return Err(err(format!(
                "replicas ({}) exceeds maximum allowed ({MAX_REPLICAS})",
                self.replicas
            )));
        }

        for (key, val) in &self.env {
            if key.is_empty() || key.contains(['=', '\0', '\n', '\r']) {
                return Err(err(format!("invalid environment key {key:?}")));
            }
            if val.contains('\0') {
                return Err(err(format!(
                    "environment value for {key:?} must not contain NUL bytes"
                )));
            }
        }

        for &port in &self.expose {
            if port == 0 {
                return Err(err("exposed port must be non-zero".to_owned()));
            }
        }

        for (k, v) in &self.labels {
            if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(err(format!("invalid label key {k:?}")));
            }
            if k.starts_with("io.kiri.") {
                return Err(err(format!(
                    "label key {k:?} uses reserved prefix \"io.kiri.\""
                )));
            }
            if v.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(err(format!(
                    "label value for {k:?} contains control characters"
                )));
            }
        }

        for secret in &self.secrets {
            validate_secret_name(secret)?;
            if !declared_secrets.contains(secret) {
                return Err(err(format!(
                    "secret {secret:?} is not declared in stack secrets"
                )));
            }
        }

        let mut mount_targets = BTreeSet::new();
        for vol in &self.volumes {
            validate_name("volume", &vol.volume)?;
            if !declared_volumes.contains(&vol.volume) {
                return Err(err(format!(
                    "volume {:?} is not declared in stack volumes",
                    vol.volume
                )));
            }
            if !vol.target.starts_with('/')
                || vol.target == "/"
                || vol.target.contains("//")
                || vol.target.bytes().any(|b| b < 0x20 || b == 0x7f)
                || vol.target.split('/').any(|seg| seg == ".." || seg == ".")
            {
                return Err(err(format!(
                    "volume mount target {:?} must be a normalized non-root absolute path without '//', '..', or control characters",
                    vol.target
                )));
            }
            let normalized = vol.target.trim_end_matches('/');
            if normalized == "/run"
                || normalized == "/run/secrets"
                || normalized.starts_with("/run/secrets/")
            {
                return Err(err(format!(
                    "volume mount target {:?} conflicts with reserved /run/secrets mount path",
                    vol.target
                )));
            }
            if !mount_targets.insert(normalized.to_owned()) {
                return Err(err(format!(
                    "duplicate volume mount target {:?}",
                    vol.target
                )));
            }
        }

        for path in &self.tmpfs {
            if !path.starts_with('/')
                || path == "/"
                || path.contains("//")
                || path.contains(':')
                || path.bytes().any(|b| b < 0x20 || b == 0x7f)
                || path.split('/').any(|seg| seg == ".." || seg == ".")
            {
                return Err(err(format!(
                    "tmpfs mount target {path:?} must be a normalized non-root absolute path without '//', '..', ':', or control characters"
                )));
            }
            let normalized = path.trim_end_matches('/');
            if normalized == "/run"
                || normalized == "/run/secrets"
                || normalized.starts_with("/run/secrets/")
            {
                return Err(err(format!(
                    "tmpfs mount target {path:?} conflicts with reserved /run/secrets mount path"
                )));
            }
            if !mount_targets.insert(normalized.to_owned()) {
                return Err(err(format!(
                    "tmpfs mount target {path:?} duplicates another volume or tmpfs target"
                )));
            }
        }

        for entry in &self.extra_hosts {
            let Some((host, ip_str)) = entry.split_once(':') else {
                return Err(err(format!(
                    "extra_hosts entry {entry:?} must be formatted as `hostname:ip`"
                )));
            };
            if host.is_empty()
                || host.len() > 253
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(err(format!(
                    "extra_hosts hostname {host:?} contains invalid characters"
                )));
            }
            if ip_str.parse::<std::net::IpAddr>().is_err() {
                return Err(err(format!(
                    "extra_hosts IP {ip_str:?} in {entry:?} must be a valid IPv4 or IPv6 address"
                )));
            }
        }

        for domain in &self.domains {
            validate_host(&domain.host)?;
            if domain.port == 0 {
                return Err(err(format!(
                    "domain {:?} target port must be non-zero",
                    domain.host
                )));
            }
        }

        if let Some(hc) = &self.healthcheck {
            if hc.interval_secs == 0 || hc.timeout_secs == 0 || hc.retries == 0 {
                return Err(err(
                    "healthcheck interval, timeout, and retries must be positive".to_owned(),
                ));
            }
            match &hc.probe {
                HealthProbe::Http { path, port } => {
                    if !path.starts_with('/')
                        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
                        || *port == 0
                    {
                        return Err(err(
                            "http healthcheck requires a '/' path without whitespace or control characters and a non-zero port"
                                .to_owned(),
                        ));
                    }
                }
                HealthProbe::Tcp { port } => {
                    if *port == 0 {
                        return Err(err("tcp healthcheck requires a non-zero port".to_owned()));
                    }
                }
                HealthProbe::Exec { command } => {
                    if command.is_empty() || command.iter().any(|arg| arg.contains('\0')) {
                        return Err(err(
                            "exec healthcheck requires a non-empty command without NUL bytes"
                                .to_owned(),
                        ));
                    }
                }
            }
        }

        if let Some(gpu) = &self.gpu {
            if gpu.count == 0 {
                return Err(err("gpu.count must be at least 1".to_owned()));
            }
            if let Some(model) = &gpu.model
                && (model.trim().is_empty() || model.bytes().any(|b| b < 0x20 || b == 0x7f))
            {
                return Err(err(
                    "gpu.model must be non-empty without control characters".to_owned(),
                ));
            }
            if let Some(vram) = gpu.min_vram_mib
                && vram == 0
            {
                return Err(err("gpu.min_vram_mib must be positive when set".to_owned()));
            }
        }

        if let Some(node) = &self.placement.node
            && !validate_token_str(node, 128)
        {
            return Err(err(
                "placement.node must be a non-empty identifier without whitespace".to_owned(),
            ));
        }
        for (k, v) in &self.placement.labels {
            if !validate_token_str(k, 128) || !validate_token_str(v, 128) {
                return Err(err(format!("invalid placement label {k:?}={v:?}")));
            }
        }
        if let Some(SpreadStrategy::Label { key }) = &self.placement.spread
            && !validate_token_str(key, 128)
        {
            return Err(err(
                "placement.spread.key must be non-empty without whitespace".to_owned(),
            ));
        }
        if let Some(arch) = &self.arch
            && !validate_token_str(arch, 64)
        {
            return Err(err("arch must be non-empty without whitespace".to_owned()));
        }

        if let Some(bounds) = &self.scale {
            if bounds.min > bounds.max {
                return Err(err(format!(
                    "scale.min ({}) must not exceed scale.max ({})",
                    bounds.min, bounds.max
                )));
            }
            if bounds.max > MAX_REPLICAS {
                return Err(err(format!(
                    "scale.max ({}) exceeds maximum allowed ({MAX_REPLICAS})",
                    bounds.max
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
                return Err(err(
                    "scheduled jobs cannot declare public domains".to_owned()
                ));
            }
            if self.scale.is_some() {
                return Err(err("scheduled jobs cannot declare scale bounds".to_owned()));
            }
            if self.replicas > 1 {
                return Err(err("scheduled jobs cannot declare replicas > 1".to_owned()));
            }
        }

        if let Some(cpu_lim) = self.resources.cpu_limit_millicores {
            if cpu_lim == 0 {
                return Err(err(
                    "resources.cpu_limit_millicores must be positive".to_owned()
                ));
            }
            if let Some(cpu_res) = self.resources.cpu_millicores
                && cpu_lim < cpu_res
            {
                return Err(err(format!(
                    "resources.cpu_limit_millicores ({cpu_lim}) must be >= cpu_millicores ({cpu_res})"
                )));
            }
        }
        if let Some(mem_lim) = self.resources.memory_limit_mib {
            if mem_lim == 0 {
                return Err(err("resources.memory_limit_mib must be positive".to_owned()));
            }
            if let Some(mem_res) = self.resources.memory_mib
                && mem_lim < mem_res
            {
                return Err(err(format!(
                    "resources.memory_limit_mib ({mem_lim}) must be >= memory_mib ({mem_res})"
                )));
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct DomainSpec {
    /// Public hostname routed to this service.
    pub host: String,
    /// Container target port.
    pub port: u16,
    /// TLS mode (`auto` requests automatic ACME TLS once edge TLS termination lands; Phase 1
    /// `kiri-edge` serves plain HTTP; `off` opts out of TLS permanently).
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
    /// Automatic ACME certificate issuance and renewal (planned; Phase 1 edge serves plain HTTP).
    #[default]
    Auto,
    /// Plain HTTP without TLS termination.
    Off,
}

/// Readiness healthcheck definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(tag = "by", rename_all = "kebab-case", deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct ScaleBounds {
    /// Minimum non-zero replica count.
    pub min: u32,
    /// Maximum replica count.
    pub max: u32,
}

/// Scheduled job configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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

/// Compute resource reservations and optional cgroup hard limits per replica.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSpec {
    /// Reserved CPU in millicores (1000 = 1 vCPU) used for scheduling capacity.
    #[serde(default)]
    pub cpu_millicores: Option<u32>,
    /// Reserved RAM in MiB used for scheduling capacity.
    #[serde(default)]
    pub memory_mib: Option<u64>,
    /// Optional cgroup hard CPU limit in millicores (must be >= reservation when both are set).
    #[serde(default)]
    pub cpu_limit_millicores: Option<u32>,
    /// Optional cgroup hard memory limit in MiB (must be >= reservation when both are set).
    #[serde(default)]
    pub memory_limit_mib: Option<u64>,
}
