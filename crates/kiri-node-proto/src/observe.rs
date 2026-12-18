//! Shared wire types for Kiri Linux Observe & Runtime Security:
//! - Zero-instrumentation eBPF L4 network flow maps
//! - Runtime syscall & process anomaly detection/blocking alerts
//! - Hardware GPU power, thermal, VRAM, and utilization telemetry
//! - Time-series host metrics and unified Fleet + Security audit log search

use serde::{Deserialize, Serialize};

/// Network flow traffic direction captured by the eBPF cgroup_skb collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowDirection {
    Ingress,
    Egress,
}

impl FlowDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }
}

/// Firewall / eBPF policy verdict for a network flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowVerdict {
    Allow,
    Drop,
}

impl FlowVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Drop => "drop",
        }
    }
}

/// One zero-instrumentation L4 network flow sample attributed to a process or container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFlow {
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    /// Protocol name: `"tcp"`, `"udp"`, or `"icmp"`.
    pub proto: String,
    pub direction: FlowDirection,
    pub packets: u64,
    pub bytes: u64,
    #[serde(default)]
    pub dropped_packets: u64,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub container_id: Option<String>,
    pub verdict: FlowVerdict,
    pub last_seen_epoch_secs: u64,
}

/// Hardware GPU power, thermal, VRAM, and utilization sample collected directly from Linux sysfs/hwmon/DRM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuTelemetrySample {
    /// PCI Bus:Device.Function address (e.g. `0000:82:00.0`).
    pub bdf: String,
    /// Vendor label (`NVIDIA`, `AMD`, `Intel`, or hex PCI vendor ID).
    pub vendor: String,
    /// Resolved GPU model name.
    pub model: String,
    /// Bound Linux kernel driver (`nvidia`, `amdgpu`, `xe`, `i915`, `vfio-pci`, or `unbound`).
    pub driver: String,
    /// Core temperature in degrees Celsius, if readable from hwmon/NVML.
    #[serde(default)]
    pub temp_celsius: Option<f32>,
    /// Current board power draw in Watts.
    #[serde(default)]
    pub power_watts: Option<f32>,
    /// Configured board power cap / TDP in Watts.
    #[serde(default)]
    pub power_limit_watts: Option<f32>,
    /// Used VRAM in MiB.
    #[serde(default)]
    pub vram_used_mib: Option<u64>,
    /// Total VRAM in MiB.
    #[serde(default)]
    pub vram_total_mib: Option<u64>,
    /// GPU compute utilization percentage (0..=100).
    #[serde(default)]
    pub utilization_pct: Option<u8>,
    /// Cooling fan speed percentage (0..=100), when reported by hwmon.
    #[serde(default)]
    pub fan_pct: Option<u8>,
}

/// Severity level for runtime syscall and process anomaly alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlertSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl AlertSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// Action taken by the Kiri Linux runtime security engine when an anomaly rule matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityAction {
    /// Anomaly detected and reported in `audit` mode.
    Alerted,
    /// Process or syscall actively blocked/terminated in `enforce` mode.
    Blocked,
    /// Running anomalous process terminated with `SIGKILL` in `enforce` mode.
    Killed,
}

impl SecurityAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alerted => "alerted",
            Self::Blocked => "blocked",
            Self::Killed => "killed",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "alerted" => Some(Self::Alerted),
            "blocked" => Some(Self::Blocked),
            "killed" => Some(Self::Killed),
            _ => None,
        }
    }
}

/// One Falco-class runtime syscall/process anomaly alert emitted by `kiri-initd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSecurityAlert {
    pub id: String,
    pub epoch_secs: u64,
    #[serde(default)]
    pub machine_id: String,
    #[serde(default)]
    pub hostname: String,
    pub rule_id: String,
    pub severity: AlertSeverity,
    pub action: SecurityAction,
    /// Primary syscall or kernel event category (e.g. `execve`, `openat`, `ptrace`, `init_module`, `connect`).
    pub syscall: String,
    pub pid: u32,
    #[serde(default)]
    pub ppid: u32,
    #[serde(default)]
    pub uid: u32,
    pub comm: String,
    #[serde(default)]
    pub exe: String,
    #[serde(default)]
    pub cmdline: String,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub target_path: Option<String>,
    pub detail: String,
    #[serde(default)]
    pub acknowledged: bool,
}

/// Lightweight per-sync host resource sample ingested into Fleet's time-series store.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HostMetricSample {
    pub epoch_secs: u64,
    pub load_1m: f32,
    pub load_5m: f32,
    pub load_15m: f32,
    pub mem_total_kib: u64,
    pub mem_used_kib: u64,
    pub mem_available_kib: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub active_flows: usize,
    pub dropped_packets: u64,
    pub running_containers: usize,
    pub uptime_secs: u64,
}

/// Complete observability & runtime security snapshot bundled into `MachineSyncRequest`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ObserveSnapshot {
    pub collected_epoch_secs: u64,
    /// True when live kernel eBPF flow tracking programs are attached.
    pub ebpf_active: bool,
    /// Active collector description (e.g. `"ebpf-cgroup-skb+proc-net"` or `"proc-net"`).
    pub collector_mode: String,
    /// Active runtime security mode (`"audit"`, `"enforce"`, or `"disabled"`).
    pub security_mode: String,
    pub host_metrics: HostMetricSample,
    #[serde(default)]
    pub network_flows: Vec<NetworkFlow>,
    #[serde(default)]
    pub gpu_metrics: Vec<GpuTelemetrySample>,
    #[serde(default)]
    pub security_alerts: Vec<RuntimeSecurityAlert>,
    /// Cumulative number of anomalous processes/syscalls actively blocked on this machine.
    #[serde(default)]
    pub sec_enforced_blocks: u64,
}

/// Fleet-wide observability overview returned by `GET /api/v1/observe/overview`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ObserveOverviewResponse {
    pub total_machines: usize,
    pub ebpf_active_machines: usize,
    pub enforcing_machines: usize,
    pub active_flows: usize,
    pub dropped_packets: u64,
    pub total_gpus: usize,
    pub total_gpu_power_watts: f32,
    pub avg_gpu_temp_celsius: Option<f32>,
    pub total_vram_used_mib: u64,
    pub total_vram_total_mib: u64,
    pub open_alerts: usize,
    pub critical_alerts: usize,
    pub high_alerts: usize,
    pub total_blocked_anomalies: u64,
    pub total_audit_entries: usize,
}

/// Aggregated network flow edge for zero-instrumentation service/host flow maps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowMapEdge {
    pub machine_id: String,
    pub hostname: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub proto: String,
    pub direction: FlowDirection,
    pub process_name: String,
    pub container_id: Option<String>,
    pub packets: u64,
    pub bytes: u64,
    pub dropped_packets: u64,
    pub verdict: FlowVerdict,
    pub last_seen_epoch_secs: u64,
}

/// Stored network flow row tagged with its originating Kiri Machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineNetworkFlow {
    pub machine_id: String,
    pub hostname: String,
    #[serde(flatten)]
    pub flow: NetworkFlow,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserveFlowsResponse {
    pub edges: Vec<FlowMapEdge>,
    pub flows: Vec<MachineNetworkFlow>,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub total_dropped: u64,
}

/// Stored GPU telemetry record tagged with its originating Kiri Machine and timestamp.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MachineGpuTelemetry {
    pub epoch_secs: u64,
    pub machine_id: String,
    pub hostname: String,
    #[serde(flatten)]
    pub gpu: GpuTelemetrySample,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ObserveGpusResponse {
    pub gpus: Vec<MachineGpuTelemetry>,
    pub history: Vec<MachineGpuTelemetry>,
}

/// Time-series host metric row tagged with its originating Kiri Machine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MachineMetricPoint {
    pub machine_id: String,
    pub hostname: String,
    pub ebpf_active: bool,
    pub sec_enforced_blocks: u64,
    #[serde(flatten)]
    pub sample: HostMetricSample,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ObserveMetricsResponse {
    pub points: Vec<MachineMetricPoint>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserveAlertsResponse {
    pub alerts: Vec<RuntimeSecurityAlert>,
    pub total_open: usize,
    pub total_blocked: u64,
}

/// Unified audit entry spanning Kiri Fleet control-plane actions and node runtime security alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedAuditEntry {
    pub id: String,
    pub epoch_secs: u64,
    /// Origin stream: `"fleet"` (RBAC/API control plane) or `"security"` (runtime anomaly alert).
    pub source: String,
    /// Severity level (`"info"`, `"low"`, `"medium"`, `"high"`, `"critical"`).
    pub severity: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    #[serde(default)]
    pub machine_id: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedAuditSearchResponse {
    pub entries: Vec<UnifiedAuditEntry>,
    pub total_matched: usize,
}
