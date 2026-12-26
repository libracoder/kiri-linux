//! Versioned declarative node configuration (`kiri.node/v1`), validation, secret redaction,
//! and semantic diffing.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub const SCHEMA_V1: &str = "kiri.node/v1";
pub const REDACTED: &str = "<redacted>";

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to parse TOML config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("failed to serialize TOML config: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("config validation failed:\n{}", .0.join("\n"))]
    Validation(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub schema: String,
    pub node: NodeMeta,
    #[serde(default)]
    pub fleet: FleetConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub workloads: WorkloadsConfig,
    #[serde(default)]
    pub observe: ObserveConfig,
    #[serde(default)]
    pub debug: DebugConfig,
}

/// Built-in eBPF telemetry, GPU hardware monitoring, and runtime syscall anomaly protection (`[observe]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserveConfig {
    /// Enable the lightweight Kiri Observe collector inside `kiri-initd` (default: true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Enable zero-instrumentation eBPF L4 network flow mapping (default: true).
    #[serde(default = "default_true")]
    pub ebpf_flows: bool,
    /// Enable PCIe/sysfs/hwmon GPU power, thermal, VRAM, and utilization telemetry (default: true).
    #[serde(default = "default_true")]
    pub gpu_telemetry: bool,
    /// Collection cadence in seconds (1..=300, default: 5).
    #[serde(default = "default_observe_interval")]
    pub sample_interval_secs: u64,
    /// Runtime syscall and process anomaly detection / blocking engine (`[observe.runtime_security]`).
    #[serde(default)]
    pub runtime_security: RuntimeSecurityConfig,
}

impl Default for ObserveConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ebpf_flows: true,
            gpu_telemetry: true,
            sample_interval_secs: default_observe_interval(),
            runtime_security: RuntimeSecurityConfig::default(),
        }
    }
}

fn default_observe_interval() -> u64 {
    5
}

/// Enforcement mode for runtime syscall anomaly detection (`audit` vs `enforce`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeSecurityMode {
    /// Detect anomalies, record alerts, and ship them to Kiri Fleet without terminating workloads.
    #[default]
    Audit,
    /// Actively block/terminate non-PID1 processes triggering critical or high anomaly rules.
    Enforce,
}

/// Custom declarative runtime security rule (`[[observe.runtime_security.rules]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallRuleConfig {
    /// Unique rule identifier (e.g. `CUSTOM-001`).
    pub id: String,
    /// Human-readable description of the behavior matched by this rule.
    pub description: String,
    /// Severity: `"critical"`, `"high"`, `"medium"`, or `"low"`.
    #[serde(default = "default_rule_severity")]
    pub severity: String,
    /// Substring or exact match against process `comm` / executable basename.
    #[serde(default)]
    pub comm_pattern: Option<String>,
    /// Substring match against process command line (`/proc/<pid>/cmdline`).
    #[serde(default)]
    pub cmdline_pattern: Option<String>,
    /// Open file path prefix matched via `/proc/<pid>/fd/*` (e.g. `/etc/shadow`).
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Remote destination TCP/UDP port to flag or block.
    #[serde(default)]
    pub dst_port: Option<u16>,
    /// Only trigger for processes running inside a container cgroup.
    #[serde(default)]
    pub container_only: bool,
    /// Override global mode: force `"block"` or `"alert"` for this rule.
    #[serde(default)]
    pub action: Option<String>,
}

fn default_rule_severity() -> String {
    "high".to_string()
}

/// Runtime security (Falco-class syscall & process anomaly protection) policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSecurityConfig {
    /// Enable runtime anomaly monitoring (default: true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Operating mode: `"audit"` (alert only) or `"enforce"` (block/kill high+critical anomalies).
    #[serde(default)]
    pub mode: RuntimeSecurityMode,
    /// Enable the built-in Kiri Linux default rule pack (`KIRI-SEC-001`..`KIRI-SEC-007`).
    #[serde(default = "default_true")]
    pub builtin_rules: bool,
    /// Additional user-defined rules evaluated alongside built-in rules.
    #[serde(default)]
    pub rules: Vec<SyscallRuleConfig>,
    /// Process basenames explicitly exempted from anomaly blocking (e.g. diagnostic tooling).
    #[serde(default)]
    pub allowlist_comms: Vec<String>,
}

impl Default for RuntimeSecurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: RuntimeSecurityMode::Audit,
            builtin_rules: true,
            rules: Vec::new(),
            allowlist_comms: Vec::new(),
        }
    }
}

/// Declarative extra storage configuration (`[storage.disks]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Additional data disks mounted cleanly on boot and config apply.
    #[serde(default)]
    pub disks: BTreeMap<String, ExtraDiskConfig>,
}

/// One declarative extra data disk entry (`[storage.disks.<name>]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraDiskConfig {
    /// Block device path (`/dev/nvme1n1`, `/dev/sdb`) or GPT/FS label (`LABEL=DATA0`).
    pub device: String,
    /// Absolute target mount directory (e.g. `/var/lib/longhorn`, `/mnt/nvme0`).
    pub mount_point: String,
    /// Filesystem type: `"ext4"` (default) or `"xfs"`.
    #[serde(default = "default_disk_filesystem")]
    pub filesystem: String,
    /// Format the block device automatically when no recognized filesystem or LUKS2 header is present.
    #[serde(default = "default_true")]
    pub format_if_empty: bool,
    /// Optional mount options (e.g. `"noatime,discard"`).
    #[serde(default)]
    pub mount_options: Option<String>,
    /// Optional filesystem label applied when formatting an empty disk.
    #[serde(default)]
    pub label: Option<String>,
}

fn default_disk_filesystem() -> String {
    "ext4".to_string()
}

/// Supply-chain and at-rest security policy (`[security]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Pinned Ed25519 public keys (`ed25519:<64-hex>`) trusted to sign A/B OS release bundles.
    #[serde(default)]
    pub release_signing_keys: Vec<String>,
    /// Require every A/B OS release bundle to carry a valid Ed25519 signature from a pinned key.
    /// Automatically enforced whenever `release_signing_keys` is non-empty.
    #[serde(default)]
    pub require_signed_releases: bool,
    /// LUKS2 / TPM 2.0 encryption policy for the persistent `KIRI_STATE` partition.
    #[serde(default)]
    pub state_encryption: StateEncryptionConfig,
}

/// Persistent `KIRI_STATE` (`/var/lib/kiri`) LUKS2 encryption policy (`[security.state_encryption]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateEncryptionConfig {
    /// Enable LUKS2 encryption for `KIRI_STATE`.
    #[serde(default)]
    pub enabled: bool,
    /// Key unlock provider: `"tpm2"` (default), `"keyfile"`, or `"tpm2-or-keyfile"`.
    #[serde(default = "default_state_key_provider")]
    pub provider: String,
    /// SHA-256 PCR indices bound when sealing to TPM 2.0 (e.g. `[7]` for UEFI Secure Boot).
    /// Empty binds only to the hardware Storage Root Key (SRK).
    #[serde(default = "default_tpm_pcrs")]
    pub tpm_pcrs: Vec<u8>,
    /// Optional keyfile path (e.g. `/boot/kiri/state.key`) for headless or recovery unlock.
    #[serde(default)]
    pub keyfile: Option<String>,
}

impl Default for StateEncryptionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_state_key_provider(),
            tpm_pcrs: default_tpm_pcrs(),
            keyfile: None,
        }
    }
}

fn default_state_key_provider() -> String {
    "tpm2".to_string()
}

fn default_tpm_pcrs() -> Vec<u8> {
    vec![7]
}

/// Optional Kiri Fleet registration and WireGuard mesh settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetConfig {
    /// Kiri Fleet controller URL (e.g. `https://fleet.example.com:8443`).
    #[serde(default)]
    pub controller: Option<String>,
    /// Pinned SHA-256 hex fingerprint of the Fleet CA certificate.
    #[serde(default)]
    pub ca_fingerprint: Option<String>,
    /// Short-lived join token (`kjt_...`). Redacted in GetConfig and diffs.
    #[serde(default)]
    pub join_token: Option<String>,
    /// Labels attached to this Kiri Machine (e.g. `site = "ams"`).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Local UDP listen port for the Kiri Mesh WireGuard interface (`wg0`).
    #[serde(default = "default_mesh_port")]
    pub mesh_port: u16,
    /// Optional explicit WireGuard endpoint (`ip:port`) advertised to sibling peers.
    #[serde(default)]
    pub endpoint: Option<String>,
}

impl Default for FleetConfig {
    fn default() -> Self {
        Self {
            controller: None,
            ca_fingerprint: None,
            join_token: None,
            labels: BTreeMap::new(),
            mesh_port: default_mesh_port(),
            endpoint: None,
        }
    }
}

fn default_mesh_port() -> u16 {
    51820
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeMeta {
    pub hostname: String,
    /// Signed OCI image reference (e.g. `ghcr.io/kiri/linux:0.1.0@sha256:...`).
    pub image: String,
    /// Rollback watchdog timeout in seconds for upgrades and network changes.
    #[serde(default = "default_rollback_timeout")]
    pub rollback_timeout_secs: u64,
}

fn default_rollback_timeout() -> u64 {
    90
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default)]
    pub interfaces: BTreeMap<String, InterfaceConfig>,
    #[serde(default)]
    pub wireguard: WireGuardConfig,
    #[serde(default)]
    pub firewall: HostFirewallConfig,
}

/// Default chain policy for `[network.firewall]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallPolicy {
    #[default]
    Accept,
    Drop,
}

impl FirewallPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Drop => "drop",
        }
    }
}

/// Verdict for a single declarative host firewall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallAction {
    Accept,
    Drop,
    Reject,
}

impl FirewallAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Drop => "drop",
            Self::Reject => "reject",
        }
    }
}

/// L4 protocol selector for a host firewall rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallProtocol {
    #[default]
    Tcp,
    Udp,
    Icmp,
    Any,
}

impl FirewallProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Any => "any",
        }
    }
}

/// A single ordered rule inside `[network.firewall].ingress` or `.egress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    /// Optional human-readable label (alphanumeric, `-`, `_`, space).
    #[serde(default)]
    pub name: Option<String>,
    pub action: FirewallAction,
    #[serde(default)]
    pub protocol: FirewallProtocol,
    /// Optional destination port (or inclusive range start when `port_end` is set).
    #[serde(default)]
    pub port: Option<u16>,
    /// Optional inclusive destination port range end.
    #[serde(default)]
    pub port_end: Option<u16>,
    /// Optional IPv4/IPv6 CIDR match (source CIDR for ingress, destination CIDR for egress).
    #[serde(default)]
    pub cidr: Option<String>,
    /// Optional network interface match (e.g. `eth0`, `wg0`).
    #[serde(default)]
    pub interface: Option<String>,
}

/// Declarative host-level firewall (`[network.firewall]`), enforced atomically via `nftables`
/// (with `iptables-restore` fallback) and guarded by the 90-second rollback watchdog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFirewallConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Default policy for inbound traffic when `enabled = true` (default: `drop`).
    #[serde(default = "default_firewall_input")]
    pub default_input: FirewallPolicy,
    /// Default policy for outbound traffic when `enabled = true` (default: `accept`).
    #[serde(default)]
    pub default_output: FirewallPolicy,
    /// Automatically allow Kiri mTLS control (:7443), WireGuard mesh UDP, and `wg0` traffic
    /// so firewall updates never sever Fleet or `kirictl` management.
    #[serde(default = "default_true")]
    pub allow_kiri_control: bool,
    #[serde(default)]
    pub ingress: Vec<FirewallRule>,
    #[serde(default)]
    pub egress: Vec<FirewallRule>,
}

impl Default for HostFirewallConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_input: default_firewall_input(),
            default_output: FirewallPolicy::Accept,
            allow_kiri_control: true,
            ingress: Vec::new(),
            egress: Vec::new(),
        }
    }
}

fn default_firewall_input() -> FirewallPolicy {
    FirewallPolicy::Drop
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceConfig {
    #[serde(default)]
    pub dhcp: bool,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub gateway: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadsConfig {
    #[serde(default)]
    pub runtime: RuntimeWorkload,
    #[serde(default)]
    pub registries: Vec<RegistryConfig>,
    #[serde(default)]
    pub containers: BTreeMap<String, ContainerWorkload>,
    #[serde(default)]
    pub vms: BTreeMap<String, VmWorkload>,
    #[serde(default)]
    pub kubernetes: KubernetesWorkload,
}

/// Normalizes an OCI registry host for lookup.
/// Maps Docker Hub aliases (`docker.io`, `index.docker.io`, `registry-1.docker.io`)
/// to `registry-1.docker.io`.
pub fn normalize_registry_host(host: &str) -> String {
    let trimmed = host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    match trimmed.as_str() {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" => "registry-1.docker.io".to_string(),
        _ => trimmed,
    }
}

/// Mirror resolution strips trailing slashes. Only the authority is case-insensitive:
/// preserve the scheme, port, path, query and fragment when matching credentials.
fn mirror_destination(url: &str) -> (&str, String, &str) {
    let url = url.trim().trim_end_matches('/');
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let (authority, suffix) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    (scheme, authority.to_ascii_lowercase(), suffix)
}

/// Validate the authority separately so an HTTP exception cannot match userinfo or a host prefix.
pub fn registry_url_allowed(url: &str, allow_insecure_http: bool) -> bool {
    if url.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
        return false;
    }
    let Some((scheme @ ("http" | "https"), rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') && port.parse::<u16>().is_ok() => host,
        _ => authority,
    };
    !host.is_empty()
        && (scheme == "https"
            || allow_insecure_http
            || matches!(host.to_ascii_lowercase().as_str(), "localhost" | "127.0.0.1" | "[::1]"))
}

/// Validate a VM address and supply a subnet prefix for NoCloud when omitted.
pub fn vm_address_cidr(input: &str) -> Option<String> {
    let (address, prefix) = input.split_once('/').map_or((input, None), |(a, p)| (a, Some(p)));
    let ip = address.parse::<std::net::IpAddr>().ok()?;
    let prefix = match prefix {
        Some(p) => p.parse::<u8>().ok()?,
        None if ip.is_ipv4() => 24,
        None => 64,
    };
    (prefix <= if ip.is_ipv4() { 32 } else { 128 }).then(|| format!("{ip}/{prefix}"))
}

/// Container registry mirror and authentication configuration (`[[workloads.registries]]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryConfig {
    /// Registry host (e.g. `"docker.io"`, `"registry-1.docker.io"`, `"ghcr.io"`,
    /// `"123456789012.dkr.ecr.eu-central-1.amazonaws.com"`, or `"*"` wildcard).
    pub host: String,
    /// Optional registry kind: `"dockerhub"`, `"ghcr"`, `"ecr"`, `"mirror"`, `"custom"`, or `""`.
    #[serde(default)]
    pub kind: String,
    /// Ordered pull-through cache / mirror base URLs (e.g. `"https://mirror.gcr.io"`).
    #[serde(default)]
    pub mirrors: Vec<String>,
    /// Permit plaintext HTTP to non-loopback mirrors and trusted token endpoints.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Optional username for Basic auth or Bearer token exchange (e.g. `"AWS"` for ECR).
    #[serde(default)]
    pub username: Option<String>,
    /// Optional password, PAT, or ECR authorization token. Redacted in GetConfig and diffs.
    #[serde(default)]
    pub password: Option<String>,
    /// Optional AWS ECR region (e.g. `"eu-central-1"`).
    #[serde(default)]
    pub ecr_region: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeWorkload {
    /// Container runtime engine: "auto" (default), "kiri", "containerd", or "custom".
    #[serde(default)]
    pub engine: Option<String>,
    /// Custom CRI socket endpoint when `engine = "custom"` (e.g. `unix:///run/crio/crio.sock`).
    #[serde(default)]
    pub cri_endpoint: Option<String>,
    /// Start Kiri Engine (`unix:///run/kiri/cri.sock` + `unix:///run/kiri/docker.sock`)
    /// even when Kubernetes is disabled (standalone CRI / Docker host mode).
    #[serde(default)]
    pub docker_api: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerWorkload {
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub restart: RestartPolicy,
    /// Memory limit in MiB, enforced through the container cgroup's `memory.max`.
    #[serde(default)]
    pub memory_mib: Option<u64>,
    /// CPU limit in percent of one core (100 = one full core), enforced through `cpu.max`.
    #[serde(default)]
    pub cpu_percent: Option<u32>,
    /// Maximum number of processes and threads, enforced through `pids.max`.
    #[serde(default)]
    pub pids_max: Option<u32>,
    /// Skip capability dropping and the default seccomp filter. Use only for trusted workloads.
    #[serde(default)]
    pub privileged: bool,
    /// Remount the container root filesystem read-only.
    #[serde(default)]
    pub read_only_rootfs: bool,
    /// Per-container network policy, enforced by the eBPF cgroup_skb firewall.
    #[serde(default)]
    pub network: ContainerNetworkPolicy,
}

/// Network policy for one container. Enforced per cgroup by `BPF_PROG_TYPE_CGROUP_SKB` programs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerNetworkPolicy {
    /// Allow outbound traffic. When false, all egress is dropped except nothing (deny-all).
    #[serde(default = "default_true")]
    pub allow_egress: bool,
    /// Allow inbound traffic. When false, all ingress is dropped.
    #[serde(default = "default_true")]
    pub allow_ingress: bool,
    /// Destination ports whose outbound traffic is dropped, even when `allow_egress` is true.
    #[serde(default)]
    pub deny_egress_ports: Vec<u16>,
    /// Inbound ports that are allowed. Empty means all ports are allowed while `allow_ingress` is true.
    #[serde(default)]
    pub allow_ingress_ports: Vec<u16>,
}

impl Default for ContainerNetworkPolicy {
    fn default() -> Self {
        Self {
            allow_egress: true,
            allow_ingress: true,
            deny_egress_ports: Vec::new(),
            allow_ingress_ports: Vec::new(),
        }
    }
}

/// Largest accepted `cpu_percent`: 10000 is 100 cores.
pub const MAX_CPU_PERCENT: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmWorkload {
    pub image: String,
    pub vcpus: u32,
    pub memory_mib: u64,
    #[serde(default = "default_disk_gib")]
    pub disk_gib: u64,
    #[serde(default)]
    pub autostart: bool,
}

fn default_disk_gib() -> u64 {
    20
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    #[default]
    Always,
    OnFailure,
    Never,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubernetesWorkload {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    /// Control-plane URL for `agent` nodes (e.g. `https://10.100.0.10:6443`).
    #[serde(default)]
    pub server_url: Option<String>,
    /// Shared cluster join secret. Redacted in GetConfig and diffs.
    #[serde(default)]
    pub token: Option<String>,
    /// Advertised node IP (typically the WireGuard mesh IP).
    #[serde(default)]
    pub node_ip: Option<String>,
    /// Network interface used by Flannel pod networking (e.g. `wg0`).
    #[serde(default)]
    pub flannel_iface: Option<String>,
    /// Initialize an embedded etcd HA control plane (`k3s server --cluster-init`).
    #[serde(default)]
    pub cluster_init: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugConfig {
    /// Allow signed, time-boxed, audited break-glass debug sessions.
    #[serde(default = "default_true")]
    pub break_glass_enabled: bool,
    /// Maximum allowed TTL in seconds for any break-glass session.
    #[serde(default = "default_max_ttl")]
    pub max_ttl_secs: u64,
}

impl Default for DebugConfig {
    fn default() -> Self {
        Self {
            break_glass_enabled: true,
            max_ttl_secs: default_max_ttl(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_max_ttl() -> u64 {
    900
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffItem {
    pub op: DiffOp,
    pub path: String,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiffOp {
    Add,
    Remove,
    Change,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiff {
    pub items: Vec<DiffItem>,
    pub reboot_required: bool,
    pub rollback_armed: bool,
}

impl ConfigDiff {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

impl NodeConfig {
    pub fn parse_toml(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Returns a clone with all write-only secrets replaced by `<redacted>`.
    pub fn redacted(&self) -> Self {
        let mut out = self.clone();
        if out.fleet.join_token.is_some() {
            out.fleet.join_token = Some(REDACTED.to_string());
        }
        if out.network.wireguard.private_key.is_some() {
            out.network.wireguard.private_key = Some(REDACTED.to_string());
        }
        if out.workloads.kubernetes.token.is_some() {
            out.workloads.kubernetes.token = Some(REDACTED.to_string());
        }
        for reg in &mut out.workloads.registries {
            if reg.password.as_deref().is_some_and(|p| !p.is_empty()) {
                reg.password = Some(REDACTED.to_string());
            }
        }
        for c in out.workloads.containers.values_mut() {
            for (k, v) in c.env.iter_mut() {
                let upper = k.to_ascii_uppercase();
                if [
                    "SECRET",
                    "TOKEN",
                    "PASS",
                    "KEY",
                    "CREDENTIAL",
                    "AUTH",
                    "DATABASE_URL",
                    "DSN",
                ]
                .iter()
                .any(|name| upper.contains(name))
                {
                    *v = REDACTED.to_string();
                }
            }
        }
        out
    }

    /// Resolve write-only placeholders before diffing or applying a config. Never treat a
    /// placeholder as a new credential, including when a registry changes identity.
    pub fn restore_redacted_secrets(&mut self, previous: &NodeConfig) -> Result<(), ConfigError> {
        fn restore(value: &mut String, old: Option<&String>, path: &str) -> Result<(), ConfigError> {
            if value == REDACTED {
                let secret = old.filter(|v| v.as_str() != REDACTED).ok_or_else(|| {
                    ConfigError::Validation(vec![format!("{path} is {REDACTED}, enter its real value")])
                })?;
                value.clone_from(secret);
            }
            Ok(())
        }

        for (value, old, path) in [
            (
                &mut self.fleet.join_token,
                &previous.fleet.join_token,
                "fleet.join_token",
            ),
            (
                &mut self.network.wireguard.private_key,
                &previous.network.wireguard.private_key,
                "network.wireguard.private_key",
            ),
            (
                &mut self.workloads.kubernetes.token,
                &previous.workloads.kubernetes.token,
                "workloads.kubernetes.token",
            ),
        ] {
            if let Some(value) = value {
                restore(value, old.as_ref(), path)?;
            }
        }
        for (name, container) in &mut self.workloads.containers {
            for (key, value) in &mut container.env {
                if value == REDACTED {
                    let old = previous.workloads.containers.get(name).and_then(|c| c.env.get(key));
                    restore(value, old, &format!("workloads.containers.{name}.env.{key}"))?;
                }
            }
        }
        for reg in &mut self.workloads.registries {
            if let Some(value) = &mut reg.password
                && value == REDACTED
            {
                let host = normalize_registry_host(&reg.host);
                let mut matches = previous.workloads.registries.iter().filter(|r| {
                    normalize_registry_host(&r.host) == host
                        && r.kind.trim().eq_ignore_ascii_case(reg.kind.trim())
                        && r.username == reg.username
                        && r.mirrors.iter().map(|m| mirror_destination(m))
                            .eq(reg.mirrors.iter().map(|m| mirror_destination(m)))
                });
                let old = matches
                    .next()
                    .and_then(|r| r.password.as_ref())
                    .filter(|p| !p.is_empty() && matches.all(|r| r.password.as_ref() == Some(*p)));
                restore(value, old, &format!("workloads.registries[host={host}].password"))?;
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut errors = Vec::new();
        if self.schema != SCHEMA_V1 {
            errors.push(format!("unsupported schema '{}'; expected '{SCHEMA_V1}'", self.schema));
        }
        if self.node.hostname.trim().is_empty() {
            errors.push("node.hostname must not be empty".to_string());
        }
        if self.node.image.trim().is_empty() {
            errors.push("node.image must not be empty".to_string());
        }
        if self.node.rollback_timeout_secs < 15 {
            errors.push("node.rollback_timeout_secs must be at least 15 seconds".to_string());
        }
        if self.observe.sample_interval_secs == 0 || self.observe.sample_interval_secs > 300 {
            errors.push("observe.sample_interval_secs must be between 1 and 300".to_string());
        }
        for rule in &self.observe.runtime_security.rules {
            if rule.id.trim().is_empty() {
                errors.push("observe.runtime_security.rules[].id must not be empty".to_string());
            }
            if !matches!(
                rule.severity.to_ascii_lowercase().as_str(),
                "critical" | "high" | "medium" | "low"
            ) {
                errors.push(format!(
                    "observe.runtime_security.rules[{}]: invalid severity '{}'",
                    rule.id, rule.severity
                ));
            }
            if rule.comm_pattern.is_none()
                && rule.cmdline_pattern.is_none()
                && rule.path_prefix.is_none()
                && rule.dst_port.is_none()
            {
                errors.push(format!(
                    "observe.runtime_security.rules[{}]: must specify at least one matcher (comm_pattern, cmdline_pattern, path_prefix, or dst_port)",
                    rule.id
                ));
            }
            if let Some(act) = rule.action.as_deref()
                && !matches!(act.to_ascii_lowercase().as_str(), "alert" | "block")
            {
                errors.push(format!(
                    "observe.runtime_security.rules[{}]: invalid action '{}' (expected 'alert' or 'block')",
                    rule.id, act
                ));
            }
        }
        if let Some(fp) = &self.fleet.ca_fingerprint
            && (fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            errors.push("fleet.ca_fingerprint must be a 64-character SHA-256 hex digest".to_string());
        }
        if self.fleet.controller.is_some() && self.fleet.mesh_port == 0 {
            errors.push("fleet.mesh_port must be >= 1 when fleet.controller is set".to_string());
        }
        if let Some(engine) = self.workloads.runtime.engine.as_deref()
            && !matches!(engine, "auto" | "kiri" | "containerd" | "custom")
        {
            errors.push(format!(
                "workloads.runtime.engine '{engine}' is invalid; expected one of \"auto\", \"kiri\", \"containerd\", or \"custom\""
            ));
        }
        if self.workloads.runtime.engine.as_deref() == Some("custom") {
            match self.workloads.runtime.cri_endpoint.as_deref().map(str::trim) {
                Some(ep) if ep.starts_with("unix://") && ep.len() > "unix://".len() => {}
                _ => errors.push(
                    "workloads.runtime.cri_endpoint must be a non-empty unix:// endpoint when workloads.runtime.engine = \"custom\""
                        .to_string(),
                ),
            }
        } else if self.workloads.runtime.cri_endpoint.is_some() {
            errors.push(
                "workloads.runtime.cri_endpoint is only valid when workloads.runtime.engine = \"custom\""
                    .to_string(),
            );
        }
        let k8s_role = self.workloads.kubernetes.role.as_deref().unwrap_or("server");
        if self.workloads.kubernetes.cluster_init {
            if k8s_role != "server" {
                errors.push(
                    "workloads.kubernetes.cluster_init is only valid when workloads.kubernetes.role = \"server\""
                        .to_string(),
                );
            }
            if self.workloads.kubernetes.server_url.is_some() {
                errors.push(
                    "workloads.kubernetes.cluster_init and workloads.kubernetes.server_url cannot both be set"
                        .to_string(),
                );
            }
        }
        if self.workloads.kubernetes.enabled
            && self.workloads.kubernetes.role.as_deref() == Some("agent")
            && (self.workloads.kubernetes.server_url.as_deref().unwrap_or("").trim().is_empty()
                || self.workloads.kubernetes.token.as_deref().unwrap_or("").trim().is_empty())
        {
            errors.push("workloads.kubernetes agent role requires server_url and token".to_string());
        }
        for (name, iface) in &self.network.interfaces {
            if !iface.dhcp && iface.addresses.is_empty() {
                errors.push(format!("network.interfaces.{name}: static interface requires at least one CIDR address"));
            }
            for addr in &iface.addresses {
                if !addr.contains('/') {
                    errors.push(format!("network.interfaces.{name}: address '{addr}' must be in CIDR notation (e.g. 10.0.0.10/24)"));
                }
            }
        }
        if self.network.wireguard.enabled && self.network.wireguard.endpoint.as_deref().unwrap_or("").is_empty() {
            errors.push("network.wireguard.endpoint is required when wireguard is enabled".to_string());
        }
        validate_firewall(&self.network.firewall, &mut errors);
        validate_security(&self.security, &mut errors);
        validate_storage(&self.storage, &mut errors);
        validate_registries(&self.workloads.registries, &mut errors);
        for (name, c) in &self.workloads.containers {
            if c.image.trim().is_empty() {
                errors.push(format!("workloads.containers.{name}.image must not be empty"));
            }
            if c.memory_mib == Some(0) {
                errors.push(format!("workloads.containers.{name}.memory_mib must be >= 1"));
            }
            if matches!(c.cpu_percent, Some(p) if p == 0 || p > MAX_CPU_PERCENT) {
                errors.push(format!(
                    "workloads.containers.{name}.cpu_percent must be between 1 and {MAX_CPU_PERCENT} (100 = one core)"
                ));
            }
            if c.pids_max == Some(0) {
                errors.push(format!("workloads.containers.{name}.pids_max must be >= 1"));
            }
            if c.network.deny_egress_ports.contains(&0) {
                errors.push(format!("workloads.containers.{name}.network.deny_egress_ports must not contain port 0"));
            }
            if c.network.allow_ingress_ports.contains(&0) {
                errors.push(format!("workloads.containers.{name}.network.allow_ingress_ports must not contain port 0"));
            }
        }
        for (name, vm) in &self.workloads.vms {
            if vm.image.trim().is_empty() {
                errors.push(format!("workloads.vms.{name}.image must not be empty"));
            }
            if vm.vcpus == 0 {
                errors.push(format!("workloads.vms.{name}.vcpus must be >= 1"));
            }
            if vm.memory_mib < 128 {
                errors.push(format!("workloads.vms.{name}.memory_mib must be >= 128"));
            }
        }
        if self.debug.max_ttl_secs == 0 || self.debug.max_ttl_secs > 3600 {
            errors.push("debug.max_ttl_secs must be between 1 and 3600".to_string());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(errors))
        }
    }

    /// Computes a semantic diff from `self` (current) to `desired`.
    pub fn diff(&self, desired: &Self) -> ConfigDiff {
        let mut out = ConfigDiff::default();

        if self.node.hostname != desired.node.hostname {
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "node.hostname".into(),
                summary: format!("{} -> {}", self.node.hostname, desired.node.hostname),
            });
        }
        if self.node.image != desired.node.image {
            out.reboot_required = true;
            out.rollback_armed = true;
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "node.image".into(),
                summary: format!("{} -> {} (A/B slot upgrade)", self.node.image, desired.node.image),
            });
        }
        if self.fleet != desired.fleet {
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "fleet".into(),
                summary: format!(
                    "controller: {:?} -> {:?}",
                    self.fleet.controller, desired.fleet.controller
                ),
            });
        }
        if self.network.interfaces != desired.network.interfaces || self.network.wireguard != desired.network.wireguard {
            out.rollback_armed = true;
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "network".into(),
                summary: "network configuration changed (rollback timer armed)".into(),
            });
        }
        if self.network.firewall != desired.network.firewall {
            out.rollback_armed = true;
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "network.firewall".into(),
                summary: format!(
                    "enabled: {} -> {}, ingress: {} -> {}, egress: {} -> {} (rollback timer armed)",
                    self.network.firewall.enabled,
                    desired.network.firewall.enabled,
                    self.network.firewall.ingress.len(),
                    desired.network.firewall.ingress.len(),
                    self.network.firewall.egress.len(),
                    desired.network.firewall.egress.len(),
                ),
            });
        }
        if self.security != desired.security {
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "security".into(),
                summary: format!(
                    "signing_keys: {} -> {}, require_signed: {} -> {}, state_encryption: {} -> {}",
                    self.security.release_signing_keys.len(),
                    desired.security.release_signing_keys.len(),
                    self.security.require_signed_releases,
                    desired.security.require_signed_releases,
                    self.security.state_encryption.enabled,
                    desired.security.state_encryption.enabled,
                ),
            });
        }
        if self.observe != desired.observe {
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "observe".into(),
                summary: format!(
                    "enabled: {} -> {}, ebpf_flows: {} -> {}, gpu: {} -> {}, sec_mode: {:?} -> {:?}",
                    self.observe.enabled,
                    desired.observe.enabled,
                    self.observe.ebpf_flows,
                    desired.observe.ebpf_flows,
                    self.observe.gpu_telemetry,
                    desired.observe.gpu_telemetry,
                    self.observe.runtime_security.mode,
                    desired.observe.runtime_security.mode,
                ),
            });
        }

        if self.workloads.runtime != desired.workloads.runtime {
            let mut summary = format!(
                "engine: {} -> {}, docker_api: {} -> {}",
                self.workloads.runtime.engine.as_deref().unwrap_or("auto"),
                desired.workloads.runtime.engine.as_deref().unwrap_or("auto"),
                self.workloads.runtime.docker_api,
                desired.workloads.runtime.docker_api,
            );
            if self.workloads.runtime.cri_endpoint != desired.workloads.runtime.cri_endpoint {
                summary.push_str(&format!(
                    ", cri_endpoint: {:?} -> {:?}",
                    self.workloads.runtime.cri_endpoint, desired.workloads.runtime.cri_endpoint
                ));
            }
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "workloads.runtime".into(),
                summary,
            });
        }

        if self.workloads.registries != desired.workloads.registries {
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "workloads.registries".into(),
                summary: format!(
                    "registries: {} -> {}",
                    self.workloads.registries.len(),
                    desired.workloads.registries.len(),
                ),
            });
        }

        diff_map(&self.storage.disks, &desired.storage.disks, "storage.disks", &mut out.items);
        diff_map(&self.workloads.containers, &desired.workloads.containers, "workloads.containers", &mut out.items);
        diff_map(&self.workloads.vms, &desired.workloads.vms, "workloads.vms", &mut out.items);

        if self.workloads.kubernetes != desired.workloads.kubernetes {
            let mut summary = format!(
                "enabled: {} -> {}",
                self.workloads.kubernetes.enabled, desired.workloads.kubernetes.enabled
            );
            if self.workloads.kubernetes.cluster_init != desired.workloads.kubernetes.cluster_init {
                summary.push_str(&format!(
                    ", cluster_init: {} -> {}",
                    self.workloads.kubernetes.cluster_init, desired.workloads.kubernetes.cluster_init
                ));
            }
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "workloads.kubernetes".into(),
                summary,
            });
        }
        if self.debug != desired.debug {
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "debug".into(),
                summary: format!(
                    "break_glass_enabled: {} -> {}, max_ttl_secs: {} -> {}",
                    self.debug.break_glass_enabled, desired.debug.break_glass_enabled, self.debug.max_ttl_secs, desired.debug.max_ttl_secs
                ),
            });
        }

        out
    }
}

fn validate_firewall(fw: &HostFirewallConfig, errors: &mut Vec<String>) {
    for (direction, rules) in [("ingress", &fw.ingress), ("egress", &fw.egress)] {
        for (idx, rule) in rules.iter().enumerate() {
            let prefix = format!("network.firewall.{direction}[{idx}]");
            if let Some(name) = &rule.name
                && (name.len() > 64
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b' ' | b'.')))
            {
                errors.push(format!("{prefix}.name contains disallowed characters or exceeds 64 chars"));
            }
            if rule.port == Some(0) {
                errors.push(format!("{prefix}.port must be between 1 and 65535"));
            }
            if rule.port_end == Some(0) {
                errors.push(format!("{prefix}.port_end must be between 1 and 65535"));
            }
            if let Some(end) = rule.port_end {
                match rule.port {
                    None => errors.push(format!("{prefix}.port_end requires port to be set")),
                    Some(start) if end < start => {
                        errors.push(format!("{prefix}.port_end ({end}) must be >= port ({start})"));
                    }
                    _ => {}
                }
            }
            if rule.port.is_some() && matches!(rule.protocol, FirewallProtocol::Icmp | FirewallProtocol::Any) {
                errors.push(format!(
                    "{prefix}.port is only valid for protocol \"tcp\" or \"udp\""
                ));
            }
            if let Some(cidr) = &rule.cidr
                && !is_valid_cidr(cidr)
            {
                errors.push(format!("{prefix}.cidr '{cidr}' must be a valid IPv4 or IPv6 CIDR (e.g. 10.0.0.0/8)"));
            }
            if let Some(iface) = &rule.interface {
                let valid = !iface.is_empty()
                    && iface.len() <= 15
                    && iface
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
                if !valid {
                    errors.push(format!("{prefix}.interface '{iface}' is not a valid Linux interface name"));
                }
            }
        }
    }
}

fn validate_security(sec: &SecurityConfig, errors: &mut Vec<String>) {
    for (idx, key) in sec.release_signing_keys.iter().enumerate() {
        let hex = key.trim().strip_prefix("ed25519:").unwrap_or(key.trim());
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            errors.push(format!(
                "security.release_signing_keys[{idx}] must be an Ed25519 public key (ed25519:<64-hex>)"
            ));
        }
    }
    if sec.require_signed_releases && sec.release_signing_keys.is_empty() {
        errors.push(
            "security.require_signed_releases is true but security.release_signing_keys is empty".to_string(),
        );
    }
    let enc = &sec.state_encryption;
    if !matches!(enc.provider.as_str(), "tpm2" | "keyfile" | "tpm2-or-keyfile") {
        errors.push(format!(
            "security.state_encryption.provider '{}' is invalid; expected \"tpm2\", \"keyfile\", or \"tpm2-or-keyfile\"",
            enc.provider
        ));
    }
    for &pcr in &enc.tpm_pcrs {
        if pcr > 23 {
            errors.push(format!("security.state_encryption.tpm_pcrs contains invalid PCR index {pcr} (expected 0..=23)"));
        }
    }
    if enc.enabled && enc.provider == "keyfile" {
        match enc.keyfile.as_deref().map(str::trim) {
            Some(p) if p.starts_with('/') && p.len() > 1 => {}
            _ => errors.push(
                "security.state_encryption.keyfile must be an absolute path when provider = \"keyfile\"".to_string(),
            ),
        }
    }
}

fn validate_storage(storage: &StorageConfig, errors: &mut Vec<String>) {
    const RESERVED_MOUNTS: &[&str] = &["/", "/proc", "/sys", "/dev", "/run", "/etc", "/tmp", "/boot/kiri", "/var/lib/kiri"];
    let mut seen_mounts = std::collections::BTreeSet::new();
    for (name, disk) in &storage.disks {
        let prefix = format!("storage.disks.{name}");
        let dev = disk.device.trim();
        let dev_ok = if let Some(lbl) = dev.strip_prefix("LABEL=") {
            !lbl.is_empty()
                && lbl.len() <= 36
                && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        } else {
            dev.starts_with("/dev/")
                && dev.len() > 5
                && !dev.contains("..")
                && dev.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        };
        if !dev_ok {
            errors.push(format!("{prefix}.device '{dev}' must be a /dev/... path or LABEL=<name>"));
        }

        let mp = disk.mount_point.trim().trim_end_matches('/');
        let mp_norm = if mp.is_empty() { "/" } else { mp };
        let mp_ok = mp_norm.starts_with('/')
            && !mp_norm.contains("..")
            && !RESERVED_MOUNTS.contains(&mp_norm)
            && mp_norm
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'));
        if !mp_ok {
            errors.push(format!(
                "{prefix}.mount_point '{}' must be a clean non-reserved absolute path",
                disk.mount_point
            ));
        } else if !seen_mounts.insert(mp_norm.to_string()) {
            errors.push(format!("{prefix}.mount_point '{mp_norm}' duplicates another disk mount point"));
        }

        if !matches!(disk.filesystem.as_str(), "ext4" | "xfs") {
            errors.push(format!(
                "{prefix}.filesystem '{}' is invalid; expected \"ext4\" or \"xfs\"",
                disk.filesystem
            ));
        }
        if let Some(opts) = &disk.mount_options
            && !opts
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b',' | b'=' | b'-' | b'_' | b'.'))
        {
            errors.push(format!("{prefix}.mount_options contains disallowed characters"));
        }
        if let Some(lbl) = &disk.label
            && (lbl.is_empty()
                || lbl.len() > 16
                || !lbl.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
        {
            errors.push(format!("{prefix}.label must be 1..=16 ASCII alphanumeric/-/_ chars"));
        }
    }
}

fn validate_registries(registries: &[RegistryConfig], errors: &mut Vec<String>) {
    for (idx, reg) in registries.iter().enumerate() {
        let prefix = format!("workloads.registries[{idx}]");
        if reg.host.trim().is_empty() {
            errors.push(format!("{prefix}.host must not be empty"));
        } else if reg.host.chars().any(|c| c.is_control() || c.is_whitespace()) {
            errors.push(format!(
                "{prefix}.host must not contain control or whitespace characters"
            ));
        }

        let kind = reg.kind.trim();
        if !kind.is_empty()
            && !matches!(
                kind.to_ascii_lowercase().as_str(),
                "dockerhub" | "ghcr" | "ecr" | "mirror" | "custom"
            )
        {
            errors.push(format!(
                "{prefix}.kind '{}' is invalid; expected one of \"dockerhub\", \"ghcr\", \"ecr\", \"mirror\", \"custom\", or \"\"",
                reg.kind
            ));
        }

        for (m_idx, mirror) in reg.mirrors.iter().enumerate() {
            if !registry_url_allowed(mirror, reg.allow_insecure_http) {
                errors.push(format!(
                    "{prefix}.mirrors[{m_idx}] must use HTTPS, loopback HTTP or explicitly allow_insecure_http"
                ));
            }
        }

        if let Some(region) = &reg.ecr_region
            && region.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            errors.push(format!(
                "{prefix}.ecr_region must not contain control or whitespace characters"
            ));
        }
    }
}

fn is_valid_cidr(cidr: &str) -> bool {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    if ip_str.parse::<std::net::Ipv4Addr>().is_ok() {
        prefix <= 32
    } else if ip_str.parse::<std::net::Ipv6Addr>().is_ok() {
        prefix <= 128
    } else {
        false
    }
}

fn diff_map<T: PartialEq>(current: &BTreeMap<String, T>, desired: &BTreeMap<String, T>, prefix: &str, items: &mut Vec<DiffItem>) {
    for (k, v) in desired {
        match current.get(k) {
            None => items.push(DiffItem {
                op: DiffOp::Add,
                path: format!("{prefix}.{k}"),
                summary: format!("create {k}"),
            }),
            Some(old) if old != v => items.push(DiffItem {
                op: DiffOp::Change,
                path: format!("{prefix}.{k}"),
                summary: format!("update {k}"),
            }),
            Some(_) => {}
        }
    }
    for k in current.keys() {
        if !desired.contains_key(k) {
            items.push(DiffItem {
                op: DiffOp::Remove,
                path: format!("{prefix}.{k}"),
                summary: format!("remove {k}"),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
schema = "kiri.node/v1"

[node]
hostname = "edge-01"
image = "ghcr.io/kiri/linux:0.1.0"

[network.interfaces.eth0]
dhcp = false
addresses = ["10.42.0.11/24"]
gateway = "10.42.0.1"

[network.wireguard]
enabled = true
endpoint = "hub.runkiri.com:51820"
private_key = "super-secret-wg-key"

[workloads.containers.ingress]
image = "ghcr.io/kiri/proxy:0.4.0"
ports = ["443:443/tcp"]

[workloads.containers.ingress.env]
API_TOKEN = "tok_12345"
LOG_LEVEL = "info"

[workloads.vms.db-replica]
image = "ghcr.io/kiri/vm-debian:12"
vcpus = 4
memory_mib = 8192
disk_gib = 80
autostart = true
"#;

    #[test]
    fn parses_validates_and_redacts_secrets() {
        let cfg = NodeConfig::parse_toml(SAMPLE).expect("valid config");
        let safe = cfg.redacted();
        assert_eq!(safe.network.wireguard.private_key.as_deref(), Some(REDACTED));
        assert_eq!(safe.workloads.containers["ingress"].env["API_TOKEN"], REDACTED);
        assert_eq!(safe.workloads.containers["ingress"].env["LOG_LEVEL"], "info");
    }

    #[test]
    fn semantic_diff_arms_rollback_on_image_upgrade() {
        let a = NodeConfig::parse_toml(SAMPLE).unwrap();
        let mut b = a.clone();
        b.node.image = "ghcr.io/kiri/linux:0.2.0".into();
        let d = a.diff(&b);
        assert!(d.reboot_required);
        assert!(d.rollback_armed);
        assert_eq!(d.items.len(), 1);
        assert_eq!(d.items[0].path, "node.image");
    }

    #[test]
    fn container_resource_and_security_fields_default_when_absent() {
        let cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        let ingress = &cfg.workloads.containers["ingress"];
        assert_eq!(ingress.memory_mib, None);
        assert_eq!(ingress.cpu_percent, None);
        assert_eq!(ingress.pids_max, None);
        assert!(!ingress.privileged);
        assert!(!ingress.read_only_rootfs);
    }

    #[test]
    fn parses_container_resource_and_security_fields() {
        let raw = format!(
            "{SAMPLE}\n[workloads.containers.worker]\nimage = \"busybox:1.36\"\nmemory_mib = 256\ncpu_percent = 50\npids_max = 64\nread_only_rootfs = true\n"
        );
        let cfg = NodeConfig::parse_toml(&raw).expect("valid config");
        let worker = &cfg.workloads.containers["worker"];
        assert_eq!(worker.memory_mib, Some(256));
        assert_eq!(worker.cpu_percent, Some(50));
        assert_eq!(worker.pids_max, Some(64));
        assert!(worker.read_only_rootfs);
        assert!(!worker.privileged);
    }

    #[test]
    fn rejects_zero_container_limits() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        let ingress = cfg.workloads.containers.get_mut("ingress").unwrap();
        ingress.memory_mib = Some(0);
        ingress.cpu_percent = Some(0);
        ingress.pids_max = Some(0);
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("workloads.containers.ingress.memory_mib must be >= 1"), "{err}");
        assert!(err.contains("workloads.containers.ingress.cpu_percent must be between 1 and 10000"), "{err}");
        assert!(err.contains("workloads.containers.ingress.pids_max must be >= 1"), "{err}");
    }

    #[test]
    fn rejects_cpu_percent_above_range_and_accepts_bounds() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        let ingress = cfg.workloads.containers.get_mut("ingress").unwrap();
        ingress.cpu_percent = Some(10_001);
        assert!(cfg.validate().unwrap_err().to_string().contains("cpu_percent"));
        let ingress = cfg.workloads.containers.get_mut("ingress").unwrap();
        ingress.cpu_percent = Some(1);
        assert!(cfg.validate().is_ok());
        cfg.workloads.containers.get_mut("ingress").unwrap().cpu_percent = Some(10_000);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn network_policy_defaults_to_allow_all_when_absent() {
        let cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        let ingress = &cfg.workloads.containers["ingress"];
        assert_eq!(ingress.network, ContainerNetworkPolicy::default());
        assert!(ingress.network.allow_egress);
        assert!(ingress.network.allow_ingress);
        assert!(ingress.network.deny_egress_ports.is_empty());
        assert!(ingress.network.allow_ingress_ports.is_empty());
    }

    #[test]
    fn network_policy_defaults_are_true_for_partial_tables() {
        let raw = format!("{SAMPLE}\n[workloads.containers.worker]\nimage = \"busybox:1.36\"\n[workloads.containers.worker.network]\ndeny_egress_ports = [25, 465]\n");
        let cfg = NodeConfig::parse_toml(&raw).expect("valid config");
        let policy = &cfg.workloads.containers["worker"].network;
        assert!(policy.allow_egress);
        assert!(policy.allow_ingress);
        assert_eq!(policy.deny_egress_ports, vec![25, 465]);
        assert!(policy.allow_ingress_ports.is_empty());
    }

    #[test]
    fn parses_full_network_policy() {
        let raw = format!(
            "{SAMPLE}\n[workloads.containers.worker]\nimage = \"busybox:1.36\"\n[workloads.containers.worker.network]\nallow_egress = false\nallow_ingress = true\ndeny_egress_ports = [23]\nallow_ingress_ports = [443, 8443]\n"
        );
        let cfg = NodeConfig::parse_toml(&raw).expect("valid config");
        let policy = &cfg.workloads.containers["worker"].network;
        assert!(!policy.allow_egress);
        assert!(policy.allow_ingress);
        assert_eq!(policy.deny_egress_ports, vec![23]);
        assert_eq!(policy.allow_ingress_ports, vec![443, 8443]);
    }

    #[test]
    fn rejects_port_zero_in_network_policy() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        let ingress = cfg.workloads.containers.get_mut("ingress").unwrap();
        ingress.network.deny_egress_ports = vec![0, 25];
        ingress.network.allow_ingress_ports = vec![443, 0];
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("workloads.containers.ingress.network.deny_egress_ports must not contain port 0"), "{err}");
        assert!(err.contains("workloads.containers.ingress.network.allow_ingress_ports must not contain port 0"), "{err}");
    }

    #[test]
    fn accepts_port_bounds_in_network_policy() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        let ingress = cfg.workloads.containers.get_mut("ingress").unwrap();
        ingress.network.deny_egress_ports = vec![1, u16::MAX];
        ingress.network.allow_ingress_ports = vec![1, u16::MAX];
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_invalid_vm_resources() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        cfg.workloads.vms.get_mut("db-replica").unwrap().vcpus = 0;
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("vcpus must be >= 1"));
    }

    #[test]
    fn fleet_and_multinode_k3s_validation_and_redaction() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        cfg.fleet.controller = Some("https://fleet.kiri.local:8443".into());
        cfg.fleet.ca_fingerprint = Some("a".repeat(64));
        cfg.fleet.join_token = Some("kjt_secret_token_1234".into());
        cfg.workloads.kubernetes.enabled = true;
        cfg.workloads.kubernetes.role = Some("agent".into());
        cfg.workloads.kubernetes.server_url = Some("https://10.100.0.10:6443".into());
        cfg.workloads.kubernetes.token = Some("k3s-cluster-secret".into());
        cfg.workloads.kubernetes.node_ip = Some("10.100.0.11".into());
        cfg.workloads.kubernetes.flannel_iface = Some("wg0".into());
        assert!(cfg.validate().is_ok());

        let redacted = cfg.redacted();
        assert_eq!(redacted.fleet.join_token.as_deref(), Some(REDACTED));
        assert_eq!(redacted.workloads.kubernetes.token.as_deref(), Some(REDACTED));

        // Bad CA fingerprint is rejected
        let mut bad_fp = cfg.clone();
        bad_fp.fleet.ca_fingerprint = Some("not-a-sha256".into());
        assert!(bad_fp.validate().is_err());

        // Agent without server_url/token is rejected
        let mut bad_agent = cfg.clone();
        bad_agent.workloads.kubernetes.server_url = None;
        assert!(bad_agent.validate().is_err());
    }

    #[test]
    fn runtime_workload_validation_rules() {
        let base = NodeConfig::parse_toml(SAMPLE).unwrap();

        // Allowed engine values without custom cri_endpoint pass.
        for engine in [None, Some("auto"), Some("kiri"), Some("containerd")] {
            let mut cfg = base.clone();
            cfg.workloads.runtime.engine = engine.map(str::to_string);
            assert!(cfg.validate().is_ok(), "engine={engine:?} should be valid");
        }

        // Unknown engine fails.
        let mut bad_engine = base.clone();
        bad_engine.workloads.runtime.engine = Some("podman".into());
        let err = bad_engine.validate().unwrap_err().to_string();
        assert!(err.contains("workloads.runtime.engine"), "{err}");

        // Custom engine requires non-empty unix:// cri_endpoint.
        let mut custom_missing = base.clone();
        custom_missing.workloads.runtime.engine = Some("custom".into());
        assert!(custom_missing.validate().unwrap_err().to_string().contains("cri_endpoint"));

        let mut custom_bad_scheme = base.clone();
        custom_bad_scheme.workloads.runtime.engine = Some("custom".into());
        custom_bad_scheme.workloads.runtime.cri_endpoint = Some("tcp://127.0.0.1:2375".into());
        assert!(custom_bad_scheme.validate().unwrap_err().to_string().contains("unix://"));

        let mut custom_empty_path = base.clone();
        custom_empty_path.workloads.runtime.engine = Some("custom".into());
        custom_empty_path.workloads.runtime.cri_endpoint = Some("unix://".into());
        assert!(custom_empty_path.validate().is_err());

        let mut custom_ok = base.clone();
        custom_ok.workloads.runtime.engine = Some("custom".into());
        custom_ok.workloads.runtime.cri_endpoint = Some("unix:///run/crio/crio.sock".into());
        assert!(custom_ok.validate().is_ok());

        // Setting cri_endpoint when engine != "custom" is rejected.
        let mut unexpected_ep = base.clone();
        unexpected_ep.workloads.runtime.engine = Some("kiri".into());
        unexpected_ep.workloads.runtime.cri_endpoint = Some("unix:///run/crio/crio.sock".into());
        let err = unexpected_ep.validate().unwrap_err().to_string();
        assert!(err.contains("workloads.runtime.cri_endpoint"), "{err}");
    }

    #[test]
    fn kubernetes_cluster_init_validation_rules() {
        let base = NodeConfig::parse_toml(SAMPLE).unwrap();

        // Primary HA server with cluster_init = true and no server_url is valid.
        let mut ha_primary = base.clone();
        ha_primary.workloads.kubernetes.enabled = true;
        ha_primary.workloads.kubernetes.role = Some("server".into());
        ha_primary.workloads.kubernetes.cluster_init = true;
        ha_primary.workloads.kubernetes.token = Some("ha-secret".into());
        assert!(ha_primary.validate().is_ok());

        // Default role (None -> server) with cluster_init = true is valid.
        let mut ha_default_role = ha_primary.clone();
        ha_default_role.workloads.kubernetes.role = None;
        assert!(ha_default_role.validate().is_ok());

        // Secondary HA server joining with server_url and cluster_init = false is valid.
        let mut ha_secondary = base.clone();
        ha_secondary.workloads.kubernetes.enabled = true;
        ha_secondary.workloads.kubernetes.role = Some("server".into());
        ha_secondary.workloads.kubernetes.cluster_init = false;
        ha_secondary.workloads.kubernetes.server_url = Some("https://10.100.0.10:6443".into());
        ha_secondary.workloads.kubernetes.token = Some("ha-secret".into());
        assert!(ha_secondary.validate().is_ok());

        // cluster_init = true on an agent is rejected.
        let mut bad_agent = base.clone();
        bad_agent.workloads.kubernetes.enabled = true;
        bad_agent.workloads.kubernetes.role = Some("agent".into());
        bad_agent.workloads.kubernetes.cluster_init = true;
        bad_agent.workloads.kubernetes.token = Some("ha-secret".into());
        let err = bad_agent.validate().unwrap_err().to_string();
        assert!(err.contains("cluster_init"), "{err}");

        // cluster_init = true AND server_url set on the same server is rejected.
        let mut both_set = ha_primary.clone();
        both_set.workloads.kubernetes.server_url = Some("https://10.100.0.10:6443".into());
        let err = both_set.validate().unwrap_err().to_string();
        assert!(err.contains("cluster_init") && err.contains("server_url"), "{err}");
    }

    #[test]
    fn diff_detects_runtime_and_cluster_init_changes() {
        let a = NodeConfig::parse_toml(SAMPLE).unwrap();

        let mut b = a.clone();
        b.workloads.runtime.engine = Some("kiri".into());
        b.workloads.runtime.docker_api = true;
        let diff_rt = a.diff(&b);
        assert_eq!(diff_rt.items.len(), 1);
        assert_eq!(diff_rt.items[0].path, "workloads.runtime");
        assert!(diff_rt.items[0].summary.contains("auto -> kiri"), "{}", diff_rt.items[0].summary);
        assert!(diff_rt.items[0].summary.contains("docker_api: false -> true"), "{}", diff_rt.items[0].summary);

        let mut c = a.clone();
        c.workloads.kubernetes.enabled = true;
        c.workloads.kubernetes.role = Some("server".into());
        c.workloads.kubernetes.cluster_init = true;
        let diff_ha = a.diff(&c);
        assert_eq!(diff_ha.items.len(), 1);
        assert_eq!(diff_ha.items[0].path, "workloads.kubernetes");
        assert!(diff_ha.items[0].summary.contains("cluster_init: false -> true"), "{}", diff_ha.items[0].summary);
    }

    #[test]
    fn host_firewall_validation_and_rollback_diff() {
        let raw = format!(
            "{SAMPLE}\n[network.firewall]\nenabled = true\ndefault_input = \"drop\"\ndefault_output = \"accept\"\nallow_kiri_control = true\n\n[[network.firewall.ingress]]\nname = \"https\"\naction = \"accept\"\nprotocol = \"tcp\"\nport = 443\ncidr = \"0.0.0.0/0\"\n\n[[network.firewall.ingress]]\nname = \"nodeports\"\naction = \"accept\"\nprotocol = \"tcp\"\nport = 30000\nport_end = 32767\ninterface = \"eth0\"\n\n[[network.firewall.egress]]\nname = \"block-smtp\"\naction = \"reject\"\nprotocol = \"tcp\"\nport = 25\n"
        );
        let cfg = NodeConfig::parse_toml(&raw).expect("valid firewall config");
        assert!(cfg.network.firewall.enabled);
        assert_eq!(cfg.network.firewall.default_input, FirewallPolicy::Drop);
        assert_eq!(cfg.network.firewall.ingress.len(), 2);
        assert_eq!(cfg.network.firewall.egress.len(), 1);

        let base = NodeConfig::parse_toml(SAMPLE).unwrap();
        let diff = base.diff(&cfg);
        assert!(diff.rollback_armed, "firewall changes must arm the rollback watchdog");
        assert!(diff.items.iter().any(|i| i.path == "network.firewall"));

        // Invalid CIDR, inverted range, ICMP+port, bad interface, injection chars must all fail.
        let mut bad = cfg.clone();
        bad.network.firewall.ingress[0].cidr = Some("10.0.0.1/33".into());
        bad.network.firewall.ingress[1].port_end = Some(29999);
        bad.network.firewall.egress[0].protocol = FirewallProtocol::Icmp;
        bad.network.firewall.egress[0].interface = Some("eth0; drop".into());
        bad.network.firewall.ingress[0].name = Some("bad\"quote".into());
        let err = bad.validate().unwrap_err().to_string();
        assert!(err.contains("cidr"), "{err}");
        assert!(err.contains("port_end"), "{err}");
        assert!(err.contains("only valid for protocol"), "{err}");
        assert!(err.contains("interface"), "{err}");
        assert!(err.contains("name"), "{err}");
    }

    #[test]
    fn security_signing_and_state_encryption_validation() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        let key = format!("ed25519:{}", "ab".repeat(32));
        cfg.security.release_signing_keys = vec![key];
        cfg.security.require_signed_releases = true;
        cfg.security.state_encryption.enabled = true;
        cfg.security.state_encryption.provider = "tpm2-or-keyfile".into();
        cfg.security.state_encryption.tpm_pcrs = vec![7, 14];
        assert!(cfg.validate().is_ok());

        let base = NodeConfig::parse_toml(SAMPLE).unwrap();
        let diff = base.diff(&cfg);
        assert!(diff.items.iter().any(|i| i.path == "security"));

        let mut bad = NodeConfig::parse_toml(SAMPLE).unwrap();
        bad.security.release_signing_keys = vec!["ed25519:not-hex".into()];
        bad.security.state_encryption.enabled = true;
        bad.security.state_encryption.provider = "keyfile".into();
        bad.security.state_encryption.tpm_pcrs = vec![24];
        let err = bad.validate().unwrap_err().to_string();
        assert!(err.contains("release_signing_keys"), "{err}");
        assert!(err.contains("tpm_pcrs"), "{err}");
        assert!(err.contains("keyfile"), "{err}");

        let mut missing_keys = NodeConfig::parse_toml(SAMPLE).unwrap();
        missing_keys.security.require_signed_releases = true;
        assert!(missing_keys.validate().unwrap_err().to_string().contains("release_signing_keys is empty"));
    }

    #[test]
    fn storage_extra_disks_validation_and_diff() {
        let raw = format!(
            "{SAMPLE}\n[storage.disks.nvme-data]\ndevice = \"/dev/nvme1n1\"\nmount_point = \"/var/lib/data\"\nfilesystem = \"ext4\"\nformat_if_empty = true\nmount_options = \"noatime,discard\"\nlabel = \"KIRI_DATA\"\n\n[storage.disks.archive]\ndevice = \"LABEL=ARCHIVE0\"\nmount_point = \"/mnt/archive\"\nfilesystem = \"xfs\"\n"
        );
        let cfg = NodeConfig::parse_toml(&raw).expect("valid storage.disks config");
        assert_eq!(cfg.storage.disks.len(), 2);

        let base = NodeConfig::parse_toml(SAMPLE).unwrap();
        let diff = base.diff(&cfg);
        assert!(diff.items.iter().any(|i| i.path == "storage.disks.nvme-data"));
        assert!(diff.items.iter().any(|i| i.path == "storage.disks.archive"));

        // Reject reserved mount point, duplicate mount points, bad device, unknown fs.
        let mut bad = cfg.clone();
        bad.storage.disks.get_mut("nvme-data").unwrap().mount_point = "/var/lib/kiri".into();
        bad.storage.disks.get_mut("archive").unwrap().filesystem = "ntfs".into();
        bad.storage.disks.get_mut("archive").unwrap().device = "relative/path".into();
        let err = bad.validate().unwrap_err().to_string();
        assert!(err.contains("mount_point"), "{err}");
        assert!(err.contains("filesystem"), "{err}");
        assert!(err.contains("device"), "{err}");
    }

    #[test]
    fn registries_parse_validate_redact_and_diff() {
        let raw = format!(
            r#"{SAMPLE}
[[workloads.registries]]
host = "docker.io"
kind = "dockerhub"
mirrors = ["https://mirror.gcr.io", "http://10.42.0.5:5000"]
allow_insecure_http = true
username = "kiri-pull"
password = "dckr_pat_super_secret"

[[workloads.registries]]
host = "ghcr.io"
kind = "ghcr"
username = "octocat"
password = "ghp_private_package_token"

[[workloads.registries]]
host = "123456789012.dkr.ecr.eu-central-1.amazonaws.com"
kind = "ecr"
username = "AWS"
password = "eyJwYXlsb2FkIjoiZWNyLXRva2VuIn0="
ecr_region = "eu-central-1"

[[workloads.registries]]
host = "*"
kind = "mirror"
mirrors = ["https://cache.internal.local"]
"#
        );

        let cfg = NodeConfig::parse_toml(&raw).expect("valid registries config");
        assert_eq!(cfg.workloads.registries.len(), 4);
        assert_eq!(cfg.workloads.registries[0].host, "docker.io");
        assert_eq!(
            cfg.workloads.registries[0].mirrors,
            vec!["https://mirror.gcr.io", "http://10.42.0.5:5000"]
        );
        assert_eq!(cfg.workloads.registries[1].kind, "ghcr");
        assert_eq!(cfg.workloads.registries[2].ecr_region.as_deref(), Some("eu-central-1"));
        assert_eq!(cfg.workloads.registries[3].host, "*");

        // Non-empty passwords are redacted; empty or absent passwords stay untouched.
        let mut with_empty = cfg.clone();
        with_empty.workloads.registries[3].password = Some(String::new());
        let safe = with_empty.redacted();
        assert_eq!(safe.workloads.registries[0].password.as_deref(), Some(REDACTED));
        assert_eq!(safe.workloads.registries[1].password.as_deref(), Some(REDACTED));
        assert_eq!(safe.workloads.registries[2].password.as_deref(), Some(REDACTED));
        assert_eq!(safe.workloads.registries[3].password.as_deref(), Some(""));

        // Diff detects registry changes without exposing secrets.
        let base = NodeConfig::parse_toml(SAMPLE).unwrap();
        let diff = base.diff(&cfg);
        let reg_diff = diff
            .items
            .iter()
            .find(|i| i.path == "workloads.registries")
            .expect("registries diff item");
        assert!(reg_diff.summary.contains("0 -> 4"), "{}", reg_diff.summary);
        assert!(!reg_diff.summary.contains("dckr_pat_super_secret"));
    }

    #[test]
    fn restore_only_matching_credentials() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        let secret = format!("test-cred-{}", std::process::id());
        cfg.fleet.join_token = Some(secret.clone());
        cfg.workloads.kubernetes.token = Some(secret.clone());
        cfg.workloads.registries.push(RegistryConfig {
            host: "docker.io".into(),
            kind: "dockerhub".into(),
            username: Some("puller".into()),
            password: Some(secret),
            ..Default::default()
        });
        let mut edit = cfg.redacted();
        edit.restore_redacted_secrets(&cfg).unwrap();
        assert!(edit == cfg);
        for (kind, user, valid) in [
            ("DockerHub", "puller", true),
            ("custom", "puller", false),
            ("dockerhub", "other", false),
        ] {
            let mut edit = cfg.redacted();
            let reg = &mut edit.workloads.registries[0];
            reg.host = "REGISTRY-1.DOCKER.IO".into();
            reg.kind = kind.into();
            reg.username = Some(user.into());
            assert_eq!(edit.restore_redacted_secrets(&cfg).is_ok(), valid);
            assert_eq!(
                edit.workloads.registries[0].password == cfg.workloads.registries[0].password,
                valid
            );
        }
        let mut missing = cfg.clone();
        missing.fleet.join_token = None;
        assert!(cfg.redacted().restore_redacted_secrets(&missing).is_err());
        let mut edit = cfg.redacted();
        edit.workloads
            .containers
            .get_mut("ingress")
            .unwrap()
            .env
            .insert("NEW_TOKEN".into(), REDACTED.into());
        assert!(edit.restore_redacted_secrets(&cfg).is_err());
    }

    #[test]
    fn redacted_registry_password_is_bound_to_mirror_destinations() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        cfg.workloads.registries.push(RegistryConfig {
            host: "*".into(),
            kind: "mirror".into(),
            mirrors: vec!["https://cache.example:5000/Team/".into()],
            username: Some("puller".into()),
            password: Some(format!("test-cred-{}", std::process::id())),
            ..Default::default()
        });
        for (destination, valid) in [
            ("https://CACHE.EXAMPLE:5000/Team", true),
            ("https://other.example:5000/Team", false),
            ("https://cache.example:5001/Team", false),
            ("https://cache.example:5000/team", false),
            ("http://cache.example:5000/Team", false),
        ] {
            let mut edit = cfg.redacted();
            edit.workloads.registries[0].mirrors[0] = destination.into();
            assert_eq!(edit.restore_redacted_secrets(&cfg).is_ok(), valid);
            assert_eq!(edit.workloads.registries[0].password == cfg.workloads.registries[0].password, valid);
        }
        let mut edit = cfg.redacted();
        edit.workloads.registries[0].mirrors.push("https://other.example".into());
        assert!(edit.restore_redacted_secrets(&cfg).is_err());
    }

    #[test]
    fn http_mirrors_require_explicit_permission_outside_loopback() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        cfg.workloads.registries.push(RegistryConfig {
            host: "*".into(),
            ..Default::default()
        });
        for host in ["localhost", "127.0.0.1", "[::1]", "localhost:5000", "[::1]:5000"] {
            cfg.workloads.registries[0].mirrors = vec![format!("http://{host}/cache")];
            assert!(cfg.validate().is_ok());
        }
        for host in ["localhost.example.org", "localhost:5000@evil.example", "cache.lan:5000"] {
            cfg.workloads.registries[0].mirrors = vec![format!("http://{host}")];
            assert!(cfg.validate().is_err());
        }
        let before = cfg.clone();
        cfg.workloads.registries[0].allow_insecure_http = true;
        assert!(cfg.validate().is_ok());
        assert!(!before.diff(&cfg).is_empty());
    }

    #[test]
    fn registries_validation_rejects_bad_host_kind_and_mirrors() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        cfg.workloads.registries = vec![
            RegistryConfig {
                host: "".into(),
                kind: "".into(),
                mirrors: vec!["ftp://mirror.invalid".into(), "mirror.no-scheme.io".into(), "https://".into()],
                username: None,
                password: None,
                allow_insecure_http: false,
                ecr_region: None,
            },
            RegistryConfig {
                host: "bad\nhost".into(),
                kind: "unknown-kind".into(),
                mirrors: vec!["https://ok.mirror.io".into()],
                username: None,
                password: None,
                allow_insecure_http: false,
                ecr_region: Some("eu\tcentral".into()),
            },
        ];

        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("workloads.registries[0].host must not be empty"), "{err}");
        assert!(err.contains("workloads.registries[0].mirrors[0]"), "{err}");
        assert!(err.contains("workloads.registries[0].mirrors[1]"), "{err}");
        assert!(err.contains("workloads.registries[0].mirrors[2]"), "{err}");
        assert!(err.contains("workloads.registries[1].host must not contain control"), "{err}");
        assert!(err.contains("workloads.registries[1].kind 'unknown-kind' is invalid"), "{err}");
        assert!(err.contains("workloads.registries[1].ecr_region"), "{err}");
    }
}
