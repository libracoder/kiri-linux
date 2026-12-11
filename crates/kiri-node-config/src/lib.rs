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
    pub network: NetworkConfig,
    #[serde(default)]
    pub workloads: WorkloadsConfig,
    #[serde(default)]
    pub desktop: DesktopConfig,
    #[serde(default)]
    pub debug: DebugConfig,
}

/// Largest accepted `desktop.gaps_px`.
pub const MAX_DESKTOP_GAPS_PX: u16 = 64;
/// Largest accepted `desktop.corner_radius_px`.
pub const MAX_DESKTOP_CORNER_RADIUS_PX: u16 = 32;

/// Kiri Desktop settings (`[desktop]`). `kiri-theme` renders these into the user's config files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DesktopConfig {
    /// Install and start the Niri-based desktop session.
    pub enabled: bool,
    /// Login name of the desktop user. ASCII letters, digits, `-` and `_` only.
    pub user: String,
    /// Built-in theme name (see `kiri-theme list`) or the name of a custom theme.
    pub theme: String,
    pub dock: DockMode,
    pub wallpaper: WallpaperStyle,
    pub gaps_px: u16,
    pub corner_radius_px: u16,
    /// Terminal command bound to `Mod+Return`.
    pub terminal: String,
    /// Log the desktop user in automatically on the console.
    pub autologin: bool,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            user: "kiri".to_string(),
            theme: "obsidian-amber".to_string(),
            dock: DockMode::Hidden,
            wallpaper: WallpaperStyle::VisorEmblem,
            gaps_px: 10,
            corner_radius_px: 12,
            terminal: "foot".to_string(),
            autologin: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DockMode {
    #[default]
    Hidden,
    Autohide,
}

impl DockMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hidden => "hidden",
            Self::Autohide => "autohide",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "hidden" => Some(Self::Hidden),
            "autohide" => Some(Self::Autohide),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WallpaperStyle {
    #[default]
    VisorEmblem,
    VisorCircuit,
    AmberHorizon,
    MinimalGrid,
}

impl WallpaperStyle {
    pub const ALL: [Self; 4] = [Self::VisorEmblem, Self::VisorCircuit, Self::AmberHorizon, Self::MinimalGrid];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::VisorEmblem => "visor-emblem",
            Self::VisorCircuit => "visor-circuit",
            Self::AmberHorizon => "amber-horizon",
            Self::MinimalGrid => "minimal-grid",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|style| style.as_str() == raw)
    }
}

fn valid_desktop_user(user: &str) -> bool {
    !user.is_empty() && user.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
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
    pub containers: BTreeMap<String, ContainerWorkload>,
    #[serde(default)]
    pub vms: BTreeMap<String, VmWorkload>,
    #[serde(default)]
    pub kubernetes: KubernetesWorkload,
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
        if out.network.wireguard.private_key.is_some() {
            out.network.wireguard.private_key = Some(REDACTED.to_string());
        }
        for c in out.workloads.containers.values_mut() {
            for (k, v) in c.env.iter_mut() {
                let upper = k.to_ascii_uppercase();
                if upper.contains("SECRET") || upper.contains("TOKEN") || upper.contains("PASSWORD") || upper.contains("KEY") {
                    *v = REDACTED.to_string();
                }
            }
        }
        out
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
        if self.desktop.enabled {
            if !valid_desktop_user(&self.desktop.user) {
                errors.push(format!(
                    "desktop.user '{}' must be non-empty and contain only ASCII letters, digits, '-' or '_'",
                    self.desktop.user
                ));
            }
            if self.desktop.theme.trim().is_empty() {
                errors.push("desktop.theme must not be empty when desktop is enabled".to_string());
            }
            if self.desktop.terminal.trim().is_empty() {
                errors.push("desktop.terminal must not be empty when desktop is enabled".to_string());
            }
            if self.desktop.gaps_px > MAX_DESKTOP_GAPS_PX {
                errors.push(format!("desktop.gaps_px must be <= {MAX_DESKTOP_GAPS_PX}"));
            }
            if self.desktop.corner_radius_px > MAX_DESKTOP_CORNER_RADIUS_PX {
                errors.push(format!("desktop.corner_radius_px must be <= {MAX_DESKTOP_CORNER_RADIUS_PX}"));
            }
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
        if self.network != desired.network {
            out.rollback_armed = true;
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "network".into(),
                summary: "network configuration changed (rollback timer armed)".into(),
            });
        }

        diff_map(&self.workloads.containers, &desired.workloads.containers, "workloads.containers", &mut out.items);
        diff_map(&self.workloads.vms, &desired.workloads.vms, "workloads.vms", &mut out.items);

        if self.workloads.kubernetes != desired.workloads.kubernetes {
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "workloads.kubernetes".into(),
                summary: format!("enabled: {} -> {}", self.workloads.kubernetes.enabled, desired.workloads.kubernetes.enabled),
            });
        }
        if self.desktop != desired.desktop {
            let mut changed = Vec::new();
            let (a, b) = (&self.desktop, &desired.desktop);
            if a.enabled != b.enabled {
                changed.push(format!("enabled: {} -> {}", a.enabled, b.enabled));
            }
            if a.user != b.user {
                changed.push(format!("user: {} -> {}", a.user, b.user));
            }
            if a.theme != b.theme {
                changed.push(format!("theme: {} -> {}", a.theme, b.theme));
            }
            if a.dock != b.dock {
                changed.push(format!("dock: {} -> {}", a.dock.as_str(), b.dock.as_str()));
            }
            if a.wallpaper != b.wallpaper {
                changed.push(format!("wallpaper: {} -> {}", a.wallpaper.as_str(), b.wallpaper.as_str()));
            }
            if a.gaps_px != b.gaps_px {
                changed.push(format!("gaps_px: {} -> {}", a.gaps_px, b.gaps_px));
            }
            if a.corner_radius_px != b.corner_radius_px {
                changed.push(format!("corner_radius_px: {} -> {}", a.corner_radius_px, b.corner_radius_px));
            }
            if a.terminal != b.terminal {
                changed.push(format!("terminal: {} -> {}", a.terminal, b.terminal));
            }
            if a.autologin != b.autologin {
                changed.push(format!("autologin: {} -> {}", a.autologin, b.autologin));
            }
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "desktop".into(),
                summary: changed.join(", "),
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

    const EXAMPLE_DESKTOP: &str = include_str!("../../../examples/thinkpad-desktop.toml");

    #[test]
    fn desktop_defaults_when_section_is_absent() {
        let cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        assert_eq!(cfg.desktop, DesktopConfig::default());
        assert!(!cfg.desktop.enabled);
        assert_eq!(cfg.desktop.user, "kiri");
        assert_eq!(cfg.desktop.theme, "obsidian-amber");
        assert_eq!(cfg.desktop.dock, DockMode::Hidden);
        assert_eq!(cfg.desktop.wallpaper, WallpaperStyle::VisorEmblem);
        assert_eq!(cfg.desktop.gaps_px, 10);
        assert_eq!(cfg.desktop.corner_radius_px, 12);
        assert_eq!(cfg.desktop.terminal, "foot");
        assert!(cfg.desktop.autologin);
    }

    #[test]
    fn parses_desktop_section_with_kebab_case_enums() {
        let raw = format!(
            "{SAMPLE}\n[desktop]\nenabled = true\nuser = \"ops-1\"\ntheme = \"tokyo-night\"\ndock = \"autohide\"\nwallpaper = \"amber-horizon\"\ngaps_px = 0\ncorner_radius_px = 32\nterminal = \"ghostty\"\nautologin = false\n"
        );
        let cfg = NodeConfig::parse_toml(&raw).expect("valid config");
        let d = &cfg.desktop;
        assert!(d.enabled);
        assert_eq!(d.user, "ops-1");
        assert_eq!(d.theme, "tokyo-night");
        assert_eq!(d.dock, DockMode::Autohide);
        assert_eq!(d.wallpaper, WallpaperStyle::AmberHorizon);
        assert_eq!(d.gaps_px, 0);
        assert_eq!(d.corner_radius_px, 32);
        assert_eq!(d.terminal, "ghostty");
        assert!(!d.autologin);
    }

    #[test]
    fn rejects_unknown_desktop_enum_values() {
        let bad_dock = format!("{SAMPLE}\n[desktop]\ndock = \"floating\"\n");
        assert!(NodeConfig::parse_toml(&bad_dock).is_err());
        let bad_wallpaper = format!("{SAMPLE}\n[desktop]\nwallpaper = \"VisorEmblem\"\n");
        assert!(NodeConfig::parse_toml(&bad_wallpaper).is_err());
    }

    #[test]
    fn enum_string_forms_round_trip() {
        for style in WallpaperStyle::ALL {
            assert_eq!(WallpaperStyle::parse(style.as_str()), Some(style));
        }
        assert_eq!(WallpaperStyle::parse("visor_emblem"), None);
        assert_eq!(DockMode::parse("hidden"), Some(DockMode::Hidden));
        assert_eq!(DockMode::parse("autohide"), Some(DockMode::Autohide));
        assert_eq!(DockMode::parse("Hidden"), None);
    }

    #[test]
    fn validates_desktop_fields_when_enabled() {
        let base = || {
            let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
            cfg.desktop.enabled = true;
            cfg
        };
        assert!(base().validate().is_ok());

        for bad_user in ["", "../root", "kiri/x", "pa ss", "us\u{e9}r"] {
            let mut cfg = base();
            cfg.desktop.user = bad_user.to_string();
            let err = cfg.validate().unwrap_err().to_string();
            assert!(err.contains("desktop.user"), "{bad_user}: {err}");
        }

        let mut cfg = base();
        cfg.desktop.theme = "  ".into();
        assert!(cfg.validate().unwrap_err().to_string().contains("desktop.theme must not be empty"));

        let mut cfg = base();
        cfg.desktop.terminal = String::new();
        assert!(cfg.validate().unwrap_err().to_string().contains("desktop.terminal"));

        let mut cfg = base();
        cfg.desktop.gaps_px = 65;
        cfg.desktop.corner_radius_px = 33;
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("desktop.gaps_px must be <= 64"), "{err}");
        assert!(err.contains("desktop.corner_radius_px must be <= 32"), "{err}");
    }

    #[test]
    fn accepts_desktop_bounds_and_skips_checks_when_disabled() {
        let mut cfg = NodeConfig::parse_toml(SAMPLE).unwrap();
        cfg.desktop.gaps_px = 64;
        cfg.desktop.corner_radius_px = 32;
        cfg.desktop.user = "../bad".into();
        cfg.desktop.theme = String::new();
        assert!(!cfg.desktop.enabled);
        assert!(cfg.validate().is_ok());
        cfg.desktop.enabled = true;
        cfg.desktop.user = "kiri_1".into();
        cfg.desktop.theme = "x".into();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn diff_reports_desktop_changes() {
        let a = NodeConfig::parse_toml(SAMPLE).unwrap();
        assert!(a.diff(&a.clone()).is_empty());

        let mut b = a.clone();
        b.desktop.theme = "kyoto-light".into();
        b.desktop.dock = DockMode::Autohide;
        let d = a.diff(&b);
        assert!(!d.reboot_required);
        assert!(!d.rollback_armed);
        assert_eq!(d.items.len(), 1);
        assert_eq!(d.items[0].op, DiffOp::Change);
        assert_eq!(d.items[0].path, "desktop");
        assert_eq!(d.items[0].summary, "theme: obsidian-amber -> kyoto-light, dock: hidden -> autohide");
    }

    #[test]
    fn example_thinkpad_desktop_config_is_valid() {
        let cfg = NodeConfig::parse_toml(EXAMPLE_DESKTOP).expect("example parses and validates");
        assert!(cfg.desktop.enabled);
        assert_eq!(cfg.desktop.theme, "obsidian-amber");
        assert_eq!(cfg.desktop.dock, DockMode::Hidden);
        assert_eq!(cfg.desktop.wallpaper, WallpaperStyle::VisorEmblem);
        assert_eq!(cfg.desktop.gaps_px, 10);
        assert_eq!(cfg.desktop.corner_radius_px, 12);
        assert_eq!(cfg.desktop.terminal, "foot");
        assert!(cfg.network.interfaces["auto"].dhcp);
        assert!(cfg.workloads.containers.is_empty());
    }
}
