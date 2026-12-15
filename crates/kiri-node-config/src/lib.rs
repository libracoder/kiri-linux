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

/// Selectable Kiri Linux Desktop edition (`gnome` everyday desktop or `studio` Omarchy-style tiling).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DesktopEdition {
    #[default]
    Gnome,
    Studio,
}

impl DesktopEdition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gnome => "gnome",
            Self::Studio => "studio",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "gnome" => Some(Self::Gnome),
            "studio" => Some(Self::Studio),
            _ => None,
        }
    }
}

/// Kiri Linux Desktop settings (`[desktop]`).
/// Immutable A/B base OS with persistent Flatpak apps, built-in Kiri Runtime containers,
/// and optional `/nix` store bind-mounted from `KIRI_STATE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DesktopConfig {
    /// Start the zero-systemd Wayland desktop session.
    pub enabled: bool,
    /// Desktop edition: `gnome` (GNOME 48 everyday desktop) or `studio` (Omarchy-style tiling dev desktop).
    pub edition: DesktopEdition,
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
    /// Enable sandboxed Flatpak / Flathub apps persisted on `KIRI_STATE/flatpak`.
    pub flatpak: bool,
    /// Enable Kiri Runtime local OCI / Docker API for developer containers.
    pub kiri_runtime: bool,
    /// Bind-mount persistent `KIRI_STATE/nix` at `/nix` for declarative `nix develop` shells.
    pub nix: bool,
    /// System timezone (e.g. `UTC`, `America/New_York`, `Europe/Berlin`).
    pub timezone: String,
    /// XKB keyboard layout (e.g. `us`, `gb`, `de`, `fr`).
    pub keyboard_layout: String,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            edition: DesktopEdition::Gnome,
            user: "kiri".to_string(),
            theme: "kiri-blue".to_string(),
            dock: DockMode::Autohide,
            wallpaper: WallpaperStyle::VisorEmblem,
            gaps_px: 10,
            corner_radius_px: 12,
            terminal: "foot".to_string(),
            autologin: true,
            flatpak: true,
            kiri_runtime: true,
            nix: false,
            timezone: "UTC".to_string(),
            keyboard_layout: "us".to_string(),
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
    pub containers: BTreeMap<String, ContainerWorkload>,
    #[serde(default)]
    pub vms: BTreeMap<String, VmWorkload>,
    #[serde(default)]
    pub kubernetes: KubernetesWorkload,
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
            if self.desktop.timezone.trim().is_empty() {
                errors.push("desktop.timezone must not be empty when desktop is enabled".to_string());
            }
            if self.desktop.keyboard_layout.trim().is_empty() {
                errors.push("desktop.keyboard_layout must not be empty when desktop is enabled".to_string());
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
        if self.network != desired.network {
            out.rollback_armed = true;
            out.items.push(DiffItem {
                op: DiffOp::Change,
                path: "network".into(),
                summary: "network configuration changed (rollback timer armed)".into(),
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
        if self.desktop != desired.desktop {
            let mut changed = Vec::new();
            let (a, b) = (&self.desktop, &desired.desktop);
            if a.enabled != b.enabled {
                changed.push(format!("enabled: {} -> {}", a.enabled, b.enabled));
            }
            if a.edition != b.edition {
                changed.push(format!("edition: {} -> {}", a.edition.as_str(), b.edition.as_str()));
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
            if a.flatpak != b.flatpak {
                changed.push(format!("flatpak: {} -> {}", a.flatpak, b.flatpak));
            }
            if a.kiri_runtime != b.kiri_runtime {
                changed.push(format!("kiri_runtime: {} -> {}", a.kiri_runtime, b.kiri_runtime));
            }
            if a.nix != b.nix {
                changed.push(format!("nix: {} -> {}", a.nix, b.nix));
            }
            if a.timezone != b.timezone {
                changed.push(format!("timezone: {} -> {}", a.timezone, b.timezone));
            }
            if a.keyboard_layout != b.keyboard_layout {
                changed.push(format!("keyboard_layout: {} -> {}", a.keyboard_layout, b.keyboard_layout));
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
    fn desktop_config_validates_and_diffs_nix_flatpak_runtime() {
        let a = NodeConfig::parse_toml(SAMPLE).unwrap();
        assert!(!a.desktop.enabled);
        assert!(a.desktop.flatpak);
        assert!(a.desktop.kiri_runtime);
        assert!(!a.desktop.nix);

        let mut b = a.clone();
        b.desktop.enabled = true;
        b.desktop.user = "alice".into();
        b.desktop.theme = "kiri-blue".into();
        b.desktop.nix = true;
        b.desktop.timezone = "Europe/Berlin".into();
        b.desktop.keyboard_layout = "de".into();
        assert!(b.validate().is_ok());

        let diff = a.diff(&b);
        assert_eq!(diff.items.len(), 1);
        assert_eq!(diff.items[0].path, "desktop");
        assert!(diff.items[0].summary.contains("nix: false -> true"), "{}", diff.items[0].summary);

        let mut bad = b.clone();
        bad.desktop.user = "bad user!".into();
        assert!(bad.validate().is_err());
    }
}
