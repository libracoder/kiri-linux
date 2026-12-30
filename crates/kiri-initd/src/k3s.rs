//! Pillar 4: real k3s supervisor for the `[workloads.kubernetes]` section.
//!
//! The supervisor downloads the pinned k3s release binary once. While streaming it to disk it
//! computes SHA-256 and compares the digest with the release checksum file, so a mismatch never
//! reaches `<store_root>/bin/k3s`. It runs `k3s server` or `k3s agent` as a child process with
//! stdout and stderr appended to `<store_root>/logs/kubernetes.log`, restarts it with capped
//! backoff when it exits, and serves the kubeconfig k3s writes once the API server is up.

use kiri_node_config::{KubernetesWorkload, RuntimeWorkload};
use kiri_node_proto::WorkloadStatus;
use ring::digest;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_K3S_VERSION: &str = "v1.31.4+k3s1";

const RELEASE_DOWNLOAD_BASE: &str = "https://github.com/k3s-io/k3s/releases/download";
#[cfg(target_os = "linux")]
const SUPERVISOR_PATH: &str = "/var/lib/kiri/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
#[cfg(target_os = "linux")]
const RANCHER_CONFIG_DIR: &str = "/etc/rancher/k3s";
#[cfg(target_os = "linux")]
const RANCHER_NODE_DIR: &str = "/etc/rancher/node";
#[cfg(target_os = "linux")]
const KIRI_CRI_SOCKET: &str = "/run/kiri/cri.sock";
pub const KIRI_CRI_ENDPOINT: &str = "unix:///run/kiri/cri.sock";
#[cfg(target_os = "linux")]
const KIRI_DOCKER_SOCKET: &str = "/run/kiri/docker.sock";
#[cfg(target_os = "linux")]
const KIRI_CRI_TOML: &str = "/etc/kiri/cri.toml";
#[cfg(any(target_os = "linux", test))]
pub const STANDALONE_CNI_CONF_DIR: &str = "/etc/cni/net.d";
#[cfg(any(target_os = "linux", test))]
pub const STANDALONE_CNI_CONFLIST_NAME: &str = "10-kiri-bridge.conflist";
#[cfg(any(target_os = "linux", test))]
const STANDALONE_CNI_BIN_DIR: &str = "/opt/cni/bin";
#[cfg(any(target_os = "linux", test))]
const K3S_FALLBACK_CNI_BIN_DIR: &str = "/var/lib/rancher/k3s/data/cni";
#[cfg(target_os = "linux")]
const KIRI_CRI_LOG_RELATIVE: &str = "logs/kiri-cri.log";
#[cfg(target_os = "linux")]
const KIRI_CRI_CGROUP_DIR: &str = "/sys/fs/cgroup/node-cri";
#[cfg(target_os = "linux")]
const KIRI_CRI_SOCKET_WAIT: Duration = Duration::from_secs(12);
const KUBECONFIG_RELATIVE: &str = "k3s/k3s.yaml";
const LOG_RELATIVE: &str = "logs/kubernetes.log";
const MAX_BACKOFF_SECS: u64 = 60;
const MAX_BACKOFF_SHIFT: u32 = 6;
const STOP_GRACE: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(180);
const COPY_BUFFER_BYTES: usize = 64 * 1024;
const NOT_READY: &str = "k3s is still starting; kubeconfig not ready yet";
const NOT_ENABLED: &str = "kubernetes (k3s) is not enabled on this node";

/// Sanitizes a k3s version string for safe use as a cached binary filename.
pub fn sanitize_version(version: &str) -> String {
    version
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') { c } else { '_' })
        .collect()
}

/// Returns the versioned path where the verified k3s binary is cached.
pub fn binary_path_for(store_root: &Path, version: &str) -> PathBuf {
    store_root.join("bin").join(format!("k3s-{}", sanitize_version(version)))
}

/// Downloads and SHA-256-verifies the k3s binary for `version` without requiring a `&mut K3sManager`
/// lock, so callers can run the network download off the main daemon mutex.
pub fn prepare_binary(store_root: &Path, version: &str) -> Result<PathBuf, String> {
    validate_version(version)?;
    let bin = binary_path_for(store_root, version);
    if fs::metadata(&bin).is_ok_and(|m| m.len() > 0) {
        return Ok(bin);
    }
    let arch = std::env::consts::ARCH;
    let asset = k3s_asset_name(arch)?;
    let checksum_asset = k3s_checksum_asset_name(arch)?;
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout_read(READ_TIMEOUT)
        .build();

    let sums_url = release_url(version, checksum_asset);
    eprintln!("k3s: fetching checksums {sums_url}");
    let sums = agent
        .get(&sums_url)
        .call()
        .map_err(|e| format!("download {sums_url}: {e}"))?
        .into_string()
        .map_err(|e| format!("read {sums_url}: {e}"))?;
    let expected = parse_sha256sum(&sums, asset)?;

    let bin_url = release_url(version, asset);
    eprintln!("k3s: downloading {bin_url} (verifying {expected})...");
    let mut reader = agent
        .get(&bin_url)
        .call()
        .map_err(|e| format!("download {bin_url}: {e}"))?
        .into_reader();
    let bin_dir = store_root.join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| format!("create {}: {e}", bin_dir.display()))?;
    let tmp = bin_dir.join(format!("k3s-{}.tmp", sanitize_version(version)));
    let result = stream_to_tmp(&mut reader, &tmp).and_then(|actual| finish_download(&tmp, &bin, &expected, &actual));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    eprintln!("k3s: verified binary ready at {}", bin.display());
    Ok(bin)
}

/// Maps a Rust target architecture to the k3s release binary asset name.
pub fn k3s_asset_name(arch: &str) -> Result<&'static str, String> {
    match arch {
        "aarch64" => Ok("k3s-arm64"),
        "x86_64" => Ok("k3s"),
        other => Err(format!("unsupported architecture for k3s: {other}")),
    }
}

/// Maps a Rust target architecture to the release checksum file that lists the binary's digest.
pub fn k3s_checksum_asset_name(arch: &str) -> Result<&'static str, String> {
    match arch {
        "aarch64" => Ok("sha256sum-arm64.txt"),
        "x86_64" => Ok("sha256sum-amd64.txt"),
        other => Err(format!("unsupported architecture for k3s checksums: {other}")),
    }
}

/// Accepts only versions shaped like `v1.31.4+k3s1`, so a version can never change the URL path.
pub fn validate_version(version: &str) -> Result<(), String> {
    let well_formed = version.starts_with('v')
        && version.len() <= 64
        && version.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'));
    if well_formed { Ok(()) } else { Err(format!("invalid k3s version '{version}'")) }
}

/// Accepts the two roles a node can take: `server` and `agent`.
pub fn validate_role(role: &str) -> Result<(), String> {
    match role {
        "server" | "agent" => Ok(()),
        other => Err(format!("unknown kubernetes role '{other}' (expected server or agent)")),
    }
}

/// Desired CRI endpoint selection for Kubernetes given `[workloads.runtime]` and whether local
/// Kiri CRI binaries (`kiri` + `kiri-init`) are installed on the node.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CriResolution {
    /// Start and supervise Kiri CRI (`unix:///run/kiri/cri.sock`) and pass it to k3s.
    /// When `required` is true (`engine = "kiri"`), startup failure aborts k3s launch instead of
    /// falling back to embedded containerd.
    Kiri { endpoint: &'static str, required: bool },
    /// Use k3s embedded containerd (no `--container-runtime-endpoint` flag).
    Containerd,
    /// Use an external CRI socket without launching Kiri CRI.
    Custom { endpoint: String },
}

/// Validates `[workloads.runtime]` engine and optional custom CRI endpoint.
pub fn validate_runtime(runtime: &RuntimeWorkload) -> Result<(), String> {
    let engine = runtime.engine.as_deref().map(str::trim).filter(|s| !s.is_empty());
    match engine {
        None | Some("auto" | "kiri" | "containerd") => {
            if runtime.cri_endpoint.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                return Err("workloads.runtime.cri_endpoint is only valid when engine = \"custom\"".into());
            }
            Ok(())
        }
        Some("custom") => {
            let valid = runtime
                .cri_endpoint
                .as_deref()
                .map(str::trim)
                .is_some_and(|ep| ep.starts_with("unix://") && ep.len() > "unix://".len());
            if valid {
                Ok(())
            } else {
                Err("workloads.runtime.engine = \"custom\" requires a non-empty unix:// cri_endpoint".into())
            }
        }
        Some(other) => Err(format!(
            "unsupported workloads.runtime.engine '{other}' (expected auto, kiri, containerd, or custom)"
        )),
    }
}

/// Resolves which CRI endpoint k3s should target for a given `[workloads.runtime]`.
#[cfg(any(target_os = "linux", test))]
pub fn resolve_cri_endpoint(runtime: &RuntimeWorkload, kiri_binaries_present: bool) -> Result<CriResolution, String> {
    validate_runtime(runtime)?;
    match runtime.engine.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("auto") {
        "auto" => {
            if kiri_binaries_present {
                Ok(CriResolution::Kiri {
                    endpoint: KIRI_CRI_ENDPOINT,
                    required: false,
                })
            } else {
                Ok(CriResolution::Containerd)
            }
        }
        "kiri" => {
            if kiri_binaries_present {
                Ok(CriResolution::Kiri {
                    endpoint: KIRI_CRI_ENDPOINT,
                    required: true,
                })
            } else {
                Err("workloads.runtime.engine = \"kiri\" requires kiri and kiri-init binaries on the node".into())
            }
        }
        "containerd" => Ok(CriResolution::Containerd),
        "custom" => {
            let endpoint = normalize_opt(&runtime.cri_endpoint)
                .ok_or_else(|| "workloads.runtime.engine = \"custom\" requires cri_endpoint".to_string())?;
            Ok(CriResolution::Custom { endpoint })
        }
        other => Err(format!("unsupported workloads.runtime.engine '{other}'")),
    }
}

/// Builds the GitHub release download URL. GitHub expects `+` in the tag to be percent-encoded.
pub fn release_url(version: &str, asset: &str) -> String {
    let encoded = version.replace('+', "%2B");
    format!("{RELEASE_DOWNLOAD_BASE}/{encoded}/{asset}")
}

/// Finds `asset` in `sha256sum` output (`<hex>  <name>` or binary-mode `<hex> *<name>`) and returns
/// its digest as `sha256:<hex>`.
pub fn parse_sha256sum(contents: &str, asset: &str) -> Result<String, String> {
    for line in contents.lines() {
        let line = line.trim_end();
        let Some((hash, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let name = rest.trim_start();
        let name = name.strip_prefix('*').unwrap_or(name);
        if name != asset {
            continue;
        }
        if !is_sha256_hex(hash) {
            return Err(format!("malformed sha256 for {asset}: '{hash}'"));
        }
        return Ok(format!("sha256:{hash}"));
    }
    Err(format!("no sha256 entry for {asset} in checksum file"))
}

fn is_sha256_hex(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn normalize_opt(opt: &Option<String>) -> Option<String> {
    opt.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Command-line arguments for `k3s server` (the default) or `k3s agent`.
#[cfg(test)]
pub fn build_k3s_args(role: &str, data_dir: &Path, kubeconfig_path: &Path, hostname: &str) -> Vec<String> {
    let spec = KubernetesWorkload {
        enabled: true,
        role: Some(role.to_string()),
        ..Default::default()
    };
    build_k3s_args_from_spec(&spec, data_dir, kubeconfig_path, hostname)
}

/// Command-line arguments for `k3s server` or `k3s agent`, including multi-node mesh options.
#[cfg(test)]
pub fn build_k3s_args_from_spec(
    spec: &KubernetesWorkload,
    data_dir: &Path,
    kubeconfig_path: &Path,
    hostname: &str,
) -> Vec<String> {
    build_k3s_args_with_cri(spec, data_dir, kubeconfig_path, hostname, None)
}

/// Command-line arguments for `k3s server` or `k3s agent`, optionally wiring an external CRI
/// runtime endpoint such as Kiri's own static Rust CRI (`unix:///run/kiri/cri.sock`).
#[cfg(any(target_os = "linux", test))]
pub fn build_k3s_args_with_cri(
    spec: &KubernetesWorkload,
    data_dir: &Path,
    kubeconfig_path: &Path,
    hostname: &str,
    cri_endpoint: Option<&str>,
) -> Vec<String> {
    let role = spec.role.as_deref().unwrap_or("server");
    let data = format!("--data-dir={}", data_dir.display());
    if role == "agent" {
        let mut args = vec!["agent".into(), data, format!("--node-name={hostname}")];
        if let Some(url) = normalize_opt(&spec.server_url) {
            args.push(format!("--server={url}"));
        }
        if let Some(tok) = normalize_opt(&spec.token) {
            args.push(format!("--token={tok}"));
        }
        if let Some(ip) = normalize_opt(&spec.node_ip) {
            args.push(format!("--node-ip={ip}"));
        }
        if let Some(iface) = normalize_opt(&spec.flannel_iface) {
            args.push(format!("--flannel-iface={iface}"));
        }
        if let Some(ep) = cri_endpoint {
            args.push(format!("--container-runtime-endpoint={ep}"));
        }
        return args;
    }

    let mut args = vec![
        "server".into(),
        data,
        format!("--write-kubeconfig={}", kubeconfig_path.display()),
        "--write-kubeconfig-mode=0600".into(),
        "--disable=traefik".into(),
        "--disable=servicelb".into(),
        "--tls-san=127.0.0.1".into(),
        format!("--tls-san={hostname}"),
        format!("--node-name={hostname}"),
    ];
    if spec.cluster_init {
        args.push("--cluster-init".into());
    } else if let Some(url) = normalize_opt(&spec.server_url) {
        args.push(format!("--server={url}"));
    }
    if let Some(tok) = normalize_opt(&spec.token) {
        args.push(format!("--token={tok}"));
    }
    if let Some(ip) = normalize_opt(&spec.node_ip) {
        args.push(format!("--node-ip={ip}"));
        args.push(format!("--advertise-address={ip}"));
        args.push(format!("--tls-san={ip}"));
    }
    if let Some(iface) = normalize_opt(&spec.flannel_iface) {
        args.push(format!("--flannel-iface={iface}"));
    }
    if let Some(ep) = cri_endpoint {
        args.push(format!("--container-runtime-endpoint={ep}"));
    }
    args
}

/// Command-line arguments for `k3s server` or `k3s agent` resolved against `[workloads.runtime]`.
#[cfg(any(target_os = "linux", test))]
#[allow(dead_code)]
pub fn build_k3s_args_with_runtime(
    spec: &KubernetesWorkload,
    runtime: &RuntimeWorkload,
    kiri_binaries_present: bool,
    data_dir: &Path,
    kubeconfig_path: &Path,
    hostname: &str,
) -> Result<Vec<String>, String> {
    let resolution = resolve_cri_endpoint(runtime, kiri_binaries_present)?;
    let ep = match &resolution {
        CriResolution::Kiri { endpoint, .. } => Some(*endpoint),
        CriResolution::Containerd => None,
        CriResolution::Custom { endpoint } => Some(endpoint.as_str()),
    };
    Ok(build_k3s_args_with_cri(spec, data_dir, kubeconfig_path, hostname, ep))
}

/// Appends an additional `--tls-san=<ip>` flag if `ip` is non-empty, not loopback, and not
/// already present in `args` (so kubeconfig works over both mesh IP and LAN/public IP).
#[cfg(any(target_os = "linux", test))]
pub fn append_extra_tls_san(args: &mut Vec<String>, ip: &str) {
    let ip = ip.trim();
    if ip.is_empty() || ip == "127.0.0.1" {
        return;
    }
    let flag = format!("--tls-san={ip}");
    if !args.iter().any(|a| a == &flag) {
        args.push(flag);
    }
}

/// Renders `/etc/kiri/cri.toml` for Kiri's CNCF CRI v1 daemon pointing at k3s's Flannel CNI
/// configuration and unpacked static CNI plugins.
#[cfg(any(target_os = "linux", test))]
pub fn render_kiri_cri_toml(data_dir: &Path) -> String {
    format!(
        "node = true\ncni_conf_dir = \"{}/agent/etc/cni/net.d\"\ncni_bin_dirs = \"{}/data/current/bin:/opt/cni/bin\"\n",
        data_dir.display(),
        data_dir.display(),
    )
}

/// Renders `/etc/kiri/cri.toml` for standalone Kiri CRI + Docker Engine mode (without Kubernetes),
/// pointing `cni_conf_dir` at `/etc/cni/net.d` and preferring `/opt/cni/bin` for CNI plugins.
#[cfg(any(target_os = "linux", test))]
pub fn render_standalone_kiri_cri_toml(data_dir: &Path) -> String {
    let mut bin_dirs = vec![STANDALONE_CNI_BIN_DIR.to_string()];
    let k3s_cni = Path::new(K3S_FALLBACK_CNI_BIN_DIR);
    if k3s_cni.is_dir() {
        bin_dirs.push(K3S_FALLBACK_CNI_BIN_DIR.to_string());
    }
    let local_k3s_bin = data_dir.join("data/current/bin");
    if local_k3s_bin.is_dir() {
        bin_dirs.push(local_k3s_bin.display().to_string());
    }
    format!(
        "node = true\ncni_conf_dir = \"{STANDALONE_CNI_CONF_DIR}\"\ncni_bin_dirs = \"{}\"\n",
        bin_dirs.join(":"),
    )
}

/// Renders a standalone CNI v0.4.0 conflist (`kiri0` bridge on `10.88.0.0/16` with host-local
/// IPAM, loopback, and portmap) for standalone Kiri CRI / `critest` / Docker Engine workloads.
#[cfg(any(target_os = "linux", test))]
pub fn render_standalone_cni_conflist() -> String {
    r#"{
  "cniVersion": "0.4.0",
  "name": "kiri-bridge",
  "plugins": [
    {
      "type": "loopback"
    },
    {
      "type": "bridge",
      "bridge": "kiri0",
      "isGateway": true,
      "ipMasq": true,
      "hairpinMode": true,
      "ipam": {
        "type": "host-local",
        "ranges": [
          [
            {
              "subnet": "10.88.0.0/16",
              "gateway": "10.88.0.1"
            }
          ]
        ],
        "routes": [
          {
            "dst": "0.0.0.0/0"
          }
        ]
      }
    },
    {
      "type": "portmap",
      "capabilities": {
        "portMappings": true
      }
    }
  ]
}
"#
    .to_string()
}

/// Ensures `cni_conf_dir` contains at least one `.conflist` or `.conf` file by writing
/// `10-kiri-bridge.conflist` when no CNI network config exists yet. Returns `Ok(true)` if the
/// default conflist was written, `Ok(false)` if a CNI config was already present.
#[cfg(any(target_os = "linux", test))]
pub fn ensure_standalone_cni_config(cni_conf_dir: &Path) -> Result<bool, String> {
    fs::create_dir_all(cni_conf_dir).map_err(|e| format!("create {}: {e}", cni_conf_dir.display()))?;
    let entries = fs::read_dir(cni_conf_dir).map_err(|e| format!("read {}: {e}", cni_conf_dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && let Some(ext) = path.extension().and_then(|s| s.to_str())
            && matches!(ext, "conflist" | "conf")
        {
            return Ok(false);
        }
    }
    let target = cni_conf_dir.join(STANDALONE_CNI_CONFLIST_NAME);
    let body = render_standalone_cni_conflist();
    fs::write(&target, &body).map_err(|e| format!("write {}: {e}", target.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o644));
    }
    Ok(true)
}

/// Replaces the `server:` value in a kubeconfig, keeping indentation, line endings and every other
/// line (certificate data included) byte for byte.
#[cfg_attr(not(test), allow(dead_code))]
pub fn rewrite_kubeconfig_server(raw: &str, server_url: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let trimmed = body.trim_start();
        if trimmed.starts_with("server:") {
            let indent = &body[..body.len() - trimmed.len()];
            let terminator = &line[body.len()..];
            out.push_str(indent);
            out.push_str("server: ");
            out.push_str(server_url);
            out.push_str(terminator);
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Restart delay after `attempt` failures: 1s, 2s, 4s and so on, capped at 60s.
pub fn restart_backoff(attempt: u32) -> Duration {
    let shift = attempt.min(MAX_BACKOFF_SHIFT);
    Duration::from_secs((1u64 << shift).min(MAX_BACKOFF_SECS))
}

/// Translates the default Kiri OS mesh interface `wg0` to `kiri-wg0` in `--host` mode so
/// k3s/Flannel binds to Kiri's dedicated WireGuard interface rather than failing or attaching to
/// an admin's existing `wg0` VPN.
pub fn effective_flannel_iface(iface: Option<&str>, host_mode: bool) -> Option<String> {
    match iface {
        Some("wg0") if host_mode => Some("kiri-wg0".to_string()),
        Some(other) => Some(other.to_string()),
        None => None,
    }
}

#[derive(Debug)]
pub struct K3sManager {
    pub store_root: PathBuf,
    pub host_mode: bool,
    pub enabled: bool,
    pub role: String,
    pub version: String,
    pub hostname: String,
    pub server_url: Option<String>,
    pub token: Option<String>,
    pub node_ip: Option<String>,
    pub flannel_iface: Option<String>,
    pub cluster_init: bool,
    pub runtime: RuntimeWorkload,
    pub state: String,
    pub pid: Option<u32>,
    pub restarts: u32,
    pub cri_runtime: Option<String>,
    pub cri_mode: Option<String>,
    pub cri_state: String,
    pub cri_pid: Option<u32>,
    pub cri_restarts: u32,
    child: Option<Child>,
    cri_child: Option<Child>,
    failures: u32,
    restart_due: Option<Instant>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    ha_join_ready_at: Option<Instant>,
}

impl K3sManager {
    pub fn new(store_root: PathBuf, hostname: String) -> Self {
        Self {
            store_root,
            host_mode: false,
            enabled: false,
            role: "server".into(),
            version: DEFAULT_K3S_VERSION.into(),
            hostname,
            server_url: None,
            token: None,
            node_ip: None,
            flannel_iface: None,
            cluster_init: false,
            runtime: RuntimeWorkload::default(),
            state: "disabled".into(),
            pid: None,
            restarts: 0,
            cri_runtime: None,
            cri_mode: None,
            cri_state: "disabled".into(),
            cri_pid: None,
            cri_restarts: 0,
            child: None,
            cri_child: None,
            failures: 0,
            restart_due: None,
            ha_join_ready_at: None,
        }
    }

    /// Returns true when `kiri daemon` should run in standalone mode (without k3s using it as its
    /// CRI), i.e. when Kubernetes is disabled and `docker_api = true` or `engine = "kiri"`, or
    /// when Kubernetes uses containerd/custom CRI while `docker_api = true`.
    pub fn wants_standalone_cri(&self) -> bool {
        let engine = self.runtime.engine.as_deref();
        if !self.enabled {
            self.runtime.docker_api || engine == Some("kiri")
        } else {
            self.runtime.docker_api && matches!(engine, Some("containerd" | "custom"))
        }
    }

    /// Applies the desired `[workloads.kubernetes]` section with default `[workloads.runtime]`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn reconcile(&mut self, spec: &KubernetesWorkload, hostname: &str, execute: bool) {
        self.reconcile_runtime_and_k3s(&RuntimeWorkload::default(), spec, hostname, execute);
    }

    /// Applies both `[workloads.runtime]` and `[workloads.kubernetes]` sections. With
    /// `execute = false` it only records the desired state and stops any running child processes.
    pub fn reconcile_runtime_and_k3s(
        &mut self,
        runtime: &RuntimeWorkload,
        spec: &KubernetesWorkload,
        hostname: &str,
        execute: bool,
    ) {
        let norm_runtime = RuntimeWorkload {
            engine: normalize_opt(&runtime.engine),
            cri_endpoint: normalize_opt(&runtime.cri_endpoint),
            docker_api: runtime.docker_api,
        };
        let runtime_changed = self.runtime != norm_runtime;

        if !spec.enabled {
            self.stop_k3s();
            self.hostname = hostname.to_string();
            self.enabled = false;
            self.server_url = None;
            self.token = None;
            self.node_ip = None;
            self.flannel_iface = None;
            self.cluster_init = false;
            self.state = "disabled".into();
            self.runtime = norm_runtime;

            if let Err(e) = validate_runtime(&self.runtime) {
                self.stop_cri();
                self.cri_mode = None;
                self.cri_runtime = None;
                self.cri_state = format!("error: {e}");
                return;
            }

            if self.wants_standalone_cri() {
                let mode_changed = self.cri_mode.as_deref() != Some("standalone");
                self.cri_mode = Some("standalone".into());
                self.cri_runtime = Some("kiri-cri".into());
                if !execute {
                    self.stop_cri();
                    self.cri_state = "configured".into();
                    return;
                }
                self.poll_cri_child();
                if mode_changed || runtime_changed || self.cri_child.is_none() {
                    self.stop_cri();
                    self.start_standalone_cri();
                }
            } else {
                self.stop_cri();
                self.cri_mode = None;
                self.cri_runtime = None;
                self.cri_state = "disabled".into();
            }
            return;
        }

        let role = spec.role.clone().unwrap_or_else(|| "server".into());
        let version = spec.version.clone().unwrap_or_else(|| DEFAULT_K3S_VERSION.into());
        let server_url = normalize_opt(&spec.server_url);
        let token = normalize_opt(&spec.token);
        let node_ip = normalize_opt(&spec.node_ip);
        let flannel_iface = effective_flannel_iface(normalize_opt(&spec.flannel_iface).as_deref(), self.host_mode);
        let cluster_init = spec.cluster_init;
        let was_enabled = self.enabled;
        self.enabled = true;

        let validation = validate_role(&role)
            .and_then(|()| validate_version(&version))
            .and_then(|()| validate_runtime(&norm_runtime))
            .and_then(|()| {
                if cluster_init && role != "server" {
                    return Err("cluster_init is only valid when role = \"server\"".into());
                }
                if cluster_init && server_url.is_some() {
                    return Err("cluster_init and server_url cannot both be set".into());
                }
                Ok(())
            });
        if let Err(e) = validation {
            self.stop();
            self.hostname = hostname.to_string();
            self.role = role;
            self.version = version;
            self.server_url = server_url;
            self.token = token;
            self.node_ip = node_ip;
            self.flannel_iface = flannel_iface;
            self.cluster_init = cluster_init;
            self.runtime = norm_runtime;
            self.cri_mode = None;
            self.cri_state = "disabled".into();
            self.state = format!("error: {e}");
            return;
        }

        self.poll_child();
        self.poll_cri_child();
        let unchanged = was_enabled
            && self.role == role
            && self.version == version
            && self.hostname == hostname
            && self.server_url == server_url
            && self.token == token
            && self.node_ip == node_ip
            && self.flannel_iface == flannel_iface
            && self.cluster_init == cluster_init
            && !runtime_changed;
        self.hostname = hostname.to_string();
        self.role = role;
        self.version = version;
        self.server_url = server_url;
        self.token = token;
        self.node_ip = node_ip;
        self.flannel_iface = flannel_iface;
        self.cluster_init = cluster_init;
        self.runtime = norm_runtime;

        if !execute {
            self.stop();
            self.state = "configured".into();
            if self.wants_standalone_cri() {
                self.cri_mode = Some("standalone".into());
                self.cri_runtime = Some("kiri-cri".into());
                self.cri_state = "configured".into();
            } else {
                match self.runtime.engine.as_deref() {
                    Some("kiri") => {
                        self.cri_mode = Some("kubernetes".into());
                        self.cri_runtime = Some("kiri-cri".into());
                        self.cri_state = "configured".into();
                    }
                    Some("containerd") => {
                        self.cri_mode = None;
                        self.cri_runtime = Some("containerd".into());
                        self.cri_state = "disabled".into();
                    }
                    Some("custom") => {
                        self.cri_mode = None;
                        self.cri_runtime = self.runtime.cri_endpoint.clone();
                        self.cri_state = "disabled".into();
                    }
                    _ => {
                        self.cri_mode = None;
                        self.cri_runtime = None;
                        self.cri_state = "disabled".into();
                    }
                }
            }
            return;
        }
        if unchanged && self.child.is_some() {
            if self.wants_standalone_cri() && self.cri_child.is_none() {
                self.start_standalone_cri();
            }
            return;
        }
        if self.wants_standalone_cri() && self.cri_mode.as_deref() == Some("standalone") && !runtime_changed {
            self.stop_k3s();
        } else {
            self.stop();
        }
        if self.wants_standalone_cri() && self.cri_child.is_none() {
            self.cri_mode = Some("standalone".into());
            self.start_standalone_cri();
        }
        self.start_or_schedule();
    }

    /// Called on every supervisor tick. Notices exits, promotes `starting` to `running` once the
    /// kubeconfig exists, wires zero-shell iptables symlinks as soon as k3s unpacks its data dir,
    /// keeps standalone or Kubernetes Kiri CRI alive, and restarts an exited k3s after its backoff.
    pub fn supervise(&mut self, execute: bool) {
        self.poll_cri_child();
        #[cfg(target_os = "linux")]
        if execute {
            if self.enabled {
                ensure_k3s_iptables_symlinks_if_unpacked(&self.data_dir(), &self.store_root.join("bin"));
            }
            if self.wants_standalone_cri() || (self.enabled && self.cri_runtime.as_deref() == Some("kiri-cri")) {
                self.supervise_kiri_cri();
            }
        }
        if self.poll_child() && self.enabled && execute {
            self.restarts = self.restarts.saturating_add(1);
            self.restart_due = Some(Instant::now() + restart_backoff(self.restarts.saturating_add(self.failures)));
        }
        if !(self.enabled && execute) || self.child.is_some() {
            return;
        }
        if self.restart_due.is_some_and(|due| Instant::now() >= due) {
            self.start_or_schedule();
        }
    }

    /// Returns the kubeconfig k3s wrote, exactly as it is on disk.
    pub fn read_kubeconfig(&self) -> Result<String, String> {
        if !self.enabled {
            return Err(NOT_ENABLED.into());
        }
        match fs::read_to_string(self.kubeconfig_path()) {
            Ok(contents) => Ok(contents),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(NOT_READY.into()),
            Err(e) => Err(format!("read kubeconfig: {e}")),
        }
    }

    /// Returns the last `tail` lines of the Kubernetes log.
    pub fn read_logs(&self, tail: usize) -> Result<Vec<String>, String> {
        let raw = fs::read_to_string(self.log_path()).map_err(|e| format!("no kubernetes logs yet: {e}"))?;
        let lines: Vec<&str> = raw.lines().collect();
        let start = lines.len().saturating_sub(tail.max(1));
        Ok(lines[start..].iter().map(|l| l.to_string()).collect())
    }

    /// Returns the last `tail` lines of the Kiri CRI daemon log.
    pub fn read_cri_logs(&self, tail: usize) -> Result<Vec<String>, String> {
        let raw = fs::read_to_string(self.store_root.join("logs/kiri-cri.log"))
            .map_err(|e| format!("no kiri-cri logs yet: {e}"))?;
        let lines: Vec<&str> = raw.lines().collect();
        let start = lines.len().saturating_sub(tail.max(1));
        Ok(lines[start..].iter().map(|l| l.to_string()).collect())
    }

    /// Refreshes and returns the `kiri-cri` workload status when Kiri CRI is active or configured
    /// in either standalone mode or Kubernetes mode.
    pub fn cri_status(&mut self) -> Option<WorkloadStatus> {
        self.poll_cri_child();
        let mode = self.cri_mode.as_deref()?;
        Some(WorkloadStatus {
            name: "kiri-cri".into(),
            kind: "cri".into(),
            state: self.cri_state.clone(),
            detail: format!("socket={KIRI_CRI_ENDPOINT} mode={mode}"),
        })
    }

    /// Returns all active workload statuses supervised here (`kiri-cri` and/or `kubernetes`).
    pub fn workloads(&mut self) -> Vec<WorkloadStatus> {
        let mut out = Vec::new();
        if let Some(cri) = self.cri_status() {
            out.push(cri);
        }
        if let Some(k8s) = self.status() {
            out.push(k8s);
        }
        out
    }

    /// Refreshes the live state and reports it, or `None` when Kubernetes is disabled.
    pub fn status(&mut self) -> Option<WorkloadStatus> {
        if !self.enabled {
            return None;
        }
        self.poll_child();
        let mut detail = format!("role={} · version={}", self.role, self.version);
        if let Some(rt) = &self.cri_runtime {
            detail.push_str(&format!(" · runtime={rt}"));
        }
        if let Some(pid) = self.pid {
            detail.push_str(&format!(" · pid={pid}"));
        }
        if self.restarts > 0 {
            detail.push_str(&format!(" · restarts={}", self.restarts));
        }
        Some(WorkloadStatus {
            name: "kubernetes".into(),
            kind: "k8s".into(),
            state: self.state.clone(),
            detail,
        })
    }

    /// Returns the verified k3s binary path, downloading and checking it first if it is missing.
    pub fn ensure_k3s_binary(&self) -> Result<PathBuf, String> {
        prepare_binary(&self.store_root, &self.version)
    }

    /// Marks the manager as currently downloading the k3s binary on a background thread.
    pub fn mark_downloading(&mut self, spec: &KubernetesWorkload, hostname: &str) {
        self.hostname = hostname.to_string();
        self.enabled = spec.enabled;
        self.role = spec.role.clone().unwrap_or_else(|| "server".into());
        self.version = spec.version.clone().unwrap_or_else(|| DEFAULT_K3S_VERSION.into());
        self.server_url = normalize_opt(&spec.server_url);
        self.token = normalize_opt(&spec.token);
        self.node_ip = normalize_opt(&spec.node_ip);
        self.flannel_iface = effective_flannel_iface(normalize_opt(&spec.flannel_iface).as_deref(), self.host_mode);
        self.cluster_init = spec.cluster_init;
        self.state = "downloading".into();
    }

    /// Records an asynchronous binary preparation failure and schedules retry under backoff.
    pub fn record_download_error(&mut self, err: String) {
        self.failures = self.failures.saturating_add(1);
        self.state = format!("error: {err}");
        self.restart_due = Some(Instant::now() + restart_backoff(self.restarts.saturating_add(self.failures)));
    }

    #[cfg(target_os = "linux")]
    fn data_dir(&self) -> PathBuf {
        self.store_root.join("k3s")
    }

    fn kubeconfig_path(&self) -> PathBuf {
        self.store_root.join(KUBECONFIG_RELATIVE)
    }

    fn log_path(&self) -> PathBuf {
        self.store_root.join(LOG_RELATIVE)
    }

    /// Starts k3s. On failure it records the error and schedules a retry under the backoff rules.
    fn start_or_schedule(&mut self) {
        if let Err(e) = self.start() {
            if e.starts_with("waiting for primary HA") || e.starts_with("staggering HA etcd join") {
                self.state = e;
                self.restart_due = Some(Instant::now() + Duration::from_secs(2));
            } else {
                self.failures = self.failures.saturating_add(1);
                self.state = format!("error: {e}");
                self.restart_due = Some(Instant::now() + restart_backoff(self.restarts.saturating_add(self.failures)));
            }
        }
    }

    fn start(&mut self) -> Result<(), String> {
        self.state = "downloading".into();
        let bin = self.ensure_k3s_binary()?;
        self.spawn_k3s(&bin)?;
        self.state = "starting".into();
        self.failures = 0;
        self.restart_due = None;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn start_standalone_cri(&mut self) {
        match find_kiri_cri_binaries(&self.store_root) {
            Some((kiri_bin, kiri_init_bin)) => {
                if let Err(e) = self.ensure_kiri_cri_running(&kiri_bin, &kiri_init_bin, true) {
                    eprintln!("kiri-cri: standalone startup failed: {e}");
                    self.cri_state = format!("error: {e}");
                }
            }
            None => {
                self.cri_state = "error: kiri and kiri-init binaries not found".into();
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn start_standalone_cri(&mut self) {
        self.cri_state = "error: kiri-cri runs only on Linux".into();
    }

    #[cfg(target_os = "linux")]
    fn check_ha_join_gate(&mut self, data_dir: &Path) -> Result<(), String> {
        if self.role != "server" || self.cluster_init {
            return Ok(());
        }
        let Some(url) = self.server_url.as_deref() else {
            return Ok(());
        };
        // Once embedded etcd has already initialized locally, do not gate restarts.
        if data_dir.join("server/db/etcd/member").exists() {
            return Ok(());
        }
        let host_port = url
            .trim()
            .strip_prefix("https://")
            .or_else(|| url.trim().strip_prefix("http://"))
            .unwrap_or(url.trim())
            .split('/')
            .next()
            .unwrap_or("");
        if let Ok(addr) = host_port.parse::<std::net::SocketAddr>()
            && std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err()
        {
            return Err(format!("waiting for primary HA control plane at {host_port}"));
        }
        // Deterministic stagger across secondary control planes so two nodes never race to add
        // embedded etcd learner members at the exact same millisecond.
        let stagger_secs = self
            .node_ip
            .as_deref()
            .and_then(|ip| ip.rsplit('.').next())
            .and_then(|oct| oct.parse::<u64>().ok())
            .map(|oct| (oct % 4) * 10)
            .unwrap_or(6);
        let ready_at = *self
            .ha_join_ready_at
            .get_or_insert_with(|| Instant::now() + Duration::from_secs(stagger_secs));
        if Instant::now() < ready_at {
            let rem = ready_at.saturating_duration_since(Instant::now()).as_secs().max(1);
            return Err(format!("staggering HA etcd join ({rem}s remaining)"));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn spawn_k3s(&mut self, bin: &Path) -> Result<(), String> {
        use std::fs::OpenOptions;
        use std::os::unix::fs::symlink;
        use std::process::{Command, Stdio};

        let data_dir = self.data_dir();
        self.check_ha_join_gate(&data_dir)?;
        for dir in [data_dir.clone(), self.store_root.join("logs"), PathBuf::from(RANCHER_CONFIG_DIR)] {
            fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        }
        // Persist `/etc/rancher/node` on KIRI_STATE so node passwords survive RAM-root reboots and
        // A/B upgrades cleanly instead of getting rejected by the control plane after reboot.
        let persist_node_dir = data_dir.join("etc-rancher-node");
        let _ = fs::create_dir_all(&persist_node_dir);
        let node_link = Path::new(RANCHER_NODE_DIR);
        if !node_link.is_symlink() {
            let _ = fs::remove_dir(node_link);
            let _ = symlink(&persist_node_dir, node_link);
        }

        let kiri_bins = find_kiri_cri_binaries(&self.store_root);
        let resolution = resolve_cri_endpoint(&self.runtime, kiri_bins.is_some())?;
        let cri_endpoint: Option<String> = match resolution {
            CriResolution::Kiri { endpoint, required } => {
                let (kiri_bin, kiri_init_bin) = kiri_bins.expect("kiri binaries checked by resolve_cri_endpoint");
                match self.ensure_kiri_cri_running(&kiri_bin, &kiri_init_bin, false) {
                    Ok(()) => {
                        self.cri_runtime = Some("kiri-cri".into());
                        Some(endpoint.to_string())
                    }
                    Err(e) if required => {
                        self.cri_state = format!("error: {e}");
                        return Err(format!("Kiri CRI startup failed (engine=kiri): {e}"));
                    }
                    Err(e) => {
                        eprintln!("k3s: Kiri CRI startup failed ({e}), falling back to embedded containerd");
                        self.cri_runtime = Some("containerd".into());
                        self.cri_mode = None;
                        self.cri_state = "disabled".into();
                        None
                    }
                }
            }
            CriResolution::Containerd => {
                if !self.wants_standalone_cri() {
                    self.stop_cri();
                    self.cri_mode = None;
                    self.cri_state = "disabled".into();
                }
                self.cri_runtime = Some("containerd".into());
                None
            }
            CriResolution::Custom { endpoint } => {
                if !self.wants_standalone_cri() {
                    self.stop_cri();
                    self.cri_mode = None;
                    self.cri_state = "disabled".into();
                }
                self.cri_runtime = Some(endpoint.clone());
                Some(endpoint)
            }
        };

        // Best-effort bridge netfilter sysctl for kube-proxy / flannel.
        let _ = fs::write("/proc/sys/net/bridge/bridge-nf-call-iptables", "1\n");
        let log_path = self.log_path();
        let mut log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| format!("open {}: {e}", log_path.display()))?;
        let _ = writeln!(
            log,
            "kiri: starting k3s {} as {} (runtime={}, cluster_init={})",
            self.version,
            self.role,
            self.cri_runtime.as_deref().unwrap_or("containerd"),
            self.cluster_init,
        );
        let log_err = log.try_clone().map_err(|e| format!("clone log handle: {e}"))?;

        let spec = KubernetesWorkload {
            enabled: self.enabled,
            role: Some(self.role.clone()),
            version: Some(self.version.clone()),
            server_url: self.server_url.clone(),
            token: self.token.clone(),
            node_ip: self.node_ip.clone(),
            flannel_iface: effective_flannel_iface(self.flannel_iface.as_deref(), self.host_mode),
            cluster_init: self.cluster_init,
        };
        let mut args = build_k3s_args_with_cri(
            &spec,
            &data_dir,
            &self.kubeconfig_path(),
            &self.hostname,
            cri_endpoint.as_deref(),
        );
        if self.role == "server" {
            for ip in crate::console::detect_all_local_ipv4s() {
                append_extra_tls_san(&mut args, &ip.to_string());
            }
        }
        // Wire zero-shell iptables* symlinks immediately if k3s already unpacked data/<hash>/bin/aux.
        ensure_k3s_iptables_symlinks_if_unpacked(&data_dir, &self.store_root.join("bin"));
        let child = Command::new(bin)
            .args(&args)
            .env("PATH", SUPERVISOR_PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
        self.pid = Some(child.id());
        self.child = Some(child);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn ensure_kiri_cri_running(
        &mut self,
        kiri_bin: &Path,
        kiri_init_bin: &Path,
        standalone: bool,
    ) -> Result<(), String> {
        use std::fs::OpenOptions;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let mode = if standalone { "standalone" } else { "kubernetes" };
        if let Some(child) = self.cri_child.as_mut()
            && matches!(child.try_wait(), Ok(None))
            && Path::new(KIRI_CRI_SOCKET).exists()
            && self.cri_mode.as_deref() == Some(mode)
        {
            self.cri_state = "running".into();
            return Ok(());
        }
        if let Some(mut old) = self.cri_child.take() {
            stop_child(&mut old);
        }
        self.cri_pid = None;

        let data_dir = self.data_dir();
        let k3s_cni_conf_dir = data_dir.join("agent/etc/cni/net.d");
        let standalone_cni_conf_dir = Path::new(STANDALONE_CNI_CONF_DIR);
        let daemon_home = self.store_root.join("kiri-daemon");
        for dir in [
            Path::new("/etc/kiri"),
            Path::new("/etc/cni"),
            standalone_cni_conf_dir,
            Path::new("/run/kiri"),
            Path::new(STANDALONE_CNI_BIN_DIR),
            &self.store_root,
            &daemon_home,
            &self.store_root.join("logs"),
        ] {
            let _ = fs::create_dir_all(dir);
        }
        if !standalone {
            for dir in [&data_dir, &data_dir.join("data"), &k3s_cni_conf_dir] {
                let _ = fs::create_dir_all(dir);
            }
        }
        // Kiri CRI enforces strict no-group/world-writable ancestor directories for CNI and agent binaries.
        for strict_dir in [
            Path::new("/etc"),
            Path::new("/etc/kiri"),
            Path::new("/etc/cni"),
            standalone_cni_conf_dir,
            Path::new("/opt"),
            Path::new("/opt/cni"),
            Path::new(STANDALONE_CNI_BIN_DIR),
            Path::new("/var"),
            Path::new("/var/lib"),
            &self.store_root,
        ] {
            let _ = fs::set_permissions(strict_dir, fs::Permissions::from_mode(0o755));
        }
        if !standalone {
            for strict_dir in [
                &data_dir,
                &data_dir.join("data"),
                &data_dir.join("agent"),
                &data_dir.join("agent/etc"),
                &data_dir.join("agent/etc/cni"),
                &k3s_cni_conf_dir,
            ] {
                let _ = fs::set_permissions(strict_dir, fs::Permissions::from_mode(0o755));
            }
        }
        let _ = fs::set_permissions(kiri_bin, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(kiri_init_bin, fs::Permissions::from_mode(0o755));

        let cri_toml = if standalone {
            ensure_standalone_cni_config(standalone_cni_conf_dir)?;
            let _ = fs::write("/proc/sys/net/bridge/bridge-nf-call-iptables", "1\n");
            let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1\n");
            render_standalone_kiri_cri_toml(&data_dir)
        } else {
            render_kiri_cri_toml(&data_dir)
        };
        fs::write(KIRI_CRI_TOML, &cri_toml).map_err(|e| format!("write {KIRI_CRI_TOML}: {e}"))?;
        let _ = fs::set_permissions(KIRI_CRI_TOML, fs::Permissions::from_mode(0o644));

        // Place `kiri daemon` in its own leaf cgroup with zero subtree_control so Kiri's
        // node-mode cgroup v2 check (`node::check_at_start`) passes on zero-systemd Kiri Linux.
        let _ = fs::create_dir_all(KIRI_CRI_CGROUP_DIR);
        let cgroup_procs = PathBuf::from(KIRI_CRI_CGROUP_DIR).join("cgroup.procs");

        let log_path = self.store_root.join(KIRI_CRI_LOG_RELATIVE);
        let mut log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| format!("open {}: {e}", log_path.display()))?;
        let _ = writeln!(
            log,
            "kiri-initd: starting Kiri CRI daemon ({} + {}) on {} (mode={mode}, docker={KIRI_DOCKER_SOCKET})",
            kiri_bin.display(),
            kiri_init_bin.display(),
            KIRI_CRI_ENDPOINT
        );
        let log_err = log.try_clone().map_err(|e| format!("clone log handle: {e}"))?;

        let _ = fs::remove_file(KIRI_CRI_SOCKET);
        let _ = fs::remove_file(KIRI_DOCKER_SOCKET);

        let mut cmd = Command::new(kiri_bin);
        cmd.arg("daemon")
            .env("KIRI_SOCKET", KIRI_DOCKER_SOCKET)
            .env("KIRI_CGROUP_DRIVER", "cgroupfs")
            .env("KIRI_AGENT", kiri_init_bin)
            .env("HOME", &daemon_home)
            .env("PATH", SUPERVISOR_PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));

        // SAFETY: `pre_exec` only performs raw async-signal-safe write to `/sys/fs/cgroup/node-cri/cgroup.procs`.
        unsafe {
            let procs_cstr = std::ffi::CString::new(cgroup_procs.to_string_lossy().as_bytes()).unwrap();
            cmd.pre_exec(move || {
                let fd = libc::open(procs_cstr.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd >= 0 {
                    let _ = libc::write(fd, b"0\n".as_ptr().cast(), 2);
                    let _ = libc::close(fd);
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().map_err(|e| format!("spawn {}: {e}", kiri_bin.display()))?;
        let deadline = Instant::now() + KIRI_CRI_SOCKET_WAIT;
        while Instant::now() < deadline {
            if Path::new(KIRI_CRI_SOCKET).exists() {
                let pid = child.id();
                eprintln!("kiri-cri: ready at {KIRI_CRI_ENDPOINT} (mode={mode}, pid={pid})");
                self.cri_pid = Some(pid);
                self.cri_child = Some(child);
                self.cri_mode = Some(mode.into());
                self.cri_runtime = Some("kiri-cri".into());
                self.cri_state = "running".into();
                return Ok(());
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("kiri daemon exited early ({status}); check {}", log_path.display()));
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        Err(format!("timed out waiting for {KIRI_CRI_SOCKET}"))
    }

    #[cfg(target_os = "linux")]
    fn supervise_kiri_cri(&mut self) {
        let standalone = self.wants_standalone_cri();
        if !standalone && self.cri_runtime.as_deref() != Some("kiri-cri") {
            return;
        }
        let alive = self
            .cri_child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)));
        if alive {
            if self.cri_state != "running" {
                self.cri_state = "running".into();
            }
            return;
        }
        if self.cri_pid.take().is_some() {
            self.cri_restarts = self.cri_restarts.saturating_add(1);
        }
        if let Some((kiri_bin, kiri_init_bin)) = find_kiri_cri_binaries(&self.store_root) {
            if let Err(e) = self.ensure_kiri_cri_running(&kiri_bin, &kiri_init_bin, standalone) {
                eprintln!("kiri-cri: restart failed: {e}");
                self.cri_state = format!("error: {e}");
            }
        } else if standalone {
            self.cri_state = "error: kiri and kiri-init binaries not found".into();
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn spawn_k3s(&mut self, _bin: &Path) -> Result<(), String> {
        Err("k3s runs only on Linux".into())
    }

    /// Checks the k3s child without blocking. Returns true when it has exited since the last check.
    fn poll_child(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => {
                if self.state == "starting" && (self.role == "agent" || self.kubeconfig_path().exists()) {
                    self.state = "running".into();
                }
                false
            }
            Ok(Some(status)) => {
                self.child = None;
                self.pid = None;
                self.state = format!("exited: {status}");
                true
            }
            Err(e) => {
                self.child = None;
                self.pid = None;
                self.state = format!("error: wait failed: {e}");
                true
            }
        }
    }

    /// Checks the Kiri CRI child without blocking. Returns true when it has exited since the last check.
    fn poll_cri_child(&mut self) -> bool {
        let Some(child) = self.cri_child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => {
                if self.cri_state != "running" {
                    self.cri_state = "running".into();
                }
                false
            }
            Ok(Some(status)) => {
                self.cri_child = None;
                self.cri_pid = None;
                self.cri_state = format!("exited: {status}");
                true
            }
            Err(e) => {
                self.cri_child = None;
                self.cri_pid = None;
                self.cri_state = format!("error: wait failed: {e}");
                true
            }
        }
    }

    /// Stops only the k3s child process and cancels any pending k3s restart.
    fn stop_k3s(&mut self) {
        if let Some(mut child) = self.child.take() {
            stop_child(&mut child);
        }
        self.pid = None;
        self.restart_due = None;
    }

    /// Stops only the Kiri CRI daemon child process.
    fn stop_cri(&mut self) {
        if let Some(mut cri) = self.cri_child.take() {
            stop_child(&mut cri);
        }
        self.cri_pid = None;
    }

    /// Stops both k3s and Kiri CRI children, if any, and cancels any pending restart.
    fn stop(&mut self) {
        self.stop_k3s();
        self.stop_cri();
    }

    /// Directory holding local embedded etcd snapshots on `KIRI_STATE`.
    pub fn etcd_snapshot_dir(&self) -> PathBuf {
        self.store_root.join("etcd-snapshots")
    }

    /// Lists all local embedded etcd snapshots sorted newest-first.
    pub fn list_etcd_snapshots(&self) -> Vec<kiri_node_proto::EtcdSnapshotInfo> {
        let dir = self.etcd_snapshot_dir();
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name.starts_with('.') || name.ends_with(".tmp") {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let modified_epoch_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let sha256 = kiri_node_proto::signing::hash_file_sha256(&path)
                .map(|(h, _)| h)
                .unwrap_or_default();
            out.push(kiri_node_proto::EtcdSnapshotInfo {
                name,
                size_bytes: meta.len(),
                modified_epoch_secs,
                sha256,
            });
        }
        out.sort_by(|a, b| b.modified_epoch_secs.cmp(&a.modified_epoch_secs).then_with(|| a.name.cmp(&b.name)));
        out
    }

    /// Triggers an embedded etcd snapshot via `k3s etcd-snapshot save`.
    /// When `execute == false` (host unit/integration tests), creates a verifiable local snapshot file.
    pub fn etcd_snapshot(&self, requested_name: Option<&str>, execute: bool) -> Result<kiri_node_proto::EtcdSnapshotInfo, String> {
        if !self.enabled || self.role != "server" {
            return Err("etcd snapshot requires an enabled Kubernetes control-plane (server) node".into());
        }
        let snap_dir = self.etcd_snapshot_dir();
        fs::create_dir_all(&snap_dir).map_err(|e| format!("create {}: {e}", snap_dir.display()))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let name = match requested_name.map(str::trim).filter(|s| !s.is_empty()) {
            Some(n) => sanitize_snapshot_name(n)?,
            None => format!("kiri-etcd-{}-{now}", self.hostname),
        };

        if !execute {
            let file_path = snap_dir.join(&name);
            let payload = format!("kiri-etcd-snapshot v1 host={} ts={now}\n", self.hostname);
            fs::write(&file_path, payload.as_bytes()).map_err(|e| format!("write {}: {e}", file_path.display()))?;
            let (sha256, size_bytes) = kiri_node_proto::signing::hash_file_sha256(&file_path).map_err(|e| e.to_string())?;
            return Ok(kiri_node_proto::EtcdSnapshotInfo {
                name,
                size_bytes,
                modified_epoch_secs: now,
                sha256,
            });
        }

        #[cfg(target_os = "linux")]
        {
            use std::process::Command;
            let bin = self.ensure_k3s_binary()?;
            let data_dir = self.data_dir();
            let out = Command::new(&bin)
                .args([
                    "etcd-snapshot",
                    "save",
                    "--name",
                    &name,
                    "--etcd-snapshot-dir",
                    &snap_dir.to_string_lossy(),
                    "--data-dir",
                    &data_dir.to_string_lossy(),
                ])
                .env("PATH", SUPERVISOR_PATH)
                .output()
                .map_err(|e| format!("run k3s etcd-snapshot save: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "k3s etcd-snapshot save failed ({}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            // k3s appends a timestamp suffix to `--name`; pick the newest file matching `name`.
            let found = self
                .list_etcd_snapshots()
                .into_iter()
                .find(|s| s.name == name || s.name.starts_with(&format!("{name}-")));
            found.ok_or_else(|| format!("snapshot '{name}' completed but no file appeared in {}", snap_dir.display()))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("live k3s etcd-snapshot requires Linux".into())
        }
    }

    /// Restores embedded etcd from a named snapshot in `<store_root>/etcd-snapshots`.
    /// Stops k3s cleanly, runs `--cluster-reset --cluster-reset-restore-path=<path>`, and restarts k3s.
    pub fn etcd_restore(&mut self, snapshot_name: &str, execute: bool) -> Result<String, String> {
        if !self.enabled || self.role != "server" {
            return Err("etcd restore requires an enabled Kubernetes control-plane (server) node".into());
        }
        let clean = sanitize_snapshot_name(snapshot_name)?;
        let snap_path = self.etcd_snapshot_dir().join(&clean);
        if !snap_path.is_file() {
            return Err(format!("etcd snapshot '{clean}' not found in {}", self.etcd_snapshot_dir().display()));
        }
        if !execute {
            return Ok(format!("dry-run restored etcd snapshot '{clean}'"));
        }

        #[cfg(target_os = "linux")]
        {
            use std::process::Command;
            self.stop_k3s();
            let bin = self.ensure_k3s_binary()?;
            let data_dir = self.data_dir();
            let out = Command::new(&bin)
                .args([
                    "server",
                    "--cluster-reset",
                    &format!("--cluster-reset-restore-path={}", snap_path.display()),
                    &format!("--data-dir={}", data_dir.display()),
                ])
                .env("PATH", SUPERVISOR_PATH)
                .output()
                .map_err(|e| format!("run k3s --cluster-reset-restore-path: {e}"))?;
            if !out.status.success() {
                self.start_or_schedule();
                return Err(format!(
                    "etcd restore from '{clean}' failed ({}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            self.start_or_schedule();
            Ok(format!("restored embedded etcd from '{clean}' and restarted k3s"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("live k3s etcd restore requires Linux".into())
        }
    }

    /// Gracefully drains a Kubernetes node, deletes its Node object, and removes any stale
    /// embedded etcd member entry matching `node_name`.
    pub fn etcd_remove_member(&self, node_name: &str, execute: bool) -> Result<String, String> {
        if !self.enabled || self.role != "server" {
            return Err("etcd member removal requires an enabled Kubernetes control-plane (server) node".into());
        }
        let target = sanitize_snapshot_name(node_name)?;
        if target == self.hostname {
            return Err(format!("refusing to remove local active control plane '{target}' from itself"));
        }
        if !execute {
            return Ok(format!("dry-run drained and removed member '{target}'"));
        }

        #[cfg(target_os = "linux")]
        {
            use std::process::Command;
            let bin = self.ensure_k3s_binary()?;
            let kc = self.kubeconfig_path();
            let mut steps = Vec::new();
            if kc.is_file() {
                let drain = Command::new(&bin)
                    .args([
                        "kubectl",
                        "--kubeconfig",
                        &kc.to_string_lossy(),
                        "drain",
                        &target,
                        "--ignore-daemonsets",
                        "--delete-emptydir-data",
                        "--force",
                        "--timeout=45s",
                    ])
                    .env("PATH", SUPERVISOR_PATH)
                    .output();
                if let Ok(o) = drain {
                    steps.push(format!("drain={}", if o.status.success() { "ok" } else { "warn" }));
                }
                let del = Command::new(&bin)
                    .args([
                        "kubectl",
                        "--kubeconfig",
                        &kc.to_string_lossy(),
                        "delete",
                        "node",
                        &target,
                        "--ignore-not-found",
                    ])
                    .env("PATH", SUPERVISOR_PATH)
                    .output();
                if let Ok(o) = del {
                    steps.push(format!("delete-node={}", if o.status.success() { "ok" } else { "warn" }));
                }
            }
            // Also remove matching etcd member if etcdctl is present.
            if let Some(etcdctl) = ["/usr/local/bin/etcdctl", "/usr/bin/etcdctl", "/bin/etcdctl"]
                .into_iter()
                .find(|p| Path::new(p).is_file())
            {
                let tls_dir = self.data_dir().join("server/tls/etcd");
                let ca = tls_dir.join("server-ca.crt");
                let cert = tls_dir.join("server-client.crt");
                let key = tls_dir.join("server-client.key");
                if ca.is_file() && cert.is_file() && key.is_file() {
                    let list_out = Command::new(etcdctl)
                        .env("ETCDCTL_API", "3")
                        .args([
                            &format!("--cacert={}", ca.display()),
                            &format!("--cert={}", cert.display()),
                            &format!("--key={}", key.display()),
                            "member",
                            "list",
                            "--write-out=simple",
                        ])
                        .output();
                    if let Ok(o) = list_out
                        && o.status.success()
                    {
                        for line in String::from_utf8_lossy(&o.stdout).lines() {
                            let cols: Vec<&str> = line.split(',').map(str::trim).collect();
                            if cols.len() >= 3 && (cols[2] == target || cols[2].starts_with(&format!("{target}-"))) {
                                let mid = cols[0];
                                let rm = Command::new(etcdctl)
                                    .env("ETCDCTL_API", "3")
                                    .args([
                                        &format!("--cacert={}", ca.display()),
                                        &format!("--cert={}", cert.display()),
                                        &format!("--key={}", key.display()),
                                        "member",
                                        "remove",
                                        mid,
                                    ])
                                    .output();
                                if let Ok(r) = rm {
                                    steps.push(format!(
                                        "etcd-remove({mid})={}",
                                        if r.status.success() { "ok" } else { "warn" }
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            Ok(format!("gracefully removed member '{target}' ({})", steps.join(", ")))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("live etcd member removal requires Linux".into())
        }
    }
}

/// Validates a snapshot or node name to prevent path traversal or shell metacharacters.
pub fn sanitize_snapshot_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid snapshot or member name '{raw}'"));
    }
    Ok(trimmed.to_string())
}

/// Asks k3s to shut down cleanly with SIGTERM, then force-kills it if it is still alive after the
/// grace period. k3s starts containerd and pods as children, so a SIGTERM lets it clean up.
fn stop_child(child: &mut Child) {
    #[cfg(target_os = "linux")]
    {
        let pid = child.id() as libc::pid_t;
        // SAFETY: `pid` is a child process this supervisor spawned and still owns; SIGTERM only asks it to exit.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = child.kill();

    let deadline = Instant::now() + STOP_GRACE;
    while Instant::now() < deadline {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        thread::sleep(Duration::from_millis(200));
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Streams `reader` into `tmp`, hashing as it goes, so the binary never sits whole in memory.
/// Returns the digest in the `sha256:<hex>` form.
fn stream_to_tmp(reader: &mut impl Read, tmp: &Path) -> Result<String, String> {
    let mut file = File::create(tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = vec![0u8; COPY_BUFFER_BYTES];
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("download failed: {e}"))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
        file.write_all(&buf[..n]).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    }
    file.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    Ok(format!("sha256:{}", to_hex(ctx.finish().as_ref())))
}

/// Compares the streamed digest with the expected one and, only on a match, installs the file
/// as the k3s binary.
fn finish_download(tmp: &Path, bin: &Path, expected: &str, actual: &str) -> Result<(), String> {
    if expected != actual {
        return Err(format!("k3s checksum mismatch: expected {expected}, got {actual}"));
    }
    set_executable(tmp)?;
    fs::rename(tmp, bin).map_err(|e| format!("install {}: {e}", bin.display()))
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|e| format!("chmod {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(target_os = "linux")]
fn find_kiri_cri_binaries(store_root: &Path) -> Option<(PathBuf, PathBuf)> {
    let kiri_candidates = [
        store_root.join("bin/kiri"),
        PathBuf::from("/usr/local/bin/kiri"),
        PathBuf::from("/usr/bin/kiri"),
    ];
    let init_candidates = [
        store_root.join("bin/kiri-init"),
        PathBuf::from("/usr/local/bin/kiri-init"),
        PathBuf::from("/usr/bin/kiri-init"),
    ];
    let kiri = kiri_candidates.into_iter().find(|p| p.is_file())?;
    let init = init_candidates.into_iter().find(|p| p.is_file())?;
    Some((kiri, init))
}

/// Once k3s unpacks its verified `data/<hash>/bin[/aux]` directory, symlinks `iptables*` and
/// `ip6tables*` directly to k3s's static `xtables-legacy-multi` (or `xtables-nft-multi`) ELF
/// binary so Flannel and kube-proxy run natively on zero-shell Kiri Linux without `/bin/sh`,
/// and ensures strict `0755` (go-w) permissions on the CNI plugin directory for Kiri CRI.
/// Fast no-op once `/usr/sbin/iptables` is already linked.
#[cfg(target_os = "linux")]
fn ensure_k3s_iptables_symlinks_if_unpacked(data_dir: &Path, kiri_bin_dir: &Path) {
    use std::os::unix::fs::{PermissionsExt, symlink};

    // Only replace /usr/sbin/iptables* symlinks on zero-shell Kiri OS (PID 1);
    // never overwrite an existing Linux distro's iptables binaries in `--host` mode.
    if std::process::id() != 1 {
        return;
    }

    if Path::new("/usr/sbin/iptables").exists() && kiri_bin_dir.join("iptables").exists() {
        return;
    }

    // Only inspect `data/current`, which k3s creates atomically AFTER extracting and verifying
    // `data/<hash>-tmp`. Never touch `-tmp` directories mid-extraction.
    let current = data_dir.join("data").join("current");
    let Ok(data_ver_dir) = fs::canonicalize(&current) else {
        return;
    };
    let _ = fs::set_permissions(&data_ver_dir, fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(data_ver_dir.join("bin"), fs::Permissions::from_mode(0o755));
    let mut found: Option<PathBuf> = None;
    'outer: for sub in ["bin/aux", "bin"] {
        let dir = data_ver_dir.join(sub);
        for name in ["xtables-legacy-multi", "xtables-nft-multi"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                found = Some(candidate);
                break 'outer;
            }
        }
    }

    let Some(xtables_bin) = found else {
        return;
    };

    let _ = fs::create_dir_all(kiri_bin_dir);
    let _ = fs::create_dir_all("/usr/sbin");
    let bin_dir = data_ver_dir.join("bin");
    let aux_dir = bin_dir.join("aux");
    for tool in [
        "iptables",
        "iptables-save",
        "iptables-restore",
        "ip6tables",
        "ip6tables-save",
        "ip6tables-restore",
    ] {
        for dir in [kiri_bin_dir, Path::new("/usr/sbin"), bin_dir.as_path(), aux_dir.as_path()] {
            if dir.is_dir() {
                let dst = dir.join(tool);
                let _ = fs::remove_file(&dst);
                let _ = symlink(&xtables_bin, &dst);
            }
        }
    }
    eprintln!("k3s: wired zero-shell iptables* symlinks -> {}", xtables_bin.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const OTHER_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    #[derive(Debug)]
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!("kiri-k3s-{label}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn enabled_spec() -> KubernetesWorkload {
        KubernetesWorkload {
            enabled: true,
            role: Some("server".into()),
            version: Some(DEFAULT_K3S_VERSION.into()),
            ..Default::default()
        }
    }

    #[test]
    fn asset_names_map_known_arches() {
        assert_eq!(k3s_asset_name("aarch64"), Ok("k3s-arm64"));
        assert_eq!(k3s_asset_name("x86_64"), Ok("k3s"));
        assert!(k3s_asset_name("riscv64").unwrap_err().contains("riscv64"));
    }

    #[test]
    fn checksum_asset_names_map_known_arches() {
        assert_eq!(k3s_checksum_asset_name("aarch64"), Ok("sha256sum-arm64.txt"));
        assert_eq!(k3s_checksum_asset_name("x86_64"), Ok("sha256sum-amd64.txt"));
        assert!(k3s_checksum_asset_name("riscv64").is_err());
    }

    #[test]
    fn release_url_encodes_plus_in_version() {
        assert_eq!(
            release_url("v1.31.4+k3s1", "k3s-arm64"),
            "https://github.com/k3s-io/k3s/releases/download/v1.31.4%2Bk3s1/k3s-arm64"
        );
        assert_eq!(
            release_url("v1.31.4+k3s1", "sha256sum-amd64.txt"),
            "https://github.com/k3s-io/k3s/releases/download/v1.31.4%2Bk3s1/sha256sum-amd64.txt"
        );
    }

    #[test]
    fn version_validation_rejects_path_tricks() {
        assert!(validate_version(DEFAULT_K3S_VERSION).is_ok());
        assert!(validate_version("1.31.4+k3s1").is_err());
        assert!(validate_version("v1.31.4/../evil").is_err());
        assert!(validate_version("v1.31.4 k3s").is_err());
        assert!(validate_version("").is_err());
    }

    #[test]
    fn role_validation_accepts_only_server_and_agent() {
        assert!(validate_role("server").is_ok());
        assert!(validate_role("agent").is_ok());
        assert!(validate_role("controller").is_err());
    }

    #[test]
    fn parse_sha256sum_reads_text_and_binary_mode_lines() {
        let text = format!("{OTHER_SHA256}  k3s-arm64\n{ABC_SHA256}  k3s\n");
        assert_eq!(parse_sha256sum(&text, "k3s"), Ok(format!("sha256:{ABC_SHA256}")));

        let binary = format!("{ABC_SHA256} *k3s\r\n");
        assert_eq!(parse_sha256sum(&binary, "k3s"), Ok(format!("sha256:{ABC_SHA256}")));

        assert_eq!(parse_sha256sum(&text, "k3s-arm64"), Ok(format!("sha256:{OTHER_SHA256}")));
    }

    #[test]
    fn parse_sha256sum_does_not_match_prefix_of_another_asset() {
        let text = format!("{ABC_SHA256}  k3s-arm64\n");
        assert!(parse_sha256sum(&text, "k3s").unwrap_err().contains("no sha256 entry"));
    }

    #[test]
    fn parse_sha256sum_rejects_missing_asset() {
        let text = format!("{ABC_SHA256}  k3s\n");
        let err = parse_sha256sum(&text, "k3s-s390x").unwrap_err();
        assert!(err.contains("no sha256 entry for k3s-s390x"), "{err}");
    }

    #[test]
    fn parse_sha256sum_rejects_malformed_hash() {
        let upper = ABC_SHA256.to_uppercase();
        let not_hex = format!("{}g", &ABC_SHA256[1..]);
        for bad in ["abc", upper.as_str(), not_hex.as_str()] {
            let text = format!("{bad}  k3s\n");
            let err = parse_sha256sum(&text, "k3s").unwrap_err();
            assert!(err.contains("malformed sha256"), "{bad}: {err}");
        }
    }

    #[test]
    fn server_args_match_expected_flags() {
        let args = build_k3s_args(
            "server",
            Path::new("/var/lib/kiri/k3s"),
            Path::new("/var/lib/kiri/k3s/k3s.yaml"),
            "kiri-a",
        );
        assert_eq!(
            args,
            [
                "server",
                "--data-dir=/var/lib/kiri/k3s",
                "--write-kubeconfig=/var/lib/kiri/k3s/k3s.yaml",
                "--write-kubeconfig-mode=0600",
                "--disable=traefik",
                "--disable=servicelb",
                "--tls-san=127.0.0.1",
                "--tls-san=kiri-a",
                "--node-name=kiri-a",
            ]
        );
    }

    #[test]
    fn agent_args_match_expected_flags() {
        let args = build_k3s_args("agent", Path::new("/var/lib/kiri/k3s"), Path::new("/unused"), "kiri-b");
        assert_eq!(args, ["agent", "--data-dir=/var/lib/kiri/k3s", "--node-name=kiri-b"]);
    }

    #[test]
    fn multinode_server_args_include_token_mesh_ip_and_flannel_iface() {
        let spec = KubernetesWorkload {
            enabled: true,
            role: Some("server".into()),
            version: Some(DEFAULT_K3S_VERSION.into()),
            server_url: None,
            token: Some("k3s-cluster-secret".into()),
            node_ip: Some("10.100.0.10".into()),
            flannel_iface: Some("wg0".into()),
            cluster_init: false,
        };
        let args = build_k3s_args_from_spec(
            &spec,
            Path::new("/var/lib/kiri/k3s"),
            Path::new("/var/lib/kiri/k3s/k3s.yaml"),
            "kiri-cp",
        );
        assert_eq!(
            args,
            [
                "server",
                "--data-dir=/var/lib/kiri/k3s",
                "--write-kubeconfig=/var/lib/kiri/k3s/k3s.yaml",
                "--write-kubeconfig-mode=0600",
                "--disable=traefik",
                "--disable=servicelb",
                "--tls-san=127.0.0.1",
                "--tls-san=kiri-cp",
                "--node-name=kiri-cp",
                "--token=k3s-cluster-secret",
                "--node-ip=10.100.0.10",
                "--advertise-address=10.100.0.10",
                "--tls-san=10.100.0.10",
                "--flannel-iface=wg0",
            ]
        );
    }

    #[test]
    fn ha_primary_server_args_include_cluster_init_and_token() {
        let spec = KubernetesWorkload {
            enabled: true,
            role: Some("server".into()),
            version: Some(DEFAULT_K3S_VERSION.into()),
            server_url: None,
            token: Some("ha-etcd-secret".into()),
            node_ip: Some("10.100.0.10".into()),
            flannel_iface: Some("wg0".into()),
            cluster_init: true,
        };
        let mut args = build_k3s_args_from_spec(
            &spec,
            Path::new("/var/lib/kiri/k3s"),
            Path::new("/var/lib/kiri/k3s/k3s.yaml"),
            "kiri-cp-1",
        );
        assert!(args.iter().any(|a| a == "--cluster-init"), "{args:?}");
        assert!(args.iter().any(|a| a == "--token=ha-etcd-secret"), "{args:?}");
        assert!(args.iter().any(|a| a == "--node-ip=10.100.0.10"), "{args:?}");
        assert!(args.iter().any(|a| a == "--advertise-address=10.100.0.10"), "{args:?}");
        assert!(args.iter().any(|a| a == "--tls-san=10.100.0.10"), "{args:?}");
        assert!(!args.iter().any(|a| a.starts_with("--server=")), "{args:?}");

        // Extra LAN/public IP is appended safely without duplicating mesh IP or loopback.
        append_extra_tls_san(&mut args, "192.168.1.50");
        append_extra_tls_san(&mut args, "10.100.0.10");
        append_extra_tls_san(&mut args, "127.0.0.1");
        assert_eq!(args.iter().filter(|a| *a == "--tls-san=192.168.1.50").count(), 1);
        assert_eq!(args.iter().filter(|a| *a == "--tls-san=10.100.0.10").count(), 1);
        assert_eq!(args.iter().filter(|a| *a == "--tls-san=127.0.0.1").count(), 1);
    }

    #[test]
    fn ha_secondary_server_args_include_server_and_token_without_cluster_init() {
        let spec = KubernetesWorkload {
            enabled: true,
            role: Some("server".into()),
            version: Some(DEFAULT_K3S_VERSION.into()),
            server_url: Some("https://10.100.0.10:6443".into()),
            token: Some("ha-etcd-secret".into()),
            node_ip: Some("10.100.0.11".into()),
            flannel_iface: Some("wg0".into()),
            cluster_init: false,
        };
        let args = build_k3s_args_from_spec(
            &spec,
            Path::new("/var/lib/kiri/k3s"),
            Path::new("/var/lib/kiri/k3s/k3s.yaml"),
            "kiri-cp-2",
        );
        assert_eq!(args[0], "server");
        assert!(args.iter().any(|a| a == "--server=https://10.100.0.10:6443"), "{args:?}");
        assert!(args.iter().any(|a| a == "--token=ha-etcd-secret"), "{args:?}");
        assert!(args.iter().any(|a| a == "--tls-san=10.100.0.11"), "{args:?}");
        assert!(!args.iter().any(|a| a == "--cluster-init"), "{args:?}");
    }

    #[test]
    fn multinode_agent_args_include_server_token_mesh_ip_and_flannel_iface() {
        let spec = KubernetesWorkload {
            enabled: true,
            role: Some("agent".into()),
            version: Some(DEFAULT_K3S_VERSION.into()),
            server_url: Some("https://10.100.0.10:6443".into()),
            token: Some("k3s-cluster-secret".into()),
            node_ip: Some("10.100.0.11".into()),
            flannel_iface: Some("wg0".into()),
            cluster_init: false,
        };
        let args = build_k3s_args_from_spec(
            &spec,
            Path::new("/var/lib/kiri/k3s"),
            Path::new("/unused"),
            "kiri-worker-1",
        );
        assert_eq!(
            args,
            [
                "agent",
                "--data-dir=/var/lib/kiri/k3s",
                "--node-name=kiri-worker-1",
                "--server=https://10.100.0.10:6443",
                "--token=k3s-cluster-secret",
                "--node-ip=10.100.0.11",
                "--flannel-iface=wg0",
            ]
        );
    }

    #[test]
    fn rewrite_server_keeps_every_other_line_byte_for_byte() {
        let raw = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: LS0tLS1CRUdJTi\n    server: https://127.0.0.1:6443\n  name: default\n";
        let out = rewrite_kubeconfig_server(raw, "https://kiri-a.example:6443");
        assert_eq!(
            out,
            "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: LS0tLS1CRUdJTi\n    server: https://kiri-a.example:6443\n  name: default\n"
        );
    }

    #[test]
    fn rewrite_server_preserves_crlf_and_missing_final_newline() {
        let raw = "    server: https://127.0.0.1:6443\r\n  name: default";
        let out = rewrite_kubeconfig_server(raw, "https://10.0.0.5:6443");
        assert_eq!(out, "    server: https://10.0.0.5:6443\r\n  name: default");
    }

    #[test]
    fn restart_backoff_doubles_then_caps() {
        assert_eq!(restart_backoff(0), Duration::from_secs(1));
        assert_eq!(restart_backoff(1), Duration::from_secs(2));
        assert_eq!(restart_backoff(5), Duration::from_secs(32));
        assert_eq!(restart_backoff(6), Duration::from_secs(60));
        assert_eq!(restart_backoff(500), Duration::from_secs(60));
    }

    #[test]
    fn stream_to_tmp_hashes_what_it_writes() {
        let dir = TempDir::new("hash");
        let tmp = dir.0.join("k3s.tmp");
        let mut data: &[u8] = b"abc";
        let digest = stream_to_tmp(&mut data, &tmp).unwrap();
        assert_eq!(digest, format!("sha256:{ABC_SHA256}"));
        assert_eq!(fs::read(&tmp).unwrap(), b"abc");
    }

    #[test]
    fn finish_download_installs_only_on_digest_match() {
        let dir = TempDir::new("verify");
        let tmp = dir.0.join("k3s.tmp");
        let bin = dir.0.join("k3s");
        fs::write(&tmp, b"abc").unwrap();

        let expected = format!("sha256:{ABC_SHA256}");
        let wrong = format!("sha256:{OTHER_SHA256}");
        let err = finish_download(&tmp, &bin, &expected, &wrong).unwrap_err();
        assert!(err.contains("checksum mismatch"), "{err}");
        assert!(!bin.exists());

        finish_download(&tmp, &bin, &expected, &expected).unwrap();
        assert!(bin.exists());
        assert!(!tmp.exists());
    }

    #[test]
    fn ensure_binary_reuses_existing_non_empty_file() {
        let dir = TempDir::new("bin-cache");
        let expected = binary_path_for(&dir.0, DEFAULT_K3S_VERSION);
        fs::create_dir_all(expected.parent().unwrap()).unwrap();
        fs::write(&expected, b"already here").unwrap();
        let m = K3sManager::new(dir.0.clone(), "kiri-a".into());
        assert_eq!(m.ensure_k3s_binary().unwrap(), expected);
        assert_ne!(
            binary_path_for(&dir.0, "v1.31.4+k3s1"),
            binary_path_for(&dir.0, "v1.31.5+k3s1"),
            "different versions must not collide in the cache"
        );
    }

    #[test]
    fn dry_lifecycle_disabled_configured_disabled() {
        let dir = TempDir::new("lifecycle");
        let mut m = K3sManager::new(dir.0.clone(), "kiri-a".into());
        assert_eq!(m.state, "disabled");
        assert!(m.status().is_none());
        assert_eq!(m.read_kubeconfig().unwrap_err(), NOT_ENABLED);

        m.reconcile(&enabled_spec(), "kiri-a", false);
        assert!(m.enabled);
        assert_eq!(m.state, "configured");
        assert_eq!(m.role, "server");
        assert_eq!(m.version, DEFAULT_K3S_VERSION);
        let st = m.status().expect("status while enabled");
        assert_eq!(st.name, "kubernetes");
        assert_eq!(st.kind, "k8s");
        assert_eq!(st.state, "configured");
        assert!(st.detail.contains("role=server"), "{}", st.detail);
        assert!(st.detail.contains(DEFAULT_K3S_VERSION), "{}", st.detail);
        assert!(!st.detail.contains("pid="), "{}", st.detail);
        assert!(!dir.0.join("bin").exists(), "dry mode must not download anything");

        assert_eq!(m.read_kubeconfig().unwrap_err(), NOT_READY);
        fs::create_dir_all(dir.0.join("k3s")).unwrap();
        fs::write(dir.0.join("k3s/k3s.yaml"), "apiVersion: v1\n").unwrap();
        assert_eq!(m.read_kubeconfig().unwrap(), "apiVersion: v1\n");

        m.supervise(false);
        assert_eq!(m.state, "configured");

        m.reconcile(&KubernetesWorkload::default(), "kiri-a", false);
        assert!(!m.enabled);
        assert_eq!(m.state, "disabled");
        assert!(m.status().is_none());
        assert_eq!(m.read_kubeconfig().unwrap_err(), NOT_ENABLED);
    }

    #[test]
    fn reconcile_reports_invalid_role_and_version_as_error() {
        let dir = TempDir::new("invalid");
        let mut m = K3sManager::new(dir.0.clone(), "kiri-a".into());

        let bad_role = KubernetesWorkload {
            enabled: true,
            role: Some("controller".into()),
            version: None,
            ..Default::default()
        };
        m.reconcile(&bad_role, "kiri-a", false);
        assert!(m.state.starts_with("error: "), "{}", m.state);

        let bad_version = KubernetesWorkload {
            enabled: true,
            role: Some("agent".into()),
            version: Some("v1.31.4/../x".into()),
            ..Default::default()
        };
        m.reconcile(&bad_version, "kiri-a", false);
        assert!(m.state.starts_with("error: "), "{}", m.state);
    }

    #[test]
    fn reconcile_tracks_multinode_fields_and_restarts_on_change() {
        let dir = TempDir::new("multinode-reconcile");
        let mut m = K3sManager::new(dir.0.clone(), "kiri-w1".into());
        let cached_bin = binary_path_for(&dir.0, DEFAULT_K3S_VERSION);
        fs::create_dir_all(cached_bin.parent().unwrap()).unwrap();
        fs::write(&cached_bin, b"fake-k3s").unwrap();

        let base = KubernetesWorkload {
            enabled: true,
            role: Some("agent".into()),
            version: Some(DEFAULT_K3S_VERSION.into()),
            server_url: Some("https://10.100.0.10:6443".into()),
            token: Some("tok-1".into()),
            node_ip: Some("10.100.0.11".into()),
            flannel_iface: Some("wg0".into()),
            cluster_init: false,
        };

        m.reconcile(&base, "kiri-w1", false);
        assert_eq!(m.server_url.as_deref(), Some("https://10.100.0.10:6443"));
        assert_eq!(m.token.as_deref(), Some("tok-1"));
        assert_eq!(m.node_ip.as_deref(), Some("10.100.0.11"));
        assert_eq!(m.flannel_iface.as_deref(), Some("wg0"));

        // Simulate a running child process and confirm unchanged reconcile keeps it alive,
        // while modifying any multi-node field stops the old child to trigger a restart.
        let spawn_dummy = || {
            std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .expect("spawn /bin/sleep")
        };

        let child = spawn_dummy();
        let pid = child.id();
        m.pid = Some(pid);
        m.child = Some(child);
        m.state = "running".into();

        // Identical spec must NOT restart the running child.
        m.reconcile(&base, "kiri-w1", true);
        assert_eq!(m.pid, Some(pid));
        assert!(m.child.is_some());

        // Changing any multi-node field must stop the running child and attempt restart.
        let mut changed_variants = vec![
            {
                let mut s = base.clone();
                s.server_url = Some("https://10.100.0.20:6443".into());
                s
            },
            {
                let mut s = base.clone();
                s.token = Some("tok-2".into());
                s
            },
            {
                let mut s = base.clone();
                s.node_ip = Some("10.100.0.12".into());
                s
            },
            {
                let mut s = base.clone();
                s.flannel_iface = Some("eth0".into());
                s
            },
        ];

        for variant in changed_variants.drain(..) {
            if m.child.is_none() {
                let c = spawn_dummy();
                m.pid = Some(c.id());
                m.child = Some(c);
                m.state = "running".into();
            }
            let old_pid = m.pid;
            m.reconcile(&variant, "kiri-w1", true);
            assert_ne!(m.pid, old_pid, "expected running child to be restarted on spec change");
            // Reset back to base before testing the next single-field change.
            m.reconcile(&base, "kiri-w1", false);
        }

        // Disabling clears stored multi-node fields.
        m.reconcile(&KubernetesWorkload::default(), "kiri-w1", false);
        assert_eq!(m.server_url, None);
        assert_eq!(m.token, None);
        assert_eq!(m.node_ip, None);
        assert_eq!(m.flannel_iface, None);
    }

    #[test]
    fn restart_counter_starts_at_zero_and_status_shows_no_restarts() {
        let dir = TempDir::new("restarts");
        let mut m = K3sManager::new(dir.0.clone(), "kiri-a".into());
        m.reconcile(&enabled_spec(), "kiri-a", false);
        assert_eq!(m.restarts, 0);
        assert!(!m.status().expect("enabled").detail.contains("restarts="));
    }

    #[test]
    fn read_logs_returns_tail_lines() {
        let dir = TempDir::new("logs");
        let m = K3sManager::new(dir.0.clone(), "kiri-a".into());
        assert!(m.read_logs(10).is_err());
        fs::create_dir_all(dir.0.join("logs")).unwrap();
        fs::write(dir.0.join(LOG_RELATIVE), "one\ntwo\nthree\nfour\n").unwrap();
        assert_eq!(m.read_logs(2).unwrap(), ["three", "four"]);
        assert_eq!(m.read_logs(0).unwrap(), ["four"]);
    }

    #[test]
    fn build_k3s_args_wires_kiri_cri_endpoint_for_server_and_agent() {
        let server_spec = KubernetesWorkload {
            enabled: true,
            role: Some("server".into()),
            ..Default::default()
        };
        let server_args = build_k3s_args_with_cri(
            &server_spec,
            Path::new("/var/lib/kiri/k3s"),
            Path::new("/var/lib/kiri/k3s/k3s.yaml"),
            "kiri-cp-1",
            Some(KIRI_CRI_ENDPOINT),
        );
        assert!(server_args.iter().any(|a| a == "--container-runtime-endpoint=unix:///run/kiri/cri.sock"));

        let agent_spec = KubernetesWorkload {
            enabled: true,
            role: Some("agent".into()),
            server_url: Some("https://100.88.0.10:6443".into()),
            token: Some("tok".into()),
            ..Default::default()
        };
        let agent_args = build_k3s_args_with_cri(
            &agent_spec,
            Path::new("/var/lib/kiri/k3s"),
            Path::new("/var/lib/kiri/k3s/k3s.yaml"),
            "kiri-wk-1",
            Some(KIRI_CRI_ENDPOINT),
        );
        assert!(agent_args.iter().any(|a| a == "--container-runtime-endpoint=unix:///run/kiri/cri.sock"));
    }

    #[test]
    fn render_kiri_cri_toml_points_at_k3s_flannel_cni() {
        let rendered = render_kiri_cri_toml(Path::new("/var/lib/kiri/k3s"));
        assert!(rendered.contains("node = true\n"));
        assert!(rendered.contains("cni_conf_dir = \"/var/lib/kiri/k3s/agent/etc/cni/net.d\"\n"));
        assert!(rendered.contains("cni_bin_dirs = \"/var/lib/kiri/k3s/data/current/bin:/opt/cni/bin\"\n"));
    }

    #[test]
    fn runtime_engine_selector_produces_expected_cri_flags() {
        let spec = enabled_spec();
        let data_dir = Path::new("/var/lib/kiri/k3s");
        let kc = Path::new("/var/lib/kiri/k3s/k3s.yaml");

        // engine = "kiri" requires Kiri binaries and wires unix:///run/kiri/cri.sock.
        let rt_kiri = RuntimeWorkload {
            engine: Some("kiri".into()),
            ..Default::default()
        };
        let args_kiri = build_k3s_args_with_runtime(&spec, &rt_kiri, true, data_dir, kc, "n1").unwrap();
        assert!(
            args_kiri
                .iter()
                .any(|a| a == "--container-runtime-endpoint=unix:///run/kiri/cri.sock"),
            "{args_kiri:?}"
        );
        assert!(build_k3s_args_with_runtime(&spec, &rt_kiri, false, data_dir, kc, "n1").is_err());

        // engine = "containerd" never passes --container-runtime-endpoint even if Kiri binaries exist.
        let rt_containerd = RuntimeWorkload {
            engine: Some("containerd".into()),
            ..Default::default()
        };
        let args_ctrd = build_k3s_args_with_runtime(&spec, &rt_containerd, true, data_dir, kc, "n1").unwrap();
        assert!(
            !args_ctrd.iter().any(|a| a.starts_with("--container-runtime-endpoint=")),
            "{args_ctrd:?}"
        );

        // engine = "custom" passes the exact custom CRI socket without starting Kiri CRI.
        let rt_custom = RuntimeWorkload {
            engine: Some("custom".into()),
            cri_endpoint: Some("unix:///run/crio/crio.sock".into()),
            docker_api: false,
        };
        let args_custom = build_k3s_args_with_runtime(&spec, &rt_custom, true, data_dir, kc, "n1").unwrap();
        assert!(
            args_custom
                .iter()
                .any(|a| a == "--container-runtime-endpoint=unix:///run/crio/crio.sock"),
            "{args_custom:?}"
        );

        // engine = None / "auto" uses Kiri CRI when present, embedded containerd otherwise.
        let rt_auto = RuntimeWorkload::default();
        let args_auto_kiri = build_k3s_args_with_runtime(&spec, &rt_auto, true, data_dir, kc, "n1").unwrap();
        assert!(
            args_auto_kiri
                .iter()
                .any(|a| a == "--container-runtime-endpoint=unix:///run/kiri/cri.sock")
        );
        let args_auto_ctrd = build_k3s_args_with_runtime(&spec, &rt_auto, false, data_dir, kc, "n1").unwrap();
        assert!(!args_auto_ctrd.iter().any(|a| a.starts_with("--container-runtime-endpoint=")));
    }

    #[test]
    fn standalone_runtime_generates_cni_conflist_cri_toml_and_reports_workload() {
        let dir = TempDir::new("standalone-cri");
        let cni_dir = dir.0.join("cni/net.d");

        // Writes 10-kiri-bridge.conflist when directory has no CNI configs yet.
        assert!(ensure_standalone_cni_config(&cni_dir).unwrap());
        let conflist_path = cni_dir.join(STANDALONE_CNI_CONFLIST_NAME);
        assert!(conflist_path.is_file());
        let raw = fs::read_to_string(&conflist_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid CNI JSON");
        assert_eq!(parsed["cniVersion"], "0.4.0");
        assert_eq!(parsed["name"], "kiri-bridge");
        let plugins = parsed["plugins"].as_array().expect("plugins array");
        assert_eq!(plugins.len(), 3);
        assert_eq!(plugins[0]["type"], "loopback");
        assert_eq!(plugins[1]["type"], "bridge");
        assert_eq!(plugins[1]["bridge"], "kiri0");
        assert_eq!(plugins[1]["ipam"]["type"], "host-local");
        assert_eq!(plugins[1]["ipam"]["ranges"][0][0]["subnet"], "10.88.0.0/16");
        assert_eq!(plugins[2]["type"], "portmap");
        assert_eq!(plugins[2]["capabilities"]["portMappings"], true);

        // Does not overwrite an existing .conflist/.conf.
        assert!(!ensure_standalone_cni_config(&cni_dir).unwrap());

        // Standalone cri.toml points cni_conf_dir at /etc/cni/net.d and prefers /opt/cni/bin.
        let cri_toml = render_standalone_kiri_cri_toml(&dir.0.join("k3s"));
        assert!(cri_toml.contains("node = true\n"), "{cri_toml}");
        assert!(cri_toml.contains("cni_conf_dir = \"/etc/cni/net.d\"\n"), "{cri_toml}");
        assert!(cri_toml.contains("cni_bin_dirs = \"/opt/cni/bin"), "{cri_toml}");

        // Reconciling docker_api = true with k8s.enabled = false reports kiri-cri workload.
        let mut mgr = K3sManager::new(dir.0.clone(), "kiri-standalone".into());
        let rt = RuntimeWorkload {
            engine: None,
            cri_endpoint: None,
            docker_api: true,
        };
        mgr.reconcile_runtime_and_k3s(&rt, &KubernetesWorkload::default(), "kiri-standalone", false);
        assert!(!mgr.enabled);
        assert!(mgr.wants_standalone_cri());
        let wls = mgr.workloads();
        assert_eq!(wls.len(), 1);
        assert_eq!(wls[0].name, "kiri-cri");
        assert_eq!(wls[0].kind, "cri");
        assert_eq!(wls[0].state, "configured");
        assert_eq!(wls[0].detail, "socket=unix:///run/kiri/cri.sock mode=standalone");

        // Logs for kiri-cri are readable even while Kubernetes is disabled.
        fs::create_dir_all(dir.0.join("logs")).unwrap();
        fs::write(dir.0.join("logs/kiri-cri.log"), "boot\nready\n").unwrap();
        assert_eq!(mgr.read_cri_logs(5).unwrap(), ["boot", "ready"]);
    }

    #[test]
    fn etcd_snapshot_list_restore_and_member_removal_dry_run() {
        let dir = TempDir::new("etcd-ops");
        let mut mgr = K3sManager::new(dir.0.clone(), "cp-1".into());
        let k8s = KubernetesWorkload {
            enabled: true,
            role: Some("server".into()),
            cluster_init: true,
            ..Default::default()
        };
        mgr.reconcile(&k8s, "cp-1", false);

        let snap = mgr.etcd_snapshot(Some("pre-upgrade"), false).expect("snapshot");
        assert_eq!(snap.name, "pre-upgrade");
        assert!(snap.size_bytes > 0);
        assert_eq!(snap.sha256.len(), 64);

        let list = mgr.list_etcd_snapshots();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "pre-upgrade");

        let detail = mgr.etcd_restore("pre-upgrade", false).expect("restore");
        assert!(detail.contains("pre-upgrade"));

        assert!(mgr.etcd_restore("../etc/passwd", false).is_err());
        assert!(mgr.etcd_restore("missing-snap", false).is_err());

        // Self-removal is refused; removing sibling cp-2 succeeds.
        assert!(mgr.etcd_remove_member("cp-1", false).is_err());
        let rm = mgr.etcd_remove_member("cp-2", false).expect("remove sibling");
        assert!(rm.contains("cp-2"));
    }

    #[test]
    fn host_mode_translates_default_wg0_flannel_iface_to_kiri_wg0() {
        assert_eq!(effective_flannel_iface(Some("wg0"), true).as_deref(), Some("kiri-wg0"));
        assert_eq!(effective_flannel_iface(Some("wg0"), false).as_deref(), Some("wg0"));
        assert_eq!(effective_flannel_iface(Some("eth1"), true).as_deref(), Some("eth1"));
        assert_eq!(effective_flannel_iface(None, true), None);

        let dir = TempDir::new("host-flannel");
        let mut mgr = K3sManager::new(dir.0.clone(), "host-cp".into());
        mgr.host_mode = true;
        let server_spec = KubernetesWorkload {
            enabled: true,
            role: Some("server".into()),
            flannel_iface: Some("wg0".into()),
            ..Default::default()
        };
        mgr.reconcile(&server_spec, "host-cp", false);
        assert_eq!(mgr.flannel_iface.as_deref(), Some("kiri-wg0"));
        let resolved_server = KubernetesWorkload {
            flannel_iface: mgr.flannel_iface.clone(),
            ..server_spec
        };
        let server_args = build_k3s_args_from_spec(
            &resolved_server,
            &dir.0,
            &dir.0.join("k3s.yaml"),
            "host-cp",
        );
        assert!(server_args.iter().any(|a| a == "--flannel-iface=kiri-wg0"), "{server_args:?}");

        let agent_spec = KubernetesWorkload {
            enabled: true,
            role: Some("agent".into()),
            server_url: Some("https://100.88.0.1:6443".into()),
            token: Some("tok".into()),
            flannel_iface: Some("wg0".into()),
            ..Default::default()
        };
        mgr.reconcile(&agent_spec, "host-wk", false);
        assert_eq!(mgr.flannel_iface.as_deref(), Some("kiri-wg0"));
        let resolved_agent = KubernetesWorkload {
            flannel_iface: mgr.flannel_iface.clone(),
            ..agent_spec.clone()
        };
        let agent_args = build_k3s_args_from_spec(
            &resolved_agent,
            &dir.0,
            &dir.0.join("k3s.yaml"),
            "host-wk",
        );
        assert!(agent_args.iter().any(|a| a == "--flannel-iface=kiri-wg0"), "{agent_args:?}");

        // mark_downloading + retry must also preserve kiri-wg0 in host_mode.
        mgr.mark_downloading(&agent_spec, "host-wk");
        assert_eq!(mgr.flannel_iface.as_deref(), Some("kiri-wg0"));
        mgr.record_download_error("transient network timeout".into());
        assert_eq!(mgr.flannel_iface.as_deref(), Some("kiri-wg0"));
    }
}
