//! Pillar 4: real k3s supervisor for the `[workloads.kubernetes]` section.
//!
//! The supervisor downloads the pinned k3s release binary once. While streaming it to disk it
//! computes SHA-256 and compares the digest with the release checksum file, so a mismatch never
//! reaches `<store_root>/bin/k3s`. It runs `k3s server` or `k3s agent` as a child process with
//! stdout and stderr appended to `<store_root>/logs/kubernetes.log`, restarts it with capped
//! backoff when it exits, and serves the kubeconfig k3s writes once the API server is up.

use kiri_node_config::KubernetesWorkload;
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
#[cfg(any(target_os = "linux", test))]
pub const KIRI_CRI_ENDPOINT: &str = "unix:///run/kiri/cri.sock";
#[cfg(target_os = "linux")]
const KIRI_DOCKER_SOCKET: &str = "/run/kiri/docker.sock";
#[cfg(target_os = "linux")]
const KIRI_CRI_TOML: &str = "/etc/kiri/cri.toml";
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

#[derive(Debug)]
pub struct K3sManager {
    pub store_root: PathBuf,
    pub enabled: bool,
    pub role: String,
    pub version: String,
    pub hostname: String,
    pub server_url: Option<String>,
    pub token: Option<String>,
    pub node_ip: Option<String>,
    pub flannel_iface: Option<String>,
    pub state: String,
    pub pid: Option<u32>,
    pub restarts: u32,
    pub cri_runtime: Option<String>,
    child: Option<Child>,
    cri_child: Option<Child>,
    failures: u32,
    restart_due: Option<Instant>,
}

impl K3sManager {
    pub fn new(store_root: PathBuf, hostname: String) -> Self {
        Self {
            store_root,
            enabled: false,
            role: "server".into(),
            version: DEFAULT_K3S_VERSION.into(),
            hostname,
            server_url: None,
            token: None,
            node_ip: None,
            flannel_iface: None,
            state: "disabled".into(),
            pid: None,
            restarts: 0,
            cri_runtime: None,
            child: None,
            cri_child: None,
            failures: 0,
            restart_due: None,
        }
    }

    /// Applies the desired `[workloads.kubernetes]` section. With `execute = false` it only records
    /// the desired state, and any k3s process left from an earlier run is stopped.
    pub fn reconcile(&mut self, spec: &KubernetesWorkload, hostname: &str, execute: bool) {
        if !spec.enabled {
            self.stop();
            self.hostname = hostname.to_string();
            self.enabled = false;
            self.server_url = None;
            self.token = None;
            self.node_ip = None;
            self.flannel_iface = None;
            self.state = "disabled".into();
            return;
        }

        let role = spec.role.clone().unwrap_or_else(|| "server".into());
        let version = spec.version.clone().unwrap_or_else(|| DEFAULT_K3S_VERSION.into());
        let server_url = normalize_opt(&spec.server_url);
        let token = normalize_opt(&spec.token);
        let node_ip = normalize_opt(&spec.node_ip);
        let flannel_iface = normalize_opt(&spec.flannel_iface);
        self.enabled = true;
        if let Err(e) = validate_role(&role).and_then(|()| validate_version(&version)) {
            self.stop();
            self.hostname = hostname.to_string();
            self.role = role;
            self.version = version;
            self.server_url = server_url;
            self.token = token;
            self.node_ip = node_ip;
            self.flannel_iface = flannel_iface;
            self.state = format!("error: {e}");
            return;
        }

        self.poll_child();
        let unchanged = self.role == role
            && self.version == version
            && self.hostname == hostname
            && self.server_url == server_url
            && self.token == token
            && self.node_ip == node_ip
            && self.flannel_iface == flannel_iface;
        self.hostname = hostname.to_string();
        self.role = role;
        self.version = version;
        self.server_url = server_url;
        self.token = token;
        self.node_ip = node_ip;
        self.flannel_iface = flannel_iface;

        if !execute {
            self.stop();
            self.state = "configured".into();
            return;
        }
        if unchanged && self.child.is_some() {
            return;
        }
        self.stop();
        self.start_or_schedule();
    }

    /// Called on every supervisor tick. Notices exits, promotes `starting` to `running` once the
    /// kubeconfig exists, wires zero-shell iptables symlinks as soon as k3s unpacks its data dir,
    /// and restarts an exited k3s after its backoff.
    pub fn supervise(&mut self, execute: bool) {
        #[cfg(target_os = "linux")]
        if self.enabled && execute {
            ensure_k3s_iptables_symlinks_if_unpacked(&self.data_dir(), &self.store_root.join("bin"));
            self.supervise_kiri_cri();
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
        self.flannel_iface = normalize_opt(&spec.flannel_iface);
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
            self.failures = self.failures.saturating_add(1);
            self.state = format!("error: {e}");
            self.restart_due = Some(Instant::now() + restart_backoff(self.restarts.saturating_add(self.failures)));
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
    fn spawn_k3s(&mut self, bin: &Path) -> Result<(), String> {
        use std::fs::OpenOptions;
        use std::os::unix::fs::symlink;
        use std::process::{Command, Stdio};

        let data_dir = self.data_dir();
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

        // If Kiri's own static Rust CRI binaries (`kiri` + `kiri-init`) are installed on the node,
        // launch Kiri CRI on `unix:///run/kiri/cri.sock` and point k3s directly at it (dropping
        // embedded containerd/runc completely).
        let cri_endpoint = if let Some((kiri_bin, kiri_init_bin)) = find_kiri_cri_binaries(&self.store_root) {
            match self.ensure_kiri_cri_running(&kiri_bin, &kiri_init_bin) {
                Ok(()) => {
                    self.cri_runtime = Some("kiri-cri".into());
                    Some(KIRI_CRI_ENDPOINT)
                }
                Err(e) => {
                    eprintln!("k3s: Kiri CRI startup failed ({e}), falling back to embedded containerd");
                    self.cri_runtime = Some("containerd".into());
                    None
                }
            }
        } else {
            self.cri_runtime = Some("containerd".into());
            None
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
            "kiri: starting k3s {} as {} (runtime={})",
            self.version,
            self.role,
            self.cri_runtime.as_deref().unwrap_or("containerd")
        );
        let log_err = log.try_clone().map_err(|e| format!("clone log handle: {e}"))?;

        let spec = KubernetesWorkload {
            enabled: self.enabled,
            role: Some(self.role.clone()),
            version: Some(self.version.clone()),
            server_url: self.server_url.clone(),
            token: self.token.clone(),
            node_ip: self.node_ip.clone(),
            flannel_iface: self.flannel_iface.clone(),
        };
        let args = build_k3s_args_with_cri(&spec, &data_dir, &self.kubeconfig_path(), &self.hostname, cri_endpoint);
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
    fn ensure_kiri_cri_running(&mut self, kiri_bin: &Path, kiri_init_bin: &Path) -> Result<(), String> {
        use std::fs::OpenOptions;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        if let Some(child) = self.cri_child.as_mut()
            && matches!(child.try_wait(), Ok(None))
            && Path::new(KIRI_CRI_SOCKET).exists()
        {
            return Ok(());
        }
        if let Some(mut old) = self.cri_child.take() {
            let _ = old.try_wait();
        }

        let data_dir = self.data_dir();
        let cni_conf_dir = data_dir.join("agent/etc/cni/net.d");
        let daemon_home = self.store_root.join("kiri-daemon");
        for dir in [
            Path::new("/etc/kiri"),
            Path::new("/run/kiri"),
            Path::new("/opt/cni/bin"),
            &self.store_root,
            &data_dir,
            &data_dir.join("data"),
            &cni_conf_dir,
            &daemon_home,
            &self.store_root.join("logs"),
        ] {
            let _ = fs::create_dir_all(dir);
        }
        // Kiri CRI enforces strict no-group/world-writable ancestor directories for CNI and agent binaries.
        for strict_dir in [
            Path::new("/etc"),
            Path::new("/etc/kiri"),
            Path::new("/opt"),
            Path::new("/opt/cni"),
            Path::new("/opt/cni/bin"),
            Path::new("/var"),
            Path::new("/var/lib"),
            &self.store_root,
            &data_dir,
            &data_dir.join("data"),
            &data_dir.join("agent"),
            &data_dir.join("agent/etc"),
            &data_dir.join("agent/etc/cni"),
            &cni_conf_dir,
        ] {
            let _ = fs::set_permissions(strict_dir, fs::Permissions::from_mode(0o755));
        }
        let _ = fs::set_permissions(kiri_bin, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(kiri_init_bin, fs::Permissions::from_mode(0o755));

        let cri_toml = render_kiri_cri_toml(&data_dir);
        fs::write(KIRI_CRI_TOML, &cri_toml).map_err(|e| format!("write {KIRI_CRI_TOML}: {e}"))?;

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
            "kiri-initd: starting Kiri CRI daemon ({} + {}) on {}",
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

        // SAFETY: `pre_exec` only performs raw async-signal-safe write to `/sys/fs/cgroup/kiri-daemon/cgroup.procs`.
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
                eprintln!("k3s: Kiri CRI ready at {KIRI_CRI_ENDPOINT} (pid={})", child.id());
                self.cri_child = Some(child);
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
        if self.cri_runtime.as_deref() != Some("kiri-cri") {
            return;
        }
        let alive = self
            .cri_child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)));
        if !alive
            && let Some((kiri_bin, kiri_init_bin)) = find_kiri_cri_binaries(&self.store_root)
            && let Err(e) = self.ensure_kiri_cri_running(&kiri_bin, &kiri_init_bin)
        {
            eprintln!("k3s: Kiri CRI restart failed: {e}");
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn spawn_k3s(&mut self, _bin: &Path) -> Result<(), String> {
        Err("k3s runs only on Linux".into())
    }

    /// Checks the child without blocking. Returns true when it has exited since the last check.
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

    /// Stops the child, if any, and cancels any pending restart.
    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            stop_child(&mut child);
        }
        if let Some(mut cri) = self.cri_child.take() {
            stop_child(&mut cri);
        }
        self.pid = None;
        self.restart_due = None;
    }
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
            server_url: Some("https://ignored-for-server:6443".into()),
            token: Some("k3s-cluster-secret".into()),
            node_ip: Some("10.100.0.10".into()),
            flannel_iface: Some("wg0".into()),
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
    fn multinode_agent_args_include_server_token_mesh_ip_and_flannel_iface() {
        let spec = KubernetesWorkload {
            enabled: true,
            role: Some("agent".into()),
            version: Some(DEFAULT_K3S_VERSION.into()),
            server_url: Some("https://10.100.0.10:6443".into()),
            token: Some("k3s-cluster-secret".into()),
            node_ip: Some("10.100.0.11".into()),
            flannel_iface: Some("wg0".into()),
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
}
