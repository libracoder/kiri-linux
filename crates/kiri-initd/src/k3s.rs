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

/// Command-line arguments for `k3s server` (the default) or `k3s agent`.
#[cfg(any(target_os = "linux", test))]
pub fn build_k3s_args(role: &str, data_dir: &Path, kubeconfig_path: &Path, hostname: &str) -> Vec<String> {
    let data = format!("--data-dir={}", data_dir.display());
    if role == "agent" {
        return vec!["agent".into(), data, format!("--node-name={hostname}")];
    }
    vec![
        "server".into(),
        data,
        format!("--write-kubeconfig={}", kubeconfig_path.display()),
        "--write-kubeconfig-mode=0600".into(),
        "--disable=traefik".into(),
        "--disable=servicelb".into(),
        "--tls-san=127.0.0.1".into(),
        format!("--tls-san={hostname}"),
        format!("--node-name={hostname}"),
    ]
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
    pub state: String,
    pub pid: Option<u32>,
    pub restarts: u32,
    child: Option<Child>,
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
            state: "disabled".into(),
            pid: None,
            restarts: 0,
            child: None,
            failures: 0,
            restart_due: None,
        }
    }

    /// Applies the desired `[workloads.kubernetes]` section. With `execute = false` it only records
    /// the desired state, and any k3s process left from an earlier run is stopped.
    pub fn reconcile(&mut self, spec: &KubernetesWorkload, hostname: &str, execute: bool) {
        self.hostname = hostname.to_string();
        if !spec.enabled {
            self.stop();
            self.enabled = false;
            self.state = "disabled".into();
            return;
        }

        let role = spec.role.clone().unwrap_or_else(|| "server".into());
        let version = spec.version.clone().unwrap_or_else(|| DEFAULT_K3S_VERSION.into());
        self.enabled = true;
        if let Err(e) = validate_role(&role).and_then(|()| validate_version(&version)) {
            self.stop();
            self.role = role;
            self.version = version;
            self.state = format!("error: {e}");
            return;
        }

        self.poll_child();
        let unchanged = self.role == role && self.version == version;
        self.role = role;
        self.version = version;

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
    /// kubeconfig exists, and restarts an exited k3s after its backoff.
    pub fn supervise(&mut self, execute: bool) {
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

    /// Refreshes the live state and reports it, or `None` when Kubernetes is disabled.
    pub fn status(&mut self) -> Option<WorkloadStatus> {
        if !self.enabled {
            return None;
        }
        self.poll_child();
        let mut detail = format!("role={} · version={}", self.role, self.version);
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
        use std::process::{Command, Stdio};

        let data_dir = self.data_dir();
        for dir in [data_dir.clone(), self.store_root.join("logs"), PathBuf::from(RANCHER_CONFIG_DIR)] {
            fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        }
        // Best-effort bridge netfilter sysctl for kube-proxy / flannel.
        let _ = fs::write("/proc/sys/net/bridge/bridge-nf-call-iptables", "1\n");
        let log_path = self.log_path();
        let mut log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| format!("open {}: {e}", log_path.display()))?;
        let _ = writeln!(log, "kiri: starting k3s {} as {}", self.version, self.role);
        let log_err = log.try_clone().map_err(|e| format!("clone log handle: {e}"))?;

        let args = build_k3s_args(&self.role, &data_dir, &self.kubeconfig_path(), &self.hostname);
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
                if self.state == "starting" && self.kubeconfig_path().exists() {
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
        };
        m.reconcile(&bad_role, "kiri-a", false);
        assert!(m.state.starts_with("error: "), "{}", m.state);

        let bad_version = KubernetesWorkload {
            enabled: true,
            role: Some("agent".into()),
            version: Some("v1.31.4/../x".into()),
        };
        m.reconcile(&bad_version, "kiri-a", false);
        assert!(m.state.starts_with("error: "), "{}", m.state);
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
}
