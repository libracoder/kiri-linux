//! `kirictl cluster ...`: environment-aware Kiri Linux + Kubernetes cluster lifecycle.
//!
//! Auto-detects the environment with zero QEMU required:
//! - On a workstation (macOS, Linux, Windows) with Kiri Runtime or Docker available, provisions
//!   real Kiri Linux container nodes (running `kiri-initd` mTLS `:7443` + `k3s` Kubernetes)
//!   inside a dedicated bridge network (`kiri-cluster-<name>`).
//! - When a Kiri Fleet controller is explicitly targeted (`--provisioner fleet` or `--cp`),
//!   delegates seamlessly to `kirictl fleet cluster ...`.

use crate::{fleet_cli, k8s_cli};
use kiri_node_config::NodeConfig;
use kiri_node_proto::fleet::sha256_hex;
use kiri_node_proto::tls;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_NODE_IMAGE: &str = "ghcr.io/libracoder/kiri-linux:v0.2.0-beta.5";
const KIRI_LINUX_RELEASE: &str = "v0.4.0-alpha.1";
const CDN_BASE: &str = "https://download.runkiri.com/kiri-linux";
const GH_BASE: &str = "https://github.com/libracoder/kiri-linux/releases/download";
const LABEL_KEY: &str = "kiri.linux.cluster";

pub fn cluster_usage() -> &'static str {
    "Cluster commands (auto-detects Kiri Runtime / Docker locally, or targets Kiri Fleet when logged in):
  kirictl cluster create [name] [--nodes <n>] [--controlplanes <n>] [--workers <n>] [--ha]
                                [--runtime auto|kiri|containerd] [--fleet | --cp <ids>]
                                [--engine docker|kiri|podman] [--image <oci-image>] [-o <kubeconfig>] [--no-wait]
  kirictl cluster ls            List local and Fleet clusters
  kirictl cluster join [name] [node...] [--role worker|cp]
                                Add node(s) to an existing local or Fleet cluster
  kirictl cluster leave [name] <node...>
                                Remove node(s) from a cluster
  kirictl cluster backup [name] [--name <label>] [--ls] [--json]
                                Trigger or list embedded etcd snapshots for a cluster
  kirictl cluster restore [name] --snapshot <name> [--json]
                                Restore a cluster's embedded etcd from a named snapshot
  kirictl cluster destroy [name]
                                Destroy a local cluster or delete a Fleet cluster"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalClusterMeta {
    name: String,
    engine_cli: String,
    engine_name: String,
    arch: String,
    image: String,
    #[serde(default = "default_runtime_auto")]
    runtime: String,
    network: String,
    api_port: u16,
    mtls_port: u16,
    token: String,
    ha: bool,
    controlplanes: Vec<String>,
    workers: Vec<String>,
}

fn default_runtime_auto() -> String {
    "auto".to_string()
}

fn is_kiri_node_image(image: &str) -> bool {
    image.contains("kiri-linux")
}

#[derive(Debug, Clone)]
struct DetectedEngine {
    cli: String,
    extra_args: Vec<String>,
    display_name: String,
    arch: String,
    cgroup_version: String,
}

impl DetectedEngine {
    fn cmd(&self) -> Command {
        let mut c = Command::new(&self.cli);
        for a in &self.extra_args {
            c.arg(a);
        }
        c
    }

    fn run_ok(&self, args: &[&str]) -> Result<String, String> {
        let out = self
            .cmd()
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.cli))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("{} {} failed: {err}", self.cli, args.join(" ")));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
}

fn probe_engine(cli: &str, extra_args: &[&str]) -> Option<DetectedEngine> {
    let mut cmd = Command::new(cli);
    cmd.args(extra_args)
        .args(["info", "--format", "{{.Name}}|{{.Architecture}}|{{.CgroupVersion}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let mut parts = raw.split('|');
    let name = parts.next().unwrap_or(cli).trim();
    let arch = parts.next().unwrap_or("x86_64").trim();
    let cgroup = parts.next().unwrap_or("2").trim();
    if name.is_empty() {
        return None;
    }
    Some(DetectedEngine {
        cli: cli.to_string(),
        extra_args: extra_args.iter().map(|s| (*s).to_string()).collect(),
        display_name: name.to_string(),
        arch: arch.to_string(),
        cgroup_version: cgroup.to_string(),
    })
}

/// Auto-detects the container runtime on the host:
/// 1. Explicit `--engine` override (`kiri`, `docker`, `podman`)
/// 2. Active `docker` CLI (automatically honors `kiri`, `orbstack`, `desktop-linux`, or Linux Docker context)
/// 3. Kiri Runtime socket directly (`docker -H unix://~/.kiri/run/docker.sock` or `/run/kiri/docker.sock`)
/// 4. `kiri` or `podman` CLI fallback
fn detect_container_engine(preferred: Option<&str>) -> Result<DetectedEngine, String> {
    if let Some(pref) = preferred {
        match pref {
            "kiri" => {
                if let Some(home) = crate::user_home_dir() {
                    let sock = home.join(".kiri/run/docker.sock");
                    if sock.exists()
                        && let Some(e) = probe_engine("docker", &["-H", &format!("unix://{}", sock.display())])
                    {
                        return Ok(e);
                    }
                }
                if Path::new("/run/kiri/docker.sock").exists()
                    && let Some(e) = probe_engine("docker", &["-H", "unix:///run/kiri/docker.sock"])
                {
                    return Ok(e);
                }
                if let Some(e) = probe_engine("kiri", &[]) {
                    return Ok(e);
                }
                return Err("Kiri Runtime engine is not running (start Kiri or omit --engine)".into());
            }
            other => {
                return probe_engine(other, &[])
                    .ok_or_else(|| format!("container engine '{other}' is not reachable"));
            }
        }
    }

    // Prefer active `docker` context first (which is Kiri when user selected `kiri` context,
    // or OrbStack / Docker Desktop / Linux Docker).
    if let Some(e) = probe_engine("docker", &[]) {
        return Ok(e);
    }
    // Check Kiri Runtime sockets directly if default docker context isn't running.
    if let Some(home) = crate::user_home_dir() {
        let sock = home.join(".kiri/run/docker.sock");
        if sock.exists()
            && let Some(e) = probe_engine("docker", &["-H", &format!("unix://{}", sock.display())])
        {
            return Ok(e);
        }
    }
    if Path::new("/run/kiri/docker.sock").exists()
        && let Some(e) = probe_engine("docker", &["-H", "unix:///run/kiri/docker.sock"])
    {
        return Ok(e);
    }
    if let Some(e) = probe_engine("podman", &[]) {
        return Ok(e);
    }

    Err(
        "no local container engine detected (install Kiri Runtime from https://runkiri.com/download/ or start Docker, or pass --provisioner fleet)"
            .into(),
    )
}

fn clusters_root() -> Result<PathBuf, String> {
    let home = crate::user_home_dir().ok_or_else(|| "HOME/USERPROFILE is not set".to_string())?;
    Ok(home.join(".kiri").join("clusters"))
}

fn cache_root() -> Result<PathBuf, String> {
    let home = crate::user_home_dir().ok_or_else(|| "HOME/USERPROFILE is not set".to_string())?;
    Ok(home.join(".kiri").join("cache"))
}

fn pick_free_port(preferred: u16) -> Result<u16, String> {
    if let Ok(l) = TcpListener::bind(("127.0.0.1", preferred)) {
        let port = l.local_addr().map_err(|e| e.to_string())?.port();
        drop(l);
        return Ok(port);
    }
    let l = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("bind free port: {e}"))?;
    let port = l.local_addr().map_err(|e| e.to_string())?.port();
    drop(l);
    Ok(port)
}

fn write_private_file(path: &Path, content: &str) -> Result<(), String> {
    kiri_node_proto::fs_private::write_private_file(path, content.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

fn normalize_linux_arch(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => "arm64",
        _ => "amd64",
    }
}

/// Ensures a static Linux `kiri-initd` binary matching the container engine's CPU architecture
/// is cached locally so each container node exposes the real Kiri Linux mTLS `:7443` API.
/// Returns `None` gracefully if offline and not cached (Kubernetes still boots cleanly).
fn ensure_linux_initd_binary(arch: &str) -> Option<PathBuf> {
    let linux_arch = normalize_linux_arch(arch);
    let target_triple = if linux_arch == "arm64" {
        "aarch64-unknown-linux-musl"
    } else {
        "x86_64-unknown-linux-musl"
    };

    // 1. Check local workspace build if running from source.
    if let Ok(cwd) = std::env::current_dir() {
        let local_rel = cwd.join("target").join(target_triple).join("release/kiri-initd");
        if local_rel.is_file() {
            return Some(local_rel);
        }
    }

    // 2. Check ~/.kiri/cache/kiri-initd-<ver>-linux-<arch>
    let cache = cache_root().ok()?;
    let _ = fs::create_dir_all(&cache);
    let cached = cache.join(format!("kiri-initd-{KIRI_LINUX_RELEASE}-linux-{linux_arch}"));
    if cached.is_file() && fs::metadata(&cached).map(|m| m.len() > 100_000).unwrap_or(false) {
        return Some(cached);
    }

    // 3. Download once from download.runkiri.com (fallback: GitHub Releases) and verify SHA-256.
    let asset = format!("kiri-initd-{KIRI_LINUX_RELEASE}-linux-{linux_arch}.tar.gz");
    let tmp_tar = cache.join(format!("{asset}.tmp"));
    let tmp_sums = cache.join("SHA256SUMS.tmp");
    let mut downloaded = false;

    for base in [
        format!("{CDN_BASE}/{KIRI_LINUX_RELEASE}"),
        format!("{GH_BASE}/{KIRI_LINUX_RELEASE}"),
    ] {
        let sums_ok = Command::new("curl")
            .args(["-fsSL", "--max-time", "10", &format!("{base}/SHA256SUMS"), "-o"])
            .arg(&tmp_sums)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !sums_ok {
            continue;
        }
        let bin_ok = Command::new("curl")
            .args(["-fsSL", "--max-time", "30", &format!("{base}/{asset}"), "-o"])
            .arg(&tmp_tar)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !bin_ok {
            continue;
        }
        // Verify SHA-256 against SHA256SUMS
        if let (Ok(sums), Ok(bytes)) = (fs::read_to_string(&tmp_sums), fs::read(&tmp_tar)) {
            let expected = sums
                .lines()
                .find_map(|l| {
                    let mut it = l.split_whitespace();
                    let h = it.next()?;
                    let f = it.next()?;
                    (f == asset).then(|| h.to_string())
                });
            if let Some(exp) = expected
                && sha256_hex(&bytes) == exp.to_ascii_lowercase()
            {
                downloaded = true;
                break;
            }
        }
    }

    let _ = fs::remove_file(&tmp_sums);
    if !downloaded {
        let _ = fs::remove_file(&tmp_tar);
        return None;
    }

    let unpack_dir = cache.join(format!("unpack-initd-{linux_arch}"));
    let _ = fs::remove_dir_all(&unpack_dir);
    let _ = fs::create_dir_all(&unpack_dir);
    let tar_ok = Command::new("tar")
        .args(["-xzf"])
        .arg(&tmp_tar)
        .args(["-C"])
        .arg(&unpack_dir)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let _ = fs::remove_file(&tmp_tar);
    if tar_ok
        && unpack_dir.join("kiri-initd").is_file()
        && fs::rename(unpack_dir.join("kiri-initd"), &cached).is_ok()
    {
        #[cfg(unix)]
        let _ = fs::set_permissions(&cached, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&unpack_dir);
        return Some(cached);
    }
    let _ = fs::remove_dir_all(&unpack_dir);
    None
}

fn rewrite_kubeconfig_port(yaml: &str, api_port: u16) -> String {
    let mut out = String::with_capacity(yaml.len() + 16);
    for line in yaml.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("server:") {
            let lead = &line[..line.len() - trimmed.len()];
            let nl = if line.ends_with("\r\n") {
                "\r\n"
            } else if line.ends_with('\n') {
                "\n"
            } else {
                ""
            };
            out.push_str(&format!("{lead}server: https://127.0.0.1:{api_port}{nl}"));
        } else {
            out.push_str(line);
        }
    }
    out
}

pub fn has_local_cluster(name: &str) -> bool {
    load_local_meta(name).is_some()
}

pub fn sole_local_cluster() -> Option<String> {
    let locals = list_local_clusters();
    if locals.len() == 1 {
        Some(locals[0].name.clone())
    } else {
        None
    }
}

pub fn print_local_nodes(cluster_filter: Option<&str>) -> Result<(), String> {
    let locals: Vec<LocalClusterMeta> = list_local_clusters()
        .into_iter()
        .filter(|c| cluster_filter.is_none_or(|f| c.name == f))
        .collect();
    if locals.is_empty() {
        println!(
            "{}",
            crate::format_usage("No local nodes. Start a cluster with: kirictl cluster create")
        );
        return Ok(());
    }
    println!("{:<24} {:<14} {:<14} {:<12} API", "NODE", "CLUSTER", "ROLE", "ENGINE");
    for c in &locals {
        for (idx, n) in c.controlplanes.iter().enumerate() {
            let api = if idx == 0 {
                format!("127.0.0.1:{}", c.mtls_port)
            } else {
                "-".to_string()
            };
            println!("{:<24} {:<14} {:<14} {:<12} {api}", n, c.name, "control-plane", c.engine_name);
        }
        for n in &c.workers {
            println!("{:<24} {:<14} {:<14} {:<12} -", n, c.name, "worker", c.engine_name);
        }
    }
    Ok(())
}

fn load_local_meta(name: &str) -> Option<LocalClusterMeta> {
    let path = clusters_root().ok()?.join(name).join("cluster.json");
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn list_local_clusters() -> Vec<LocalClusterMeta> {
    let Ok(root) = clusters_root() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let p = e.path().join("cluster.json");
        if let Ok(raw) = fs::read_to_string(&p)
            && let Ok(meta) = serde_json::from_str::<LocalClusterMeta>(&raw)
        {
            out.push(meta);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn write_node_toml(
    path: &Path,
    hostname: &str,
    role: &str,
    cluster_init: bool,
    server_url: Option<&str>,
    token: &str,
) -> Result<(), String> {
    let mut s = format!(
        "schema = \"kiri.node/v1\"\n\n\
         [node]\n\
         hostname = \"{hostname}\"\n\
         image = \"Kiri Linux 0.2.0\"\n\n\
         [network.interfaces.eth0]\n\
         dhcp = true\n\n\
         [workloads.runtime]\n\
         engine = \"auto\"\n\n\
         [workloads.kubernetes]\n\
         enabled = true\n\
         role = \"{role}\"\n\
         version = \"v1.31.4+k3s1\"\n\
         cluster_init = {cluster_init}\n\
         token = \"{token}\"\n"
    );
    if let Some(srv) = server_url {
        s.push_str(&format!("server_url = \"{srv}\"\n"));
    }
    NodeConfig::parse_toml(&s).map_err(|e| format!("invalid generated node.toml: {e}"))?;
    write_private_file(path, &s)
}

#[allow(clippy::too_many_arguments)]
fn spawn_node_container(
    engine: &DetectedEngine,
    cluster_name: &str,
    network: &str,
    image: &str,
    runtime: &str,
    container_name: &str,
    role: &str,
    cluster_init: bool,
    primary_cp_name: &str,
    token: &str,
    api_port: Option<u16>,
    mtls_port: Option<u16>,
    node_toml: &Path,
    pki_dir: &Path,
    initd_bin: Option<&Path>,
) -> Result<(), String> {
    let cgroupns_flag = if engine.cgroup_version == "2" {
        "--cgroupns=private"
    } else {
        "--cgroupns=host"
    };
    let mut args: Vec<String> = vec![
        "run".into(),
        "-d".into(),
        "--privileged".into(),
        cgroupns_flag.into(),
        "--name".into(),
        container_name.into(),
        "--hostname".into(),
        container_name.into(),
        "--network".into(),
        network.into(),
        "--label".into(),
        format!("{LABEL_KEY}={cluster_name}"),
        "--label".into(),
        format!("kiri.linux.role={role}"),
        "-e".into(),
        format!("KIRI_RUNTIME={runtime}"),
        "-v".into(),
        format!("{}:/etc/kiri/node.toml:ro", node_toml.display()),
        "-v".into(),
        format!("{}:/etc/kiri/pki:ro", pki_dir.display()),
        "--tmpfs".into(),
        "/run".into(),
        "--tmpfs".into(),
        "/var/run".into(),
    ];

    if let Some(p) = api_port {
        args.push("-p".into());
        args.push(format!("127.0.0.1:{p}:6443"));
    }
    if let Some(p) = mtls_port {
        args.push("-p".into());
        args.push(format!("127.0.0.1:{p}:7443"));
    }

    let k3s_args: Vec<String> = if role == "server" {
        let mut a = vec!["server".to_string()];
        if cluster_init {
            a.push("--cluster-init".into());
        } else if container_name != primary_cp_name {
            a.push("--server".into());
            a.push(format!("https://{primary_cp_name}:6443"));
        }
        a.extend([
            "--token".into(),
            token.into(),
            "--tls-san".into(),
            "127.0.0.1".into(),
            "--tls-san".into(),
            "localhost".into(),
            "--tls-san".into(),
            container_name.into(),
            "--disable=traefik".into(),
            "--write-kubeconfig-mode".into(),
            "644".into(),
        ]);
        a
    } else {
        vec![
            "agent".into(),
            "--server".into(),
            format!("https://{primary_cp_name}:6443"),
            "--token".into(),
            token.into(),
        ]
    };

    if is_kiri_node_image(image) {
        // Official Kiri Linux OCI node image bundles kiri-initd + Kiri CRI + k3s + entrypoint.
        args.push(image.into());
        args.extend(k3s_args);
    } else {
        let k3s_cmd = format!("/bin/k3s {}", k3s_args.join(" "));
        let os_release_init = "printf 'NAME=\"Kiri Linux\"\\nVERSION=\"0.2.0\"\\nID=kiri\\nPRETTY_NAME=\"Kiri Linux 0.2.0\"\\n' >/etc/os-release && \
             mkdir -p /etc/kiri /tmp/kiri/k3s /etc/rancher/k3s && \
             printf 'Kiri Linux 0.2.0\\n' >/etc/kiri/os-version && \
             ln -sf /etc/rancher/k3s/k3s.yaml /tmp/kiri/k3s/k3s.yaml";
        if let Some(bin) = initd_bin {
            args.push("-v".into());
            args.push(format!("{}:/usr/local/bin/kiri-initd:ro", bin.display()));
            args.push("--entrypoint".into());
            args.push("/bin/sh".into());
            args.push(image.into());
            args.push("-c".into());
            args.push(format!(
                "{os_release_init} && \
                 /usr/local/bin/kiri-initd --config /etc/kiri/node.toml --listen 0.0.0.0:7443 --pki-dir /etc/kiri/pki >/tmp/kiri-initd.log 2>&1 & \
                 exec {k3s_cmd}"
            ));
        } else {
            args.push("--entrypoint".into());
            args.push("/bin/sh".into());
            args.push(image.into());
            args.push("-c".into());
            args.push(format!("{os_release_init} && exec {k3s_cmd}"));
        }
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    engine.run_ok(&arg_refs)?;
    Ok(())
}

fn wait_for_ready_nodes(
    engine: &DetectedEngine,
    cp_container: &str,
    expected_nodes: usize,
    timeout: Duration,
) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    let mut kubeconfig: Option<String> = None;

    while Instant::now() < deadline {
        if kubeconfig.is_none()
            && let Ok(kc) = engine.run_ok(&["exec", cp_container, "cat", "/etc/rancher/k3s/k3s.yaml"])
            && kc.contains("certificate-authority-data")
        {
            kubeconfig = Some(kc);
        }

        if kubeconfig.is_some()
            && let Ok(nodes) = engine.run_ok(&[
                "exec",
                cp_container,
                "kubectl",
                "get",
                "nodes",
                "--no-headers",
            ])
        {
            let ready = nodes
                .lines()
                .filter(|l| l.split_whitespace().nth(1) == Some("Ready"))
                .count();
            if ready >= expected_nodes {
                return Ok(kubeconfig.unwrap());
            }
        }
        thread::sleep(Duration::from_secs(2));
    }

    Err(format!(
        "timed out waiting for {expected_nodes} Ready node(s) in '{cp_container}' (check `{} logs {cp_container}`)",
        engine.cli
    ))
}

fn has_explicit_fleet_flag(args: &[String]) -> bool {
    args.iter().any(|a| {
        matches!(
            a.as_str(),
            "--fleet" | "--url" | "--token" | "--admin-token" | "--ca-fp"
        ) || a.starts_with("--fleet=")
            || a.starts_with("--url=")
            || a.starts_with("--token=")
            || a.starts_with("--admin-token=")
            || a.starts_with("--ca-fp=")
    })
}

fn fleet_is_configured(args: &[String]) -> bool {
    fleet_cli::load_default_settings().ok().and_then(|s| s.fleet_url).is_some()
        || std::env::var("KIRI_FLEET").ok().is_some_and(|v| !v.is_empty())
        || has_explicit_fleet_flag(args)
}

fn has_fleet_cluster_flags(args: &[String]) -> bool {
    args.iter().any(|a| matches!(a.as_str(), "--cp" | "--control-plane" | "--fleet"))
}

/// Builds the forwarded `fleet_cli` args when `cluster create` targets Kiri Fleet.
/// Strips `--provisioner fleet` and bare boolean `--fleet`, while preserving `--fleet <url>`.
fn fleet_create_forward_args(args: &[String]) -> Option<Vec<String>> {
    let wants_fleet = has_fleet_cluster_flags(args)
        || args.windows(2).any(|w| w[0] == "--provisioner" && w[1] == "fleet");
    if !wants_fleet {
        return None;
    }
    let mut f = vec!["cluster".to_string(), "create".to_string()];
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--provisioner" && i + 1 < args.len() {
            i += 2;
            continue;
        }
        if args[i] == "--fleet" {
            let next_is_url = args
                .get(i + 1)
                .is_some_and(|v| !v.starts_with('-') && (v.starts_with("https://") || v.starts_with("http://")));
            if next_is_url {
                f.push(args[i].clone());
                f.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        f.push(args[i].clone());
        i += 1;
    }
    Some(f)
}

pub fn run(args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!("{}", crate::format_usage(cluster_usage()));
        return Ok(());
    }

    match args[0].as_str() {
        "create" | "up" => run_create(&args[1..]),
        "list" | "ls" => run_list(&args[1..]),
        "join" | "add" => run_join(&args[1..]),
        "leave" | "remove" => run_leave(&args[1..]),
        "backup" | "backups" => {
            let mut f = vec!["cluster".to_string(), "backup".to_string()];
            f.extend_from_slice(&args[1..]);
            fleet_cli::run(&f)
        }
        "restore" => {
            let mut f = vec!["cluster".to_string(), "restore".to_string()];
            f.extend_from_slice(&args[1..]);
            fleet_cli::run(&f)
        }
        sub @ ("upgrade" | "rollout-abort" | "rollout-retry") => {
            let mut f = vec!["cluster".to_string(), (*sub).to_string()];
            f.extend_from_slice(&args[1..]);
            fleet_cli::run(&f)
        }
        "kubeconfig" | "kc" => run_kubeconfig(&args[1..]),
        "destroy" | "delete" | "rm" | "down" => run_destroy(&args[1..]),
        other => Err(format!(
            "unknown `kirictl cluster` subcommand '{other}' (expected create|ls|join|leave|backup|restore|upgrade|rollout-abort|rollout-retry|destroy)"
        )),
    }
}

fn run_leave(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("usage: kirictl cluster leave [cluster] <node...>".into());
    }
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help" | "help")) {
        println!(
            "{}",
            crate::format_usage("Usage: kirictl cluster leave [cluster] <node...>")
        );
        return Ok(());
    }
    // Explicit Fleet flags always target Fleet and must never touch local containers or pass
    // flag tokens (such as `--token <secret>`) to `docker rm`.
    if has_explicit_fleet_flag(args) {
        let mut f = vec!["cluster".to_string(), "remove".to_string()];
        let logged_in = fleet_cli::is_fleet_logged_in();
        let mut i = 0;
        while i < args.len() {
            if args[i] == "--fleet" {
                let next_is_url = args.get(i + 1).is_some_and(|v| {
                    !v.starts_with('-')
                        && (!logged_in
                            || v.contains("://")
                            || v.contains(':')
                            || v.contains('.')
                            || v.eq_ignore_ascii_case("localhost"))
                });
                if next_is_url {
                    f.push(args[i].clone());
                    f.push(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            f.push(args[i].clone());
            i += 1;
        }
        return fleet_cli::run(&f);
    }
    let pos: Vec<&String> = args.iter().filter(|a| a.as_str() != "--json").collect();
    if let Some(bad) = pos.iter().find(|a| a.starts_with('-')) {
        let flag = bad.split('=').next().unwrap_or(bad.as_str());
        return Err(format!("unknown flag '{flag}' for cluster leave"));
    }
    if pos.is_empty() {
        return Err("usage: kirictl cluster leave [cluster] <node...>".into());
    }
    // Check if targeting a local cluster first.
    let locals = list_local_clusters();
    let (local_cluster, target_nodes): (Option<String>, Vec<&String>) = if load_local_meta(pos[0]).is_some() {
        (Some(pos[0].clone()), pos[1..].to_vec())
    } else if locals.len() == 1
        && (locals[0].workers.iter().any(|w| w == pos[0])
            || locals[0].controlplanes.iter().any(|c| c == pos[0]))
    {
        (Some(locals[0].name.clone()), pos)
    } else {
        (None, pos)
    };

    if let Some(cname) = local_cluster {
        if target_nodes.is_empty() {
            return Err(format!("usage: kirictl cluster leave {cname} <node-name...>"));
        }
        let mut meta = load_local_meta(&cname).ok_or_else(|| format!("local cluster '{cname}' not found"))?;
        let engine = detect_container_engine(Some(&meta.engine_cli))
            .or_else(|_| detect_container_engine(None))?;
        let primary_cp = meta.controlplanes.first().cloned().unwrap_or_default();
        for node in target_nodes {
            if node == &primary_cp {
                return Err(format!(
                    "cannot remove primary control plane '{node}' (run `kirictl cluster destroy {cname}` instead)"
                ));
            }
            let _ = engine.run_ok(&["exec", &primary_cp, "kubectl", "delete", "node", node, "--ignore-not-found"]);
            let _ = engine.run_ok(&["rm", "-fv", node]);
            meta.workers.retain(|w| w != node);
            meta.controlplanes.retain(|c| c != node);
            println!("Removed node {node} from local cluster '{cname}'.");
        }
        let dir = clusters_root()?.join(&cname);
        write_private_file(
            &dir.join("cluster.json"),
            &serde_json::to_string_pretty(&meta).unwrap_or_default(),
        )?;
        return Ok(());
    }

    let mut f = vec!["cluster".to_string(), "remove".to_string()];
    f.extend_from_slice(args);
    fleet_cli::run(&f)
}

fn run_create(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!("{}", crate::format_usage(cluster_usage()));
        return Ok(());
    }
    let mut name: Option<String> = None;
    let mut provisioner = "auto".to_string();
    let mut engine_pref: Option<String> = None;
    let mut image = DEFAULT_NODE_IMAGE.to_string();
    let mut runtime = "auto".to_string();
    let mut nodes: Option<usize> = None;
    let mut cp_count: Option<usize> = None;
    let mut worker_count: Option<usize> = None;
    let mut ha = false;
    let mut no_wait = false;
    let mut out_kc: Option<PathBuf> = None;
    let mut timeout_secs: u64 = 180;

    // If user explicitly passed Fleet node IDs (`--cp` / `--control-plane`) or `--provisioner fleet`,
    // forward cleanly to `kirictl fleet cluster create`.
    if let Some(forwarded) = fleet_create_forward_args(args) {
        return fleet_cli::run(&forwarded);
    }

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--provisioner" if i + 1 < args.len() => {
                provisioner = args[i + 1].clone();
                i += 2;
            }
            "--local" => {
                provisioner = "container".to_string();
                i += 1;
            }
            "--engine" if i + 1 < args.len() => {
                engine_pref = Some(args[i + 1].clone());
                i += 2;
            }
            "--image" if i + 1 < args.len() => {
                image = args[i + 1].clone();
                i += 2;
            }
            "--runtime" if i + 1 < args.len() => {
                runtime = args[i + 1].clone();
                i += 2;
            }
            "--nodes" | "-n" if i + 1 < args.len() => {
                nodes = Some(args[i + 1].parse().map_err(|_| format!("invalid --nodes '{}'", args[i + 1]))?);
                i += 2;
            }
            "--controlplanes" | "--cp-count" if i + 1 < args.len() => {
                cp_count = Some(args[i + 1].parse().map_err(|_| format!("invalid --controlplanes '{}'", args[i + 1]))?);
                i += 2;
            }
            "--workers" | "-w" if i + 1 < args.len() => {
                worker_count = Some(args[i + 1].parse().map_err(|_| format!("invalid --workers '{}'", args[i + 1]))?);
                i += 2;
            }
            "--ha" => {
                ha = true;
                i += 1;
            }
            "--no-wait" => {
                no_wait = true;
                i += 1;
            }
            "--timeout" if i + 1 < args.len() => {
                timeout_secs = args[i + 1].parse().map_err(|_| format!("invalid --timeout '{}'", args[i + 1]))?;
                i += 2;
            }
            "-o" | "--out" | "--kubeconfig" if i + 1 < args.len() => {
                out_kc = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_string());
                i += 1;
            }
            other => {
                return Err(format!("unknown argument '{other}' (see `kirictl cluster --help`)"));
            }
        }
    }

    if provisioner == "fleet" {
        let mut f = vec!["cluster".to_string(), "create".to_string()];
        if let Some(n) = name {
            f.push(n);
        }
        return fleet_cli::run(&f);
    }
    if !matches!(provisioner.as_str(), "auto" | "container") {
        return Err(format!("invalid --provisioner '{provisioner}' (expected auto, container, or fleet)"));
    }
    if !matches!(runtime.as_str(), "auto" | "kiri" | "containerd") {
        return Err(format!("invalid --runtime '{runtime}' (expected auto, kiri, or containerd)"));
    }

    let name = name.unwrap_or_else(|| "kiri".to_string());
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(format!("invalid cluster name '{name}' (use letters, digits, '-' or '_')"));
    }
    if load_local_meta(&name).is_some() {
        return Err(format!(
            "local cluster '{name}' already exists (run `kirictl cluster destroy {name}` first or pick another name)"
        ));
    }

    let engine = detect_container_engine(engine_pref.as_deref())?;
    let cp_n = cp_count.unwrap_or(if ha { 3 } else { 1 }).max(1);
    let wk_n = match (worker_count, nodes) {
        (Some(w), _) => w,
        (None, Some(total)) => total.saturating_sub(cp_n),
        (None, None) => 0,
    };
    let ha_enabled = ha || cp_n > 1;
    let total_nodes = cp_n + wk_n;

    println!(
        "Detected container engine: {} ({}, cgroup v{})",
        engine.display_name, engine.arch, engine.cgroup_version
    );
    println!(
        "Creating Kiri Linux cluster '{name}' ({cp_n} control plane(s), {wk_n} worker(s), zero QEMU)..."
    );

    let dir = clusters_root()?.join(&name);
    let pki_dir = dir.join("pki");
    let nodes_dir = dir.join("nodes");
    fs::create_dir_all(&pki_dir).map_err(|e| format!("create {}: {e}", pki_dir.display()))?;
    fs::create_dir_all(&nodes_dir).map_err(|e| format!("create {}: {e}", nodes_dir.display()))?;

    let api_port = pick_free_port(6443)?;
    let mtls_port = pick_free_port(7443)?;
    let primary_cp = format!("kiri-{name}-cp-1");
    let network = format!("kiri-cluster-{name}");

    let sans = vec![
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        primary_cp.clone(),
    ];
    let bundle = tls::PkiBundle::generate(&primary_cp, &sans).map_err(|e| e.to_string())?;
    bundle.write_to_dir(&pki_dir).map_err(|e| e.to_string())?;
    let token = format!("k3t_{}", &sha256_hex(bundle.ca_key_pem.as_bytes())[..32]);

    let kiri_cfg = fleet_cli::render_settings(&fleet_cli::KiriSettings {
        addr: Some(format!("127.0.0.1:{mtls_port}")),
        pki_dir: Some(pki_dir.clone()),
        role: Some("admin".to_string()),
        ..fleet_cli::KiriSettings::default()
    });
    write_private_file(&dir.join("kiri-config.toml"), &kiri_cfg)?;

    let initd_bin = if is_kiri_node_image(&image) {
        None
    } else {
        let b = ensure_linux_initd_binary(&engine.arch);
        if b.is_some() {
            println!(
                "Using Kiri Linux PID/API daemon (kiri-initd {KIRI_LINUX_RELEASE} linux/{})",
                normalize_linux_arch(&engine.arch)
            );
        }
        b
    };

    // Create dedicated cluster bridge network
    let _ = engine.run_ok(&["network", "create", "--label", &format!("{LABEL_KEY}={name}"), &network]);

    let mut cp_names = Vec::new();
    let mut wk_names = Vec::new();

    // 1. Start primary control plane
    let cp1_toml = nodes_dir.join(format!("{primary_cp}.toml"));
    write_node_toml(&cp1_toml, &primary_cp, "server", ha_enabled, None, &token)?;
    println!("  Starting {primary_cp} (control-plane, k8s :127.0.0.1:{api_port}, mTLS :127.0.0.1:{mtls_port})...");
    spawn_node_container(
        &engine,
        &name,
        &network,
        &image,
        &runtime,
        &primary_cp,
        "server",
        ha_enabled,
        &primary_cp,
        &token,
        Some(api_port),
        Some(mtls_port),
        &cp1_toml,
        &pki_dir,
        initd_bin.as_deref(),
    )?;
    cp_names.push(primary_cp.clone());

    // Wait for CP1 API before joining secondary CPs or workers
    if total_nodes > 1 {
        println!("  Waiting for {primary_cp} API server before joining remaining nodes...");
        wait_for_ready_nodes(&engine, &primary_cp, 1, Duration::from_secs(timeout_secs))?;
    }

    // 2. Join additional HA control planes (one at a time for clean etcd quorum)
    for idx in 2..=cp_n {
        let cname = format!("kiri-{name}-cp-{idx}");
        let ctoml = nodes_dir.join(format!("{cname}.toml"));
        write_node_toml(
            &ctoml,
            &cname,
            "server",
            false,
            Some(&format!("https://{primary_cp}:6443")),
            &token,
        )?;
        println!("  Joining {cname} (control-plane)...");
        spawn_node_container(
            &engine,
            &name,
            &network,
            &image,
            &runtime,
            &cname,
            "server",
            false,
            &primary_cp,
            &token,
            None,
            None,
            &ctoml,
            &pki_dir,
            initd_bin.as_deref(),
        )?;
        cp_names.push(cname);
        wait_for_ready_nodes(&engine, &primary_cp, idx, Duration::from_secs(timeout_secs))?;
    }

    // 3. Join workers in parallel
    for idx in 1..=wk_n {
        let wname = format!("kiri-{name}-wk-{idx}");
        let wtoml = nodes_dir.join(format!("{wname}.toml"));
        write_node_toml(
            &wtoml,
            &wname,
            "agent",
            false,
            Some(&format!("https://{primary_cp}:6443")),
            &token,
        )?;
        println!("  Joining {wname} (worker)...");
        spawn_node_container(
            &engine,
            &name,
            &network,
            &image,
            &runtime,
            &wname,
            "agent",
            false,
            &primary_cp,
            &token,
            None,
            None,
            &wtoml,
            &pki_dir,
            initd_bin.as_deref(),
        )?;
        wk_names.push(wname);
    }

    let meta = LocalClusterMeta {
        name: name.clone(),
        engine_cli: engine.cli.clone(),
        engine_name: engine.display_name.clone(),
        arch: engine.arch.clone(),
        image,
        runtime,
        network,
        api_port,
        mtls_port,
        token,
        ha: ha_enabled,
        controlplanes: cp_names,
        workers: wk_names,
    };
    write_private_file(
        &dir.join("cluster.json"),
        &serde_json::to_string_pretty(&meta).unwrap_or_default(),
    )?;

    if no_wait {
        println!("Cluster '{name}' containers started (--no-wait).");
        return Ok(());
    }

    println!("  Waiting for {total_nodes}/{total_nodes} node(s) to become Ready...");
    let raw_kc = wait_for_ready_nodes(&engine, &primary_cp, total_nodes, Duration::from_secs(timeout_secs))?;
    let kc = rewrite_kubeconfig_port(&raw_kc, api_port);
    let default_kc = dir.join("kubeconfig");
    write_private_file(&default_kc, &kc)?;
    if let Some(custom) = &out_kc {
        write_private_file(custom, &kc)?;
    }
    let shown_kc = out_kc.as_deref().unwrap_or(&default_kc);

    println!();
    println!(
        "Cluster '{name}' is Ready ({total_nodes}/{total_nodes} nodes, engine: {}, arch: {}).",
        engine.display_name, engine.arch
    );
    println!("  Kubeconfig: {}", shown_kc.display());
    println!("  Node mTLS:  127.0.0.1:{mtls_port}");
    println!();
    println!("Try:");
    println!("  kubectl --kubeconfig {} get nodes -o wide", shown_kc.display());
    println!(
        "{}",
        crate::format_usage(&format!("  kirictl status -c {name}"))
    );
    println!(
        "{}",
        crate::format_usage(&format!("  kirictl cluster join {name}"))
    );
    println!(
        "{}",
        crate::format_usage(&format!("  kirictl cluster destroy {name}"))
    );
    Ok(())
}

fn run_list(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!("{}", crate::format_usage(cluster_usage()));
        return Ok(());
    }
    let locals = list_local_clusters();
    if locals.is_empty() && !fleet_is_configured(args) {
        println!(
            "{}",
            crate::format_usage("No local clusters. Start one with: kirictl cluster create")
        );
        return Ok(());
    }
    if !locals.is_empty() {
        println!("{:<16} {:<10} {:<24} {:<14} MTLS", "NAME", "NODES", "K8S API", "ENGINE");
        for c in &locals {
            let nodes = format!("{}cp+{}wk", c.controlplanes.len(), c.workers.len());
            println!(
                "{:<16} {:<10} {:<24} {:<14} 127.0.0.1:{}",
                c.name,
                nodes,
                format!("https://127.0.0.1:{}", c.api_port),
                c.engine_name,
                c.mtls_port
            );
        }
    }
    if fleet_is_configured(args) {
        if !locals.is_empty() {
            println!();
        }
        let mut f = vec!["cluster".to_string(), "list".to_string()];
        f.extend_from_slice(args);
        if has_explicit_fleet_flag(args) {
            fleet_cli::run(&f)?;
        } else {
            let _ = fleet_cli::run(&f);
        }
    }
    Ok(())
}

fn run_join(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!("{}", crate::format_usage(cluster_usage()));
        return Ok(());
    }
    let locals = list_local_clusters();
    let mut name: Option<String> = None;
    let mut role = "worker".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--role" if i + 1 < args.len() => {
                role = args[i + 1].clone();
                i += 2;
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_string());
                i += 1;
            }
            _ => {
                // Extra positional IDs or Fleet flags -> delegate to Fleet cluster join
                let mut f = vec!["cluster".to_string(), "join".to_string()];
                f.extend_from_slice(args);
                return fleet_cli::run(&f);
            }
        }
    }

    let resolved_name = match name {
        Some(n) if load_local_meta(&n).is_some() => n,
        Some(_) if fleet_is_configured(args) => {
            let mut f = vec!["cluster".to_string(), "join".to_string()];
            f.extend_from_slice(args);
            return fleet_cli::run(&f);
        }
        None if locals.len() == 1 => locals[0].name.clone(),
        None if fleet_is_configured(args) => {
            let mut f = vec!["cluster".to_string(), "join".to_string()];
            f.extend_from_slice(args);
            return fleet_cli::run(&f);
        }
        Some(n) => return Err(format!("local cluster '{n}' not found")),
        None => return Err("no local clusters found (run `kirictl cluster create` first)".into()),
    };

    let mut meta = load_local_meta(&resolved_name)
        .ok_or_else(|| format!("local cluster '{resolved_name}' not found"))?;
    let engine = detect_container_engine(Some(&meta.engine_cli))
        .or_else(|_| detect_container_engine(None))?;

    let is_cp = matches!(role.as_str(), "cp" | "control-plane" | "server");
    if is_cp && !meta.ha {
        return Err(format!(
            "cluster '{resolved_name}' was started without --ha (SQLite); recreate with --ha to join control planes, or omit --role to join a worker"
        ));
    }

    let dir = clusters_root()?.join(&resolved_name);
    let pki_dir = dir.join("pki");
    let nodes_dir = dir.join("nodes");
    let primary_cp = meta
        .controlplanes
        .first()
        .cloned()
        .ok_or("cluster has no primary control plane")?;
    let initd_bin = if is_kiri_node_image(&meta.image) {
        None
    } else {
        ensure_linux_initd_binary(&engine.arch)
    };

    let (node_name, k8s_role) = if is_cp {
        let next_idx = meta.controlplanes.len() + 1;
        (format!("kiri-{resolved_name}-cp-{next_idx}"), "server")
    } else {
        let next_idx = meta.workers.len() + 1;
        (format!("kiri-{resolved_name}-wk-{next_idx}"), "agent")
    };

    let node_toml = nodes_dir.join(format!("{node_name}.toml"));
    write_node_toml(
        &node_toml,
        &node_name,
        k8s_role,
        false,
        Some(&format!("https://{primary_cp}:6443")),
        &meta.token,
    )?;

    println!("Joining {node_name} ({}) into cluster '{resolved_name}'...", if is_cp { "control-plane" } else { "worker" });
    spawn_node_container(
        &engine,
        &resolved_name,
        &meta.network,
        &meta.image,
        &meta.runtime,
        &node_name,
        k8s_role,
        false,
        &primary_cp,
        &meta.token,
        None,
        None,
        &node_toml,
        &pki_dir,
        initd_bin.as_deref(),
    )?;

    if is_cp {
        meta.controlplanes.push(node_name.clone());
    } else {
        meta.workers.push(node_name.clone());
    }
    write_private_file(
        &dir.join("cluster.json"),
        &serde_json::to_string_pretty(&meta).unwrap_or_default(),
    )?;

    let total = meta.controlplanes.len() + meta.workers.len();
    println!("  Waiting for {total}/{total} node(s) to become Ready...");
    wait_for_ready_nodes(&engine, &primary_cp, total, Duration::from_secs(120))?;
    println!("Node {node_name} joined and is Ready ({total}/{total} nodes).");
    Ok(())
}

fn run_kubeconfig(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!(
            "{}",
            crate::format_usage("Usage: kirictl kubeconfig [cluster] [-o <path>]")
        );
        return Ok(());
    }
    let mut name: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" if i + 1 < args.len() => {
                out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_string());
                i += 1;
            }
            _ => i += 1,
        }
    }

    let locals = list_local_clusters();
    let target = match name {
        Some(n) if load_local_meta(&n).is_some() => Some(n),
        None if locals.len() == 1 => Some(locals[0].name.clone()),
        _ => None,
    };

    if let Some(cname) = target {
        let kc_path = clusters_root()?.join(&cname).join("kubeconfig");
        let raw = fs::read_to_string(&kc_path)
            .map_err(|e| format!("failed to read {}: {e}", kc_path.display()))?;
        if let Some(dest) = out {
            write_private_file(&dest, &raw)?;
            eprintln!("Wrote kubeconfig for '{cname}' to {}", dest.display());
        } else {
            print!("{raw}");
        }
        return Ok(());
    }

    // Fall back to Fleet cluster kubeconfig or direct init kit
    if fleet_is_configured(args) {
        let mut f = vec!["cluster".to_string(), "kubeconfig".to_string()];
        f.extend_from_slice(args);
        return fleet_cli::run(&f);
    }
    let mut k = vec!["kubeconfig".to_string()];
    k.extend_from_slice(args);
    k8s_cli::run(&k)
}

fn parse_destroy_target(
    args: &[String],
    locals: &[LocalClusterMeta],
    explicit_fleet: bool,
) -> Result<String, String> {
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => i += 1,
            "--fleet" => {
                if let Some(next) = args.get(i + 1)
                    && !next.starts_with('-')
                    && (next.contains("://")
                        || next.contains(':')
                        || next.contains('.')
                        || next.eq_ignore_ascii_case("localhost"))
                {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "--url" | "--ca-fp" | "--token" | "--admin-token" => {
                if i + 1 >= args.len() {
                    return Err(format!("{} requires a value", args[i]));
                }
                i += 2;
            }
            a if a.starts_with("--fleet=")
                || a.starts_with("--url=")
                || a.starts_with("--ca-fp=")
                || a.starts_with("--token=")
                || a.starts_with("--admin-token=") =>
            {
                i += 1;
            }
            other if other.starts_with('-') => {
                let flag = other.split('=').next().unwrap_or(other);
                return Err(format!("unknown flag '{flag}' for cluster destroy"));
            }
            other => {
                pos.push(other);
                i += 1;
            }
        }
    }
    match pos.as_slice() {
        [name] => {
            if name.trim().is_empty()
                || *name == "."
                || *name == ".."
                || name.contains('/')
                || name.contains('\\')
            {
                return Err(format!("invalid cluster name '{name}'"));
            }
            Ok((*name).to_string())
        }
        [] if explicit_fleet => {
            Err("usage: kirictl cluster destroy <name> (explicit --fleet requires a cluster name)".into())
        }
        [] if locals.len() == 1 => Ok(locals[0].name.clone()),
        [] if locals.is_empty() => Err("no local clusters to destroy".into()),
        [] => {
            let names: Vec<&str> = locals.iter().map(|c| c.name.as_str()).collect();
            Err(format!("specify which cluster to destroy: {}", names.join(", ")))
        }
        _ => Err("usage: kirictl cluster destroy [name]".into()),
    }
}

fn run_destroy(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help" | "help")) {
        println!(
            "{}",
            crate::format_usage("Usage: kirictl cluster destroy [name]")
        );
        return Ok(());
    }
    let explicit_fleet = has_explicit_fleet_flag(args);
    let locals = list_local_clusters();
    let name = parse_destroy_target(args, &locals, explicit_fleet)?;

    let meta = load_local_meta(&name);
    let dir = clusters_root()?.join(&name);
    if explicit_fleet || (meta.is_none() && !dir.exists() && fleet_is_configured(args)) {
        let mut f = vec!["cluster".into(), "delete".into(), name];
        // Forward fleet connection flags (e.g. --fleet, --url, --ca-fp, --token, --json) cleanly.
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            if a == "--json"
                || a.starts_with("--fleet=")
                || a.starts_with("--url=")
                || a.starts_with("--ca-fp=")
                || a.starts_with("--token=")
                || a.starts_with("--admin-token=")
            {
                f.push(args[i].clone());
                i += 1;
            } else if a == "--fleet" {
                if let Some(next) = args.get(i + 1)
                    && !next.starts_with('-')
                    && (next.contains("://")
                        || next.contains(':')
                        || next.contains('.')
                        || next.eq_ignore_ascii_case("localhost"))
                {
                    f.push(args[i].clone());
                    f.push(next.clone());
                    i += 2;
                } else {
                    i += 1;
                }
            } else if matches!(a, "--url" | "--ca-fp" | "--token" | "--admin-token")
                && i + 1 < args.len()
            {
                f.push(args[i].clone());
                f.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
        }
        return fleet_cli::run(&f);
    }
    let engine = match &meta {
        Some(m) => detect_container_engine(Some(&m.engine_cli))
            .or_else(|_| detect_container_engine(None))?,
        None => detect_container_engine(None)?,
    };

    // Strictly remove ONLY containers belonging to this cluster label.
    let mut removed_any = false;
    if let Ok(ids) = engine.run_ok(&[
        "ps",
        "-aq",
        "--filter",
        &format!("label={LABEL_KEY}={name}"),
    ]) {
        for cid in ids.split_whitespace() {
            let _ = engine.run_ok(&["rm", "-fv", cid]);
            removed_any = true;
        }
    }
    let network = meta
        .as_ref()
        .map(|m| m.network.clone())
        .unwrap_or_else(|| format!("kiri-cluster-{name}"));
    let _ = engine.run_ok(&["network", "rm", &network]);

    let dir_existed = dir.exists();
    if dir_existed {
        let _ = fs::remove_dir_all(&dir);
    }
    if meta.is_none() && !removed_any && !dir_existed {
        return Err(format!("local cluster '{name}' not found"));
    }
    println!("Destroyed local Kiri Linux cluster '{name}'.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_kubeconfig_port_updates_server_url_only() {
        let raw = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: XYZ=\n    server: https://127.0.0.1:6443\n  name: default\n";
        let got = rewrite_kubeconfig_port(raw, 16443);
        assert!(got.contains("    server: https://127.0.0.1:16443\n"));
        assert!(got.contains("certificate-authority-data: XYZ="));
    }

    #[test]
    fn normalize_linux_arch_maps_arm_and_x86() {
        assert_eq!(normalize_linux_arch("aarch64"), "arm64");
        assert_eq!(normalize_linux_arch("arm64"), "arm64");
        assert_eq!(normalize_linux_arch("x86_64"), "amd64");
    }

    #[test]
    fn fleet_create_forward_strips_bare_fleet_and_keeps_url_fleet() {
        let bare: Vec<String> = ["prod", "--fleet", "--runtime", "kiri"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(
            fleet_create_forward_args(&bare),
            Some(vec![
                "cluster".into(),
                "create".into(),
                "prod".into(),
                "--runtime".into(),
                "kiri".into(),
            ])
        );

        let with_url: Vec<String> = ["prod", "--fleet", "https://10.0.0.5:8443", "--runtime", "kiri"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(
            fleet_create_forward_args(&with_url),
            Some(vec![
                "cluster".into(),
                "create".into(),
                "prod".into(),
                "--fleet".into(),
                "https://10.0.0.5:8443".into(),
                "--runtime".into(),
                "kiri".into(),
            ])
        );

        let local: Vec<String> = ["demo", "--nodes", "2"].iter().map(|s| (*s).to_string()).collect();
        assert_eq!(fleet_create_forward_args(&local), None);
    }

    #[test]
    fn cluster_destroy_with_leading_flag_never_deletes_wrong_local_cluster() {
        let sole_local = vec![LocalClusterMeta {
            name: "demo".into(),
            network: "kiri-cluster-demo".into(),
            api_port: 6443,
            mtls_port: 7443,
            image: "kiri:test".into(),
            engine_cli: "docker".into(),
            engine_name: "Docker".into(),
            arch: "arm64".into(),
            runtime: "kiri".into(),
            token: "k3t_test".into(),
            ha: false,
            controlplanes: vec!["kiri-demo-cp-1".into()],
            workers: vec![],
        }];
        let args = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        // Flag before name must still resolve "prod", NEVER falling back to sole local "demo".
        assert_eq!(
            parse_destroy_target(&args(&["--json", "prod"]), &sole_local, false).unwrap(),
            "prod"
        );
        assert_eq!(
            parse_destroy_target(
                &args(&["--fleet", "https://prod.invalid:8443", "prod"]),
                &sole_local,
                true,
            )
            .unwrap(),
            "prod"
        );
        assert_eq!(
            parse_destroy_target(&args(&["prod", "--json"]), &sole_local, false).unwrap(),
            "prod"
        );
        // Explicit Fleet flag (including credential flags like --token) with no cluster name
        // must NEVER fall back to the sole local cluster.
        assert!(has_explicit_fleet_flag(&args(&["--token", "SECRETTOK"])));
        assert!(has_explicit_fleet_flag(&args(&["--token=SECRETTOK"])));
        assert!(has_explicit_fleet_flag(&args(&["--admin-token", "SECRETTOK"])));
        assert!(has_explicit_fleet_flag(&args(&["--ca-fp=00"])));
        assert!(
            parse_destroy_target(
                &args(&["--fleet", "https://prod.invalid:8443"]),
                &sole_local,
                true,
            )
            .is_err()
        );
        assert!(
            parse_destroy_target(
                &args(&["--token", "SECRETTOK"]),
                &sole_local,
                has_explicit_fleet_flag(&args(&["--token", "SECRETTOK"])),
            )
            .is_err()
        );
        // Empty or path-traversal names and unknown flags must fail safely.
        assert!(parse_destroy_target(&args(&[""]), &sole_local, false).is_err());
        assert!(parse_destroy_target(&args(&["../other"]), &sole_local, false).is_err());
        let bogus_err = parse_destroy_target(&args(&["demo", "--bogus=SECRETVAL"]), &sole_local, false)
            .expect_err("unknown flag must fail");
        assert!(bogus_err.contains("--bogus"), "{bogus_err}");
        assert!(!bogus_err.contains("SECRETVAL"), "{bogus_err}");
        // Only when no name, no explicit fleet flag, and no unknown flags are given does it select the sole local cluster.
        assert_eq!(parse_destroy_target(&args(&[]), &sole_local, false).unwrap(), "demo");
    }

    #[test]
    fn cluster_leave_help_is_readonly() {
        let args: Vec<String> = ["demo", "wk1", "--help"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert!(run_leave(&args).is_ok());
        // Unknown flags on local cluster leave must fail instead of being treated as node names,
        // and must never echo `=SECRET` flag values back to stderr.
        let bad: Vec<String> = ["demo", "wk1", "--bogus=SECRETVAL"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let bad_err = run_leave(&bad).expect_err("unknown flag must fail");
        assert!(bad_err.contains("--bogus"), "{bad_err}");
        assert!(!bad_err.contains("SECRETVAL"), "{bad_err}");
        // Explicit Fleet flags (both URL and credential-only forms) must route to Fleet
        // rather than running local docker rm or leaking token values.
        let fleet_leave: Vec<String> = [
            "demo",
            "wk1",
            "--fleet",
            "not-a-url",
            "--token",
            "SECRETTOK",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let err = run_leave(&fleet_leave).expect_err("bad explicit fleet URL must fail");
        assert!(!err.contains("SECRETTOK"), "{err}");
        let tok_leave: Vec<String> = ["demo", "wk1", "--token=SECRETTOK"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let tok_err = run_leave(&tok_leave).expect_err("unconfigured fleet token leave must fail");
        assert!(!tok_err.contains("SECRETTOK"), "{tok_err}");
        assert!(!tok_err.contains("unknown flag"), "{tok_err}");
    }

    #[test]
    fn cluster_list_explicit_fleet_forms_propagate_error() {
        for flag_args in [
            vec!["--fleet=not-a-url".to_string()],
            vec!["--url".to_string(), "not-a-url".to_string()],
            vec!["--url=not-a-url".to_string()],
        ] {
            assert!(has_explicit_fleet_flag(&flag_args));
            assert!(fleet_is_configured(&flag_args));
            let err = run_list(&flag_args).expect_err("explicit bad fleet URL must fail");
            assert!(
                !err.is_empty(),
                "expected non-empty error for {flag_args:?}"
            );
        }
    }
}
