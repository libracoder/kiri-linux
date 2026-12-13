//! `kirictl k8s ...`: bootstrap, inspect, fetch kubeconfig, and stop Kubernetes directly on a
//! Kiri Linux machine (or across a Fleet cluster when `--control-plane` is passed).

use crate::{Target, fleet_cli, send};
use kiri_node_config::NodeConfig;
use kiri_node_proto::{ClientRole, Request, Response};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_K3S_VERSION: &str = "v1.31.4+k3s1";
const DEFAULT_WAIT_SECS: u64 = 120;

pub fn k8s_usage() -> &'static str {
    "Kubernetes commands (bootstrap Kubernetes directly on Kiri Linux):
  kirictl k8s start [--runtime kiri|containerd|auto|custom] [--cri-endpoint <unix://...>]
                    [--version <v1.31.4+k3s1>] [--ha] [--agent] [--server <https://...>]
                    [--token <secret>] [--node-ip <ip>] [--flannel-iface <iface>]
                    [--kubeconfig <path>] [--no-wait] [--timeout <secs>] [--dry-run]
                    [--addr ... --pki-dir ... | --socket ...]
  kirictl k8s start --cluster <name> --control-plane <id1[,id2,id3]> [--workers <ids>]
                    [--runtime kiri|containerd|auto] [--version <ver>] [--kubeconfig <path>]
  kirictl k8s status [--addr ... --pki-dir ... | --socket ...]
  kirictl k8s kubeconfig [--out <path>] [--addr ... --pki-dir ... | --socket ...]
  kirictl k8s stop [--dry-run] [--addr ... --pki-dir ... | --socket ...]"
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct K8sStartOpts {
    runtime: String,
    cri_endpoint: Option<String>,
    version: String,
    ha: bool,
    agent: bool,
    server_url: Option<String>,
    token: Option<String>,
    node_ip: Option<String>,
    flannel_iface: Option<String>,
    kubeconfig_out: Option<PathBuf>,
    no_wait: bool,
    timeout_secs: u64,
    dry_run: bool,
    cluster: Option<String>,
    control_plane: Option<String>,
    workers: Option<String>,
    fleet_passthrough: Vec<String>,
}

impl Default for K8sStartOpts {
    fn default() -> Self {
        Self {
            runtime: "kiri".to_string(),
            cri_endpoint: None,
            version: DEFAULT_K3S_VERSION.to_string(),
            ha: false,
            agent: false,
            server_url: None,
            token: None,
            node_ip: None,
            flannel_iface: None,
            kubeconfig_out: None,
            no_wait: false,
            timeout_secs: DEFAULT_WAIT_SECS,
            dry_run: false,
            cluster: None,
            control_plane: None,
            workers: None,
            fleet_passthrough: Vec::new(),
        }
    }
}

fn apply_k8s_start_to_config(cfg: &mut NodeConfig, opts: &K8sStartOpts) -> Result<(), String> {
    cfg.workloads.runtime.engine = Some(opts.runtime.clone());
    if opts.runtime == "custom" {
        cfg.workloads.runtime.cri_endpoint = opts.cri_endpoint.clone();
    } else {
        cfg.workloads.runtime.cri_endpoint = None;
    }

    let k = &mut cfg.workloads.kubernetes;
    k.enabled = true;
    k.role = Some(if opts.agent { "agent" } else { "server" }.to_string());
    k.version = Some(opts.version.clone());
    if let Some(srv) = &opts.server_url {
        k.server_url = Some(srv.clone());
    } else if !opts.agent && opts.ha {
        k.server_url = None;
    }
    if let Some(tok) = &opts.token {
        k.token = Some(tok.clone());
    }
    if let Some(ip) = &opts.node_ip {
        k.node_ip = Some(ip.clone());
    }
    if let Some(iface) = &opts.flannel_iface {
        k.flannel_iface = Some(iface.clone());
    }
    k.cluster_init = opts.ha && !opts.agent && k.server_url.is_none();

    cfg.validate().map_err(|e| e.to_string())
}

/// Extracts the host portion from `host:port` or `[ipv6]:port`.
fn host_from_addr(addr: &str) -> Option<&str> {
    if let Some(rest) = addr.strip_prefix('[') {
        rest.split(']').next().filter(|s| !s.is_empty())
    } else {
        addr.rsplit_once(':').map(|(h, _)| h).filter(|s| !s.is_empty())
    }
}

/// Rewrites `server: https://127.0.0.1:6443` (or `localhost` / `0.0.0.0` / `[::1]`) to the
/// remote node's reachable host when connecting over `--addr`.
fn rewrite_loopback_kubeconfig(yaml: &str, remote_host: Option<&str>) -> String {
    let Some(host) = remote_host.filter(|h| !matches!(*h, "127.0.0.1" | "localhost" | "::1" | "0.0.0.0")) else {
        return yaml.to_string();
    };
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let mut out = String::with_capacity(yaml.len() + 32);
    for chunk in yaml.split_inclusive('\n') {
        let trimmed = chunk.trim_start();
        if let Some(after_key) = trimmed.strip_prefix("server:") {
            let lead = &chunk[..chunk.len() - trimmed.len()];
            let val = after_key.trim();
            let mut replaced = None;
            for pat in ["https://127.0.0.1:", "https://localhost:", "https://0.0.0.0:", "https://[::1]:"] {
                if let Some(rest) = val.strip_prefix(pat) {
                    let newline = if chunk.ends_with("\r\n") {
                        "\r\n"
                    } else if chunk.ends_with('\n') {
                        "\n"
                    } else {
                        ""
                    };
                    replaced = Some(format!("{lead}server: https://{formatted_host}:{rest}{newline}"));
                    break;
                }
            }
            if let Some(line) = replaced {
                out.push_str(&line);
                continue;
            }
        }
        out.push_str(chunk);
    }
    out
}

fn write_secret_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn run(args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        eprintln!("{}", k8s_usage());
        return Ok(());
    }

    let sub = args[0].as_str();
    let defaults = fleet_cli::load_default_settings()?;
    let mut socket = "/tmp/kiri-node.sock".to_string();
    let mut socket_given = false;
    let mut addr: Option<String> = None;
    let mut pki_dir = defaults.pki_dir.clone().unwrap_or_else(|| PathBuf::from(".kiri-pki"));
    let mut role: Option<ClientRole> = match defaults.role.as_deref() {
        Some(r) => Some(ClientRole::parse(r).ok_or_else(|| format!("invalid role '{r}' in settings file"))?),
        None => None,
    };
    let mut out_path: Option<PathBuf> = None;
    let mut opts = K8sStartOpts::default();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                eprintln!("{}", k8s_usage());
                return Ok(());
            }
            "--socket" if i + 1 < args.len() => {
                socket = args[i + 1].clone();
                socket_given = true;
                i += 2;
            }
            "--addr" if i + 1 < args.len() => {
                addr = Some(args[i + 1].clone());
                i += 2;
            }
            "--pki-dir" | "--dir" if i + 1 < args.len() => {
                pki_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--role" if i + 1 < args.len() => {
                let parsed = ClientRole::parse(&args[i + 1])
                    .ok_or_else(|| format!("invalid --role '{}' (expected viewer|operator|break-glass|admin)", args[i + 1]))?;
                role = Some(parsed);
                i += 2;
            }
            "--runtime" if i + 1 < args.len() => {
                opts.runtime = args[i + 1].clone();
                i += 2;
            }
            "--cri-endpoint" if i + 1 < args.len() => {
                opts.cri_endpoint = Some(args[i + 1].clone());
                i += 2;
            }
            "--version" | "--k3s-version" if i + 1 < args.len() => {
                opts.version = args[i + 1].clone();
                i += 2;
            }
            "--ha" | "--cluster-init" => {
                opts.ha = true;
                i += 1;
            }
            "--agent" => {
                opts.agent = true;
                i += 1;
            }
            "--server" | "--join" if i + 1 < args.len() => {
                opts.server_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--token" if i + 1 < args.len() => {
                opts.token = Some(args[i + 1].clone());
                i += 2;
            }
            "--node-ip" if i + 1 < args.len() => {
                opts.node_ip = Some(args[i + 1].clone());
                i += 2;
            }
            "--flannel-iface" if i + 1 < args.len() => {
                opts.flannel_iface = Some(args[i + 1].clone());
                i += 2;
            }
            "--kubeconfig" | "--out" | "-o" if i + 1 < args.len() => {
                let p = PathBuf::from(&args[i + 1]);
                opts.kubeconfig_out = Some(p.clone());
                out_path = Some(p);
                i += 2;
            }
            "--no-wait" => {
                opts.no_wait = true;
                i += 1;
            }
            "--timeout" if i + 1 < args.len() => {
                opts.timeout_secs = args[i + 1]
                    .parse()
                    .map_err(|_| format!("invalid --timeout '{}'", args[i + 1]))?;
                i += 2;
            }
            "--dry-run" => {
                opts.dry_run = true;
                i += 1;
            }
            "--cluster" if i + 1 < args.len() => {
                opts.cluster = Some(args[i + 1].clone());
                i += 2;
            }
            "--control-plane" if i + 1 < args.len() => {
                opts.control_plane = Some(args[i + 1].clone());
                i += 2;
            }
            "--workers" if i + 1 < args.len() => {
                opts.workers = Some(args[i + 1].clone());
                i += 2;
            }
            flag @ ("--fleet" | "--ca-fp" | "--admin-token") if i + 1 < args.len() => {
                opts.fleet_passthrough.push(flag.to_string());
                opts.fleet_passthrough.push(args[i + 1].clone());
                i += 2;
            }
            other => {
                return Err(format!("unknown or incomplete option '{other}' for `kirictl k8s {sub}` (run `kirictl k8s --help`)"));
            }
        }
    }

    // Fleet shortcut: `kirictl k8s start --cluster prod --control-plane km-1[,km-2,km-3]`
    if matches!(sub, "start" | "up") && (opts.cluster.is_some() || opts.control_plane.is_some()) {
        let cluster = opts.cluster.unwrap_or_else(|| "default".to_string());
        let cp = opts
            .control_plane
            .ok_or_else(|| "--control-plane <id1[,id2,...]> is required when using --cluster".to_string())?;
        let mut fleet_args = vec![
            "cluster".to_string(),
            "create".to_string(),
            cluster.clone(),
            "--control-plane".to_string(),
            cp,
            "--runtime".to_string(),
            opts.runtime,
            "--k3s-version".to_string(),
            opts.version,
        ];
        if let Some(w) = opts.workers {
            fleet_args.push("--workers".to_string());
            fleet_args.push(w);
        }
        fleet_args.extend(opts.fleet_passthrough.clone());
        fleet_cli::run(&fleet_args)?;
        if let Some(out) = opts.kubeconfig_out
            && !opts.no_wait
        {
            let deadline = Instant::now() + Duration::from_secs(opts.timeout_secs);
            loop {
                let mut kc_args = vec![
                    "cluster".to_string(),
                    "kubeconfig".to_string(),
                    cluster.clone(),
                    "--out".to_string(),
                    out.display().to_string(),
                ];
                kc_args.extend(opts.fleet_passthrough.clone());
                if fleet_cli::run(&kc_args).is_ok() {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "cluster '{cluster}' created, but kubeconfig was not ready after {}s (retry with `kirictl fleet cluster kubeconfig {cluster} --out {}`)",
                        opts.timeout_secs,
                        out.display()
                    ));
                }
                thread::sleep(Duration::from_secs(3));
            }
        }
        return Ok(());
    }

    if addr.is_none() && !socket_given {
        addr = defaults.addr.clone();
    }
    let remote_host = addr.as_deref().and_then(host_from_addr).map(str::to_string);
    let target = match addr {
        Some(a) => Target::Mtls {
            addr: a,
            pki_dir,
            role,
        },
        None => Target::Unix(socket),
    };

    match sub {
        "start" | "up" => {
            let mut desired = match send(&target, &Request::GetConfig)? {
                Response::Config(cfg) => cfg,
                Response::Error { message } => return Err(message),
                other => return Err(format!("unexpected response to GetConfig: {other:?}")),
            };
            apply_k8s_start_to_config(&mut desired, &opts)?;

            let resp = send(&target, &Request::ApplyConfig { desired, dry_run: opts.dry_run })?;
            match resp {
                Response::Applied { revision, diff, dry_run } => {
                    if dry_run {
                        println!("Dry run OK (revision={revision}, changes={})", diff.items.len());
                        return Ok(());
                    }
                    println!(
                        "Kubernetes enabled on node (revision={revision}, role={}, runtime={}, version={})",
                        if opts.agent { "agent" } else { "server" },
                        opts.runtime,
                        opts.version
                    );
                }
                Response::Error { message } => return Err(message),
                other => return Err(format!("unexpected response to ApplyConfig: {other:?}")),
            }

            if opts.no_wait {
                return Ok(());
            }

            let deadline = Instant::now() + Duration::from_secs(opts.timeout_secs);
            if opts.agent {
                loop {
                    if let Ok(Response::Status(st)) = send(&target, &Request::GetStatus)
                        && let Some(w) = st.workloads.iter().find(|w| w.name == "kubernetes")
                        && w.state == "running"
                    {
                        println!("Kubernetes agent running ({})", w.detail);
                        return Ok(());
                    }
                    if Instant::now() >= deadline {
                        return Err(format!("timed out after {}s waiting for Kubernetes agent to report running", opts.timeout_secs));
                    }
                    thread::sleep(Duration::from_secs(2));
                }
            }

            loop {
                if let Ok(Response::Kubeconfig { kubeconfig }) = send(&target, &Request::GetKubeconfig) {
                    let rewritten = rewrite_loopback_kubeconfig(&kubeconfig, remote_host.as_deref());
                    if let Some(out) = &opts.kubeconfig_out {
                        write_secret_file(out, &rewritten)?;
                        println!("Kubernetes ready. Wrote kubeconfig to {}", out.display());
                        println!("Try: kubectl --kubeconfig {} get nodes", out.display());
                    } else {
                        println!("Kubernetes ready. Fetch kubeconfig with: kirictl k8s kubeconfig --out ./kubeconfig");
                    }
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out after {}s waiting for kubeconfig (check `kirictl logs kubernetes`)",
                        opts.timeout_secs
                    ));
                }
                thread::sleep(Duration::from_secs(2));
            }
        }
        "stop" | "down" => {
            let mut desired = match send(&target, &Request::GetConfig)? {
                Response::Config(cfg) => cfg,
                Response::Error { message } => return Err(message),
                other => return Err(format!("unexpected response to GetConfig: {other:?}")),
            };
            desired.workloads.kubernetes.enabled = false;
            desired.workloads.kubernetes.cluster_init = false;
            desired.validate().map_err(|e| e.to_string())?;
            let resp = send(&target, &Request::ApplyConfig { desired, dry_run: opts.dry_run })?;
            match resp {
                Response::Applied { revision, dry_run, .. } => {
                    if dry_run {
                        println!("Dry run OK (would disable Kubernetes)");
                    } else {
                        println!("Kubernetes disabled (revision={revision})");
                    }
                    Ok(())
                }
                Response::Error { message } => Err(message),
                other => Err(format!("unexpected response to ApplyConfig: {other:?}")),
            }
        }
        "status" => match send(&target, &Request::GetStatus)? {
            Response::Status(st) => {
                println!("node:   {} ({}, slot {:?})", st.hostname, st.image, st.active_slot);
                let mut found = false;
                for w in &st.workloads {
                    if w.name == "kubernetes" || w.name == "kiri-cri" || w.kind == "k8s" || w.kind == "cri" {
                        println!("{:<8}{} ({})", format!("{}:", w.name), w.state, w.detail);
                        found = true;
                    }
                }
                if !found {
                    println!("kubernetes: disabled (run `kirictl k8s start` to enable)");
                }
                Ok(())
            }
            Response::Error { message } => Err(message),
            other => Err(format!("unexpected response: {other:?}")),
        },
        "kubeconfig" => match send(&target, &Request::GetKubeconfig)? {
            Response::Kubeconfig { kubeconfig } => {
                let rewritten = rewrite_loopback_kubeconfig(&kubeconfig, remote_host.as_deref());
                if let Some(out) = out_path {
                    write_secret_file(&out, &rewritten)?;
                    println!("Wrote kubeconfig to {}", out.display());
                } else {
                    print!("{rewritten}");
                }
                Ok(())
            }
            Response::Error { message } => Err(message),
            other => Err(format!("unexpected response: {other:?}")),
        },
        other => Err(format!("unknown `kirictl k8s` subcommand '{other}' (expected start|stop|status|kubeconfig)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg() -> NodeConfig {
        NodeConfig::parse_toml(
            r#"
schema = "kiri.node/v1"
[node]
hostname = "node-1"
image = "Kiri Linux 0.2.0"
"#,
        )
        .unwrap()
    }

    #[test]
    fn k8s_start_configures_kiri_cri_and_ha_server() {
        let mut cfg = sample_cfg();
        let opts = K8sStartOpts {
            ha: true,
            ..Default::default()
        };
        apply_k8s_start_to_config(&mut cfg, &opts).unwrap();
        assert!(cfg.workloads.kubernetes.enabled);
        assert_eq!(cfg.workloads.kubernetes.role.as_deref(), Some("server"));
        assert_eq!(cfg.workloads.kubernetes.version.as_deref(), Some(DEFAULT_K3S_VERSION));
        assert!(cfg.workloads.kubernetes.cluster_init);
        assert_eq!(cfg.workloads.runtime.engine.as_deref(), Some("kiri"));
    }

    #[test]
    fn k8s_start_agent_clears_cluster_init() {
        let mut cfg = sample_cfg();
        let opts = K8sStartOpts {
            agent: true,
            ha: true,
            server_url: Some("https://100.88.0.2:6443".into()),
            token: Some("secret-tok".into()),
            runtime: "containerd".into(),
            ..Default::default()
        };
        apply_k8s_start_to_config(&mut cfg, &opts).unwrap();
        assert_eq!(cfg.workloads.kubernetes.role.as_deref(), Some("agent"));
        assert!(!cfg.workloads.kubernetes.cluster_init);
        assert_eq!(cfg.workloads.runtime.engine.as_deref(), Some("containerd"));
    }

    #[test]
    fn rewrite_loopback_kubeconfig_updates_remote_server_and_keeps_certs() {
        let raw = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: AAA=\n    server: https://127.0.0.1:6443\n  name: default\n";
        let got = rewrite_loopback_kubeconfig(raw, Some("46.224.205.81"));
        assert!(got.contains("    server: https://46.224.205.81:6443\n"));
        assert!(got.contains("certificate-authority-data: AAA="));
        // Localhost target leaves 127.0.0.1 untouched
        assert_eq!(rewrite_loopback_kubeconfig(raw, Some("127.0.0.1")), raw);
    }

    #[test]
    fn host_from_addr_handles_ipv4_and_ipv6() {
        assert_eq!(host_from_addr("100.88.0.2:7443"), Some("100.88.0.2"));
        assert_eq!(host_from_addr("[2001:db8::1]:7443"), Some("2001:db8::1"));
        assert_eq!(host_from_addr("node.example.com:7443"), Some("node.example.com"));
    }
}
