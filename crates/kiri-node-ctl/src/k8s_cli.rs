//! `kirictl k8s ...`: bootstrap, inspect, fetch kubeconfig, and stop Kubernetes directly on a
//! Kiri Linux machine (or across a Fleet cluster when `--control-plane` is passed).

use crate::{Target, fleet_cli, send};
use kiri_node_config::NodeConfig;
use kiri_node_proto::fleet::sha256_hex;
use kiri_node_proto::{ClientRole, Request, Response, tls};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_K3S_VERSION: &str = "v1.31.4+k3s1";
const DEFAULT_WAIT_SECS: u64 = 120;

pub fn k8s_usage() -> &'static str {
    "Quick commands (short UX, zero breaking changes to existing commands):
  kirictl init <name> --ip <node1-ip> [--runtime kiri|containerd] [--out-dir <dir>]
                      Generate direct cluster kit (mTLS PKI + configs + 1-line Node 1 & join commands, no Fleet server needed)
  kirictl ls [--json]                                         List Fleet machines
  kirictl approve <id...> | --all                             Approve pending machine(s)
  kirictl up <cluster> --cp <ids> [--workers <ids>] [--ha]    Create a cluster (add -o kubeconfig to wait & save)
  kirictl join <cluster> <id...> [--role worker|cp]           Add machine(s) to a running cluster
  kirictl leave <cluster> <id...>                             Remove machine(s) from a running cluster
  kirictl node join-cmd [--labels k=v,...] [--auto-approve]   Mint a join token and print an in-place Linux server join command
  kirictl node install-cmd [--disk /dev/sda] [--auto-approve] Mint a join token and print a whole-disk Kiri OS flash command
  kirictl kubeconfig [cluster] [-c <init-name>] [-o <path>]   Fetch kubeconfig (Fleet cluster, init kit, or direct node)

Kubernetes commands (bootstrap Kubernetes directly on Kiri Linux):
  kirictl k8s start [--runtime kiri|containerd|auto|custom] [--cri-endpoint <unix://...>]
                    [--version <v1.31.4+k3s1>] [--ha] [--agent] [--server <https://...>]
                    [--token <secret>] [--node-ip <ip>] [--flannel-iface <iface>]
                    [--kubeconfig <path>] [--no-wait] [--timeout <secs>] [--dry-run]
                    [-c <init-name> | --addr ... --pki-dir ... | --socket ...]
  kirictl k8s start --cluster <name> --cp <id1[,id2,id3]> [--workers <ids>] [--ha]
                    [--runtime kiri|containerd|auto] [--version <ver>] [--kubeconfig <path>]
  kirictl k8s status [-c <init-name> | --addr ... --pki-dir ... | --socket ...]
  kirictl k8s kubeconfig [-c <init-name>] [--out|-o <path>] [--addr ... --pki-dir ... | --socket ...]
  kirictl k8s stop [--dry-run] [-c <init-name> | --addr ... --pki-dir ... | --socket ...]"
}

/// Resolves `~/.kiri/clusters/<name>` for `kirictl init` cluster kits.
pub fn init_cluster_dir(name: &str) -> Result<PathBuf, String> {
    let home = crate::user_home_dir()
        .ok_or_else(|| "HOME/USERPROFILE is not set; pass --out-dir <path>".to_string())?;
    Ok(home.join(".kiri").join("clusters").join(name))
}

/// Generates a zero-Fleet direct multi-node Kubernetes kit (`kirictl init <name> --ip <node1-ip>`):
/// mTLS PKI, `kiri-config.toml`, `node-cp.toml`, `node-worker.toml`, `node-cp-join.toml`, and
/// exact copy-paste Node 1 + worker/HA-CP join commands.
pub fn run_init(args: &[String]) -> Result<(), String> {
    if args.is_empty()
        || args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!(
            "{}",
            crate::format_usage(
                "Usage: kirictl init <name> --ip <node1-ip> [--runtime kiri|containerd] [--version <v1.31.4+k3s1>] [--out-dir <dir>]\n\
                 Generates mTLS PKI, declarative Kiri Configs, and 1-line commands to boot Node 1 (HA etcd + Kiri CRI)\n\
                 and join Node 2..N as workers or extra control planes without running a separate Fleet controller."
            )
        );
        return Ok(());
    }

    let mut name: Option<String> = None;
    let mut ip: Option<String> = None;
    let mut runtime = "kiri".to_string();
    let mut version = DEFAULT_K3S_VERSION.to_string();
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ip" if i + 1 < args.len() => {
                ip = Some(args[i + 1].clone());
                i += 2;
            }
            "--runtime" if i + 1 < args.len() => {
                runtime = args[i + 1].clone();
                i += 2;
            }
            "--version" | "--k3s-version" if i + 1 < args.len() => {
                version = args[i + 1].clone();
                i += 2;
            }
            "--out-dir" | "--dir" | "-o" if i + 1 < args.len() => {
                out_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_string());
                i += 1;
            }
            other => {
                return Err(format!("unknown argument '{other}' (usage: kirictl init <name> --ip <node1-ip>)"));
            }
        }
    }

    let name = name.unwrap_or_else(|| "kiri".to_string());
    let ip = ip.ok_or("`kirictl init` requires --ip <node1-ip> (the IP address of your first server)")?;
    if !matches!(runtime.as_str(), "kiri" | "containerd" | "auto") {
        return Err(format!("invalid --runtime '{runtime}' (expected kiri, containerd, or auto)"));
    }

    let dir = match out_dir {
        Some(d) => d,
        None => init_cluster_dir(&name)?,
    };
    let pki_dir = dir.join("pki");
    fs::create_dir_all(&pki_dir).map_err(|e| format!("create {}: {e}", pki_dir.display()))?;

    let sans = vec![ip.clone(), "127.0.0.1".to_string(), format!("{name}-cp-1")];
    let bundle = tls::PkiBundle::generate(&format!("{name}-cp-1"), &sans).map_err(|e| e.to_string())?;
    bundle.write_to_dir(&pki_dir).map_err(|e| e.to_string())?;

    // Derive a high-entropy cluster join token from the freshly generated CSPRNG CA private key.
    let k3s_token = format!("k3t_{}", &sha256_hex(bundle.ca_key_pem.as_bytes())[..32]);

    let kiri_config = format!(
        "# Direct mTLS client config for cluster '{name}' (Node 1: {ip}:7443)\n{}",
        fleet_cli::render_settings(&fleet_cli::KiriSettings {
            addr: Some(format!("{ip}:7443")),
            pki_dir: Some(pki_dir.clone()),
            role: Some("admin".to_string()),
            ..fleet_cli::KiriSettings::default()
        })
    );
    write_secret_file(&dir.join("kiri-config.toml"), &kiri_config)?;

    let cp1_toml = format!(
        "schema = \"kiri.node/v1\"\n\n\
         [node]\n\
         hostname = \"{name}-cp-1\"\n\
         image = \"Kiri Linux 0.2.0\"\n\n\
         [network.interfaces.eth0]\n\
         dhcp = true\n\n\
         [workloads.runtime]\n\
         engine = \"{runtime}\"\n\n\
         [workloads.kubernetes]\n\
         enabled = true\n\
         role = \"server\"\n\
         version = \"{version}\"\n\
         cluster_init = true\n\
         token = \"{k3s_token}\"\n"
    );
    NodeConfig::parse_toml(&cp1_toml).map_err(|e| format!("generated node-cp.toml invalid: {e}"))?;
    write_secret_file(&dir.join("node-cp.toml"), &cp1_toml)?;

    let worker_toml = format!(
        "schema = \"kiri.node/v1\"\n\n\
         [node]\n\
         hostname = \"{name}-wk\"\n\
         image = \"Kiri Linux 0.2.0\"\n\n\
         [network.interfaces.eth0]\n\
         dhcp = true\n\n\
         [workloads.runtime]\n\
         engine = \"{runtime}\"\n\n\
         [workloads.kubernetes]\n\
         enabled = true\n\
         role = \"agent\"\n\
         version = \"{version}\"\n\
         server_url = \"https://{ip}:6443\"\n\
         token = \"{k3s_token}\"\n"
    );
    NodeConfig::parse_toml(&worker_toml).map_err(|e| format!("generated node-worker.toml invalid: {e}"))?;
    write_secret_file(&dir.join("node-worker.toml"), &worker_toml)?;

    let cp_join_toml = format!(
        "schema = \"kiri.node/v1\"\n\n\
         [node]\n\
         hostname = \"{name}-cp\"\n\
         image = \"Kiri Linux 0.2.0\"\n\n\
         [network.interfaces.eth0]\n\
         dhcp = true\n\n\
         [workloads.runtime]\n\
         engine = \"{runtime}\"\n\n\
         [workloads.kubernetes]\n\
         enabled = true\n\
         role = \"server\"\n\
         version = \"{version}\"\n\
         server_url = \"https://{ip}:6443\"\n\
         token = \"{k3s_token}\"\n"
    );
    NodeConfig::parse_toml(&cp_join_toml).map_err(|e| format!("generated node-cp-join.toml invalid: {e}"))?;
    write_secret_file(&dir.join("node-cp-join.toml"), &cp_join_toml)?;

    println!("Initialized direct Kubernetes cluster kit '{name}' in {}", dir.display());
    println!("  mTLS PKI:        {}", pki_dir.display());
    println!("  Client config:   {}", dir.join("kiri-config.toml").display());
    println!("  Cluster secret:  {k3s_token}");
    println!();
    println!("1. Boot Node 1 (control plane with HA etcd + {runtime} CRI):");
    println!("   # Copy node-cp.toml and pki/{{ca.crt,node.crt,node.key}} to Node 1, then run:");
    println!("   curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/sda \\");
    println!("     --config ./node-cp.toml --pki-dir ./pki");
    println!();
    println!("2. Join Node 2, Node 3, ... as workers (1 command per server):");
    println!("   curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/sda \\");
    println!("     --k8s --k8s-role agent --k8s-server https://{ip}:6443 --k8s-token {k3s_token}");
    println!();
    println!("   Or join extra HA control planes (add --k8s-role server):");
    println!("   curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/sda \\");
    println!("     --k8s --k8s-role server --k8s-server https://{ip}:6443 --k8s-token {k3s_token}");
    println!();
    println!("3. Fetch kubeconfig from your laptop as soon as Node 1 boots:");
    println!(
        "{}",
        crate::format_usage(&format!("   kirictl kubeconfig -c {name} -o ./{name}.kubeconfig"))
    );
    Ok(())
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
    kiri_node_proto::fs_private::write_private_file(path, content.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn run(args: &[String]) -> Result<(), String> {
    if args.is_empty()
        || args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!("{}", crate::format_usage(k8s_usage()));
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
    let mut init_kit: Option<String> = None;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--context" if i + 1 < args.len() => {
                init_kit = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--context=") => {
                init_kit = Some(s["--context=".len()..].to_string());
                i += 1;
            }
            "--cluster" if i + 1 < args.len() => {
                if matches!(sub, "start" | "up") {
                    opts.cluster = Some(args[i + 1].clone());
                } else {
                    init_kit = Some(args[i + 1].clone());
                }
                i += 2;
            }
            s if s.starts_with("--cluster=") => {
                let val = s["--cluster=".len()..].to_string();
                if matches!(sub, "start" | "up") {
                    opts.cluster = Some(val);
                } else {
                    init_kit = Some(val);
                }
                i += 1;
            }
            "--socket" if i + 1 < args.len() => {
                socket = args[i + 1].clone();
                socket_given = true;
                i += 2;
            }
            s if s.starts_with("--socket=") => {
                socket = s["--socket=".len()..].to_string();
                socket_given = true;
                i += 1;
            }
            "--addr" if i + 1 < args.len() => {
                addr = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--addr=") => {
                addr = Some(s["--addr=".len()..].to_string());
                i += 1;
            }
            "--pki-dir" | "--dir" if i + 1 < args.len() => {
                pki_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            s if s.starts_with("--pki-dir=") => {
                pki_dir = PathBuf::from(&s["--pki-dir=".len()..]);
                i += 1;
            }
            s if s.starts_with("--dir=") => {
                pki_dir = PathBuf::from(&s["--dir=".len()..]);
                i += 1;
            }
            "--role" if i + 1 < args.len() => {
                let parsed = ClientRole::parse(&args[i + 1])
                    .ok_or_else(|| format!("invalid --role '{}' (expected viewer|operator|break-glass|admin)", args[i + 1]))?;
                role = Some(parsed);
                i += 2;
            }
            s if s.starts_with("--role=") => {
                let val = &s["--role=".len()..];
                let parsed = ClientRole::parse(val)
                    .ok_or_else(|| format!("invalid --role '{val}' (expected viewer|operator|break-glass|admin)"))?;
                role = Some(parsed);
                i += 1;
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
            "--control-plane" | "--cp" if i + 1 < args.len() => {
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
        if opts.ha {
            fleet_args.push("--ha".to_string());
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

    if let Some(kit_name) = init_kit {
        let cfg_path = init_cluster_dir(&kit_name)?.join("kiri-config.toml");
        let raw = fs::read_to_string(&cfg_path)
            .map_err(|e| format!("failed to read cluster kit '{}' ({}): {e}", kit_name, cfg_path.display()))?;
        let kit_settings = fleet_cli::parse_settings(&raw, cfg_path.parent())?;
        if addr.is_none() {
            addr = kit_settings.addr;
        }
        if let Some(p) = kit_settings.pki_dir {
            pki_dir = p;
        }
        if role.is_none()
            && let Some(r) = kit_settings.role
        {
            role = ClientRole::parse(&r);
        }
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
                        println!(
                            "{}",
                            crate::format_usage(
                                "Kubernetes ready. Fetch kubeconfig with: kirictl k8s kubeconfig --out ./kubeconfig"
                            )
                        );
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
                    println!(
                        "{}",
                        crate::format_usage(
                            "kubernetes: disabled (run `kirictl k8s start` to enable)"
                        )
                    );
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

    #[test]
    fn run_init_generates_pki_client_config_and_valid_node_configs() {
        let dir = std::env::temp_dir().join(format!("kiri-init-kit-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        run_init(&[
            "prod".into(),
            "--ip".into(),
            "203.0.113.10".into(),
            "--runtime".into(),
            "kiri".into(),
            "--out-dir".into(),
            dir.display().to_string(),
        ])
        .unwrap();

        assert!(dir.join("pki/ca.crt").is_file());
        assert!(dir.join("pki/node.crt").is_file());
        assert!(dir.join("pki/node.key").is_file());
        assert!(dir.join("pki/client.crt").is_file());
        assert!(dir.join("pki/client.key").is_file());

        let cp = NodeConfig::parse_toml(&fs::read_to_string(dir.join("node-cp.toml")).unwrap()).unwrap();
        assert!(cp.workloads.kubernetes.enabled);
        assert!(cp.workloads.kubernetes.cluster_init);
        assert_eq!(cp.workloads.runtime.engine.as_deref(), Some("kiri"));

        let wk = NodeConfig::parse_toml(&fs::read_to_string(dir.join("node-worker.toml")).unwrap()).unwrap();
        assert_eq!(wk.workloads.kubernetes.role.as_deref(), Some("agent"));
        assert_eq!(wk.workloads.kubernetes.server_url.as_deref(), Some("https://203.0.113.10:6443"));
        assert_eq!(wk.workloads.kubernetes.token, cp.workloads.kubernetes.token);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn k8s_cluster_flag_routes_start_to_fleet_and_kubeconfig_to_context() {
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        let start_space = run(&s(&["start", "--cluster", "prod"]))
            .expect_err("k8s start --cluster without --control-plane must require --control-plane");
        assert!(start_space.contains("--control-plane"), "{start_space}");
        let start_eq = run(&s(&["start", "--cluster=prod"]))
            .expect_err("k8s start --cluster= without --control-plane must require --control-plane");
        assert!(start_eq.contains("--control-plane"), "{start_eq}");
        let kc_err = run(&s(&["kubeconfig", "--cluster=nonexistent-cluster-ctx-xyz"]))
            .expect_err("k8s kubeconfig --cluster=missing must look up context");
        assert!(kc_err.contains("nonexistent-cluster-ctx-xyz"), "{kc_err}");
    }
}
