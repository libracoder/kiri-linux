//! `kirictl` (also installed as `kiri-node`): unified CLI for Kiri Linux clusters, nodes, and fleets.

mod cluster_cli;
mod deploy_cli;
mod fleet_cli;
mod k8s_cli;
mod hive_cli;

use kiri_node_config::{DiffOp, NodeConfig};
use kiri_node_proto::{ClientRole, Request, Response, read_frame, tls, write_frame};
use std::fs;
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

/// Returns the user's home directory from `HOME` (Unix/MSYS) or `USERPROFILE` (Windows).
pub(crate) fn home_dir_from_env(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    env("HOME")
        .filter(|h| !h.is_empty())
        .or_else(|| env("USERPROFILE").filter(|h| !h.is_empty()))
        .map(PathBuf::from)
}

pub(crate) fn user_home_dir() -> Option<PathBuf> {
    home_dir_from_env(&|k| std::env::var(k).ok())
}

pub(crate) enum Target {
    Unix(String),
    Mtls {
        addr: String,
        pki_dir: PathBuf,
        role: Option<ClientRole>,
    },
}

pub(crate) fn send(target: &Target, req: &Request) -> Result<Response, String> {
    match target {
        Target::Unix(socket) => {
            #[cfg(unix)]
            {
                let mut stream = UnixStream::connect(socket)
                    .map_err(|e| format!("failed to connect to {socket}: {e}"))?;
                write_frame(&mut stream, req).map_err(|e| format!("write error: {e}"))?;
                read_frame(&mut stream).map_err(|e| format!("read error: {e}"))
            }
            #[cfg(not(unix))]
            {
                Err(format!(
                    "Unix domain socket '{socket}' is only supported on Unix; use --addr or --fleet"
                ))
            }
        }
        Target::Mtls { addr, pki_dir, role } => {
            let client_cfg = tls::client_config_for_role(pki_dir, *role)
                .map_err(|e| format!("failed to load mTLS PKI from {}: {e}", pki_dir.display()))?;
            let sni = tls::server_name_from_addr(addr).map_err(|e| e.to_string())?;
            let tcp = TcpStream::connect(addr).map_err(|e| format!("failed to connect to {addr}: {e}"))?;
            let conn = rustls::ClientConnection::new(client_cfg, sni).map_err(|e| format!("TLS init error: {e}"))?;
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            write_frame(&mut stream, req).map_err(|e| format!("mTLS write error: {e}"))?;
            read_frame(&mut stream).map_err(|e| format!("mTLS read error: {e}"))
        }
    }
}

fn emit_response(resp: &Response) -> Result<(), String> {
    println!("{}", serde_json::to_string_pretty(resp).unwrap());
    match resp {
        Response::Error { message } => Err(message.clone()),
        _ => Ok(()),
    }
}

fn load_config(path: &str) -> Result<NodeConfig, String> {
    let raw = fs::read_to_string(Path::new(path)).map_err(|e| format!("failed to read {path}: {e}"))?;
    NodeConfig::parse_toml(&raw).map_err(|e| e.to_string())
}

fn usage_text() -> &'static str {
    "kirictl: manage Kiri Linux clusters, nodes, and fleets (no SSH, mTLS + declarative TOML).

Connect & Context:
  kirictl login <https://host:8443> --ca-fp <sha256> --token <key>
  kirictl logout
  kirictl whoami [--json]
  kirictl use [<cluster> | --none]

Clusters:
  kirictl cluster create [name] [--nodes <n>] [--controlplanes <n>] [--workers <n>] [--ha]
                                [--runtime auto|kiri|containerd] [--fleet | --cp <ids>]
                                [--engine docker|kiri|podman] [-o <kubeconfig>] [--no-wait]
  kirictl cluster ls
  kirictl cluster join [name] [node...] [--role worker|cp]
  kirictl cluster leave [name] <node...>
  kirictl cluster destroy [name]
  kirictl kubeconfig [cluster] [-o <path>]

Cloud & Bare-Metal Deploy:
  kirictl deploy providers                              (hetzner, aws, gcp, digitalocean, azure, proxmox, bare-metal)
  kirictl deploy <provider> [--name prod] [--nodes 3] [--format shell|terraform]
  kirictl deploy userdata [--fleet <url>] [--ca-fp <sha256>] [--join <kjt_...>] [--format kv|toml|base64]

Nodes:
  kirictl node ls [--json]                              (alias: kirictl nodes)
  kirictl node approve [id...] [--json]
  kirictl node reject|revoke <id...> [--json]
  kirictl node join-cmd [--label <text>] [--labels k=v,...] [--auto-approve]
  kirictl node install-cmd [--disk /dev/sda] [--label <text>] [--auto-approve]
  kirictl node export <id> --out <dir>

Day-2 Operations (target with -c <cluster>, -n <node>, --addr + --pki-dir, or --socket):
  kirictl status [-c <cluster> | --addr ... | --json]
  kirictl apply <file.toml> [--dry-run] [-n <node-id> | -c <cluster> | --addr ...]
  kirictl diff <current.toml> <desired.toml>
  kirictl validate <file.toml>
  kirictl logs <workload> [--tail 50] [-c <cluster> | --addr ...]
  kirictl upgrade <version> [-c <cluster> | --addr ...]
  kirictl upgrade confirm | rollback | abort <cluster> | retry <cluster> <node-id>
  kirictl exec --reason <text> [--ttl 900] [--session <id>] -- <cmd...>
  kirictl etcd snapshot [--name <n>] | ls | restore <snap> | remove-member <node>
  kirictl reboot [-c <cluster> | --addr ...]
  kirictl audit [--tail 50] [--fleet | -c <cluster> | --addr ...]
  kirictl observe [overview|flows|alerts|ack|gpus|metrics|audit] [args...]

Admin (when logged into Kiri Fleet):
  kirictl hive migrate|plan|deploy|ls|ps|scale|rollback|rm|nodes|cordon|uncordon|fence|routes|secret
  kirictl token create|ls|revoke [args...]              (alias: tokens)
  kirictl user ls|create|revoke [args...]               (alias: users)
  kirictl release ls|keygen|sign|verify [args...]       (alias: releases)

Standalone & Air-Gapped:
  kirictl k8s start|stop|status [args...]
  kirictl pki init|rotate|kit [args...]"
}

fn print_usage() {
    eprintln!("{}", usage_text());
}

fn print_usage_stdout() {
    println!("{}", usage_text());
}

pub fn main_entry() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run_args(&args) {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

/// Runs `kiri hive <args...>` in-process without calling `std::process::exit`.
/// Suitable for embedding `kiri hive ...` inside the `kiri` CLI binary.
pub fn run_hive(args: &[String]) -> Result<(), String> {
    let _prefix_guard = PrefixGuard::set("kiri hive");
    hive_cli::run_with_bin("kiri", args)
}

fn fleet_usage_text() -> &'static str {
    "Kiri Fleet commands (manage Kiri Linux controllers, clusters, and nodes):
  kiri fleet login <https://host:8443> --ca-fp <sha256> --token <key>
  kiri fleet logout | whoami | use <cluster>
  kiri fleet context set|show | overview | machines | join-cmd | install-cmd
  kiri fleet node ls|approve|reject|revoke|join-cmd|install-cmd|export [args...]
  kiri fleet cluster create|ls|upgrade|rollout-abort|rollout-retry|destroy [args...]
  kiri fleet kubeconfig [cluster] [-o <path>]
  kiri fleet deploy providers|<provider>|userdata [args...]
  kiri fleet status | apply | diff | validate | logs | exec | upgrade | etcd | reboot | audit
  kiri fleet observe [overview|flows|alerts|ack|gpus|metrics|audit] [args...]
  kiri fleet token|user|release|pki|k8s [args...]

For multi-node Compose deployments, use `kiri hive --help`."
}

fn print_fleet_usage() {
    println!("{}", fleet_usage_text());
}

fn print_fleet_usage_stderr() {
    eprintln!("{}", fleet_usage_text());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FleetDispatch {
    Help,
    FleetCli,
    TopLevel(usize),
}

fn is_known_fleet_subcommand(s: &str) -> bool {
    matches!(
        s,
        "help"
            | "login"
            | "logout"
            | "whoami"
            | "use"
            | "cluster"
            | "hive"
            | "hives"
            | "deploy"
            | "node"
            | "nodes"
            | "token"
            | "tokens"
            | "user"
            | "users"
            | "release"
            | "releases"
            | "observe"
            | "fleet"
            | "k8s"
            | "kubeconfig"
            | "pki"
            | "status"
            | "apply"
            | "diff"
            | "validate"
            | "logs"
            | "upgrade"
            | "exec"
            | "etcd"
            | "reboot"
            | "audit"
            | "context"
            | "overview"
            | "machines"
            | "approve"
            | "reject"
            | "revoke"
            | "join-cmd"
            | "install-cmd"
            | "config"
    )
}

/// Inspects `kiri fleet <args...>` past leading global flags to choose whether the command
/// belongs directly to `fleet_cli::run` or to the top-level `kirictl` dispatcher.
fn classify_fleet_dispatch(args: &[String]) -> FleetDispatch {
    if args.is_empty() {
        return FleetDispatch::Help;
    }
    let mut i = 0;
    let mut first_pos: Option<(usize, &str)> = None;
    let mut saw_help = false;
    let mut has_direct_node_flag = false;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if matches!(a, "-h" | "--help") {
            if first_pos.is_none() {
                saw_help = true;
            }
            i += 1;
            continue;
        }
        if a.starts_with("--") && a.contains('=') {
            let key = a.split('=').next().unwrap_or("");
            if matches!(
                key,
                "--addr" | "--socket" | "--cluster" | "--context" | "--pki-dir" | "--dir"
            ) {
                has_direct_node_flag = true;
            }
            i += 1;
            continue;
        }
        if matches!(
            a,
            "--addr" | "--socket" | "-c" | "--cluster" | "--context" | "--pki-dir" | "--dir"
        ) {
            has_direct_node_flag = true;
            i += if i + 1 < args.len() { 2 } else { 1 };
            continue;
        }
        if matches!(
            a,
            "--fleet"
                | "--url"
                | "--ca-fp"
                | "--admin-token"
                | "--token"
                | "-o"
                | "--out"
                | "-n"
                | "--node"
                | "--dir"
                | "--role"
                | "--tail"
                | "--ttl"
                | "--reason"
                | "--session"
                | "--label"
                | "--labels"
                | "--disk"
                | "--max-uses"
                | "--cp"
                | "--workers"
                | "--runtime"
                | "--k3s-version"
                | "--rollback-timeout"
                | "--name"
                | "--ip"
                | "--version"
                | "--out-dir"
        ) {
            // `--fleet` can be either a value flag (`--fleet https://...`, `--fleet localhost`)
            // or a boolean switch on node commands (`status --fleet`); consume the next token
            // whenever it is not a flag and not a known subcommand.
            if a == "--fleet" {
                if let Some(next) = args.get(i + 1)
                    && !next.starts_with('-')
                    && !is_known_fleet_subcommand(next)
                {
                    i += 2;
                } else {
                    i += 1;
                }
            } else {
                i += if i + 1 < args.len() { 2 } else { 1 };
            }
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        if first_pos.is_none() {
            first_pos = Some((i, a));
        }
        i += 1;
    }

    match first_pos {
        None | Some((_, "help")) => FleetDispatch::Help,
        Some(_) if saw_help => FleetDispatch::Help,
        Some((
            _,
            "context"
            | "overview"
            | "machines"
            | "approve"
            | "reject"
            | "revoke"
            | "join-cmd"
            | "install-cmd"
            | "config"
            | "observe",
        )) => FleetDispatch::FleetCli,
        Some((_, "audit")) if !has_direct_node_flag => FleetDispatch::FleetCli,
        Some((idx, _)) => FleetDispatch::TopLevel(idx),
    }
}

use std::cell::Cell;

thread_local! {
    static CLI_PREFIX: Cell<&'static str> = const { Cell::new("kirictl") };
}

struct PrefixGuard(&'static str);

impl PrefixGuard {
    fn set(prefix: &'static str) -> Self {
        let prev = CLI_PREFIX.with(|c| c.replace(prefix));
        Self(prev)
    }
}

impl Drop for PrefixGuard {
    fn drop(&mut self) {
        CLI_PREFIX.with(|c| c.set(self.0));
    }
}

pub(crate) fn format_usage(raw: &str) -> String {
    let prefix = CLI_PREFIX.with(Cell::get);
    if prefix == "kiri fleet" {
        rewrite_fleet_error(raw.to_string())
    } else if prefix == "kiri hive" {
        raw.replace("kirictl fleet ", "kiri fleet ")
            .replace("kirictl hive ", "kiri hive ")
            .replace("kirictl ", "kiri hive ")
    } else {
        raw.to_string()
    }
}

fn rewrite_fleet_error(err: String) -> String {
    err.replace("kirictl fleet ", "kiri fleet ")
        .replace("kirictl hive ", "kiri hive ")
        .replace("kirictl ", "kiri fleet ")
}

/// Runs Kiri Linux fleet and node management commands (`kiri fleet <args...>`) in-process.
/// Accepts both fleet-specific subcommands (`context`, `overview`, `machines`, `approve`,
/// `reject`, `revoke`, `join-cmd`, `config`, `observe`, `audit`) and all top-level `kirictl`
/// subcommands (`login`, `node`, `cluster`, `deploy`, `upgrade`, `logs`, `exec`, etc.)
/// at a single level without requiring `kiri fleet fleet ...`.
pub fn run_fleet(args: &[String]) -> Result<i32, String> {
    let _prefix_guard = PrefixGuard::set("kiri fleet");
    let res = match classify_fleet_dispatch(args) {
        FleetDispatch::Help => {
            print_fleet_usage();
            Ok(0)
        }
        FleetDispatch::FleetCli => fleet_cli::run(args).map(|()| 0),
        FleetDispatch::TopLevel(0) => {
            run_args_with_usage(args, print_fleet_usage, print_fleet_usage_stderr)
        }
        FleetDispatch::TopLevel(cmd_idx) => {
            // Move leading global flags (for example `--json cluster destroy prod` or
            // `--fleet <url> cluster ls`) after the subcommand and its arguments, before any `--`,
            // so positional arguments like cluster names are never displaced by flags.
            let split = args[cmd_idx..]
                .iter()
                .position(|a| a == "--")
                .map(|rel| cmd_idx + rel)
                .unwrap_or(args.len());
            let mut reordered = Vec::with_capacity(args.len());
            reordered.extend_from_slice(&args[cmd_idx..split]);
            reordered.extend_from_slice(&args[..cmd_idx]);
            reordered.extend_from_slice(&args[split..]);
            run_args_with_usage(&reordered, print_fleet_usage, print_fleet_usage_stderr)
        }
    };
    res.map_err(rewrite_fleet_error)
}

fn run_node(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!(
            "{}",
            format_usage(
                "Node commands:\n  \
                 kirictl node ls [--json] [-c <cluster>]\n  \
                 kirictl node approve [id...] [--json]\n  \
                 kirictl node reject <id...> [--json]\n  \
                 kirictl node revoke <id...> [--json]\n  \
                 kirictl node join-cmd [--label <text>] [--labels k=v,...] [--auto-approve]\n  \
                 kirictl node install-cmd [--disk /dev/sda] [--label <text>] [--auto-approve]\n  \
                 kirictl node export <id> --out <dir>"
            )
        );
        return Ok(());
    }
    if args.is_empty() || matches!(args[0].as_str(), "ls" | "list") {
        let rest = if args.is_empty() { &[][..] } else { &args[1..] };
        let mut cluster_filter: Option<String> = None;
        let mut i = 0;
        while i < rest.len() {
            if matches!(rest[i].as_str(), "-c" | "--cluster") && i + 1 < rest.len() {
                cluster_filter = Some(rest[i + 1].clone());
                i += 2;
            } else if let Some(v) = rest[i].strip_prefix("--cluster=") {
                cluster_filter = Some(v.to_string());
                i += 1;
            } else {
                i += 1;
            }
        }
        if let Some(cf) = &cluster_filter
            && cluster_cli::has_local_cluster(cf)
        {
            return cluster_cli::print_local_nodes(Some(cf));
        }
        if fleet_cli::is_fleet_logged_in() {
            let mut f = vec!["machines".to_string()];
            f.extend_from_slice(rest);
            return fleet_cli::run(&f);
        }
        return cluster_cli::print_local_nodes(cluster_filter.as_deref());
    }
    match args[0].as_str() {
        "approve" | "reject" | "revoke" | "join-cmd" | "install-cmd" => fleet_cli::run(args),
        "export" => {
            let mut f = vec!["config".to_string(), "export".to_string()];
            f.extend_from_slice(&args[1..]);
            fleet_cli::run(&f)
        }
        other => Err(format!(
            "unknown `kirictl node` subcommand '{other}' (expected ls|approve|reject|revoke|join-cmd|install-cmd|export)"
        )),
    }
}

fn run_token(args: &[String]) -> Result<(), String> {
    if args.is_empty()
        || args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!(
            "{}",
            format_usage(
                "Token commands:\n  \
                 kirictl token create [--label <text>] [--labels k=v,...] [--ttl <secs>] [--max-uses <n>] [--auto-approve] [--json]\n  \
                 kirictl token ls [--json]\n  \
                 kirictl token revoke <id>"
            )
        );
        return Ok(());
    }
    let sub = match args[0].as_str() {
        "ls" | "list" => "list",
        "create" => "create",
        "revoke" => "revoke",
        other => return Err(format!("unknown `kirictl token` subcommand '{other}' (expected create|ls|revoke)")),
    };
    let mut f = vec!["token".to_string(), sub.to_string()];
    f.extend_from_slice(&args[1..]);
    fleet_cli::run(&f)
}

fn run_user(args: &[String]) -> Result<(), String> {
    if args.is_empty()
        || args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!(
            "{}",
            format_usage(
                "User commands (Team RBAC):\n  \
                 kirictl user ls [--json]\n  \
                 kirictl user create --name <name> [--email <email>] [--role admin|operator|viewer] [--json]\n  \
                 kirictl user revoke <id> [--json]"
            )
        );
        return Ok(());
    }
    let sub = match args[0].as_str() {
        "ls" | "list" => "list",
        "create" => "create",
        "revoke" => "revoke",
        other => return Err(format!("unknown `kirictl user` subcommand '{other}' (expected ls|create|revoke)")),
    };
    let mut f = vec!["users".to_string(), sub.to_string()];
    f.extend_from_slice(&args[1..]);
    fleet_cli::run(&f)
}

fn run_release(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!(
            "{}",
            format_usage(
                "Release commands:\n  \
                 kirictl release ls [--json]\n  \
                 kirictl release keygen --out <dir> [--force]\n  \
                 kirictl release sign --key <kiri-release.key> --bundle <bundle.tar.gz> --image <name> --arch <x86_64|aarch64> [--manifest <manifest.json>]\n  \
                 kirictl release verify --pubkey <ed25519:...|path.pub> --manifest <manifest.json> [--bundle <bundle.tar.gz>]"
            )
        );
        return Ok(());
    }
    match args.first().map(String::as_str) {
        Some("keygen") => return run_release_keygen(&args[1..]),
        Some("sign") => return run_release_sign(&args[1..]),
        Some("verify") => return run_release_verify(&args[1..]),
        _ => {}
    }
    let rest = if args.first().is_some_and(|a| matches!(a.as_str(), "ls" | "list")) {
        &args[1..]
    } else {
        args
    };
    let mut f = vec!["releases".to_string()];
    f.extend_from_slice(rest);
    fleet_cli::run(&f)
}

fn run_release_keygen(args: &[String]) -> Result<(), String> {
    let mut out_dir: Option<PathBuf> = None;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" if i + 1 < args.len() => {
                out_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            other => return Err(format!("unknown `kirictl release keygen` option '{other}'")),
        }
    }
    let dir = out_dir.ok_or_else(|| "usage: kirictl release keygen --out <dir> [--force]".to_string())?;
    let priv_path = dir.join("kiri-release.key");
    let pub_path = dir.join("kiri-release.pub");
    if !force && (priv_path.exists() || pub_path.exists()) {
        return Err(format!(
            "refusing to overwrite existing keys in {} (pass --force to replace)",
            dir.display()
        ));
    }
    let kp = kiri_node_proto::signing::ReleaseKeyPair::generate().map_err(|e| e.to_string())?;
    kp.write_private_file(&priv_path).map_err(|e| e.to_string())?;
    kp.write_public_file(&pub_path).map_err(|e| e.to_string())?;
    println!("Generated offline Ed25519 release signing keypair:");
    #[cfg(unix)]
    println!("  private key : {} (mode 0600, keep offline)", priv_path.display());
    #[cfg(not(unix))]
    println!("  private key : {} (keep offline)", priv_path.display());
    println!("  public key  : {}", pub_path.display());
    println!("  key id      : {}", kp.key_id());
    println!("  pin value   : {}", kp.public_key_string());
    Ok(())
}

fn run_release_sign(args: &[String]) -> Result<(), String> {
    let mut key_path: Option<PathBuf> = None;
    let mut bundle_path: Option<PathBuf> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut image: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" | "-k" if i + 1 < args.len() => {
                key_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--bundle" | "-b" if i + 1 < args.len() => {
                bundle_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--manifest" | "-m" if i + 1 < args.len() => {
                manifest_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--image" if i + 1 < args.len() => {
                image = Some(args[i + 1].clone());
                i += 2;
            }
            "--arch" if i + 1 < args.len() => {
                arch = Some(args[i + 1].clone());
                i += 2;
            }
            other => return Err(format!("unknown `kirictl release sign` option '{other}'")),
        }
    }
    let key = key_path.ok_or("missing --key <kiri-release.key>")?;
    let bundle = bundle_path.ok_or("missing --bundle <bundle.tar.gz>")?;
    let manifest_out = manifest_path.unwrap_or_else(|| {
        bundle
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("manifest.json")
    });
    // Allow inheriting image/arch from an existing manifest.json when omitted on CLI.
    let existing: Option<serde_json::Value> = fs::read_to_string(&manifest_out)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok());
    let img = image
        .or_else(|| existing.as_ref().and_then(|v| v.get("image")?.as_str().map(str::to_string)))
        .ok_or("missing --image <\"Kiri Linux 0.2.1\">")?;
    let ar = arch
        .or_else(|| existing.as_ref().and_then(|v| v.get("arch")?.as_str().map(str::to_string)))
        .ok_or("missing --arch <x86_64|aarch64>")?;
    let arch_norm = kiri_node_proto::signing::normalize_arch(&ar).to_string();

    let kp = kiri_node_proto::signing::ReleaseKeyPair::load_file(&key).map_err(|e| e.to_string())?;
    let (sha256, size_bytes) = kiri_node_proto::signing::hash_file_sha256(&bundle).map_err(|e| e.to_string())?;
    let sig = kp.sign_release(&img, &arch_norm, &sha256, size_bytes);

    let manifest = serde_json::json!({
        "image": img,
        "arch": arch_norm,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "signature_ed25519": sig.signature_hex,
        "signing_key_id": sig.key_id,
    });
    let json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    fs::write(&manifest_out, format!("{json}\n"))
        .map_err(|e| format!("failed to write {}: {e}", manifest_out.display()))?;
    println!("Signed release bundle {} -> {}", bundle.display(), manifest_out.display());
    println!("  image      : {img}");
    println!("  arch       : {arch_norm}");
    println!("  sha256     : {sha256}");
    println!("  size_bytes : {size_bytes}");
    println!("  key_id     : {}", sig.key_id);
    Ok(())
}

fn run_release_verify(args: &[String]) -> Result<(), String> {
    let mut pubkey_arg: Option<String> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut bundle_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pubkey" | "-p" if i + 1 < args.len() => {
                pubkey_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--manifest" | "-m" if i + 1 < args.len() => {
                manifest_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--bundle" | "-b" if i + 1 < args.len() => {
                bundle_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => return Err(format!("unknown `kirictl release verify` option '{other}'")),
        }
    }
    let pk_spec = pubkey_arg.ok_or("missing --pubkey <ed25519:...|path.pub>")?;
    let manifest = manifest_path.ok_or("missing --manifest <manifest.json>")?;
    let trusted_keys = if Path::new(&pk_spec).is_file() {
        let text = fs::read_to_string(&pk_spec).map_err(|e| format!("failed to read {pk_spec}: {e}"))?;
        kiri_node_proto::signing::parse_public_keys_text(&text).map_err(|e| e.to_string())?
    } else {
        vec![kiri_node_proto::signing::parse_public_key(&pk_spec).map_err(|e| e.to_string())?]
    };
    let raw = fs::read_to_string(&manifest).map_err(|e| format!("failed to read {}: {e}", manifest.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;
    let image = val.get("image").and_then(|v| v.as_str()).ok_or("manifest missing image")?;
    let arch = val.get("arch").and_then(|v| v.as_str()).ok_or("manifest missing arch")?;
    let sha256 = val.get("sha256").and_then(|v| v.as_str()).ok_or("manifest missing sha256")?;
    let size_bytes = val.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let sig = val
        .get("signature_ed25519")
        .and_then(|v| v.as_str())
        .ok_or("manifest is unsigned (missing signature_ed25519)")?;

    let bundle_to_check = bundle_path.or_else(|| {
        let sibling = manifest.parent().unwrap_or_else(|| Path::new(".")).join("bundle.tar.gz");
        sibling.is_file().then_some(sibling)
    });
    let matched_key = if let Some(bp) = &bundle_to_check {
        kiri_node_proto::signing::verify_release_bundle_file(&trusted_keys, bp, image, arch, sha256, size_bytes, sig)
            .map_err(|e| e.to_string())?
    } else {
        kiri_node_proto::signing::verify_release(&trusted_keys, image, arch, sha256, size_bytes, sig)
            .map_err(|e| e.to_string())?
    };
    println!(
        "OK: verified Ed25519 signature (key_id={matched_key}) for {image} ({arch}){}",
        bundle_to_check
            .as_ref()
            .map(|p| format!(" and bundle {}", p.display()))
            .unwrap_or_default()
    );
    Ok(())
}

fn run_pki_init(pki_dir: &Path, node_name: &str, sans: &[String], force: bool) -> Result<(), String> {
    let ca_key = pki_dir.join("ca.key");
    let ca_cert = pki_dir.join("ca.crt");
    if !force && (ca_key.symlink_metadata().is_ok() || ca_cert.symlink_metadata().is_ok()) {
        return Err(format!(
            "refusing to overwrite existing CA in {} (ca.key or ca.crt already exists; pass --force to replace it)",
            pki_dir.display()
        ));
    }
    let bundle = tls::PkiBundle::generate(node_name, sans).map_err(|e| e.to_string())?;
    bundle.write_to_dir(pki_dir).map_err(|e| e.to_string())?;
    println!("Generated mTLS PKI in {} (node={node_name})", pki_dir.display());
    println!("  CA:          {}/ca.crt", pki_dir.display());
    println!("  Node:        {}/node.crt + node.key", pki_dir.display());
    println!("  Admin:       {}/client.crt + client.key", pki_dir.display());
    println!("  Viewer:      {}/viewer.crt + viewer.key", pki_dir.display());
    println!("  Operator:    {}/operator.crt + operator.key", pki_dir.display());
    println!("  Break-glass: {}/break-glass.crt + break-glass.key", pki_dir.display());
    Ok(())
}

/// Runs `kirictl <args...>` in-process, returning the desired exit code instead of exiting.
pub fn run_args(args: &[String]) -> Result<i32, String> {
    run_args_with_usage(args, print_usage_stdout, print_usage)
}

fn run_args_with_usage(
    args: &[String],
    show_usage_stdout: fn(),
    show_usage_err: fn(),
) -> Result<i32, String> {
    if args.is_empty() {
        show_usage_err();
        return Ok(2);
    }
    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            show_usage_stdout();
            return Ok(0);
        }
        "login" => return fleet_cli::run_login(&args[1..]).map(|()| 0),
        "logout" => return fleet_cli::run_logout(&args[1..]).map(|()| 0),
        "whoami" => return fleet_cli::run_whoami(&args[1..]).map(|()| 0),
        "use" => return fleet_cli::run_use(&args[1..]).map(|()| 0),
        "cluster" => return cluster_cli::run(&args[1..]).map(|()| 0),
        "hive" | "hives" => return hive_cli::run(&args[1..]).map(|()| 0),
        "deploy" => return deploy_cli::run(&args[1..]).map(|()| 0),
        "node" | "nodes" => return run_node(&args[1..]).map(|()| 0),
        "token" | "tokens" => return run_token(&args[1..]).map(|()| 0),
        "user" | "users" => return run_user(&args[1..]).map(|()| 0),
        "release" | "releases" => return run_release(&args[1..]).map(|()| 0),
        "observe" => return fleet_cli::run(args).map(|()| 0),
        "fleet" => return fleet_cli::run(&args[1..]).map(|()| 0),
        "k8s" => return k8s_cli::run(&args[1..]).map(|()| 0),
        "kubeconfig" => {
            let rest = &args[1..];
            if rest.first().is_some_and(|a| a == "help")
                || rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
            {
                println!(
                    "{}",
                    format_usage("Usage: kirictl kubeconfig [cluster] [-o <path>]")
                );
                return Ok(0);
            }
            let direct_flags = rest.iter().any(|a| {
                let key = a.split('=').next().unwrap_or(a.as_str());
                matches!(key, "--addr" | "--pki-dir" | "--dir" | "--socket" | "--role")
            });
            if !direct_flags {
                let has_ctx = rest.iter().any(|a| {
                    let key = a.split('=').next().unwrap_or(a.as_str());
                    matches!(key, "-c" | "--context" | "--cluster")
                });
                if has_ctx {
                    let mut k = vec!["kubeconfig".to_string()];
                    k.extend_from_slice(rest);
                    return k8s_cli::run(&k).map(|()| 0);
                }
                let mut v = vec!["kubeconfig".to_string()];
                v.extend_from_slice(rest);
                return cluster_cli::run(&v).map(|()| 0);
            }
        }
        _ => {}
    }

    // Handle `kirictl pki kit ...` (direct air-gapped cluster kit generator)
    if args.len() >= 2 && args[0] == "pki" && args[1] == "kit" {
        return k8s_cli::run_init(&args[2..]).map(|()| 0);
    }

    // Handle `kirictl upgrade abort|retry` cleanly against Fleet
    if args[0] == "upgrade" && args.len() >= 2 {
        match args[1].as_str() {
            "abort" => {
                let mut f = vec!["cluster".to_string(), "rollout-abort".to_string()];
                f.extend_from_slice(&args[2..]);
                return fleet_cli::run(&f).map(|()| 0);
            }
            "retry" => {
                let mut f = vec!["cluster".to_string(), "rollout-retry".to_string()];
                f.extend_from_slice(&args[2..]);
                return fleet_cli::run(&f).map(|()| 0);
            }
            _ => {}
        }
    }

    let defaults = fleet_cli::load_default_settings()?;
    let mut socket = "/tmp/kiri-node.sock".to_string();
    let mut socket_given = false;
    let mut addr: Option<String> = None;
    let mut pki_dir = defaults.pki_dir.clone().unwrap_or_else(|| PathBuf::from(".kiri-pki"));
    let mut pki_dir_given = false;
    let mut force = false;
    let mut cluster_ctx: Option<String> = None;
    let mut fleet_node_id: Option<String> = None;
    let mut force_fleet = false;
    let mut json_flag = false;
    let mut role: Option<ClientRole> = match defaults.role.as_deref() {
        Some(r) => Some(ClientRole::parse(r).ok_or_else(|| {
            format!("invalid role '{r}' in settings file (expected viewer|operator|break-glass|admin)")
        })?),
        None => None,
    };
    let mut node_name = "kiri-node-01".to_string();
    let mut sans: Vec<String> = Vec::new();
    let mut dry_run = false;
    let mut reason = String::new();
    let mut session_id = String::new();
    let mut ttl_secs: u64 = 900;
    let mut tail: usize = 50;
    let mut pos: Vec<&str> = Vec::new();
    let mut exec_cmd: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                exec_cmd = args[i + 1..].to_vec();
                break;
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
            "-c" | "--cluster" | "--context" if i + 1 < args.len() => {
                cluster_ctx = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--cluster=") => {
                cluster_ctx = Some(s["--cluster=".len()..].to_string());
                i += 1;
            }
            s if s.starts_with("--context=") => {
                cluster_ctx = Some(s["--context=".len()..].to_string());
                i += 1;
            }
            "-n" if i + 1 < args.len() => {
                fleet_node_id = Some(args[i + 1].clone());
                i += 2;
            }
            "--fleet" => {
                force_fleet = true;
                i += 1;
            }
            "--json" => {
                json_flag = true;
                i += 1;
            }
            "--pki-dir" | "--dir" if i + 1 < args.len() => {
                pki_dir = PathBuf::from(&args[i + 1]);
                pki_dir_given = true;
                i += 2;
            }
            s if s.starts_with("--pki-dir=") => {
                pki_dir = PathBuf::from(&s["--pki-dir=".len()..]);
                pki_dir_given = true;
                i += 1;
            }
            s if s.starts_with("--dir=") => {
                pki_dir = PathBuf::from(&s["--dir=".len()..]);
                pki_dir_given = true;
                i += 1;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--role" if i + 1 < args.len() => {
                let parsed = ClientRole::parse(&args[i + 1]).ok_or_else(|| {
                    format!(
                        "invalid --role '{}' (expected viewer|operator|break-glass|admin)",
                        args[i + 1]
                    )
                })?;
                role = Some(parsed);
                i += 2;
            }
            s if s.starts_with("--role=") => {
                let val = &s["--role=".len()..];
                let parsed = ClientRole::parse(val).ok_or_else(|| {
                    format!(
                        "invalid --role '{val}' (expected viewer|operator|break-glass|admin)"
                    )
                })?;
                role = Some(parsed);
                i += 1;
            }
            "--node" if i + 1 < args.len() => {
                node_name = args[i + 1].clone();
                fleet_node_id = Some(args[i + 1].clone());
                i += 2;
            }
            "--san" if i + 1 < args.len() => {
                sans.push(args[i + 1].clone());
                i += 2;
            }
            "--reason" if i + 1 < args.len() => {
                reason = args[i + 1].clone();
                i += 2;
            }
            "--session" if i + 1 < args.len() => {
                session_id = args[i + 1].clone();
                i += 2;
            }
            "--ttl" if i + 1 < args.len() => {
                ttl_secs = args[i + 1].parse().map_err(|_| format!("invalid --ttl '{}'", args[i + 1]))?;
                i += 2;
            }
            "--tail" if i + 1 < args.len() => {
                tail = args[i + 1].parse().map_err(|_| format!("invalid --tail '{}'", args[i + 1]))?;
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            other => {
                pos.push(other);
                i += 1;
            }
        }
    }

    if pos.iter().any(|a| matches!(*a, "-h" | "--help")) {
        show_usage_stdout();
        return Ok(0);
    }

    // Route Fleet-backed Day-2 operations cleanly when logged in and no direct node flag is set.
    let direct_given = addr.is_some() || socket_given;
    let fleet_logged_in = fleet_cli::is_fleet_logged_in();

    if matches!(pos.as_slice(), ["status"] | ["audit"]) && force_fleet && cluster_ctx.is_some() {
        return Err("cannot combine --fleet with --context/--cluster".into());
    }

    if pos.as_slice() == ["status"]
        && !direct_given
        && cluster_ctx.is_none()
        && (force_fleet
            || (!pki_dir_given
                && fleet_logged_in
                && defaults.addr.is_none()
                && cluster_cli::sole_local_cluster().is_none()))
    {
        let mut f = vec!["overview".to_string()];
        if json_flag {
            f.push("--json".to_string());
        }
        return fleet_cli::run(&f).map(|()| 0);
    }

    if let ["apply", path] = pos.as_slice()
        && let Some(mid) = &fleet_node_id
        && !direct_given
        && fleet_logged_in
    {
        let mut f = vec![
            "config".to_string(),
            "apply".to_string(),
            mid.clone(),
            (*path).to_string(),
        ];
        if dry_run {
            f.push("--dry-run".to_string());
        }
        if json_flag {
            f.push("--json".to_string());
        }
        return fleet_cli::run(&f).map(|()| 0);
    }

    if pos.as_slice() == ["audit"]
        && !direct_given
        && cluster_ctx.is_none()
        && (force_fleet
            || (!pki_dir_given
                && fleet_logged_in
                && defaults.addr.is_none()
                && cluster_cli::sole_local_cluster().is_none()))
    {
        let mut f = vec!["audit".to_string(), "--tail".to_string(), tail.to_string()];
        if json_flag {
            f.push("--json".to_string());
        }
        return fleet_cli::run(&f).map(|()| 0);
    }

    if let ["upgrade", target_ver] = pos.as_slice()
        && !matches!(*target_ver, "confirm" | "rollback")
        && !direct_given
        && fleet_logged_in
    {
        let cname = cluster_ctx
            .clone()
            .or_else(|| defaults.active_cluster.clone());
        if let Some(c) = cname
            && !cluster_cli::has_local_cluster(&c)
        {
            let mut f = vec![
                "cluster".to_string(),
                "upgrade".to_string(),
                c,
                (*target_ver).to_string(),
            ];
            if json_flag {
                f.push("--json".to_string());
            }
            return fleet_cli::run(&f).map(|()| 0);
        }
    }

    // Resolve local cluster context: explicit `-c`, else `active_cluster`, else sole local cluster.
    // `pki init` creates a fresh PKI and must never inherit a local cluster context or redirect
    // into an existing cluster's PKI directory.
    let is_pki_init = pos.as_slice() == ["pki", "init"];
    let effective_ctx = if is_pki_init {
        None
    } else {
        cluster_ctx
            .or_else(|| {
                defaults
                    .active_cluster
                    .clone()
                    .filter(|c| !direct_given && k8s_cli::init_cluster_dir(c).ok().is_some_and(|d| d.join("kiri-config.toml").is_file()))
            })
            .or_else(|| {
                if !direct_given && defaults.addr.is_none() {
                    cluster_cli::sole_local_cluster()
                } else {
                    None
                }
            })
    };

    if let Some(cname) = effective_ctx {
        let cfg_path = k8s_cli::init_cluster_dir(&cname)?.join("kiri-config.toml");
        let raw = fs::read_to_string(&cfg_path)
            .map_err(|e| format!("failed to read cluster context '{cname}' ({}): {e}", cfg_path.display()))?;
        let s = fleet_cli::parse_settings(&raw, cfg_path.parent())?;
        if addr.is_none() {
            addr = s.addr;
        }
        if !pki_dir_given
            && let Some(p) = s.pki_dir
        {
            pki_dir = p;
        }
        if role.is_none()
            && let Some(r) = s.role
        {
            role = ClientRole::parse(&r);
        }
    }

    if addr.is_none() && !socket_given {
        addr = defaults.addr.clone();
    }
    let target = match addr {
        Some(a) => Target::Mtls {
            addr: a,
            pki_dir: pki_dir.clone(),
            role,
        },
        None => Target::Unix(socket),
    };

    match pos.as_slice() {
        ["pki", "init"] => run_pki_init(&pki_dir, &node_name, &sans, force).map(|()| 0),
        ["pki", "rotate"] => {
            let ca_cert = fs::read_to_string(pki_dir.join("ca.crt")).map_err(|e| format!("read ca.crt: {e}"))?;
            let ca_key = fs::read_to_string(pki_dir.join("ca.key")).map_err(|e| format!("read ca.key: {e}"))?;
            let (node_cert_pem, node_key_pem) =
                tls::issue_node_cert(&ca_cert, &ca_key, &node_name, &sans).map_err(|e| e.to_string())?;
            let resp = send(
                &target,
                &Request::RotateCerts {
                    ca_cert_pem: None,
                    node_cert_pem,
                    node_key_pem,
                },
            )?;
            emit_response(&resp).map(|()| 0)
        }
        ["validate", path] => {
            let cfg = load_config(path)?;
            println!(
                "OK: {} (schema={}, containers={}, vms={}, k8s={})",
                cfg.node.hostname,
                cfg.schema,
                cfg.workloads.containers.len(),
                cfg.workloads.vms.len(),
                cfg.workloads.kubernetes.enabled
            );
            Ok(0)
        }
        ["diff", cur, des] => {
            let a = load_config(cur)?;
            let b = load_config(des)?;
            let diff = a.diff(&b);
            if diff.is_empty() {
                println!("No changes.");
            } else {
                for item in &diff.items {
                    let sym = match item.op {
                        DiffOp::Add => "+",
                        DiffOp::Remove => "-",
                        DiffOp::Change => "~",
                    };
                    println!("  {sym} {}: {}", item.path, item.summary);
                }
                println!("reboot_required={} rollback_armed={}", diff.reboot_required, diff.rollback_armed);
            }
            Ok(0)
        }
        ["status"] => {
            let resp = send(&target, &Request::GetStatus)?;
            emit_response(&resp).map(|()| 0)
        }
        ["apply", path] => {
            let desired = load_config(path)?;
            let resp = send(&target, &Request::ApplyConfig { desired, dry_run })?;
            emit_response(&resp).map(|()| 0)
        }
        ["upgrade", "confirm"] => {
            let resp = send(&target, &Request::ConfirmTransaction)?;
            emit_response(&resp).map(|()| 0)
        }
        ["upgrade", "rollback"] => {
            let resp = send(&target, &Request::Rollback)?;
            emit_response(&resp).map(|()| 0)
        }
        ["upgrade", oci_ref] => {
            let resp = send(&target, &Request::StageUpgrade { oci_ref: (*oci_ref).to_string() })?;
            emit_response(&resp).map(|()| 0)
        }
        ["reboot"] => {
            let resp = send(&target, &Request::Reboot)?;
            emit_response(&resp).map(|()| 0)
        }
        ["kubeconfig"] => {
            let resp = send(&target, &Request::GetKubeconfig)?;
            match resp {
                Response::Kubeconfig { kubeconfig } => {
                    print!("{kubeconfig}");
                    Ok(0)
                }
                other => emit_response(&other).map(|()| 0),
            }
        }
        ["logs", name] => {
            let resp = send(&target, &Request::GetLogs { name: (*name).to_string(), tail })?;
            match resp {
                Response::Logs { lines, .. } => {
                    for line in lines {
                        println!("{line}");
                    }
                    Ok(0)
                }
                other => emit_response(&other).map(|()| 0),
            }
        }
        ["exec"] => {
            if exec_cmd.is_empty() {
                return Err("usage: kirictl exec --reason <text> [--ttl 900] [--session <id>] -- <command...>".into());
            }
            let sid = if !session_id.is_empty() {
                session_id
            } else {
                if reason.trim().is_empty() {
                    return Err("`kirictl exec` requires --reason <text> (or an existing --session <id>)".into());
                }
                match send(&target, &Request::OpenBreakGlass { ttl_secs, reason })? {
                    Response::BreakGlassGranted { session_id, .. } => session_id,
                    other => return emit_response(&other).map(|()| 0),
                }
            };
            let resp = send(&target, &Request::ExecBreakGlass { session_id: sid, command: exec_cmd })?;
            match resp {
                Response::BreakGlassOutput { exit_code, stdout, stderr } => {
                    if !stdout.is_empty() {
                        print!("{stdout}");
                    }
                    if !stderr.is_empty() {
                        eprint!("{stderr}");
                    }
                    Ok(exit_code)
                }
                other => emit_response(&other).map(|()| 0),
            }
        }
        ["audit"] => {
            let resp = send(&target, &Request::GetAuditLog { tail })?;
            match resp {
                Response::AuditLog { lines } => {
                    for line in lines {
                        println!("{line}");
                    }
                    Ok(0)
                }
                other => emit_response(&other).map(|()| 0),
            }
        }
        ["etcd", "ls"] | ["etcd", "list"] => emit_response(&send(&target, &Request::EtcdListSnapshots)?).map(|()| 0),
        ["etcd", "snapshot"] => emit_response(&send(&target, &Request::EtcdSnapshot { name: None })?).map(|()| 0),
        ["etcd", "snapshot", name] => emit_response(&send(&target, &Request::EtcdSnapshot { name: Some(name.to_string()) })?).map(|()| 0),
        ["etcd", "restore", snapshot] => emit_response(&send(
            &target,
            &Request::EtcdRestore {
                snapshot: snapshot.to_string(),
            },
        )?)
        .map(|()| 0),
        ["etcd", "remove-member", node_name] => emit_response(&send(
            &target,
            &Request::EtcdRemoveMember {
                node_name: node_name.to_string(),
            },
        )?)
        .map(|()| 0),
        _ => {
            show_usage_err();
            Ok(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_entrypoints_return_cleanly_without_exiting_process() {
        assert!(run_hive(&["--help".into()]).is_ok());
        assert_eq!(run_fleet(&[]).unwrap(), 0);
        assert_eq!(run_fleet(&["--help".into()]).unwrap(), 0);
        assert_eq!(run_fleet(&["status".into(), "--help".into()]).unwrap(), 0);
        assert_eq!(run_fleet(&["upgrade".into(), "--help".into()]).unwrap(), 0);
        assert_eq!(run_fleet(&["logout".into(), "--help".into()]).unwrap(), 0);
        assert_eq!(
            run_fleet(&["cluster".into(), "destroy".into(), "--help".into()]).unwrap(),
            0
        );
        assert_eq!(run_args(&[]).unwrap(), 2);
        assert_eq!(run_args(&["--help".into()]).unwrap(), 0);
        assert_eq!(
            home_dir_from_env(&|k| (k == "USERPROFILE").then(|| "C:/Users/alice".into())),
            Some(PathBuf::from("C:/Users/alice"))
        );
    }

    #[test]
    fn fleet_dispatch_handles_leading_flags_and_audit_routing() {
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        assert_eq!(classify_fleet_dispatch(&s(&[])), FleetDispatch::Help);
        assert_eq!(classify_fleet_dispatch(&s(&["--json", "--help"])), FleetDispatch::Help);
        assert_eq!(
            classify_fleet_dispatch(&s(&["--json", "overview"])),
            FleetDispatch::FleetCli
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["--json", "context", "show"])),
            FleetDispatch::FleetCli
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&[
                "--fleet",
                "https://fleet.example:8443",
                "--ca-fp",
                "abc",
                "machines",
            ])),
            FleetDispatch::FleetCli
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["--fleet=https://fleet.example:8443", "observe"])),
            FleetDispatch::FleetCli
        );
        assert_eq!(classify_fleet_dispatch(&s(&["audit"])), FleetDispatch::FleetCli);
        assert_eq!(
            classify_fleet_dispatch(&s(&["audit", "--fleet", "https://fleet.example:8443"])),
            FleetDispatch::FleetCli
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["--fleet", "localhost", "overview"])),
            FleetDispatch::FleetCli
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["audit", "--addr", "127.0.0.1:7443"])),
            FleetDispatch::TopLevel(0)
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["audit", "-c", "local"])),
            FleetDispatch::TopLevel(0)
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["audit", "--context", "local"])),
            FleetDispatch::TopLevel(0)
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["audit", "--context=local"])),
            FleetDispatch::TopLevel(0)
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["audit", "--dir=foo"])),
            FleetDispatch::TopLevel(0)
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["audit", "--dir", "foo"])),
            FleetDispatch::TopLevel(0)
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["cluster", "upgrade", "prod", "v0.4.0"])),
            FleetDispatch::TopLevel(0)
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["--json", "cluster", "ls"])),
            FleetDispatch::TopLevel(1)
        );
        assert_eq!(
            classify_fleet_dispatch(&s(&["--fleet", "https://example.invalid", "cluster", "ls"])),
            FleetDispatch::TopLevel(2)
        );
        // Leading flags before top-level subcommands must reorder and reach the handler.
        assert_eq!(run_fleet(&s(&["--json", "cluster", "ls"])).unwrap(), 0);
        assert!(run_fleet(&s(&["--fleet", "not-a-url", "cluster", "ls"])).is_err());
        // `audit --context=missing` and `kubeconfig --context=missing` / `--socket=/nonexistent`
        // must parse the `=` form and fail with context/socket lookup instead of falling back.
        let err = run_fleet(&s(&["audit", "--context=nonexistent-cluster-ctx-xyz"]))
            .expect_err("missing --context= value must fail with context lookup error");
        assert!(err.contains("nonexistent-cluster-ctx-xyz"), "{err}");
        let kc_err = run_fleet(&s(&["kubeconfig", "--context=nonexistent-cluster-ctx-xyz"]))
            .expect_err("kubeconfig --context=missing must fail");
        assert!(kc_err.contains("nonexistent-cluster-ctx-xyz"), "{kc_err}");
        assert!(run_fleet(&s(&["kubeconfig", "--socket=/nonexistent/kiri-test.sock"])).is_err());
        // Combining explicit --fleet with --context/--cluster must fail explicitly instead of silently ignoring one.
        let conflict = run_fleet(&s(&["status", "--fleet", "-c", "prod"]))
            .expect_err("--fleet with -c must conflict");
        assert!(conflict.contains("cannot combine --fleet"), "{conflict}");
        let audit_conflict = run_fleet(&s(&["audit", "--fleet", "-c", "prod"]))
            .expect_err("audit --fleet with -c must conflict");
        assert!(audit_conflict.contains("cannot combine --fleet"), "{audit_conflict}");
    }

    #[test]
    fn embedded_help_flags_are_readonly_and_use_kiri_fleet_branding() {
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        let dir = std::env::temp_dir().join(format!(
            "kiri-embedded-help-readonly-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");

        // `login ... --help` must NEVER create or overwrite the `--out` config file.
        let login_res = run_fleet(&s(&[
            "login",
            "https://127.0.0.1:8443",
            "--ca-fp",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--token",
            "secret-tok",
            "--out",
            &cfg_path.display().to_string(),
            "--help",
        ]));
        assert_eq!(login_res.unwrap(), 0);
        assert!(
            !cfg_path.exists(),
            "`login ... --help` must never write config file"
        );

        // `use <cluster> --help`, `whoami --help`, `kubeconfig --help`, `deploy --help`, `k8s --help`
        // and nested `hive <subcommand> --help` must all return Ok(0)/Ok(()) cleanly.
        assert_eq!(run_fleet(&s(&["use", "prod", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["whoami", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["kubeconfig", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["kubeconfig", "--socket", "/tmp/nonexistent.sock", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["kubeconfig", "--socket", "--help"])).unwrap(), 0);
        assert_eq!(run_args(&s(&["kubeconfig", "--socket", "/tmp/nonexistent.sock", "--help"])).unwrap(), 0);
        assert_eq!(run_args(&s(&["kubeconfig", "--socket", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["deploy", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["k8s", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["cluster", "create", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["cluster", "create", "help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["cluster", "ls", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["cluster", "join", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["hive", "--help"])).unwrap(), 0);
        assert_eq!(run_fleet(&s(&["hive", "deploy", "--help"])).unwrap(), 0);
        assert!(run_hive(&s(&["deploy", "--help"])).is_ok());
        assert!(run_hive(&s(&["rm", "--help"])).is_ok());
        assert!(run_hive(&s(&["secret", "set", "--help"])).is_ok());

        // `format_usage` rewrites `kirictl` to `kiri fleet` (and `kirictl hive` to `kiri hive`)
        // inside `PrefixGuard` and restores afterward.
        assert_eq!(format_usage("Usage: kirictl login"), "Usage: kirictl login");
        {
            let _g = PrefixGuard::set("kiri fleet");
            assert_eq!(
                format_usage("Usage: kirictl login / kirictl fleet overview / kirictl hive deploy"),
                "Usage: kiri fleet login / kiri fleet overview / kiri hive deploy"
            );
            assert!(!format_usage(cluster_cli::cluster_usage()).contains("kirictl"));
        }
        assert_eq!(format_usage("Usage: kirictl login"), "Usage: kirictl login");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn emit_response_returns_err_on_server_error() {
        let res = emit_response(&Response::Error {
            message: "permission denied".into(),
        });
        assert_eq!(res.unwrap_err(), "permission denied");
    }

    #[test]
    fn emit_response_returns_ok_on_success() {
        assert!(emit_response(&Response::CertsRotated).is_ok());
    }

    #[test]
    fn pki_init_refuses_overwrite_without_force_and_replaces_with_force() {
        let dir = std::env::temp_dir().join(format!("kiri-ctl-pki-init-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        run_pki_init(&dir, "node-a", &[], false).expect("initial pki init");
        let original_ca_key = fs::read_to_string(dir.join("ca.key")).unwrap();
        assert!(dir.join("ca.crt").is_file());

        // Second init without --force must fail and preserve ca.key.
        let err = run_pki_init(&dir, "node-a", &[], false).unwrap_err();
        assert!(err.contains("--force"), "unexpected error: {err}");
        assert_eq!(fs::read_to_string(dir.join("ca.key")).unwrap(), original_ca_key);

        // With --force, replacement succeeds and rotates ca.key.
        run_pki_init(&dir, "node-a", &[], true).expect("forced pki init");
        let replaced_ca_key = fs::read_to_string(dir.join("ca.key")).unwrap();
        assert_ne!(replaced_ca_key, original_ca_key);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_keygen_sign_and_verify_cli_roundtrip() {
        let dir = std::env::temp_dir().join(format!("kiri-ctl-rel-sign-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let key_dir = dir.join("keys");
        let rel_dir = dir.join("0.2.4/x86_64");
        fs::create_dir_all(&rel_dir).unwrap();
        let bundle = rel_dir.join("bundle.tar.gz");
        fs::write(&bundle, b"kiri-release-bundle-test-bytes").unwrap();

        run_release_keygen(&["--out".into(), key_dir.display().to_string()]).expect("keygen");
        assert!(key_dir.join("kiri-release.key").is_file());
        assert!(key_dir.join("kiri-release.pub").is_file());

        // Refuses overwrite without --force.
        assert!(run_release_keygen(&["--out".into(), key_dir.display().to_string()]).is_err());

        let manifest = rel_dir.join("manifest.json");
        run_release_sign(&[
            "--key".into(),
            key_dir.join("kiri-release.key").display().to_string(),
            "--bundle".into(),
            bundle.display().to_string(),
            "--image".into(),
            "Kiri Linux 0.2.4".into(),
            "--arch".into(),
            "x86_64".into(),
            "--manifest".into(),
            manifest.display().to_string(),
        ])
        .expect("sign");

        run_release_verify(&[
            "--pubkey".into(),
            key_dir.join("kiri-release.pub").display().to_string(),
            "--manifest".into(),
            manifest.display().to_string(),
        ])
        .expect("verify");

        // Tamper bundle and confirm verify rejects.
        fs::write(&bundle, b"tampered-bundle").unwrap();
        assert!(run_release_verify(&[
            "--pubkey".into(),
            key_dir.join("kiri-release.pub").display().to_string(),
            "--manifest".into(),
            manifest.display().to_string(),
        ])
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fleet_dispatch_routes_install_cmd_and_honors_help() {
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        assert_eq!(classify_fleet_dispatch(&s(&["join-cmd"])), FleetDispatch::FleetCli);
        assert_eq!(classify_fleet_dispatch(&s(&["install-cmd"])), FleetDispatch::FleetCli);
        assert_eq!(classify_fleet_dispatch(&s(&["install-cmd", "--disk", "/dev/nvme0n1"])), FleetDispatch::FleetCli);
        assert_eq!(run_fleet(&s(&["install-cmd", "--help"])).expect("install-cmd --help"), 0);
        assert_eq!(run_fleet(&s(&["join-cmd", "--help"])).expect("join-cmd --help"), 0);
        assert_eq!(run_fleet(&s(&["node", "install-cmd", "--help"])).expect("node install-cmd --help"), 0);
    }
}
