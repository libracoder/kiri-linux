//! `kirictl` (also installed as `kiri-node`): CLI for PKI setup, validating, diffing, inspecting, and
//! applying Kiri Linux node configs over either a local Unix socket or remote mTLS (`--addr` +
//! `--pki-dir`), plus `kirictl fleet ...` for managing a whole fleet through `kiri-fleetd`.

mod fleet_cli;
mod k8s_cli;

use kiri_node_config::{DiffOp, NodeConfig};
use kiri_node_proto::{ClientRole, Request, Response, read_frame, tls, write_frame};
use std::fs;
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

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
            let mut stream = UnixStream::connect(socket).map_err(|e| format!("failed to connect to {socket}: {e}"))?;
            write_frame(&mut stream, req).map_err(|e| format!("write error: {e}"))?;
            read_frame(&mut stream).map_err(|e| format!("read error: {e}"))
        }
        Target::Mtls { addr, pki_dir, role } => {
            let client_cfg = tls::client_config_for_role(pki_dir, *role).map_err(|e| format!("failed to load mTLS PKI from {}: {e}", pki_dir.display()))?;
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

fn print_usage() {
    eprintln!(
        "kirictl: manage Kiri Linux machines directly (mTLS or local socket) or through kiri-fleetd.
(The same binary also answers to `kiri-node`.)

Machine commands:
  kirictl pki init [--dir .kiri-pki] [--node kiri-node-01] [--san <ip-or-host>...]
  kirictl pki rotate [--addr 127.0.0.1:7443 --pki-dir .kiri-pki --node kiri-node-01 --san <ip>...]
  kirictl config validate <file.toml>
  kirictl config diff <current.toml> <desired.toml>
  kirictl status [--role viewer|operator|break-glass|admin] [--addr ... --pki-dir ... | --socket ...]
  kirictl apply <file.toml> [--dry-run] [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kirictl stage-upgrade <oci-ref> [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kirictl confirm [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kirictl rollback [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kirictl reboot [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kirictl kubeconfig [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kirictl logs <container> [--tail 50] [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kirictl break-glass --reason <text> [--ttl 900] [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kirictl exec --session <id> [--role ...] [--addr ... --pki-dir ... | --socket ...] -- <cmd...>
  kirictl audit [--tail 50] [--role ...] [--addr ... --pki-dir ... | --socket ...]

  Defaults for --addr, --pki-dir and --role come from the settings file (KIRI_CONFIG, default
  ~/.kiri/config.toml; a kiri-config.toml from `kirictl fleet config export` works too).
  --socket always selects the local socket.

{}

{}",
        k8s_cli::k8s_usage(),
        fleet_cli::fleet_usage()
    );
}

pub fn main_entry() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        std::process::exit(2);
    }
    if matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return Ok(());
    }
    if args[0] == "fleet" {
        return fleet_cli::run(&args[1..]);
    }
    if args[0] == "k8s" {
        return k8s_cli::run(&args[1..]);
    }
    if args[0] == "init" {
        return k8s_cli::run_init(&args[1..]);
    }
    if args[0] == "ls" {
        let mut f = vec!["machines".to_string()];
        f.extend_from_slice(&args[1..]);
        return fleet_cli::run(&f);
    }
    if args[0] == "approve" {
        let mut f = vec!["approve".to_string()];
        f.extend_from_slice(&args[1..]);
        return fleet_cli::run(&f);
    }
    if args[0] == "join-cmd" {
        let mut f = vec!["join-cmd".to_string()];
        f.extend_from_slice(&args[1..]);
        return fleet_cli::run(&f);
    }
    if args[0] == "up" {
        // Short happy path: `kirictl up [cluster]` auto-assigns all Free machines!
        // All explicit options (`--cp`, `--workers`, `--ha`, `--runtime`, `--no-k8s`, `-o`) still work when needed.
        let rest = &args[1..];
        if rest.first().is_some_and(|a| matches!(a.as_str(), "-h" | "--help")) {
            eprintln!("Usage: kirictl up [cluster] [--cp <id1[,id2,id3]>] [--workers <ids>] [--ha] [--runtime kiri|containerd|auto] [--no-k8s] [-o <kubeconfig>]");
            return Ok(());
        }
        let mut f = vec!["cluster".to_string(), "create".to_string()];
        f.extend_from_slice(rest);
        return fleet_cli::run(&f);
    }
    if args[0] == "join" {
        let mut f = vec!["cluster".to_string(), "join".to_string()];
        f.extend_from_slice(&args[1..]);
        return fleet_cli::run(&f);
    }
    if args[0] == "leave" {
        let mut f = vec!["cluster".to_string(), "remove".to_string()];
        f.extend_from_slice(&args[1..]);
        return fleet_cli::run(&f);
    }
    if args[0] == "kubeconfig" {
        // `kirictl kubeconfig [cluster] [-o file]` -> Fleet cluster kubeconfig (auto-picks sole cluster if Fleet configured)
        // `kirictl kubeconfig -c <init-name> [-o file]` -> direct init-kit kubeconfig
        // `kirictl kubeconfig [--addr ... --pki-dir ... | --socket ...]` -> direct node kubeconfig (unchanged!)
        let rest = &args[1..];
        if rest.iter().any(|a| a == "-c" || a == "--context") {
            let mut k = vec!["kubeconfig".to_string()];
            k.extend_from_slice(rest);
            return k8s_cli::run(&k);
        }
        let direct_flags = rest.iter().any(|a| matches!(a.as_str(), "--addr" | "--pki-dir" | "--dir" | "--socket" | "--role"));
        if !direct_flags {
            let has_pos = rest.first().is_some_and(|a| !a.starts_with('-'));
            let has_fleet = fleet_cli::load_default_settings().ok().and_then(|s| s.fleet_url).is_some()
                || std::env::var("KIRI_FLEET").ok().is_some_and(|v| !v.is_empty())
                || rest.iter().any(|a| a == "--fleet");
            if has_pos || has_fleet {
                let mut f = vec!["cluster".to_string(), "kubeconfig".to_string()];
                f.extend_from_slice(rest);
                return fleet_cli::run(&f);
            }
        }
    }

    let defaults = fleet_cli::load_default_settings()?;
    let mut socket = "/tmp/kiri-node.sock".to_string();
    let mut socket_given = false;
    let mut addr: Option<String> = None;
    let mut pki_dir = defaults.pki_dir.clone().unwrap_or_else(|| PathBuf::from(".kiri-pki"));
    let mut role: Option<ClientRole> = match defaults.role.as_deref() {
        Some(r) => Some(ClientRole::parse(r).ok_or_else(|| format!("invalid role '{r}' in settings file (expected viewer|operator|break-glass|admin)"))?),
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
            "--node" if i + 1 < args.len() => {
                node_name = args[i + 1].clone();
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
        ["pki", "init"] => {
            let bundle = tls::PkiBundle::generate(&node_name, &sans).map_err(|e| e.to_string())?;
            bundle.write_to_dir(&pki_dir).map_err(|e| e.to_string())?;
            println!("Generated mTLS PKI in {} (node={node_name})", pki_dir.display());
            println!("  CA:          {}/ca.crt", pki_dir.display());
            println!("  Node:        {}/node.crt + node.key", pki_dir.display());
            println!("  Admin:       {}/client.crt + client.key", pki_dir.display());
            println!("  Viewer:      {}/viewer.crt + viewer.key", pki_dir.display());
            println!("  Operator:    {}/operator.crt + operator.key", pki_dir.display());
            println!("  Break-glass: {}/break-glass.crt + break-glass.key", pki_dir.display());
            Ok(())
        }
        ["pki", "rotate"] => {
            let ca_cert = fs::read_to_string(pki_dir.join("ca.crt")).map_err(|e| format!("read ca.crt: {e}"))?;
            let ca_key = fs::read_to_string(pki_dir.join("ca.key")).map_err(|e| format!("read ca.key: {e}"))?;
            let (node_cert_pem, node_key_pem) = tls::issue_node_cert(&ca_cert, &ca_key, &node_name, &sans).map_err(|e| e.to_string())?;
            let resp = send(
                &target,
                &Request::RotateCerts {
                    ca_cert_pem: None,
                    node_cert_pem,
                    node_key_pem,
                },
            )?;
            emit_response(&resp)
        }
        ["config", "validate", path] => {
            let cfg = load_config(path)?;
            println!(
                "OK: {} (schema={}, containers={}, vms={}, k8s={})",
                cfg.node.hostname,
                cfg.schema,
                cfg.workloads.containers.len(),
                cfg.workloads.vms.len(),
                cfg.workloads.kubernetes.enabled
            );
            Ok(())
        }
        ["config", "diff", cur, des] => {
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
            Ok(())
        }
        ["status"] => {
            let resp = send(&target, &Request::GetStatus)?;
            emit_response(&resp)
        }
        ["apply", path] => {
            let desired = load_config(path)?;
            let resp = send(&target, &Request::ApplyConfig { desired, dry_run })?;
            emit_response(&resp)
        }
        ["confirm"] => {
            let resp = send(&target, &Request::ConfirmTransaction)?;
            emit_response(&resp)
        }
        ["stage-upgrade", oci_ref] => {
            let resp = send(&target, &Request::StageUpgrade { oci_ref: (*oci_ref).to_string() })?;
            emit_response(&resp)
        }
        ["rollback"] => {
            let resp = send(&target, &Request::Rollback)?;
            emit_response(&resp)
        }
        ["reboot"] => {
            let resp = send(&target, &Request::Reboot)?;
            emit_response(&resp)
        }
        ["kubeconfig"] => {
            let resp = send(&target, &Request::GetKubeconfig)?;
            match resp {
                Response::Kubeconfig { kubeconfig } => {
                    print!("{kubeconfig}");
                    Ok(())
                }
                other => emit_response(&other),
            }
        }
        ["logs", name] => {
            let resp = send(&target, &Request::GetLogs { name: (*name).to_string(), tail })?;
            match resp {
                Response::Logs { lines, .. } => {
                    for line in lines {
                        println!("{line}");
                    }
                    Ok(())
                }
                other => emit_response(&other),
            }
        }
        ["break-glass"] => {
            let resp = send(&target, &Request::OpenBreakGlass { ttl_secs, reason })?;
            emit_response(&resp)
        }
        ["exec"] => {
            if session_id.is_empty() || exec_cmd.is_empty() {
                return Err("usage: kirictl exec --session <id> -- <command...>".into());
            }
            let resp = send(&target, &Request::ExecBreakGlass { session_id, command: exec_cmd })?;
            match resp {
                Response::BreakGlassOutput { exit_code, stdout, stderr } => {
                    if !stdout.is_empty() {
                        print!("{stdout}");
                    }
                    if !stderr.is_empty() {
                        eprint!("{stderr}");
                    }
                    if exit_code != 0 {
                        std::process::exit(exit_code);
                    }
                    Ok(())
                }
                other => emit_response(&other),
            }
        }
        ["audit"] => {
            let resp = send(&target, &Request::GetAuditLog { tail })?;
            match resp {
                Response::AuditLog { lines } => {
                    for line in lines {
                        println!("{line}");
                    }
                    Ok(())
                }
                other => emit_response(&other),
            }
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
