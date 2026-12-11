//! `kiri-node`: CLI for PKI setup, validating, diffing, inspecting, and applying Kiri Linux node configs
//! over either a local Unix socket or remote mTLS (`--addr` + `--pki-dir`).

use kiri_node_config::{DiffOp, NodeConfig};
use kiri_node_proto::{ClientRole, Request, Response, read_frame, tls, write_frame};
use std::fs;
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

enum Target {
    Unix(String),
    Mtls {
        addr: String,
        pki_dir: PathBuf,
        role: Option<ClientRole>,
    },
}

fn send(target: &Target, req: &Request) -> Result<Response, String> {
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

fn load_config(path: &str) -> Result<NodeConfig, String> {
    let raw = fs::read_to_string(Path::new(path)).map_err(|e| format!("failed to read {path}: {e}"))?;
    NodeConfig::parse_toml(&raw).map_err(|e| e.to_string())
}

fn print_usage() {
    eprintln!(
        "Usage:
  kiri-node pki init [--dir .kiri-pki] [--node kiri-node-01] [--san <ip-or-host>...]
  kiri-node pki rotate [--addr 127.0.0.1:7443 --pki-dir .kiri-pki --node kiri-node-01 --san <ip>...]
  kiri-node config validate <file.toml>
  kiri-node config diff <current.toml> <desired.toml>
  kiri-node status [--role viewer|operator|break-glass|admin] [--addr ... --pki-dir ... | --socket ...]
  kiri-node apply <file.toml> [--dry-run] [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kiri-node stage-upgrade <oci-ref> [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kiri-node confirm [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kiri-node rollback [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kiri-node reboot [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kiri-node kubeconfig [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kiri-node logs <container> [--tail 50] [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kiri-node break-glass --reason <text> [--ttl 900] [--role ...] [--addr ... --pki-dir ... | --socket ...]
  kiri-node exec --session <id> [--role ...] [--addr ... --pki-dir ... | --socket ...] -- <cmd...>
  kiri-node audit [--tail 50] [--role ...] [--addr ... --pki-dir ... | --socket ...]"
    );
}

fn main() {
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

    let mut socket = "/tmp/kiri-node.sock".to_string();
    let mut addr: Option<String> = None;
    let mut pki_dir = PathBuf::from(".kiri-pki");
    let mut role: Option<ClientRole> = None;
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
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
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
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        ["apply", path] => {
            let desired = load_config(path)?;
            let resp = send(&target, &Request::ApplyConfig { desired, dry_run })?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        ["confirm"] => {
            let resp = send(&target, &Request::ConfirmTransaction)?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        ["stage-upgrade", oci_ref] => {
            let resp = send(&target, &Request::StageUpgrade { oci_ref: (*oci_ref).to_string() })?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        ["rollback"] => {
            let resp = send(&target, &Request::Rollback)?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        ["reboot"] => {
            let resp = send(&target, &Request::Reboot)?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        ["kubeconfig"] => {
            let resp = send(&target, &Request::GetKubeconfig)?;
            match resp {
                Response::Kubeconfig { kubeconfig } => {
                    print!("{kubeconfig}");
                    Ok(())
                }
                other => {
                    println!("{}", serde_json::to_string_pretty(&other).unwrap());
                    Ok(())
                }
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
                other => {
                    println!("{}", serde_json::to_string_pretty(&other).unwrap());
                    Ok(())
                }
            }
        }
        ["break-glass"] => {
            let resp = send(&target, &Request::OpenBreakGlass { ttl_secs, reason })?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        ["exec"] => {
            if session_id.is_empty() || exec_cmd.is_empty() {
                return Err("usage: kiri-node exec --session <id> -- <command...>".into());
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
                other => {
                    println!("{}", serde_json::to_string_pretty(&other).unwrap());
                    Ok(())
                }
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
                other => {
                    println!("{}", serde_json::to_string_pretty(&other).unwrap());
                    Ok(())
                }
            }
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}
