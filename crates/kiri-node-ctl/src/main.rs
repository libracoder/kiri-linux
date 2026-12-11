//! `kiri-node`: CLI for validating, diffing, inspecting, and applying Kiri Linux node configs.

use kiri_node_config::{DiffOp, NodeConfig};
use kiri_node_proto::{Request, Response, read_frame, write_frame};
use std::fs;
use std::os::unix::net::UnixStream;
use std::path::Path;

fn send(socket: &str, req: &Request) -> Result<Response, String> {
    let mut stream = UnixStream::connect(socket).map_err(|e| format!("failed to connect to {socket}: {e}"))?;
    write_frame(&mut stream, req).map_err(|e| format!("write error: {e}"))?;
    read_frame(&mut stream).map_err(|e| format!("read error: {e}"))
}

fn load_config(path: &str) -> Result<NodeConfig, String> {
    let raw = fs::read_to_string(Path::new(path)).map_err(|e| format!("failed to read {path}: {e}"))?;
    NodeConfig::parse_toml(&raw).map_err(|e| e.to_string())
}

fn print_usage() {
    eprintln!(
        "Usage:
  kiri-node config validate <file.toml>
  kiri-node config diff <current.toml> <desired.toml>
  kiri-node status [--socket /tmp/kiri-node.sock]
  kiri-node apply <file.toml> [--dry-run] [--socket /tmp/kiri-node.sock]
  kiri-node confirm [--socket /tmp/kiri-node.sock]"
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
    let mut dry_run = false;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" if i + 1 < args.len() => {
                socket = args[i + 1].clone();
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

    match pos.as_slice() {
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
            let resp = send(&socket, &Request::GetStatus)?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        ["apply", path] => {
            let desired = load_config(path)?;
            let resp = send(&socket, &Request::ApplyConfig { desired, dry_run })?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        ["confirm"] => {
            let resp = send(&socket, &Request::ConfirmTransaction)?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}
