//! `kiri-fleetd`: Kiri Fleet control-plane daemon and embedded live Fleet Web Console.

use kiri_fleetd::http;
use kiri_fleetd::netboot::{self, NetbootConfig};
use kiri_fleetd::state::{FleetStore, FleetStoreConfig};
use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;

fn print_usage() {
    eprintln!(
        "Usage: kiri-fleetd [OPTIONS]

Options:
  --listen <addr>       TLS listen address (default: 0.0.0.0:8443)
  --http-listen <addr>  Optional plain-HTTP local preview listener (disabled by default)
  --data-dir <path>     Persistent state and PKI directory (default: .kiri-fleet)
  --fleet-name <name>   Fleet display name (default: Kiri Fleet)
  --public-url <url>    Controller URL printed in join commands (default: https://<listen>)
  --san <ip-or-dns>     Additional TLS certificate SAN (repeatable)
  --admin-token <tok>   Override admin bearer token instead of reading/creating admin.token
  --releases-dir <path> OS release artifacts: <path>/<version>/<arch>/manifest.json + bundle.tar.gz
                        (env: KIRI_RELEASES_DIR)
  --netboot             Enable Network Boot server (HTTP iPXE + ProxyDHCP UDP 67/4011 + TFTP UDP 69)
  --netboot-http <addr> Plain HTTP netboot listen address (default: 0.0.0.0:8080)
  --netboot-ip <ipv4>   LAN IPv4 advertised in ProxyDHCP and boot.ipxe (auto-detected if omitted)
  --netboot-tftp <dir>  Optional TFTP directory containing ipxe-x86_64.efi / undionly.kpxe
  --netboot-token <tok> Optional default join token baked into /netboot/boot.ipxe
  -h, --help            Print this help message"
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
    let mut listen = "0.0.0.0:8443".to_string();
    let mut http_listen: Option<String> = None;
    let mut data_dir = PathBuf::from(".kiri-fleet");
    let mut fleet_name = "Kiri Fleet".to_string();
    let mut public_url: Option<String> = None;
    let mut extra_sans: Vec<String> = Vec::new();
    let mut admin_token_override: Option<String> = None;
    let mut releases_dir: Option<PathBuf> = std::env::var_os("KIRI_RELEASES_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut enable_netboot = false;
    let mut netboot_http = "0.0.0.0:8080".to_string();
    let mut netboot_ip: Option<Ipv4Addr> = None;
    let mut netboot_tftp_dir: Option<PathBuf> = None;
    let mut netboot_join_token: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            "--listen" if i + 1 < args.len() => {
                listen = args[i + 1].clone();
                i += 2;
            }
            "--http-listen" if i + 1 < args.len() => {
                http_listen = Some(args[i + 1].clone());
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--fleet-name" if i + 1 < args.len() => {
                fleet_name = args[i + 1].clone();
                i += 2;
            }
            "--public-url" if i + 1 < args.len() => {
                public_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--san" if i + 1 < args.len() => {
                extra_sans.push(args[i + 1].clone());
                i += 2;
            }
            "--admin-token" if i + 1 < args.len() => {
                admin_token_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--releases-dir" if i + 1 < args.len() => {
                releases_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--netboot" => {
                enable_netboot = true;
                i += 1;
            }
            "--netboot-http" if i + 1 < args.len() => {
                enable_netboot = true;
                netboot_http = args[i + 1].clone();
                i += 2;
            }
            "--netboot-ip" if i + 1 < args.len() => {
                netboot_ip = Some(
                    args[i + 1]
                        .parse::<Ipv4Addr>()
                        .map_err(|e| format!("invalid --netboot-ip '{}': {e}", args[i + 1]))?,
                );
                i += 2;
            }
            "--netboot-tftp" if i + 1 < args.len() => {
                netboot_tftp_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--netboot-token" if i + 1 < args.len() => {
                netboot_join_token = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                return Err(format!("unknown or incomplete option '{other}' (run with --help)"));
            }
        }
    }

    let listener = TcpListener::bind(&listen)
        .map_err(|e| format!("failed to bind TLS listener on '{listen}': {e}"))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to query local_addr: {e}"))?;

    let controller_url = public_url.unwrap_or_else(|| {
        let host = if bound_addr.ip().is_unspecified() {
            "127.0.0.1".to_string()
        } else {
            bound_addr.ip().to_string()
        };
        format!("https://{host}:{}", bound_addr.port())
    });

    let startup = FleetStore::open(FleetStoreConfig {
        data_dir: data_dir.clone(),
        fleet_name: fleet_name.clone(),
        controller_url,
        extra_sans,
        admin_token_override,
        releases_dir: releases_dir.clone(),
    })
    .map_err(|e| format!("failed to initialize FleetStore: {e}"))?;

    if let Some(http_addr) = &http_listen {
        let plain_listener = TcpListener::bind(http_addr)
            .map_err(|e| format!("failed to bind HTTP preview listener on '{http_addr}': {e}"))?;
        let plain_bound = plain_listener
            .local_addr()
            .map_err(|e| format!("failed to query HTTP preview local_addr: {e}"))?;
        let store_clone = Arc::clone(&startup.store);
        std::thread::spawn(move || http::serve_plain_http(plain_listener, store_clone));
        println!("  HTTP preview : http://{plain_bound}/?token={}", startup.admin_token);
    }

    println!("kiri-fleetd ready ({fleet_name})");
    println!("  TLS listen   : https://{bound_addr}");
    println!("  Public URL   : {}", startup.controller_url);
    println!("  kiri.ca_fp   : {}", startup.ca_fingerprint);
    println!("  Admin token  : {}", startup.admin_token_path.display());
    if let Some(dir) = &releases_dir {
        println!("  Releases dir : {}", dir.display());
    }
    if enable_netboot {
        let adv_ip = netboot_ip.unwrap_or_else(netboot::detect_lan_ipv4);
        let nb = netboot::spawn_netboot(NetbootConfig {
            http_listen: netboot_http,
            advertise_ip: adv_ip,
            http_port: 8080,
            fleet_url: startup.controller_url.clone(),
            ca_fingerprint: startup.ca_fingerprint.clone(),
            default_join_token: netboot_join_token,
            releases_dir: releases_dir.clone(),
            tftp_dir: netboot_tftp_dir,
            enable_pxe_udp: true,
        })?;
        println!("  Netboot iPXE : {}", nb.ipxe_url);
        println!(
            "  Netboot PXE  : ProxyDHCP={}  TFTP={}  release={}",
            if nb.proxy_dhcp_bound { "active (UDP 67/4011)" } else { "skipped (needs root/cap_net_bind)" },
            if nb.tftp_bound { "active (UDP 69)" } else { "skipped (needs --netboot-tftp + UDP 69)" },
            nb.active_release.as_deref().unwrap_or("none staged yet")
        );
    }

    println!(
        "  Fleet Console: {}/?token={}",
        startup.controller_url, startup.admin_token
    );

    http::serve_tls(listener, startup.store);
    Ok(())
}
