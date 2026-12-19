//! Kiri Fleet Link & Mesh Agent inside PID 1 (`kiri-initd`).
//!
//! Reads bootstrap parameters from `/proc/cmdline` (`kiri.fleet=`, `kiri.ca_fp=`, `kiri.join=`,
//! `kiri.labels=`, `kiri.hostname=`, `kiri.mesh_port=`, `kiri.endpoint=`, `kiri.lan_iface=`,
//! `kiri.lan_ip=`) merged with `[fleet]` in `node.toml`.
//!
//! On boot, generates a persistent Kiri Machine ID and local X25519 WireGuard keypair (mode 0600,
//! private key never leaves the machine), connects to `kiri-fleetd` over strict CA-fingerprint-
//! pinned TLS 1.3, hot-installs its Fleet-signed per-machine mTLS cert, programs kernel `wg0`
//! peers via pure-Rust `NETLINK_GENERIC`, and reconciles desired Kiri Configs & canary A/B
//! upgrades with monotonic anti-rollback protection.

use crate::netlink::{self, WgPeerConfig};
use crate::observe::ObserveCollector;
#[cfg(target_os = "linux")]
use crate::console;
use crate::{NodeEngine, k3s, x25519};
use kiri_node_config::NodeConfig;
use crate::ab;
use kiri_node_proto::fleet::{
    MachineContainer, MachineJoinRequest, MachineJoinResponse, MachineSyncRequest,
    MachineSyncResponse, MeshPeer, ReleaseArtifact, pairing_code, sha256_hex,
};
use kiri_node_proto::{ClientRole, Request, Slot, tls};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{ClientConnection, StreamOwned};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const SYNC_INTERVAL: Duration = Duration::from_secs(2);
const WG_IFACE: &str = "wg0";
/// Where the boot partition (`KIRI_BOOT`) is mounted.
const BOOT_MOUNT: &str = "/boot/kiri";
/// Release bundles larger than this are refused while downloading.
const BUNDLE_MAX_BYTES: u64 = 2 << 30;
/// Wait before retrying a release bundle that failed to download or verify.
const FLASH_RETRY: Duration = Duration::from_secs(60);
/// Upper bound for each `kubectl cordon/drain/uncordon` call.
const KUBECTL_TIMEOUT: Duration = Duration::from_secs(60);
/// Kubeconfigs `kubectl` may use, in order.
const KUBECONFIGS: &[&str] = &["/etc/rancher/k3s/k3s.yaml", "/var/lib/kiri/k3s/k3s.yaml"];

/// Effective fleet bootstrap settings merged from `/proc/cmdline` and `[fleet]` in `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetBootstrap {
    pub controller_url: String,
    pub ca_fingerprint: String,
    pub join_token: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub mesh_port: u16,
    pub endpoint: Option<String>,
    pub hostname_override: Option<String>,
    pub lan_iface: Option<String>,
    pub lan_ip: Option<String>,
}

/// Live fleet state surfaced to `/dev/tty0` HUD and console logs.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Default)]
pub struct FleetHudState {
    pub controller: String,
    pub machine_id: String,
    pub pairing_code: String,
    pub approved: bool,
    pub revoked: bool,
    pub mesh_ip: Option<String>,
    pub peer_count: usize,
    pub cluster: Option<String>,
    pub last_error: Option<String>,
}

/// Parses `kiri.*` kernel command-line parameters (e.g. from `/proc/cmdline`).
pub fn parse_cmdline_params(cmdline: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for tok in cmdline.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=')
            && k.starts_with("kiri.")
        {
            out.insert(k.to_string(), v.trim_matches('"').to_string());
        }
    }
    out
}

/// Parses `key=val,key2=val2` label list.
pub fn parse_labels(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for item in raw.split(',') {
        let item = item.trim();
        if let Some((k, v)) = item.split_once('=')
            && !k.trim().is_empty()
        {
            out.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

/// Timeout for probing cloud metadata (`169.254.169.254:80`).
const CLOUD_IMDS_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
const CLOUD_IMDS_IO_TIMEOUT: Duration = Duration::from_secs(2);
const CLOUD_USERDATA_MAX_BYTES: usize = 64 * 1024;
const CLOUD_IMDS_ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(169, 254, 169, 254), 80);

/// Local files checked for NoCloud / Proxmox / config-drive user-data before querying IMDS.
const LOCAL_USERDATA_PATHS: &[&str] = &[
    "/var/lib/kiri/user-data",
    "/boot/kiri/user-data",
    "/run/kiri-cidata/user-data",
];

/// Parses `kiri.*` bootstrap parameters from cloud user-data.
///
/// Accepts three intuitive formats:
/// 1. One `kiri.<key>=<value>` pair per line (`#` comments and `#cloud-config` headers ignored).
/// 2. Kernel-cmdline style space-separated `kiri.<key>=<value>` tokens.
/// 3. Minimal TOML `[fleet]` section (`controller`, `ca_fingerprint`, `join_token`, `endpoint`, `mesh_port`).
pub fn parse_userdata_params(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut in_fleet_section = false;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_fleet_section = line.eq_ignore_ascii_case("[fleet]");
            continue;
        }

        // Single-line cmdline style with multiple `kiri.*=...` tokens.
        if line.contains("kiri.") && line.split_whitespace().count() > 1 {
            let mut matched_any = false;
            for tok in line.split_whitespace() {
                if let Some((k, v)) = tok.split_once('=')
                    && k.starts_with("kiri.")
                {
                    let val = strip_quotes(v);
                    if !val.is_empty() {
                        out.insert(k.to_string(), val);
                        matched_any = true;
                    }
                }
            }
            if matched_any {
                continue;
            }
        }

        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = strip_inline_comment_and_quotes(v);
            if val.is_empty() {
                continue;
            }
            if key.starts_with("kiri.") {
                out.insert(key.to_string(), val);
            } else if in_fleet_section {
                let mapped = match key {
                    "controller" | "fleet" => Some("kiri.fleet"),
                    "ca_fingerprint" | "ca_fp" => Some("kiri.ca_fp"),
                    "join_token" | "join" | "token" => Some("kiri.join"),
                    "labels" => Some("kiri.labels"),
                    "hostname" => Some("kiri.hostname"),
                    "endpoint" => Some("kiri.endpoint"),
                    "mesh_port" => Some("kiri.mesh_port"),
                    "lan_iface" => Some("kiri.lan_iface"),
                    "lan_ip" => Some("kiri.lan_ip"),
                    _ => None,
                };
                if let Some(m) = mapped {
                    out.insert(m.to_string(), val);
                }
            }
        }
    }
    out
}

fn strip_quotes(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn strip_inline_comment_and_quotes(raw: &str) -> String {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
        return rest.to_string();
    }
    if let Some(rest) = s.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return rest[..end].to_string();
        }
        return rest.to_string();
    }
    s.split('#').next().unwrap_or("").trim().to_string()
}

/// Minimal standard Base64 decoder (used for Azure IMDS `userData`).
fn decode_base64_str(input: &str) -> Option<String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            vals[i] = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if i >= 2 => {
                    pad += 1;
                    0
                }
                _ => return None,
            };
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad == 0 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    String::from_utf8(out).ok()
}

fn imds_http_request(
    addr: SocketAddrV4,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(&addr.into(), CLOUD_IMDS_CONNECT_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(CLOUD_IMDS_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLOUD_IMDS_IO_TIMEOUT));

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).ok()?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(CLOUD_USERDATA_MAX_BYTES.saturating_sub(raw.len()));
                raw.extend_from_slice(&buf[..take]);
                if raw.len() >= CLOUD_USERDATA_MAX_BYTES {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8(raw).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status_line = head.lines().next()?;
    let status_code = status_line.split_whitespace().nth(1)?;
    if status_code != "200" {
        return None;
    }
    let body = if head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"))
    {
        decode_http_chunked(body)?
    } else {
        body.to_string()
    };
    if body.trim().is_empty() {
        return None;
    }
    Some(body)
}

fn decode_http_chunked(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let (len_line, after) = rest.split_once("\r\n")?;
        let hex = len_line.split(';').next()?.trim();
        let len = usize::from_str_radix(hex, 16).ok()?;
        if len == 0 {
            break;
        }
        if after.len() < len {
            return None;
        }
        out.push_str(&after[..len]);
        rest = after[len..].strip_prefix("\r\n")?;
    }
    Some(out)
}

/// Probes cloud metadata services at `addr` (AWS IMDSv2, Hetzner Cloud, GCP, DigitalOcean/Vultr,
/// and Azure IMDS) for user-data containing Kiri Fleet parameters.
fn fetch_cloud_imds_userdata(addr: SocketAddrV4) -> Option<(&'static str, String)> {
    // Fast single connect probe so bare-metal hosts without IMDS never wait multiple timeouts.
    let probe = TcpStream::connect_timeout(&addr.into(), CLOUD_IMDS_CONNECT_TIMEOUT).ok()?;
    drop(probe);

    // 1. AWS EC2 IMDSv2
    if let Some(token) = imds_http_request(
        addr,
        "PUT",
        "/latest/api/token",
        &[("X-aws-ec2-metadata-token-ttl-seconds", "60")],
    ) && let Some(body) = imds_http_request(
        addr,
        "GET",
        "/latest/user-data",
        &[("X-aws-ec2-metadata-token", token.trim())],
    ) {
        return Some(("aws-imds", body));
    }

    // 2. Hetzner Cloud
    if let Some(body) = imds_http_request(addr, "GET", "/hetzner/v1/userdata", &[]) {
        return Some(("hetzner-imds", body));
    }

    // 3. Google Cloud Compute Engine
    if let Some(body) = imds_http_request(
        addr,
        "GET",
        "/computeMetadata/v1/instance/attributes/user-data",
        &[("Metadata-Flavor", "Google")],
    ) {
        return Some(("gcp-imds", body));
    }

    // 4. DigitalOcean / Vultr
    if let Some(body) = imds_http_request(addr, "GET", "/metadata/v1/user-data", &[]) {
        return Some(("do-imds", body));
    }

    // 5. Azure IMDS (Base64-encoded userData)
    if let Some(b64) = imds_http_request(
        addr,
        "GET",
        "/metadata/instance/compute/userData?api-version=2021-02-01&format=text",
        &[("Metadata", "true")],
    ) && let Some(decoded) = decode_base64_str(&b64)
    {
        return Some(("azure-imds", decoded));
    }

    None
}

#[cfg(target_os = "linux")]
fn try_mount_nocloud_cidata() {
    use std::ffi::CString;

    let mount_dir = Path::new("/run/kiri-cidata");
    if mount_dir.join("user-data").is_file() {
        return;
    }
    let candidates = [
        "/dev/disk/by-label/cidata",
        "/dev/disk/by-label/CIDATA",
        "/dev/disk/by-label/config-2",
    ];
    let Some(dev) = candidates.iter().find(|p| Path::new(p).exists()) else {
        return;
    };
    let _ = fs::create_dir_all(mount_dir);
    let Ok(c_src) = CString::new(*dev) else {
        return;
    };
    let Ok(c_dst) = CString::new("/run/kiri-cidata") else {
        return;
    };
    for fs_type in ["iso9660", "vfat", "ext4"] {
        let Ok(c_fs) = CString::new(fs_type) else {
            continue;
        };
        // SAFETY: Valid NUL-terminated strings; read-only mount of local cidata volume.
        let rc = unsafe {
            libc::mount(
                c_src.as_ptr(),
                c_dst.as_ptr(),
                c_fs.as_ptr(),
                libc::MS_RDONLY,
                std::ptr::null(),
            )
        };
        if rc == 0 {
            return;
        }
    }
}

fn read_cloud_userdata() -> Option<String> {
    #[cfg(target_os = "linux")]
    try_mount_nocloud_cidata();

    for path in LOCAL_USERDATA_PATHS {
        if let Ok(raw) = fs::read_to_string(path)
            && !raw.trim().is_empty()
        {
            eprintln!("fleet: loaded bootstrap user-data from {path}");
            return Some(raw);
        }
    }
    if let Some((provider, raw)) = fetch_cloud_imds_userdata(CLOUD_IMDS_ADDR) {
        eprintln!("fleet: loaded bootstrap user-data from {provider}");
        return Some(raw);
    }
    None
}

/// Resolves Fleet bootstrap config from `/proc/cmdline`, cloud user-data (NoCloud `cidata`,
/// AWS IMDSv2, Hetzner, GCP, DigitalOcean, Azure), and `[fleet]` in `node.toml`.
pub fn detect_bootstrap(cfg: &NodeConfig) -> Option<FleetBootstrap> {
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    if let Some(boot) = detect_bootstrap_from(&cmdline, cfg) {
        return Some(boot);
    }
    let userdata = read_cloud_userdata()?;
    detect_bootstrap_with_userdata(&cmdline, Some(&userdata), cfg)
}

pub fn detect_bootstrap_from(cmdline: &str, cfg: &NodeConfig) -> Option<FleetBootstrap> {
    detect_bootstrap_with_userdata(cmdline, None, cfg)
}

pub fn detect_bootstrap_with_userdata(
    cmdline: &str,
    userdata: Option<&str>,
    cfg: &NodeConfig,
) -> Option<FleetBootstrap> {
    let mut params = userdata.map(parse_userdata_params).unwrap_or_default();
    // Kernel `/proc/cmdline` always takes precedence over cloud user-data.
    params.extend(parse_cmdline_params(cmdline));

    let controller_url = params
        .get("kiri.fleet")
        .or_else(|| params.get("kiri.controller"))
        .cloned()
        .or_else(|| cfg.fleet.controller.clone())?;
    if controller_url.trim().is_empty() {
        return None;
    }
    let ca_fingerprint = params
        .get("kiri.ca_fp")
        .cloned()
        .or_else(|| cfg.fleet.ca_fingerprint.clone())
        .unwrap_or_default();
    let join_token = params
        .get("kiri.join")
        .or_else(|| params.get("kiri.token"))
        .cloned()
        .or_else(|| cfg.fleet.join_token.clone());
    let mut labels = cfg.fleet.labels.clone();
    if let Some(raw_labels) = params.get("kiri.labels") {
        labels.extend(parse_labels(raw_labels));
    }
    let mesh_port = params
        .get("kiri.mesh_port")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(cfg.fleet.mesh_port);
    let endpoint = params
        .get("kiri.endpoint")
        .cloned()
        .or_else(|| cfg.fleet.endpoint.clone());
    let hostname_override = params.get("kiri.hostname").cloned();
    let lan_iface = params.get("kiri.lan_iface").cloned();
    let lan_ip = params.get("kiri.lan_ip").cloned();

    Some(FleetBootstrap {
        controller_url,
        ca_fingerprint,
        join_token,
        labels,
        mesh_port: if mesh_port == 0 { 51820 } else { mesh_port },
        endpoint,
        hostname_override,
        lan_iface,
        lan_ip,
    })
}

/// Parses an `https://host:port` URL into `(host, port, host_port_addr)`.
pub fn parse_controller_url(url: &str) -> Result<(String, u16, String), String> {
    let trimmed = url.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| format!("fleet controller URL must use https:// (got '{url}')"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return Err(format!("empty host in fleet controller URL '{url}'"));
    }
    if let Some((h, p)) = authority.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Ok((h.to_string(), port, format!("{h}:{port}")));
    }
    Ok((authority.to_string(), 443, format!("{authority}:443")))
}

/// Persistent machine identity stored under `<store_root>/fleet/`.
#[derive(Debug, Clone)]
pub struct MachineIdentity {
    pub machine_id: String,
    pub wg_private_key: [u8; 32],
    pub wg_public_key_b64: String,
    pub pairing_code: String,
}

pub fn load_or_init_identity(fleet_dir: &Path) -> Result<MachineIdentity, String> {
    fs::create_dir_all(fleet_dir).map_err(|e| format!("create {}: {e}", fleet_dir.display()))?;

    let id_path = fleet_dir.join("machine-id");
    let machine_id = match fs::read_to_string(&id_path) {
        Ok(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => {
            let derived = derive_machine_id()?;
            write_atomic_text(&id_path, &derived, false)?;
            derived
        }
    };

    let wg_path = fleet_dir.join("wg.key");
    let (wg_private_key, wg_public_key) = match fs::read_to_string(&wg_path) {
        Ok(b64) if !b64.trim().is_empty() => {
            let priv_key = x25519::decode_base64(b64.trim())?;
            let pub_key = x25519::public_key_from_private(priv_key);
            (priv_key, pub_key)
        }
        _ => {
            let (priv_key, pub_key) = x25519::generate_keypair()?;
            let encoded = x25519::encode_base64(&priv_key);
            write_atomic_text(&wg_path, &encoded, true)?;
            (priv_key, pub_key)
        }
    };

    let wg_public_key_b64 = x25519::encode_base64(&wg_public_key);
    let code = pairing_code(&machine_id, &wg_public_key_b64);

    Ok(MachineIdentity {
        machine_id,
        wg_private_key,
        wg_public_key_b64,
        pairing_code: code,
    })
}

fn derive_machine_id() -> Result<String, String> {
    if let Ok(raw) = fs::read_to_string("/sys/class/dmi/id/product_uuid") {
        let trimmed = raw.trim();
        let boring = trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("00000000-0000-0000-0000-000000000000")
            || trimmed.eq_ignore_ascii_case("ffffffff-ffff-ffff-ffff-ffffffffffff");
        if !boring {
            let digest = sha256_hex(trimmed.as_bytes());
            return Ok(format!("km-{}", &digest[..12]));
        }
    }
    let mut rnd = [0u8; 8];
    SystemRandom::new()
        .fill(&mut rnd)
        .map_err(|_| "CSPRNG failed generating machine-id".to_string())?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("km-{}", &hex[..12]))
}

fn write_atomic_text(path: &Path, content: &str, secret: bool) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(|e| format!("open {}: {e}", tmp.display()))?;
    f.write_all(content.as_bytes()).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    f.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Performs a strict CA-fingerprint-pinned HTTPS JSON POST to `kiri-fleetd`.
pub fn pinned_post_json<Req: Serialize, Resp: DeserializeOwned>(
    controller_url: &str,
    ca_fingerprint: &str,
    path: &str,
    payload: &Req,
) -> Result<(u16, Result<Resp, String>), String> {
    let (host, _port, addr_str) = parse_controller_url(controller_url)?;
    let cli_cfg = tls::client_config_pinned_ca_fingerprint(ca_fingerprint).map_err(|e| e.to_string())?;
    let sni = tls::server_name_from_addr(&addr_str).map_err(|e| e.to_string())?;

    let sock_addr: std::net::SocketAddr = std::net::ToSocketAddrs::to_socket_addrs(&addr_str)
        .map_err(|e| format!("resolve {addr_str}: {e}"))?
        .next()
        .ok_or_else(|| format!("no address resolved for {addr_str}"))?;
    let tcp = TcpStream::connect_timeout(&sock_addr, CONNECT_TIMEOUT)
        .map_err(|e| format!("connect {addr_str}: {e}"))?;
    let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));

    let conn = ClientConnection::new(cli_cfg, sni).map_err(|e| format!("TLS init: {e}"))?;
    let mut stream = StreamOwned::new(conn, tcp);

    let body = serde_json::to_vec(payload).map_err(|e| format!("serialize: {e}"))?;
    let req_head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req_head.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("TLS write {path}: {e}"))?;

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response from {path}"))?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing HTTP status from {path}"))?;

    if (200..300).contains(&status) {
        let parsed = serde_json::from_str::<Resp>(resp_body)
            .map_err(|e| format!("parse JSON from {path}: {e} (body={resp_body})"));
        Ok((status, parsed))
    } else {
        Ok((status, Err(resp_body.trim().to_string())))
    }
}

/// Converts wire [`MeshPeer`] entries into Linux kernel [`WgPeerConfig`] structs.
pub fn peers_to_wg_configs(peers: &[MeshPeer]) -> Vec<WgPeerConfig> {
    let mut out = Vec::with_capacity(peers.len());
    for peer in peers {
        let Ok(public_key) = x25519::decode_base64(&peer.wg_public_key) else {
            eprintln!("fleet: skipping peer {} with invalid WireGuard public key", peer.machine_id);
            continue;
        };
        let endpoint = peer
            .endpoint
            .as_deref()
            .and_then(|ep| ep.parse::<SocketAddrV4>().ok());
        let mut allowed_ips = Vec::new();
        for cidr in &peer.allowed_ips {
            if let Some((ip_s, pfx_s)) = cidr.split_once('/')
                && let (Ok(ip), Ok(pfx)) = (ip_s.parse::<Ipv4Addr>(), pfx_s.parse::<u8>())
            {
                allowed_ips.push((ip, pfx));
            }
        }
        if allowed_ips.is_empty()
            && let Ok(ip) = peer.mesh_ip.parse::<Ipv4Addr>()
        {
            allowed_ips.push((ip, 32));
        }
        out.push(WgPeerConfig {
            public_key,
            endpoint,
            allowed_ips,
            keepalive_secs: peer.keepalive_secs,
        });
    }
    out
}

/// Configures optional secondary backplane LAN NIC specified via `kiri.lan_iface` + `kiri.lan_ip`.
pub fn configure_optional_lan_nic(boot: &FleetBootstrap) {
    let (Some(iface), Some(cidr)) = (&boot.lan_iface, &boot.lan_ip) else {
        return;
    };
    let Some((ip_s, pfx_s)) = cidr.split_once('/') else {
        eprintln!("fleet: invalid kiri.lan_ip '{cidr}' (expected ip/prefix)");
        return;
    };
    let (Ok(ip), Ok(pfx)) = (ip_s.parse::<Ipv4Addr>(), pfx_s.parse::<u8>()) else {
        eprintln!("fleet: invalid kiri.lan_ip '{cidr}'");
        return;
    };
    match netlink::configure_ipv4_interface(iface, ip, pfx, None) {
        Ok(()) => eprintln!("fleet: configured backplane NIC {iface} at {ip}/{pfx}"),
        Err(e) => eprintln!("fleet: failed to configure {iface} at {ip}/{pfx}: {e}"),
    }
}

/// Spawns the background Kiri Link + Kiri Mesh agent thread for PID 1.
pub fn spawn_agent(
    boot: FleetBootstrap,
    engine: Arc<Mutex<NodeEngine>>,
    hud: Arc<Mutex<Option<FleetHudState>>>,
) {
    std::thread::spawn(move || {
        configure_optional_lan_nic(&boot);

        let store_root = { engine.lock().unwrap().store_root.clone() };
        let fleet_dir = store_root.join("fleet");
        let identity = match load_or_init_identity(&fleet_dir) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("fleet: failed to initialize machine identity: {e}");
                return;
            }
        };

        // Update hostname if cmdline override was passed (lets 2 VMs share 1 generic initramfs).
        let active_hostname = if let Some(h) = &boot.hostname_override {
            let mut guard = engine.lock().unwrap();
            guard.config.node.hostname = h.clone();
            guard.persist_config();
            #[cfg(target_os = "linux")]
            {
                let _ = std::fs::write("/proc/sys/kernel/hostname", format!("{h}\n"));
            }
            h.clone()
        } else {
            engine.lock().unwrap().config.node.hostname.clone()
        };

        // Ensure unique /etc/machine-id (32 hex chars) and /etc/hosts so k3s/kubelet/containerd
        // identify each Kiri Machine uniquely even when booted from an identical zero-PKI image.
        #[cfg(target_os = "linux")]
        {
            let mid = &sha256_hex(identity.machine_id.as_bytes())[..32];
            let _ = std::fs::create_dir_all("/etc");
            let _ = std::fs::write("/etc/machine-id", format!("{mid}\n"));
            let _ = std::fs::write(
                "/etc/hosts",
                format!("127.0.0.1 localhost {active_hostname}\n::1 localhost\n"),
            );
        }
        let _ = active_hostname;

        {
            let mut h = hud.lock().unwrap();
            *h = Some(FleetHudState {
                controller: boot.controller_url.clone(),
                machine_id: identity.machine_id.clone(),
                pairing_code: identity.pairing_code.clone(),
                ..Default::default()
            });
        }

        eprintln!(
            "fleet: Kiri Link starting (machine={}, pairing_code={}, controller={})",
            identity.machine_id, identity.pairing_code, boot.controller_url
        );

        let token_path = fleet_dir.join("machine.token");
        let rev_path = fleet_dir.join("applied-rev");
        let mesh_ip_path = fleet_dir.join("mesh-ip");

        let mut machine_token = fs::read_to_string(&token_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut applied_fleet_rev: u64 = fs::read_to_string(&rev_path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let mut last_mesh_ip: Option<String> = fs::read_to_string(&mesh_ip_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut last_peers: Option<Vec<MeshPeer>> = None;
        let mut last_staged_upgrade: Option<String> = None;
        let mut last_flash_failure: Option<(String, Instant)> = None;
        let mut last_uncordon_try: Option<Instant> = None;
        let mut completed_etcd_action_id: Option<String> = None;
        let mut etcd_action_error: Option<String> = None;
        let mut observe_collector = {
            let cfg = engine.lock().unwrap().config.observe.clone();
            ObserveCollector::new(cfg)
        };
        let flashed_marker = fleet_dir.join("flashed-upgrade");
        let failed_marker = fleet_dir.join("failed-upgrade");
        let drained_marker = fleet_dir.join("drained-for-upgrade");

        // A bundle flashed before the last reboot that came back rolled back is not retried
        // automatically, or a broken release would flash and reboot the node forever.
        {
            let rolled_back = engine.lock().unwrap().ab.as_ref().is_some_and(|ab| ab.rolled_back_on_boot());
            if rolled_back && let Ok(img) = fs::read_to_string(&flashed_marker) {
                let img = img.trim().to_string();
                eprintln!("fleet: upgrade {img} rolled back on boot; it will not be flashed again automatically");
                let _ = write_atomic_text(&failed_marker, &img, false);
            }
            let _ = fs::remove_file(&flashed_marker);
        }

        // If already joined from a prior boot, bring wg0 up right away before first sync.
        if let Some(ip_str) = &last_mesh_ip
            && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
        {
            let _ = netlink::configure_wireguard_mesh(
                WG_IFACE,
                &identity.wg_private_key,
                boot.mesh_port,
                ip,
                16,
                &[],
            );
        }

        loop {
            let lan_ip = current_lan_ip(&boot);
            let reported_endpoint = boot
                .endpoint
                .clone()
                .or_else(|| lan_ip.as_ref().map(|ip| format!("{ip}:{}", boot.mesh_port)));

            if machine_token.is_none() {
                let Some(join_token) = boot.join_token.clone() else {
                    eprintln!("fleet: no machine.token and no kiri.join token configured; retrying in 5s");
                    std::thread::sleep(Duration::from_secs(5));
                    continue;
                };
                let status = { engine.lock().unwrap().status() };
                let req = MachineJoinRequest {
                    machine_id: identity.machine_id.clone(),
                    join_token,
                    hostname: status.hostname.clone(),
                    arch: status.telemetry.arch.clone(),
                    kernel_version: status.telemetry.kernel_version.clone(),
                    os_image: status.image.clone(),
                    active_slot: status.active_slot,
                    cpu_cores: status.telemetry.cpu_cores,
                    mem_total_kib: status.telemetry.mem_total_kib,
                    mem_available_kib: status.telemetry.mem_available_kib,
                    wg_public_key: identity.wg_public_key_b64.clone(),
                    wg_listen_port: boot.mesh_port,
                    lan_ip: lan_ip.clone(),
                    reported_endpoint: reported_endpoint.clone(),
                    labels: boot.labels.clone(),
                };

                match pinned_post_json::<_, MachineJoinResponse>(
                    &boot.controller_url,
                    &boot.ca_fingerprint,
                    "/v1/machines/join",
                    &req,
                ) {
                    Ok((_, Ok(resp))) => {
                        let _ = write_atomic_text(&token_path, &resp.machine_token, true);
                        let _ = write_atomic_text(&mesh_ip_path, &resp.mesh_ip, false);
                        machine_token = Some(resp.machine_token.clone());
                        last_mesh_ip = Some(resp.mesh_ip.clone());

                        // Hot-install Fleet-signed per-machine mTLS cert into live :7443 listener.
                        let (live_tls, pki_dir) = {
                            let guard = engine.lock().unwrap();
                            (guard.live_tls.clone(), guard.pki_persist_dir.clone())
                        };
                        if let Some(live) = live_tls {
                            let res = if let Some(dir) = pki_dir {
                                live.persist_and_rotate(
                                    &dir,
                                    Some(&resp.ca_cert_pem),
                                    &resp.node_cert_pem,
                                    &resp.node_key_pem,
                                )
                            } else {
                                live.rotate_from_pem(&resp.ca_cert_pem, &resp.node_cert_pem, &resp.node_key_pem)
                            };
                            match res {
                                Ok(()) => eprintln!("fleet: installed Fleet-signed mTLS cert (mesh_ip={})", resp.mesh_ip),
                                Err(e) => eprintln!("fleet: failed to install Fleet mTLS cert: {e}"),
                            }
                        }

                        if let Ok(ip) = resp.mesh_ip.parse::<Ipv4Addr>() {
                            match netlink::configure_wireguard_mesh(
                                WG_IFACE,
                                &identity.wg_private_key,
                                boot.mesh_port,
                                ip,
                                resp.mesh_prefix,
                                &[],
                            ) {
                                Ok(()) => eprintln!("fleet: wg0 up at {ip}/{} (port {})", resp.mesh_prefix, boot.mesh_port),
                                Err(e) => eprintln!("fleet: wg0 setup warning: {e}"),
                            }
                        }

                        if let Some(h) = hud.lock().unwrap().as_mut() {
                            h.approved = resp.approved;
                            h.mesh_ip = Some(resp.mesh_ip.clone());
                            h.last_error = None;
                        }
                        eprintln!(
                            "fleet: joined {} (pairing_code={}, approved={}, mesh={})",
                            boot.controller_url, resp.pairing_code, resp.approved, resp.mesh_ip
                        );
                    }
                    Ok((code, Err(msg))) => {
                        eprintln!("fleet: join rejected (HTTP {code}): {msg}");
                        if let Some(h) = hud.lock().unwrap().as_mut() {
                            h.last_error = Some(format!("join HTTP {code}: {msg}"));
                        }
                        std::thread::sleep(Duration::from_secs(3));
                        continue;
                    }
                    Err(e) => {
                        eprintln!("fleet: join transport/TLS error: {e}");
                        if let Some(h) = hud.lock().unwrap().as_mut() {
                            h.last_error = Some(e);
                        }
                        std::thread::sleep(Duration::from_secs(3));
                        continue;
                    }
                }
            }

            // Periodic sync loop: report telemetry, live Kiri CRI containers, WireGuard traffic, and logs.
            let mtok = machine_token.clone().unwrap_or_default();
            let (status, rolled_back_on_boot, kubeconfig_pem, logs, etcd_snapshots, observe_cfg) = {
                let mut guard = engine.lock().unwrap();
                let st = guard.status();
                let rb = guard.ab.as_ref().is_some_and(|ab| ab.rolled_back_on_boot());
                let kc = guard.k3s.read_kubeconfig().ok();
                let snaps = guard.k3s.list_etcd_snapshots();
                let obs_cfg = guard.config.observe.clone();
                let mut logs = BTreeMap::new();
                if let Ok(lines) = guard.k3s.read_logs(80)
                    && !lines.is_empty()
                {
                    logs.insert("kubernetes".into(), lines);
                }
                if let Ok(lines) = guard.k3s.read_cri_logs(80)
                    && !lines.is_empty()
                {
                    logs.insert("kiri-cri".into(), lines);
                }
                (st, rb, kc, logs, snaps, obs_cfg)
            };
            let (wg_rx_bytes, wg_tx_bytes) = read_wg_traffic();
            let wg_peers = last_peers.as_ref().map_or(0, Vec::len);
            let containers = read_kiri_cri_containers(&store_root);

            observe_collector.update_config(observe_cfg);
            let running_containers = containers.iter().filter(|c| c.state == "running").count()
                + status
                    .workloads
                    .iter()
                    .filter(|w| w.kind == "container" && w.state == "running")
                    .count();
            let observe = if observe_collector.config().enabled {
                Some(observe_collector.collect(
                    &status.hostname,
                    &identity.machine_id,
                    &status,
                    wg_rx_bytes,
                    wg_tx_bytes,
                    running_containers,
                ))
            } else {
                None
            };

            let sync_req = MachineSyncRequest {
                machine_id: identity.machine_id.clone(),
                machine_token: mtok,
                status,
                lan_ip,
                wg_listen_port: boot.mesh_port,
                reported_endpoint,
                applied_fleet_rev,
                rolled_back_on_boot,
                kubeconfig_pem,
                wg_rx_bytes,
                wg_tx_bytes,
                wg_peers,
                containers,
                logs,
                etcd_snapshots,
                completed_etcd_action_id: completed_etcd_action_id.take(),
                etcd_action_error: etcd_action_error.take(),
                observe,
            };

            match pinned_post_json::<_, MachineSyncResponse>(
                &boot.controller_url,
                &boot.ca_fingerprint,
                "/v1/machines/sync",
                &sync_req,
            ) {
                Ok((_, Ok(resp))) => {
                    if resp.revoked {
                        eprintln!("fleet: machine revoked by controller; stripping all wg0 peers");
                        if let Some(ip_str) = &last_mesh_ip
                            && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
                        {
                            let _ = netlink::configure_wireguard_mesh(
                                WG_IFACE,
                                &identity.wg_private_key,
                                boot.mesh_port,
                                ip,
                                resp.mesh_prefix,
                                &[],
                            );
                        }
                        last_peers = Some(Vec::new());
                        if let Some(h) = hud.lock().unwrap().as_mut() {
                            h.revoked = true;
                            h.approved = false;
                            h.peer_count = 0;
                        }
                        std::thread::sleep(Duration::from_secs(5));
                        continue;
                    }

                    // Hot-update WireGuard wg0 peer table whenever membership or endpoints change.
                    let ip_changed = last_mesh_ip.as_deref() != Some(resp.mesh_ip.as_str());
                    let peers_changed = last_peers.as_ref() != Some(&resp.peers);
                    if (ip_changed || peers_changed)
                        && let Ok(ip) = resp.mesh_ip.parse::<Ipv4Addr>()
                    {
                        let wg_peers = peers_to_wg_configs(&resp.peers);
                        match netlink::configure_wireguard_mesh(
                            WG_IFACE,
                            &identity.wg_private_key,
                            boot.mesh_port,
                            ip,
                            resp.mesh_prefix,
                            &wg_peers,
                        ) {
                            Ok(()) => {
                                eprintln!(
                                    "fleet: wg0 synced at {ip}/{} ({} peer(s))",
                                    resp.mesh_prefix,
                                    wg_peers.len()
                                );
                                let _ = write_atomic_text(&mesh_ip_path, &resp.mesh_ip, false);
                                last_mesh_ip = Some(resp.mesh_ip.clone());
                                last_peers = Some(resp.peers.clone());
                            }
                            Err(e) => eprintln!("fleet: wg0 peer sync error: {e}"),
                        }
                    }

                    // Apply new Kiri Config strictly when desired_config_rev > applied_fleet_rev (anti-rollback).
                    if resp.approved
                        && resp.desired_config_rev > applied_fleet_rev
                        && let Some(mut desired) = resp.desired_config
                    {
                        // Pre-download k3s outside the engine mutex so mTLS stays responsive.
                        if desired.workloads.kubernetes.enabled {
                            let ver = desired
                                .workloads
                                .kubernetes
                                .version
                                .as_deref()
                                .unwrap_or(k3s::DEFAULT_K3S_VERSION);
                            if let Err(e) = k3s::prepare_binary(&store_root, ver) {
                                eprintln!("fleet: k3s pre-download warning: {e}");
                            }
                        }
                        // Preserve our active node hostname if desired didn't explicitly rename.
                        if desired.node.hostname.trim().is_empty() {
                            desired.node.hostname = engine.lock().unwrap().config.node.hostname.clone();
                        }
                        let apply_resp = {
                            let mut guard = engine.lock().unwrap();
                            guard.handle_as(
                                ClientRole::Admin,
                                "kiri-fleetd",
                                Request::ApplyConfig {
                                    desired,
                                    dry_run: false,
                                },
                            )
                        };
                        match apply_resp {
                            kiri_node_proto::Response::Applied { revision, diff, .. } => {
                                applied_fleet_rev = resp.desired_config_rev;
                                let _ = write_atomic_text(&rev_path, &applied_fleet_rev.to_string(), false);
                                eprintln!(
                                    "fleet: applied Kiri Config (fleet_rev={applied_fleet_rev}, node_rev={revision})"
                                );
                                let updated_observe = engine.lock().unwrap().config.observe.clone();
                                observe_collector.update_config(updated_observe);
                                // Confirm non-upgrade config transactions immediately since the fleet
                                // agent applied them over a healthy live control-plane connection.
                                if diff.rollback_armed && !diff.reboot_required {
                                    let mut guard = engine.lock().unwrap();
                                    let _ = guard.handle_as(
                                        ClientRole::Admin,
                                        "kiri-fleetd",
                                        Request::ConfirmTransaction,
                                    );
                                }
                            }
                            other => eprintln!("fleet: failed applying Kiri Config: {other:?}"),
                        }
                    }

                    // Stage canary upgrade if requested by controller.
                    if resp.approved
                        && let Some(target_img) = resp.desired_upgrade
                        && last_staged_upgrade.as_deref() != Some(target_img.as_str())
                    {
                        if let Some(artifact) = resp.desired_upgrade_artifact {
                            let running = engine.lock().unwrap().config.node.image.clone();
                            let failed_before = fs::read_to_string(&failed_marker).is_ok_and(|s| s.trim() == target_img);
                            let backing_off = last_flash_failure
                                .as_ref()
                                .is_some_and(|(img, at)| *img == target_img && at.elapsed() < FLASH_RETRY);
                            if running == target_img || running == artifact.image {
                                last_staged_upgrade = Some(target_img);
                            } else if failed_before {
                                if last_flash_failure.as_ref().is_none_or(|(img, _)| *img != target_img) {
                                    eprintln!("fleet: not flashing {target_img}: it rolled back on this machine before");
                                    last_flash_failure = Some((target_img.clone(), Instant::now()));
                                }
                            } else if !backing_off {
                                let ctx = FlashContext {
                                    controller_url: &boot.controller_url,
                                    ca_fingerprint: &boot.ca_fingerprint,
                                    machine_id: &identity.machine_id,
                                    machine_token: machine_token.as_deref().unwrap_or_default(),
                                };
                                match flash_release_bundle(&ctx, &engine, &artifact, &target_img) {
                                    Ok(slot) => {
                                        let _ = write_atomic_text(&flashed_marker, &target_img, false);
                                        last_staged_upgrade = Some(target_img.clone());
                                        last_flash_failure = None;
                                        if resp.drain_before_reboot {
                                            let host = engine.lock().unwrap().config.node.hostname.clone();
                                            // Persist marker before cordoning so even a timeout or transient
                                            // API error during cordon/drain guarantees automatic uncordon
                                            // after reboot. Only remove it if k3s is not installed on this node.
                                            let _ = write_atomic_text(&drained_marker, &host, false);
                                            if drain_node(&store_root, &host) == DrainOutcome::Skipped {
                                                let _ = fs::remove_file(&drained_marker);
                                            }
                                        }
                                        eprintln!(
                                            "[fleet] flashed real A/B bundle {target_img} (sha256={}) into slot {}, switching GRUB and rebooting",
                                            &artifact.sha256.to_ascii_lowercase()[..artifact.sha256.len().min(12)],
                                            ab::slot_letter(slot)
                                        );
                                        reboot_into_new_slot();
                                    }
                                    Err(e) => {
                                        eprintln!("fleet: flashing {target_img} failed: {e} (retry in {}s)", FLASH_RETRY.as_secs());
                                        if let Some(h) = hud.lock().unwrap().as_mut() {
                                            h.last_error = Some(format!("upgrade {target_img}: {e}"));
                                        }
                                        last_flash_failure = Some((target_img, Instant::now()));
                                    }
                                }
                            }
                        } else {
                            // No release artifact: metadata-only canary staging, no reboot.
                            let stg = {
                                let mut guard = engine.lock().unwrap();
                                guard.handle_as(
                                    ClientRole::Admin,
                                    "kiri-fleetd",
                                    Request::StageUpgrade {
                                        oci_ref: target_img.clone(),
                                    },
                                )
                            };
                            eprintln!("fleet: staged canary upgrade {target_img}: {stg:?}");
                            last_staged_upgrade = Some(target_img);
                        }
                    }

                    // Confirm trial slot when controller verifies health.
                    if resp.approved && resp.confirm_trial {
                        let mut guard = engine.lock().unwrap();
                        if matches!(guard.boot_state, kiri_node_proto::BootState::Trial { .. }) {
                            let _ = guard.handle_as(
                                ClientRole::Admin,
                                "kiri-fleetd",
                                Request::ConfirmTransaction,
                            );
                            eprintln!("fleet: confirmed trial slot on controller signal");
                        }
                    }

                    // Execute controller-dispatched embedded etcd management actions (backup/restore/member drain).
                    if resp.approved
                        && let Some(action) = resp.pending_etcd_action
                    {
                        let req_id = action.request_id().to_string();
                        let node_req = match action {
                            kiri_node_proto::fleet::EtcdClusterAction::Snapshot { name, .. } => {
                                Request::EtcdSnapshot { name }
                            }
                            kiri_node_proto::fleet::EtcdClusterAction::Restore { snapshot, .. } => {
                                Request::EtcdRestore { snapshot }
                            }
                            kiri_node_proto::fleet::EtcdClusterAction::RemoveMember { node_name, .. } => {
                                Request::EtcdRemoveMember { node_name }
                            }
                        };
                        let res = {
                            let mut guard = engine.lock().unwrap();
                            guard.handle_as(ClientRole::Admin, "kiri-fleetd", node_req)
                        };
                        match res {
                            kiri_node_proto::Response::Error { message } => {
                                eprintln!("fleet: etcd action {req_id} failed: {message}");
                                completed_etcd_action_id = Some(req_id);
                                etcd_action_error = Some(message);
                            }
                            other => {
                                eprintln!("fleet: etcd action {req_id} succeeded: {other:?}");
                                completed_etcd_action_id = Some(req_id);
                                etcd_action_error = None;
                            }
                        }
                    }

                    // A node drained for an upgrade goes back into scheduling once it is no longer
                    // on trial (confirmed, or rolled back). Retried every 5 s until k3s confirms
                    // the node is schedulable.
                    if drained_marker.exists()
                        && !matches!(engine.lock().unwrap().boot_state, kiri_node_proto::BootState::Trial { .. })
                        && last_uncordon_try.is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
                    {
                        last_uncordon_try = Some(Instant::now());
                        let host = fs::read_to_string(&drained_marker)
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| engine.lock().unwrap().config.node.hostname.clone());
                        if uncordon_node(&store_root, &host) {
                            let _ = fs::remove_file(&drained_marker);
                        }
                    }

                    if let Some(h) = hud.lock().unwrap().as_mut() {
                        h.approved = resp.approved;
                        h.revoked = false;
                        h.mesh_ip = Some(resp.mesh_ip);
                        h.peer_count = resp.peers.len();
                        h.cluster = resp.cluster_name;
                        h.last_error = None;
                    }
                }
                Ok((code, Err(msg))) => {
                    eprintln!("fleet: sync rejected (HTTP {code}): {msg}");
                    if let Some(h) = hud.lock().unwrap().as_mut() {
                        h.last_error = Some(format!("sync HTTP {code}"));
                    }
                }
                Err(e) => {
                    if let Some(h) = hud.lock().unwrap().as_mut() {
                        h.last_error = Some(e);
                    }
                }
            }

            std::thread::sleep(SYNC_INTERVAL);
        }
    });
}

/// Controller connection details used to download a release bundle.
struct FlashContext<'a> {
    controller_url: &'a str,
    ca_fingerprint: &'a str,
    machine_id: &'a str,
    machine_token: &'a str,
}

/// Full URL of a release bundle served by the controller. `bundle_path` must be a path on the
/// controller (`/v1/releases/...` or `v1/releases/...`); absolute URLs and `..` are refused, so a
/// response can never point the node at another host.
pub fn bundle_url(controller_url: &str, bundle_path: &str) -> Result<String, String> {
    let base = controller_url.trim().trim_end_matches('/');
    let path = bundle_path.trim();
    if path.is_empty() || path.contains("://") || path.starts_with("//") {
        return Err(format!("release bundle path {bundle_path:?} must be a path on the controller"));
    }
    if path.split(['/', '?', '#']).any(|seg| seg == "..") || path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("release bundle path {bundle_path:?} is not a clean path"));
    }
    let path = path.trim_start_matches('/');
    Ok(format!("{base}/{path}"))
}

/// Where to put the downloaded bundle: on `KIRI_BOOT` when it is mounted, else the state disk.
fn staging_path() -> PathBuf {
    if is_mount_point(BOOT_MOUNT) {
        PathBuf::from(BOOT_MOUNT).join("kiri/staging.tar.gz")
    } else {
        PathBuf::from("/var/lib/kiri/staging.tar.gz")
    }
}

fn is_mount_point(path: &str) -> bool {
    fs::read_to_string("/proc/mounts").is_ok_and(|m| m.lines().any(|l| l.split_whitespace().nth(1) == Some(path)))
}

/// Downloads a release bundle over the CA-pinned TLS connection to the controller, streaming it
/// to `dest` (via `dest.tmp`). Refuses bodies over [`BUNDLE_MAX_BYTES`] or a size that does not
/// match `expected_size` when the controller gave one.
fn download_bundle(ctx: &FlashContext<'_>, bundle_path: &str, expected_size: u64, dest: &Path) -> Result<u64, String> {
    let url = bundle_url(ctx.controller_url, bundle_path)?;
    let tls_cfg = tls::client_config_pinned_ca_fingerprint(ctx.ca_fingerprint).map_err(|e| e.to_string())?;
    let agent = ureq::AgentBuilder::new()
        .tls_config(tls_cfg)
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout_read(Duration::from_secs(60))
        .build();
    let resp = agent
        .get(&url)
        .set("Authorization", &format!("Bearer {}", ctx.machine_token))
        .set("X-Kiri-Machine-Id", ctx.machine_id)
        .call()
        .map_err(|e| format!("GET {url}: {e}"))?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let tmp = dest.with_extension("gz.tmp");
    let mut out = fs::File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    let mut reader = resp.into_reader().take(BUNDLE_MAX_BYTES + 1);
    let n = std::io::copy(&mut reader, &mut out).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("download {url}: {e}")
    })?;
    let size_err = if n > BUNDLE_MAX_BYTES {
        Some(format!("bundle is larger than {BUNDLE_MAX_BYTES} bytes"))
    } else if expected_size > 0 && n != expected_size {
        Some(format!("bundle is {n} bytes, controller announced {expected_size}"))
    } else {
        None
    };
    if let Some(e) = size_err {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    out.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    drop(out);
    fs::rename(&tmp, dest).map_err(|e| format!("rename {}: {e}", dest.display()))?;
    Ok(n)
}

/// Default path inside the initramfs or `/etc/kiri` holding pinned Ed25519 release public keys.
const RELEASE_KEYS_FILE: &str = "/etc/kiri/release-keys.pub";

/// Collects pinned Ed25519 release signing public keys from `NodeConfig`, an optional
/// `/etc/kiri/release-keys.pub` file, and kernel cmdline (`kiri.release_pubkey=...`).
pub fn collect_trusted_release_keys(
    cfg_keys: &[String],
    key_file: Option<&Path>,
    cmdline: &str,
) -> Result<Vec<[u8; 32]>, String> {
    let mut keys = Vec::new();
    for raw in cfg_keys {
        let pk = kiri_node_proto::signing::parse_public_key(raw)
            .map_err(|e| format!("invalid security.release_signing_keys entry: {e}"))?;
        if !keys.contains(&pk) {
            keys.push(pk);
        }
    }
    if let Some(path) = key_file
        && let Ok(text) = fs::read_to_string(path)
    {
        let parsed = kiri_node_proto::signing::parse_public_keys_text(&text)
            .map_err(|e| format!("invalid release key file {}: {e}", path.display()))?;
        for pk in parsed {
            if !keys.contains(&pk) {
                keys.push(pk);
            }
        }
    }
    let params = parse_cmdline_params(cmdline);
    if let Some(val) = params.get("kiri.release_pubkey") {
        for part in val.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pk = kiri_node_proto::signing::parse_public_key(trimmed)
                .map_err(|e| format!("invalid kiri.release_pubkey cmdline entry: {e}"))?;
            if !keys.contains(&pk) {
                keys.push(pk);
            }
        }
    }
    Ok(keys)
}

/// Enforces the Ed25519 release bundle signature policy on a downloaded bundle file.
///
/// Returns `Ok(Some(key_id))` when verified against a trusted key, `Ok(None)` when no signing
/// policy is enforced (no pinned keys and `require_signed == false`), or `Err` on rejection.
pub fn enforce_artifact_signature(
    trusted_keys: &[[u8; 32]],
    require_signed: bool,
    bundle_path: &Path,
    artifact: &ReleaseArtifact,
) -> Result<Option<String>, String> {
    let enforce = require_signed || !trusted_keys.is_empty();
    if !enforce {
        if artifact.signature_ed25519.is_some() {
            eprintln!("fleet: release bundle carries an Ed25519 signature, but no trusted release key is pinned on this node");
        }
        return Ok(None);
    }
    if trusted_keys.is_empty() {
        return Err("refusing upgrade: require_signed_releases is enabled but no trusted Ed25519 public key is pinned".into());
    }
    let Some(sig) = artifact.signature_ed25519.as_deref() else {
        return Err(format!(
            "refusing unsigned release bundle {} ({}): node pins {} trusted Ed25519 release key(s)",
            artifact.image,
            artifact.arch,
            trusted_keys.len()
        ));
    };
    let key_id = kiri_node_proto::signing::verify_release_bundle_file(
        trusted_keys,
        bundle_path,
        &artifact.image,
        &artifact.arch,
        &artifact.sha256,
        artifact.size_bytes,
        sig,
    )
    .map_err(|e| format!("refusing release bundle {} ({}): {e}", artifact.image, artifact.arch))?;
    Ok(Some(key_id))
}

/// Downloads, verifies and unpacks `artifact` into the inactive slot, stages the A/B trial and
/// points GRUB at the new slot (current slot as fallback). Returns the slot that was flashed.
///
/// The trial metadata is written before grub.cfg, so a failure in between can only leave GRUB on
/// the old slot (which the boot watchdog treats as a rollback), never the reverse.
fn flash_release_bundle(
    ctx: &FlashContext<'_>,
    engine: &Arc<Mutex<NodeEngine>>,
    artifact: &ReleaseArtifact,
    target_img: &str,
) -> Result<Slot, String> {
    let (boot_dir, current, cfg_keys, require_signed) = {
        let guard = engine.lock().unwrap();
        let (bd, slot) = match guard.ab.as_ref() {
            Some(ab) => (ab.boot_dir().to_path_buf(), ab.active_slot()),
            None => (PathBuf::from(BOOT_MOUNT), guard.active_slot),
        };
        (
            bd,
            slot,
            guard.config.security.release_signing_keys.clone(),
            guard.config.security.require_signed_releases,
        )
    };
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let trusted_keys = collect_trusted_release_keys(&cfg_keys, Some(Path::new(RELEASE_KEYS_FILE)), &cmdline)?;
    let target = current.other();
    if std::process::id() == 1 {
        let mounted = fs::read_to_string("/proc/mounts")
            .map(|m| m.lines().any(|l| l.split_whitespace().nth(1) == Some(BOOT_MOUNT)))
            .unwrap_or(false);
        if boot_dir != Path::new(BOOT_MOUNT) || !mounted {
            return Err(format!(
                "refusing to flash real A/B bundle: {} is not a mounted KIRI_BOOT partition (boot_dir={})",
                BOOT_MOUNT,
                boot_dir.display()
            ));
        }
    }
    let staging = staging_path();
    eprintln!(
        "fleet: downloading release bundle {} ({} bytes, arch {}) to {}",
        artifact.bundle_path,
        artifact.size_bytes,
        artifact.arch,
        staging.display()
    );
    let result = (|| {
        let bytes = download_bundle(ctx, &artifact.bundle_path, artifact.size_bytes, &staging)?;
        match enforce_artifact_signature(&trusted_keys, require_signed, &staging, artifact) {
            Ok(Some(kid)) => {
                eprintln!(
                    "fleet: verified Ed25519 release signature (key_id={kid}) for {} ({})",
                    artifact.image, artifact.arch
                );
                engine.lock().unwrap().append_audit(&format!(
                    "UPGRADE_SIG_VERIFIED image={:?} arch={:?} key_id={kid}",
                    artifact.image, artifact.arch
                ));
            }
            Ok(None) => {}
            Err(e) => {
                engine.lock().unwrap().append_audit(&format!(
                    "UPGRADE_SIG_REJECTED image={:?} arch={:?} reason={e:?}",
                    artifact.image, artifact.arch
                ));
                return Err(e);
            }
        }
        eprintln!("fleet: downloaded {bytes} bytes, verifying SHA-256 and unpacking into slot {}", ab::slot_letter(target));
        let report = ab::install_bundle_to_slot(&boot_dir, target, &staging, &artifact.sha256)?;
        eprintln!(
            "fleet: slot {} now holds {} ({})",
            ab::slot_letter(target),
            report.files.join(", "),
            report.os_version.as_deref().unwrap_or("no os-version")
        );
        Ok::<_, String>(report)
    })();
    let _ = fs::remove_file(&staging);
    let report = result?;

    let staged_slot = {
        let mut guard = engine.lock().unwrap();
        let resp = guard.handle_as(ClientRole::Admin, "kiri-fleetd", Request::StageUpgrade { oci_ref: target_img.to_string() });
        eprintln!("fleet: staged A/B trial for {target_img}: {resp:?}");
        let ab = guard.ab.as_mut().ok_or("A/B manager is not running")?;
        if !ab.is_trial() || ab.active_slot() != target {
            return Err(format!("A/B trial was not staged on slot {}", ab::slot_letter(target)));
        }
        ab.record_bundle_digest(target, &report.sha256)?;
        target
    };

    if let Err(e) = ab::write_grub_slot_config(&boot_dir, staged_slot, current, "") {
        let mut guard = engine.lock().unwrap();
        if let Some(ab) = guard.ab.as_mut() {
            let _ = ab.rollback();
        }
        return Err(format!("switch GRUB to slot {}: {e}", ab::slot_letter(staged_slot)));
    }
    Ok(staged_slot)
}

/// Syncs and restarts the machine into the new slot. Only under PID 1, and not when
/// `KIRI_AUTO_REBOOT` is `0`, `false` or `no`.
fn reboot_into_new_slot() {
    let disabled = std::env::var("KIRI_AUTO_REBOOT").is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"));
    if std::process::id() != 1 || disabled {
        eprintln!("fleet: auto-reboot skipped (not PID 1 or KIRI_AUTO_REBOOT disabled); reboot to boot the new slot");
    } else {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: sync(2) takes no arguments; RB_AUTOBOOT is a valid reboot(2) command for PID 1.
            unsafe {
                libc::sync();
                libc::reboot(libc::RB_AUTOBOOT);
            }
            eprintln!("fleet: reboot failed: {}", std::io::Error::last_os_error());
        }
    }
}

/// `k3s` binary to run `kubectl` through: `/usr/local/bin/k3s`, `/var/lib/kiri/bin/k3s`, or the
/// newest cached `k3s-<version>` under `<store_root>/bin`.
fn k3s_binary(store_root: &Path) -> Option<PathBuf> {
    for p in ["/usr/local/bin/k3s", "/var/lib/kiri/bin/k3s"] {
        if Path::new(p).is_file() {
            return Some(PathBuf::from(p));
        }
    }
    let mut cached: Vec<PathBuf> = fs::read_dir(store_root.join("bin"))
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            name.starts_with("k3s-") && !name.ends_with(".tmp") && p.is_file()
        })
        .collect();
    cached.sort();
    cached.pop()
}

/// Runs `k3s kubectl --kubeconfig <cfg> <args>` with a hard timeout. Returns `None` when k3s or a
/// kubeconfig is missing, else `Some(Ok(stdout))` or `Some(Err(reason))`.
fn kubectl(store_root: &Path, args: &[&str]) -> Option<Result<String, String>> {
    let kubeconfig = KUBECONFIGS.iter().find(|p| Path::new(p).is_file())?;
    let bin = k3s_binary(store_root)?;
    let mut cmd = std::process::Command::new(&bin);
    cmd.arg("kubectl").arg("--kubeconfig").arg(kubeconfig).args(args);
    cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Some(Err(format!("spawn {}: {e}", bin.display()))),
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() >= KUBECTL_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Some(Err(format!("timed out after {}s", KUBECTL_TIMEOUT.as_secs())));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(e) => return Some(Err(e.to_string())),
        }
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => return Some(Err(e.to_string())),
    };
    if out.status.success() {
        Some(Ok(String::from_utf8_lossy(&out.stdout).trim().to_string()))
    } else {
        Some(Err(String::from_utf8_lossy(&out.stderr).trim().to_string()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrainOutcome {
    /// No k3s binary or kubeconfig on this node (e.g. standalone container host).
    Skipped,
    /// `kubectl cordon` succeeded (and drain was attempted).
    Cordoned,
    /// `kubectl cordon` returned an error or timed out; the API server may still have applied
    /// the cordon patch, so the caller MUST retain the drain marker for post-reboot uncordon.
    AttemptedError,
}

/// Best-effort `cordon` + `drain` before an upgrade reboot.
fn drain_node(store_root: &Path, host: &str) -> DrainOutcome {
    match kubectl(store_root, &["cordon", host]) {
        None => {
            eprintln!("fleet: drain skipped: no k3s kubeconfig or binary on this node");
            DrainOutcome::Skipped
        }
        Some(Err(e)) => {
            eprintln!("fleet: cordon {host} failed (keeping uncordon marker as safeguard): {e}");
            DrainOutcome::AttemptedError
        }
        Some(Ok(out)) => {
            eprintln!("fleet: {out}");
            match kubectl(
                store_root,
                &["drain", host, "--ignore-daemonsets", "--delete-emptydir-data", "--force", "--timeout=45s"],
            ) {
                Some(Ok(_)) => eprintln!("fleet: drained {host} before reboot"),
                Some(Err(e)) => eprintln!("fleet: drain {host} incomplete, rebooting anyway: {e}"),
                None => {}
            }
            DrainOutcome::Cordoned
        }
    }
}

/// Best-effort `uncordon`. Returns `true` only once `kubectl uncordon` succeeds AND the node
/// object reports schedulable (`spec.unschedulable != true`), ensuring a node drained before an
/// A/B reboot is never stranded `SchedulingDisabled`.
fn uncordon_node(store_root: &Path, host: &str) -> bool {
    match kubectl(store_root, &["uncordon", host]) {
        None => {
            eprintln!("fleet: uncordon {host} waiting for k3s kubeconfig");
            false
        }
        Some(Ok(out)) => {
            eprintln!("fleet: {out}");
            match kubectl(store_root, &["get", "node", host, "-o", "jsonpath={.spec.unschedulable}"]) {
                Some(Ok(val)) if val.trim() == "true" => {
                    eprintln!("fleet: {host} still reports spec.unschedulable=true after uncordon; will retry");
                    false
                }
                Some(Ok(_)) => true,
                Some(Err(e)) => {
                    eprintln!("fleet: verify schedulable state for {host} failed: {e}; will retry");
                    false
                }
                None => false,
            }
        }
        Some(Err(e)) => {
            eprintln!("fleet: uncordon {host} not done yet: {e}");
            false
        }
    }
}

fn current_lan_ip(boot: &FleetBootstrap) -> Option<String> {
    if let Some(cidr) = &boot.lan_ip
        && let Some((ip, _)) = cidr.split_once('/')
    {
        return Some(ip.to_string());
    }
    #[cfg(target_os = "linux")]
    {
        console::detect_primary_ipv4().map(|ip| ip.to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn read_wg_traffic() -> (u64, u64) {
    let rx = fs::read_to_string(format!("/sys/class/net/{WG_IFACE}/statistics/rx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let tx = fs::read_to_string(format!("/sys/class/net/{WG_IFACE}/statistics/tx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    (rx, tx)
}

#[derive(serde::Deserialize)]
struct CriPodEntry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    ip: String,
}

#[derive(serde::Deserialize)]
struct CriCtrEntry {
    #[serde(default)]
    id: String,
    #[serde(default)]
    pod: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    image: String,
    #[serde(default)]
    state: i32,
    #[serde(default)]
    started: i64,
}

#[derive(serde::Deserialize)]
struct CriStoreSnapshot {
    #[serde(default)]
    pods: BTreeMap<String, CriPodEntry>,
    #[serde(default)]
    containers: BTreeMap<String, CriCtrEntry>,
}

fn parse_kiri_cri_json(raw: &str) -> Vec<MachineContainer> {
    let Ok(snap) = serde_json::from_str::<CriStoreSnapshot>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(snap.containers.len().min(200));
    for (key, ctr) in snap.containers {
        let pod = snap.pods.get(&ctr.pod);
        let state = match ctr.state {
            1 => "running",
            0 => "created",
            _ => "exited",
        };
        let full_id = if ctr.id.is_empty() { key } else { ctr.id };
        let short_id = full_id.chars().take(12).collect::<String>();
        let started_secs = if ctr.started > 1_000_000_000_000 {
            (ctr.started / 1_000_000_000) as u64
        } else if ctr.started > 0 {
            ctr.started as u64
        } else {
            0
        };
        out.push(MachineContainer {
            id: short_id,
            pod: pod.map(|p| p.name.clone()).unwrap_or_default(),
            name: ctr.name,
            namespace: pod.map(|p| p.namespace.clone()).unwrap_or_else(|| "default".into()),
            image: ctr.image,
            state: state.into(),
            ip: pod.map(|p| p.ip.clone()).unwrap_or_default(),
            started_epoch_secs: started_secs,
        });
    }
    out.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "running" => 0u8,
            "created" => 1,
            _ => 2,
        };
        rank(&a.state)
            .cmp(&rank(&b.state))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.pod.cmp(&b.pod))
            .then_with(|| a.name.cmp(&b.name))
    });
    out.truncate(200);
    out
}

fn read_kiri_cri_containers(store_root: &Path) -> Vec<MachineContainer> {
    let cri_json = store_root.join("kiri-daemon/.local/share/kiri/containerd/cri.json");
    match fs::read_to_string(cri_json) {
        Ok(raw) => parse_kiri_cri_json(&raw),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cmdline_fleet_params_and_labels() {
        let cmdline = "console=hvc0 kiri.fleet=https://10.0.2.2:8443 kiri.ca_fp=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa kiri.join=kjt_abc123 kiri.labels=site=ams,rack=2 kiri.hostname=node-a kiri.lan_iface=eth1 kiri.lan_ip=192.168.77.10/24";
        let cfg = NodeConfig::parse_toml(
            "schema = \"kiri.node/v1\"\n[node]\nhostname = \"generic\"\nimage = \"Kiri Linux 0.2.0\"\n",
        )
        .unwrap();
        let boot = detect_bootstrap_from(cmdline, &cfg).expect("boot detected");
        assert_eq!(boot.controller_url, "https://10.0.2.2:8443");
        assert_eq!(boot.ca_fingerprint.len(), 64);
        assert_eq!(boot.join_token.as_deref(), Some("kjt_abc123"));
        assert_eq!(boot.labels.get("site").map(String::as_str), Some("ams"));
        assert_eq!(boot.labels.get("rack").map(String::as_str), Some("2"));
        assert_eq!(boot.hostname_override.as_deref(), Some("node-a"));
        assert_eq!(boot.lan_iface.as_deref(), Some("eth1"));
        assert_eq!(boot.lan_ip.as_deref(), Some("192.168.77.10/24"));
    }

    #[test]
    fn bundle_url_joins_controller_and_path() {
        assert_eq!(
            bundle_url("https://10.0.2.2:8443/", "/v1/releases/0.2.1/amd64/bundle.tar.gz").unwrap(),
            "https://10.0.2.2:8443/v1/releases/0.2.1/amd64/bundle.tar.gz"
        );
        assert_eq!(bundle_url("https://fleet:8443", "v1/releases/x.tar.gz").unwrap(), "https://fleet:8443/v1/releases/x.tar.gz");
        assert!(bundle_url("https://fleet:8443", "https://evil.example/x.tar.gz").is_err());
        assert!(bundle_url("https://fleet:8443", "//evil.example/x.tar.gz").is_err());
        assert!(bundle_url("https://fleet:8443", "/v1/releases/../../etc/passwd").is_err());
        assert!(bundle_url("https://fleet:8443", "").is_err());
        assert!(bundle_url("https://fleet:8443", "/v1/a b").is_err());
    }

    #[test]
    fn staging_falls_back_to_state_disk_when_boot_is_not_mounted() {
        if !is_mount_point(BOOT_MOUNT) {
            assert_eq!(staging_path(), PathBuf::from("/var/lib/kiri/staging.tar.gz"));
        }
    }

    #[test]
    fn identity_persists_and_derives_consistent_pairing_code() {
        let dir = std::env::temp_dir().join(format!("kiri-fleet-id-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let id1 = load_or_init_identity(&dir).unwrap();
        let id2 = load_or_init_identity(&dir).unwrap();
        assert_eq!(id1.machine_id, id2.machine_id);
        assert_eq!(id1.wg_private_key, id2.wg_private_key);
        assert_eq!(id1.wg_public_key_b64, id2.wg_public_key_b64);
        assert_eq!(id1.pairing_code, id2.pairing_code);
        assert_eq!(id1.pairing_code.len(), 7);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn converts_mesh_peers_to_wg_configs() {
        let (_priv_k, pub_k) = x25519::generate_keypair().unwrap();
        let peers = vec![MeshPeer {
            machine_id: "km-b".into(),
            hostname: "node-b".into(),
            wg_public_key: x25519::encode_base64(&pub_k),
            mesh_ip: "100.88.0.11".into(),
            endpoint: Some("192.168.77.11:51820".into()),
            allowed_ips: vec!["100.88.0.11/32".into()],
            keepalive_secs: 25,
        }];
        let wg = peers_to_wg_configs(&peers);
        assert_eq!(wg.len(), 1);
        assert_eq!(wg[0].public_key, pub_k);
        assert_eq!(wg[0].endpoint, Some("192.168.77.11:51820".parse().unwrap()));
        assert_eq!(wg[0].allowed_ips, vec![(Ipv4Addr::new(100, 88, 0, 11), 32)]);
        assert_eq!(wg[0].keepalive_secs, 25);
    }

    #[test]
    fn parses_kiri_cri_json_into_sorted_machine_containers() {
        let raw = r#"{
            "pods": {
                "pod1": {"name": "coredns-abc", "namespace": "kube-system", "ip": "10.42.1.2"},
                "pod2": {"name": "old-job", "namespace": "default", "ip": "10.42.1.9"}
            },
            "containers": {
                "c2": {"id": "abcdef1234567890", "pod": "pod2", "name": "job", "image": "alpine:3.20", "state": 2, "started": 1700000000000000000},
                "c1": {"id": "1234567890abcdef", "pod": "pod1", "name": "coredns", "image": "rancher/mirrored-coredns-coredns:1.12.0", "state": 1, "started": 1700000050000000000}
            }
        }"#;
        let list = parse_kiri_cri_json(raw);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].state, "running");
        assert_eq!(list[0].name, "coredns");
        assert_eq!(list[0].namespace, "kube-system");
        assert_eq!(list[0].ip, "10.42.1.2");
        assert_eq!(list[0].id, "1234567890ab");
        assert_eq!(list[0].started_epoch_secs, 1_700_000_050);
        assert_eq!(list[1].state, "exited");
    }

    #[test]
    fn ed25519_release_signature_policy_enforces_pinned_keys() {
        use kiri_node_proto::signing::ReleaseKeyPair;
        let dir = std::env::temp_dir().join(format!("kiri-fleet-sig-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bundle_path = dir.join("bundle.tar.gz");
        let payload = b"fake-signed-bundle-tar-gz";
        fs::write(&bundle_path, payload).unwrap();
        let sha = sha256_hex(payload);

        let kp = ReleaseKeyPair::generate().unwrap();
        let sig = kp.sign_release("Kiri Linux 0.2.2", "x86_64", &sha, payload.len() as u64);

        let signed_art = ReleaseArtifact {
            image: "Kiri Linux 0.2.2".into(),
            arch: "x86_64".into(),
            bundle_path: "/v1/releases/0.2.2/x86_64/bundle.tar.gz".into(),
            sha256: sha.clone(),
            size_bytes: payload.len() as u64,
            signature_ed25519: Some(sig.signature_hex.clone()),
            signing_key_id: Some(sig.key_id.clone()),
        };
        let unsigned_art = ReleaseArtifact {
            signature_ed25519: None,
            signing_key_id: None,
            ..signed_art.clone()
        };

        // 1. No pinned keys and require_signed=false allows unsigned dev bundles.
        assert_eq!(enforce_artifact_signature(&[], false, &bundle_path, &unsigned_art).unwrap(), None);

        // 2. Pinning key via cmdline collects and enforces signature.
        let cmdline = format!("console=ttyS0 kiri.release_pubkey={}", kp.public_key_string());
        let keys = collect_trusted_release_keys(&[], None, &cmdline).unwrap();
        assert_eq!(keys.len(), 1);
        assert!(enforce_artifact_signature(&keys, false, &bundle_path, &unsigned_art).is_err());
        let verified = enforce_artifact_signature(&keys, false, &bundle_path, &signed_art).unwrap();
        assert_eq!(verified.as_deref(), Some(sig.key_id.as_str()));

        // 3. Tampered image metadata fails verification.
        let mut wrong_img = signed_art.clone();
        wrong_img.image = "Kiri Linux 9.9.9".into();
        assert!(enforce_artifact_signature(&keys, true, &bundle_path, &wrong_img).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_cloud_userdata_formats_and_precedence() {
        let cfg = NodeConfig::parse_toml(
            "schema = \"kiri.node/v1\"\n[node]\nhostname = \"generic\"\nimage = \"Kiri Linux 0.3.0\"\n",
        )
        .unwrap();

        // 1. Key=value cloud-init lines with comments.
        let kv_ud = "\
#kiri-linux
# AWS / Hetzner / GCP / Proxmox user-data
kiri.fleet=https://fleet.example.com:8443
kiri.ca_fp=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
kiri.join=kjt_cloud123
kiri.labels=cloud=aws,region=eu-central-1
kiri.hostname=aws-cp-01
";
        let boot = detect_bootstrap_with_userdata("console=ttyS0", Some(kv_ud), &cfg).unwrap();
        assert_eq!(boot.controller_url, "https://fleet.example.com:8443");
        assert_eq!(boot.join_token.as_deref(), Some("kjt_cloud123"));
        assert_eq!(boot.labels.get("cloud").map(String::as_str), Some("aws"));
        assert_eq!(boot.hostname_override.as_deref(), Some("aws-cp-01"));

        // 2. Cmdline overrides cloud user-data.
        let boot_override = detect_bootstrap_with_userdata(
            "console=ttyS0 kiri.hostname=cmdline-wins kiri.join=kjt_override",
            Some(kv_ud),
            &cfg,
        )
        .unwrap();
        assert_eq!(boot_override.hostname_override.as_deref(), Some("cmdline-wins"));
        assert_eq!(boot_override.join_token.as_deref(), Some("kjt_override"));
        assert_eq!(boot_override.controller_url, "https://fleet.example.com:8443");

        // 3. Minimal TOML [fleet] section in user-data.
        let toml_ud = "\
[fleet]
controller = \"https://fleet.internal:8443\"
ca_fingerprint = \"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"
join_token = \"kjt_toml99\"
mesh_port = 51821
";
        let boot_toml = detect_bootstrap_with_userdata("", Some(toml_ud), &cfg).unwrap();
        assert_eq!(boot_toml.controller_url, "https://fleet.internal:8443");
        assert_eq!(boot_toml.join_token.as_deref(), Some("kjt_toml99"));
        assert_eq!(boot_toml.mesh_port, 51821);

        // 4. Azure IMDS Base64 decoding.
        let b64 = "a2lyaS5mbGVldD1odHRwczovL2ZsZWV0LmV4YW1wbGUuY29tOjg0NDMKa2lyaS5qb2luPWtqdF9henVyZQo=";
        let decoded = decode_base64_str(b64).unwrap();
        let p = parse_userdata_params(&decoded);
        assert_eq!(p.get("kiri.fleet").map(String::as_str), Some("https://fleet.example.com:8443"));
        assert_eq!(p.get("kiri.join").map(String::as_str), Some("kjt_azure"));
    }

    #[test]
    fn fetches_userdata_from_mock_aws_imdsv2_and_hetzner_imds() {
        use std::net::TcpListener;

        // Mock AWS IMDSv2 server
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = match listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let handle = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("PUT /latest/api/token ") {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nimds-tok1");
                } else if req.starts_with("GET /latest/user-data ") && req.contains("imds-tok1") {
                    let body = "kiri.fleet=https://aws-fleet:8443\nkiri.join=kjt_aws1\n";
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    let _ = s.write_all(resp.as_bytes());
                } else {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                }
            }
        });

        let (provider, body) = fetch_cloud_imds_userdata(addr).expect("aws imds userdata");
        assert_eq!(provider, "aws-imds");
        let params = parse_userdata_params(&body);
        assert_eq!(params.get("kiri.fleet").map(String::as_str), Some("https://aws-fleet:8443"));
        assert_eq!(params.get("kiri.join").map(String::as_str), Some("kjt_aws1"));
        let _ = handle.join();
    }
}
