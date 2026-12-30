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
//!
//! Commands the controller queued for this node (`kiri-fleetd/src/commands.rs`) arrive with a sync
//! and are reported back with the next ones, see [`CommandQueue`]. Host, kernel, Kubernetes and VM
//! log lines go to the controller with [`LogShipper`], so nobody needs SSH to read them.

use crate::netlink::{self, WgPeerConfig};
use crate::observe::ObserveCollector;
#[cfg(target_os = "linux")]
use crate::console;
use crate::hive_runtime::HiveAgent;
use crate::{NodeEngine, k3s, x25519};
use kiri_node_config::NodeConfig;
use crate::ab;
use crate::vm::{
    self, CommandOutcome, QemuVmRuntime, VmCommandSpec, VmLiveState, VmManager, run_tool,
};
use kiri_node_proto::fleet::{
    MachineContainer, MachineJoinRequest, MachineJoinResponse, MachineSyncRequest,
    MachineSyncResponse, MeshPeer, ReleaseArtifact, pairing_code, sha256_hex,
};
use kiri_node_proto::{ClientRole, Request, Slot, tls};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{ClientConnection, StreamOwned};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const SYNC_INTERVAL: Duration = Duration::from_secs(2);
const WG_IFACE: &str = "wg0";
/// Dedicated WireGuard interface name used in `--host` mode so Kiri never hijacks an admin's
/// existing `wg0` (`wg-quick`) VPN on an Ubuntu/Debian/Rocky server.
const HOST_WG_IFACE: &str = "kiri-wg0";

pub(crate) fn mesh_wg_iface(host_mode: bool) -> &'static str {
    if host_mode { HOST_WG_IFACE } else { WG_IFACE }
}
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
    /// Listen address of the `kiri-edge` HTTP proxy. `None` unless `kiri.edge=1` is set.
    pub edge_bind: Option<std::net::SocketAddr>,
}

/// Where `kiri-edge` listens when it is enabled without `kiri.edge_bind`.
const DEFAULT_EDGE_BIND: &str = "0.0.0.0:80";

/// Reads the `kiri.edge` / `kiri.edge_bind` opt-in, or `KIRI_EDGE` / `KIRI_EDGE_BIND`.
fn edge_bind_from(get: impl Fn(&str) -> Option<String>) -> Option<std::net::SocketAddr> {
    let enabled = get("kiri.edge").is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
    if !enabled {
        return None;
    }
    let bind = get("kiri.edge_bind").unwrap_or_else(|| DEFAULT_EDGE_BIND.into());
    match bind.trim().parse() {
        Ok(addr) => Some(addr),
        Err(_) => {
            // Listening somewhere else than asked could expose the proxy, so it stays off.
            eprintln!("fleet: invalid kiri.edge_bind '{bind}' (expected ip:port); kiri-edge stays off");
            None
        }
    }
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
    let edge_bind = edge_bind_from(|key| {
        params.get(key).cloned().or_else(|| std::env::var(key.replace('.', "_").to_uppercase()).ok())
    });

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
        edge_bind,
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

pub(crate) fn write_atomic_text(path: &Path, content: &str, secret: bool) -> Result<(), String> {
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
    pinned_post_json_with(controller_url, ca_fingerprint, path, &[], payload)
}

/// [`pinned_post_json`] with extra request headers.
fn pinned_post_json_with<Req: Serialize, Resp: DeserializeOwned>(
    controller_url: &str,
    ca_fingerprint: &str,
    path: &str,
    headers: &[(&str, &str)],
    payload: &Req,
) -> Result<(u16, Result<Resp, String>), String> {
    let (status, body) = pinned_exchange(controller_url, ca_fingerprint, path, headers, payload)?;
    let resp_body = String::from_utf8_lossy(&body);
    if (200..300).contains(&status) {
        let parsed = serde_json::from_str::<Resp>(&resp_body)
            .map_err(|e| format!("parse JSON from {path}: {e} (body={resp_body})"));
        Ok((status, parsed))
    } else {
        Ok((status, Err(resp_body.trim().to_string())))
    }
}

/// One `POST /v1/hive/worker/sync`. The answer carries secrets, so unlike
/// [`pinned_post_json`] no error here quotes the body of a successful answer.
pub(crate) fn post_hive_sync(
    boot: &FleetBootstrap,
    machine_id: &str,
    machine_token: &str,
    request: &kiri_initd::hive_worker::WorkerSyncRequest,
) -> Result<kiri_initd::hive_worker::WorkerSyncResponse, String> {
    let bearer = format!("Bearer {machine_token}");
    let (status, mut body) = pinned_exchange(
        &boot.controller_url,
        &boot.ca_fingerprint,
        "/v1/hive/worker/sync",
        &[("Authorization", &bearer), ("X-Kiri-Machine-Id", machine_id)],
        request,
    )?;
    let result = if !(200..300).contains(&status) {
        let message: String = String::from_utf8_lossy(&body)
            .trim()
            .chars()
            .take(300)
            .collect();
        Err(format!("HTTP {status}: {message}"))
    } else {
        parse_hive_answer(&body)
    };
    body.fill(0);
    std::hint::black_box(&mut body);
    result
}

fn parse_hive_answer(body: &[u8]) -> Result<kiri_initd::hive_worker::WorkerSyncResponse, String> {
    // serde_json quotes input in some messages ("invalid type: string ..."), so only say where.
    serde_json::from_slice(body)
        .map_err(|e| format!("unreadable sync answer at line {} column {}", e.line(), e.column()))
}

/// Sends one POST over CA-pinned TLS and returns the status and exact-sized body.
/// Reads into fixed-size heap chunks that are zeroized before drop so secrets never linger in
/// reallocated `Vec` buffers or `drain` tails.
fn pinned_exchange<Req: Serialize>(
    controller_url: &str,
    ca_fingerprint: &str,
    path: &str,
    headers: &[(&str, &str)],
    payload: &Req,
) -> Result<(u16, Vec<u8>), String> {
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
    let extra: String = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect();
    let req_head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req_head.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("TLS write {path}: {e}"))?;

    struct SecretChunks(Vec<(Box<[u8; 8192]>, usize)>);
    impl Drop for SecretChunks {
        fn drop(&mut self) {
            for (chunk, _) in &mut self.0 {
                chunk.fill(0);
                std::hint::black_box(&mut **chunk);
            }
        }
    }

    let mut chunks = SecretChunks(Vec::new());
    let mut total_len = 0usize;
    loop {
        let mut buf = Box::new([0u8; 8192]);
        match stream.read(&mut *buf) {
            Ok(0) => break,
            Ok(n) => {
                total_len = total_len.saturating_add(n);
                chunks.0.push((buf, n));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    // Locate `\r\n\r\n` without reallocating a growing buffer.
    let mut header_end: Option<usize> = None;
    let mut prev3 = [0u8; 3];
    let mut prev_len = 0usize;
    let mut offset = 0usize;
    'find_head: for (chunk, n) in &chunks.0 {
        for &b in &chunk[..*n] {
            if prev_len == 3 && prev3 == *b"\r\n\r" && b == b'\n' {
                header_end = Some(offset - 3);
                break 'find_head;
            }
            if prev_len < 3 {
                prev3[prev_len] = b;
                prev_len += 1;
            } else {
                prev3[0] = prev3[1];
                prev3[1] = prev3[2];
                prev3[2] = b;
            }
            offset += 1;
        }
    }
    let head_end = header_end.ok_or_else(|| format!("malformed HTTP response from {path}"))?;

    let mut head_bytes = Vec::with_capacity(head_end);
    let body_start = head_end + 4;
    let mut resp_body = Vec::with_capacity(total_len.saturating_sub(body_start));
    let mut pos = 0usize;
    for (chunk, n) in &chunks.0 {
        let slice = &chunk[..*n];
        let end = pos + *n;
        if pos < head_end {
            let take = head_end.min(end) - pos;
            head_bytes.extend_from_slice(&slice[..take]);
        }
        if end > body_start {
            let start = body_start.saturating_sub(pos);
            resp_body.extend_from_slice(&slice[start..]);
        }
        pos = end;
    }

    let status = String::from_utf8_lossy(&head_bytes)
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing HTTP status from {path}"))?;
    Ok((status, resp_body))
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
    #[cfg(target_os = "linux")]
    agent_log::capture();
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
            if std::process::id() == 1 {
                let _ = std::fs::write("/proc/sys/kernel/hostname", format!("{h}\n"));
            }
            h.clone()
        } else {
            engine.lock().unwrap().config.node.hostname.clone()
        };

        // Only on Kiri OS (PID 1): ensure unique /etc/machine-id and /etc/hosts so k3s/kubelet
        // identify each Kiri Machine uniquely even when booted from an identical zero-PKI image.
        // Never overwrite /etc/machine-id or /etc/hosts on an existing Linux host (`--host`).
        #[cfg(target_os = "linux")]
        if std::process::id() == 1 {
            let mid = &sha256_hex(identity.machine_id.as_bytes())[..32];
            let _ = std::fs::create_dir_all("/etc");
            let _ = std::fs::write("/etc/machine-id", format!("{mid}\n"));
            let _ = std::fs::write(
                "/etc/hosts",
                format!("127.0.0.1 localhost {active_hostname}\n::1 localhost\n"),
            );
        }
        let _ = active_hostname;
        let wg_iface = mesh_wg_iface(engine.lock().unwrap().host_mode);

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

        let vms = Arc::new(VmManager::new(
            &store_root,
            Box::new(QemuVmRuntime::from_env()),
            vm::STOP_GRACE,
        ));
        let host: Arc<dyn HostOps> = Arc::new(NodeHost {
            store_root: store_root.clone(),
            engine: Arc::clone(&engine),
            vms: Arc::clone(&vms),
        });
        let lanes = Lanes::default();
        let (queue, unfinished_vms) =
            CommandQueue::load(fleet_dir.join("commands.json"), &read_boot_id());
        let commands = Arc::new(Mutex::new(queue));
        for id in unfinished_vms {
            // The controller was told this create failed, so it will never ask to delete the VM.
            if let Err(e) = vms.discard(&id) {
                eprintln!("fleet: could not remove the unfinished VM {id}: {e}");
            }
        }
        for spec in vms.to_resume() {
            let vms = Arc::clone(&vms);
            lanes.run(spec.vm_id.clone(), move || {
                if let Err(e) = vms.execute("start", &spec) {
                    eprintln!("fleet: could not start VM {} again: {e}", spec.vm_id);
                }
            });
        }
        let mut log_shipper = LogShipper::new(
            &store_root,
            fleet_dir.join("log-cursors.json"),
            read_boot_id(),
        );
        let mut last_cockpit_push: Option<Instant> = None;
        let hives = HiveAgent::new(&boot, &identity.machine_id, Arc::clone(&engine), &store_root);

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

        // If already joined from a prior boot, bring mesh WireGuard interface up right away.
        if let Some(ip_str) = &last_mesh_ip
            && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
        {
            let _ = netlink::configure_wireguard_mesh(
                wg_iface,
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
                                wg_iface,
                                &identity.wg_private_key,
                                boot.mesh_port,
                                ip,
                                resp.mesh_prefix,
                                &[],
                            ) {
                                Ok(()) => eprintln!("fleet: {wg_iface} up at {ip}/{} (port {})", resp.mesh_prefix, boot.mesh_port),
                                Err(e) => eprintln!("fleet: {wg_iface} setup warning: {e}"),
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
            let (wg_rx_bytes, wg_tx_bytes) = read_wg_traffic(wg_iface);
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

            let command_results = lock(&commands).unsent();
            // After the results: a state older than the result sent with it would undo that.
            let vm_states = vms.live_states();
            let mut flush_now = false;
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

            let sync_req = SyncRequestWithResults {
                sync: sync_req,
                command_results: &command_results,
                vm_states: &vm_states,
            };

            match pinned_post_json::<_, serde_json::Value>(
                &boot.controller_url,
                &boot.ca_fingerprint,
                "/v1/machines/sync",
                &sync_req,
            )
            .map(|(code, body)| (code, body.and_then(split_sync_response)))
            {
                Ok((_, Ok((resp, pending)))) => {
                    if resp.revoked {
                        eprintln!("fleet: machine revoked by controller; stripping all {wg_iface} peers");
                        if let Some(ip_str) = &last_mesh_ip
                            && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
                        {
                            let _ = netlink::configure_wireguard_mesh(
                                wg_iface,
                                &identity.wg_private_key,
                                boot.mesh_port,
                                ip,
                                resp.mesh_prefix,
                                &[],
                            );
                        }
                        last_peers = Some(Vec::new());
                        hives.revoke();
                        if let Some(h) = hud.lock().unwrap().as_mut() {
                            h.revoked = true;
                            h.approved = false;
                            h.peer_count = 0;
                        }
                        std::thread::sleep(Duration::from_secs(5));
                        continue;
                    }

                    // Only an approved, successful sync acknowledges these results. On a
                    // persistence failure the controller returns 500 and unsent() retries them.
                    if resp.approved {
                        let (ready, fresh) = {
                            let mut queue = lock(&commands);
                            let ready =
                                queue.acknowledge(&command_results, crate::now_epoch_secs());
                            (ready, queue.accept(pending, crate::now_epoch_secs()))
                        };
                        flush_now = fresh;
                        for command in ready {
                            let (commands, host, vms) =
                                (Arc::clone(&commands), Arc::clone(&host), Arc::clone(&vms));
                            lanes.run(command.lane(), move || {
                                run_command(&command, &commands, &*host, &vms)
                            });
                        }
                    }

                    // Hot-update WireGuard wg0 peer table whenever membership or endpoints change.
                    let ip_changed = last_mesh_ip.as_deref() != Some(resp.mesh_ip.as_str());
                    let peers_changed = last_peers.as_ref() != Some(&resp.peers);
                    if (ip_changed || peers_changed)
                        && let Ok(ip) = resp.mesh_ip.parse::<Ipv4Addr>()
                    {
                        let wg_peers = peers_to_wg_configs(&resp.peers);
                        match netlink::configure_wireguard_mesh(
                            wg_iface,
                            &identity.wg_private_key,
                            boot.mesh_port,
                            ip,
                            resp.mesh_prefix,
                            &wg_peers,
                        ) {
                            Ok(()) => {
                                eprintln!(
                                    "fleet: {wg_iface} synced at {ip}/{} ({} peer(s))",
                                    resp.mesh_prefix,
                                    wg_peers.len()
                                );
                                let _ = write_atomic_text(&mesh_ip_path, &resp.mesh_ip, false);
                                last_mesh_ip = Some(resp.mesh_ip.clone());
                                last_peers = Some(resp.peers.clone());
                            }
                            Err(e) => eprintln!("fleet: {wg_iface} peer sync error: {e}"),
                        }
                    }

                    // Kiri Hive: feed approval, token, and WireGuard IP to the dedicated
                    // background sync thread so slow config/upgrade steps never starve leases.
                    hives.update_credentials(
                        resp.approved,
                        machine_token.as_deref(),
                        last_mesh_ip.as_deref(),
                    );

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
                                            if matches!(drain_node(&store_root, &host), DrainOutcome::Skipped) {
                                                let _ = fs::remove_file(&drained_marker);
                                            }
                                        }
                                        eprintln!(
                                            "[fleet] flashed real A/B bundle {target_img} (sha256={}) into slot {}, switching GRUB and rebooting",
                                            &artifact.sha256.to_ascii_lowercase()[..artifact.sha256.len().min(12)],
                                            ab::slot_letter(slot)
                                        );
                                        reboot_into_new_slot(&vms);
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
                                eprintln!("fleet: etcd action {req_id} failed (error reported to fleet controller)");
                                completed_etcd_action_id = Some(req_id);
                                etcd_action_error = Some(message);
                            }
                            kiri_node_proto::Response::EtcdSnapshot(info) => {
                                eprintln!("fleet: etcd action {req_id} succeeded (snapshot {})", info.name);
                                completed_etcd_action_id = Some(req_id);
                                etcd_action_error = None;
                            }
                            _ => {
                                eprintln!("fleet: etcd action {req_id} succeeded");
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
                        if uncordon_node(&store_root, &host).is_ok() {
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

                    if resp.approved && !flush_now {
                        log_shipper.tick(|batch| {
                            push_logs(
                                &boot,
                                &identity.machine_id,
                                machine_token.as_deref().unwrap_or_default(),
                                batch,
                            )
                        });
                        if last_cockpit_push
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
                        {
                            last_cockpit_push = Some(Instant::now());
                            push_cockpit_telemetry(
                                &boot,
                                &identity.machine_id,
                                machine_token.as_deref().unwrap_or_default(),
                                &sync_req.sync.status,
                                last_peers.as_deref().unwrap_or(&[]),
                            );
                        }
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

            // A command only starts once the controller knows it was accepted, so tell it right away.
            if !flush_now {
                std::thread::sleep(SYNC_INTERVAL);
            }
        }
    });
}

// -------------------------------------------------------------------------
// Controller commands
// -------------------------------------------------------------------------

/// How long VMs get to shut down before the node itself goes down.
const HOST_VM_GRACE: Duration = Duration::from_secs(45);
/// Commands remembered, so one that is sent again is not run again.
const MAX_REMEMBERED_COMMANDS: usize = 200;

/// These mirror `kiri-fleetd/src/commands.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CommandKind {
    Machine,
    Vm,
    CertRenew,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CommandStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingNodeCommand {
    pub id: String,
    pub kind: CommandKind,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<VmCommandSpec>,
    pub expires_epoch_secs: u64,
}

impl PendingNodeCommand {
    fn is_poweroff(&self) -> bool {
        self.kind == CommandKind::Machine && self.action == "poweroff"
    }

    /// Commands in one lane run one after another: all for the node itself, and all for one VM.
    fn lane(&self) -> String {
        self.vm
            .as_ref()
            .map(|vm| vm.vm_id.clone())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCommandResult {
    pub id: String,
    pub status: CommandStatus,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub size_mb: Option<u64>,
    /// Checksum of a backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Serialize)]
struct SyncRequestWithResults<'a> {
    #[serde(flatten)]
    sync: MachineSyncRequest,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    command_results: &'a [NodeCommandResult],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    vm_states: &'a [VmLiveState],
}

/// Takes `pending_commands` out of a sync response. A command this agent cannot read is skipped,
/// because it must not stop the node from syncing.
fn split_sync_response(
    mut body: serde_json::Value,
) -> Result<(MachineSyncResponse, Vec<PendingNodeCommand>), String> {
    let raw = body
        .as_object_mut()
        .and_then(|o| o.remove("pending_commands"));
    let pending = raw
        .as_ref()
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| {
            serde_json::from_value(v.clone())
                .inspect_err(|e| {
                    eprintln!("fleet: skipping a command this agent does not understand: {e}")
                })
                .ok()
        })
        .collect();
    let sync = serde_json::from_value(body).map_err(|e| format!("parse sync response: {e}"))?;
    Ok((sync, pending))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Changes with every boot of the kernel. Empty where there is none.
fn read_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap_or_default()
        .trim()
        .to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RememberedCommand {
    command: PendingNodeCommand,
    result: NodeCommandResult,
    /// The controller has this result.
    delivered: bool,
    /// It was handed to a worker. Until then nothing has been done.
    started: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CommandLog {
    boot_id: String,
    commands: Vec<RememberedCommand>,
}

/// Commands this node was given and what became of them, kept in `<fleet_dir>/commands.json`.
///
/// Each command goes through the same steps: it is accepted as `running`, and only when a sync has
/// delivered that does it start. So the controller always knows about work before it happens, which
/// a power-off needs, and never sends it a second time. The final result is sent until it arrives.
#[derive(Debug)]
struct CommandQueue {
    path: PathBuf,
    log: CommandLog,
    /// Expired commands already mentioned in the log.
    ignored: BTreeSet<String>,
}

impl CommandQueue {
    /// Reads the commands from before a restart and settles those it cut short. Also returns the
    /// IDs of VMs whose `create` or `clone` was cut short.
    fn load(path: PathBuf, boot_id: &str) -> (Self, Vec<String>) {
        let mut log: CommandLog = match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_else(|e| {
                eprintln!(
                    "fleet: {} is unreadable, starting a new one: {e}",
                    path.display()
                );
                CommandLog::default()
            }),
            Err(_) => CommandLog::default(),
        };
        let rebooted = log.boot_id != boot_id;
        let mut unfinished_vms = Vec::new();
        for c in log
            .commands
            .iter_mut()
            .filter(|c| c.result.status == CommandStatus::Running)
        {
            let (status, detail) = match (c.command.is_poweroff() && c.started, rebooted) {
                (true, true) => (
                    CommandStatus::Completed,
                    "The node went down and has started again.",
                ),
                (true, false) => (
                    CommandStatus::Failed,
                    "The agent restarted, but the node never went down.",
                ),
                _ if c.started => (
                    CommandStatus::Failed,
                    "The node restarted before this was finished.",
                ),
                _ => (
                    CommandStatus::Failed,
                    "The node restarted before this was begun.",
                ),
            };
            c.result.status = status;
            c.result.detail = detail.into();
            c.delivered = false;
            let makes_vm = matches!(c.command.action.as_str(), "create" | "clone");
            if c.started && c.command.kind == CommandKind::Vm && makes_vm {
                unfinished_vms.extend(c.command.vm.as_ref().map(|vm| vm.vm_id.clone()));
            }
        }
        log.boot_id = boot_id.to_string();
        let queue = Self {
            path,
            log,
            ignored: BTreeSet::new(),
        };
        queue.save();
        (queue, unfinished_vms)
    }

    fn save(&self) {
        let saved = serde_json::to_string(&self.log)
            .map_err(|e| e.to_string())
            .and_then(|text| write_atomic_text(&self.path, &text, true));
        if let Err(e) = saved {
            eprintln!("fleet: could not save the command log: {e}");
        }
    }

    /// Results the controller does not have yet.
    fn unsent(&self) -> Vec<NodeCommandResult> {
        self.log
            .commands
            .iter()
            .filter(|c| !c.delivered)
            .map(|c| c.result.clone())
            .collect()
    }

    /// Takes in what the controller sent. Returns true when there is something new to report.
    fn accept(&mut self, pending: Vec<PendingNodeCommand>, now: u64) -> bool {
        let (mut fresh, mut changed) = (false, false);
        for command in pending {
            if let Some(known) = self
                .log
                .commands
                .iter_mut()
                .find(|c| c.command.id == command.id)
            {
                // It is still queued there, so our answer got lost. Say it again, do not run it again.
                changed |= known.delivered;
                known.delivered = false;
                continue;
            }
            if command.expires_epoch_secs <= now {
                if self.ignored.insert(command.id.clone()) {
                    eprintln!(
                        "fleet: ignoring expired command {} ({})",
                        command.id, command.action
                    );
                }
                continue;
            }
            eprintln!(
                "fleet: accepted command {} ({})",
                command.id, command.action
            );
            self.log.commands.push(RememberedCommand {
                result: NodeCommandResult {
                    id: command.id.clone(),
                    status: CommandStatus::Running,
                    detail: "The node accepted it.".into(),
                    ip_address: None,
                    size_mb: None,
                    sha256: None,
                },
                command,
                delivered: false,
                started: false,
            });
            fresh = true;
        }
        if fresh || changed {
            let mut extra = self
                .log
                .commands
                .len()
                .saturating_sub(MAX_REMEMBERED_COMMANDS);
            self.log.commands.retain(|c| {
                let old = extra > 0 && c.delivered && c.result.status != CommandStatus::Running;
                extra -= usize::from(old);
                !old
            });
            self.save();
        }
        fresh
    }

    /// Marks results as delivered and returns the commands that may start now.
    fn acknowledge(&mut self, sent: &[NodeCommandResult], now: u64) -> Vec<PendingNodeCommand> {
        let mut ready = Vec::new();
        for c in &mut self.log.commands {
            // A command that finished while the sync was on its way has a newer result to send.
            if c.delivered || !sent.contains(&c.result) {
                continue;
            }
            c.delivered = true;
            if c.result.status != CommandStatus::Running || c.started {
                continue;
            }
            if c.command.expires_epoch_secs <= now {
                // The controller may have given up on it before it heard from us.
                c.result.status = CommandStatus::Failed;
                c.result.detail = "It expired before the node could start it.".into();
                c.delivered = false;
                continue;
            }
            c.started = true;
            ready.push(c.command.clone());
        }
        if !sent.is_empty() {
            self.save();
        }
        ready
    }

    fn finish(&mut self, id: &str, result: Result<CommandOutcome, String>) {
        let Some(c) = self.log.commands.iter_mut().find(|c| c.command.id == id) else {
            return;
        };
        let (status, outcome) = match result {
            Ok(outcome) => (CommandStatus::Completed, outcome),
            Err(why) => (CommandStatus::Failed, CommandOutcome::new(why)),
        };
        eprintln!(
            "fleet: command {id} ({}) {status:?}: {}",
            c.command.action, outcome.detail
        );
        c.result.status = status;
        c.result.detail = outcome.detail;
        c.result.ip_address = outcome.ip_address;
        c.result.size_mb = outcome.size_mb;
        c.result.sha256 = outcome.sha256;
        if let Some(vm) = &mut c.command.vm {
            // It may hold passwords, and nothing needs it here any more.
            vm.cloud_init_user_data = None;
        }
        c.delivered = false;
        self.save();
    }
}

type Job = Box<dyn FnOnce() + Send>;

/// Runs jobs off the sync loop, which must keep going while a VM shuts down. Jobs in one lane run
/// in order; lanes run side by side.
#[derive(Clone, Default)]
struct Lanes(Arc<Mutex<BTreeMap<String, VecDeque<Job>>>>);

impl Lanes {
    fn run(&self, lane: String, job: impl FnOnce() + Send + 'static) {
        let mut lanes = lock(&self.0);
        if let Some(waiting) = lanes.get_mut(&lane) {
            waiting.push_back(Box::new(job));
            return;
        }
        lanes.insert(lane.clone(), VecDeque::from([Box::new(job) as Job]));
        let this = self.clone();
        std::thread::spawn(move || {
            loop {
                let next = {
                    let mut lanes = lock(&this.0);
                    let next = lanes.get_mut(&lane).and_then(VecDeque::pop_front);
                    if next.is_none() {
                        lanes.remove(&lane);
                    }
                    next
                };
                match next {
                    Some(job) => job(),
                    None => return,
                }
            }
        });
    }
}

/// What a machine command does to this node.
trait HostOps: Send + Sync {
    fn cordon(&self) -> Result<(), String>;
    fn uncordon(&self) -> Result<(), String>;
    fn drain(&self) -> DrainOutcome;
    /// `Ok` means the node is on its way down.
    fn power_off(&self) -> Result<(), String>;
}

struct NodeHost {
    store_root: PathBuf,
    engine: Arc<Mutex<NodeEngine>>,
    vms: Arc<VmManager>,
}

impl NodeHost {
    fn name(&self) -> String {
        lock(&self.engine).config.node.hostname.clone()
    }
}

impl HostOps for NodeHost {
    fn cordon(&self) -> Result<(), String> {
        cordon_node(&self.store_root, &self.name())
    }
    fn uncordon(&self) -> Result<(), String> {
        uncordon_node(&self.store_root, &self.name())
    }
    fn drain(&self) -> DrainOutcome {
        drain_node(&self.store_root, &self.name())
    }
    fn power_off(&self) -> Result<(), String> {
        if cfg!(test) || !cfg!(target_os = "linux") {
            return Err("This node cannot power itself off, because it does not run Linux.".into());
        }
        eprintln!("fleet: powering off on request of the controller");
        self.vms.shutdown_all(HOST_VM_GRACE);
        power_off_linux()
    }
}

#[cfg(target_os = "linux")]
fn power_off_linux() -> Result<(), String> {
    // SAFETY: sync(2) takes no arguments.
    unsafe { libc::sync() };
    if std::process::id() == 1 {
        // SAFETY: RB_POWER_OFF is a valid reboot(2) command. It only returns when it was refused.
        unsafe { libc::reboot(libc::RB_POWER_OFF) };
        return Err(format!(
            "The kernel refused to power off: {}",
            std::io::Error::last_os_error()
        ));
    }
    let out = run_tool(
        &mut std::process::Command::new("/sbin/poweroff"),
        KUBECTL_TIMEOUT,
    )?;
    if out.success {
        Ok(())
    } else {
        Err(format!("/sbin/poweroff failed: {}", out.stderr))
    }
}

#[cfg(not(target_os = "linux"))]
fn power_off_linux() -> Result<(), String> {
    Err("Only a Linux node can power itself off.".into())
}

/// Runs a command and records what came of it.
fn run_command(
    command: &PendingNodeCommand,
    queue: &Mutex<CommandQueue>,
    host: &dyn HostOps,
    vms: &VmManager,
) {
    let result = execute_command(command, host, vms);
    if command.is_poweroff() && result.is_ok() {
        // The node is going down. It says so itself when it is back, see `CommandQueue::load`.
        return;
    }
    lock(queue).finish(&command.id, result);
}

fn execute_command(
    command: &PendingNodeCommand,
    host: &dyn HostOps,
    vms: &VmManager,
) -> Result<CommandOutcome, String> {
    let done = |detail: &str| Ok(CommandOutcome::new(detail));
    match (command.kind, command.action.as_str()) {
        (CommandKind::Machine, "cordon") => {
            host.cordon().map_err(|e| format!("Cordon failed: {e}"))?;
            done("The node takes no new pods.")
        }
        (CommandKind::Machine, "uncordon") => {
            host.uncordon()
                .map_err(|e| format!("Uncordon failed: {e}"))?;
            done("The node takes new pods again.")
        }
        (CommandKind::Machine, "drain") => match host.drain() {
            DrainOutcome::Drained => {
                done("The node takes no new pods, and its pods were moved away.")
            }
            DrainOutcome::Incomplete(e) => Err(format!(
                "The node takes no new pods, but some pods are still on it: {e}"
            )),
            DrainOutcome::CordonFailed(e) => {
                Err(format!("Cordon failed, so nothing was drained: {e}"))
            }
            DrainOutcome::Skipped => Err(NO_KUBERNETES.into()),
        },
        (CommandKind::Machine, "poweroff") => {
            host.power_off()?;
            done("The node is going down.")
        }
        (CommandKind::Vm, action) => {
            let spec = command.vm.as_ref().ok_or("The command names no VM.")?;
            vms.execute(action, spec)
        }
        // The controller delivers reboot, rollback and certificate renewal over the node API.
        (_, action) => Err(format!(
            "This node's agent does not run '{action}' on check-in."
        )),
    }
}

// -------------------------------------------------------------------------
// Log shipping
// -------------------------------------------------------------------------

const LOG_PUSH_INTERVAL: Duration = Duration::from_secs(5);
/// Wait after a push that failed.
const LOG_PUSH_RETRY: Duration = Duration::from_secs(30);
/// The controller takes 1000 lines of 8192 bytes and 4 MiB in one request.
const LOG_BATCH_LINES: usize = 400;
const LOG_LINE_MAX_BYTES: usize = 4096;
/// Lines kept while the controller cannot be reached. The oldest go first.
const LOG_QUEUE_LINES: usize = 4000;
/// Read from one file at a time. A file that grew by more is read from near its end.
const LOG_READ_MAX_BYTES: u64 = 64 * 1024;
/// A guest can write to its serial console without end, so its log starts over at this size.
const SERIAL_LOG_MAX_BYTES: u64 = 8 << 20;

/// One line in `POST /api/v1/machines/{id}/logs`. `unit` is `kiri-agent`, `dmesg`, `kubelet` or
/// `hypervisor`; the controller refuses any other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct LogLine {
    unit: &'static str,
    level: &'static str,
    message: String,
    ts: u64,
}

#[derive(Debug, Serialize)]
struct LogBatch<'a> {
    entries: &'a [LogLine],
}

#[derive(Debug)]
enum PushError {
    /// The controller will never take this batch.
    Refused(String),
    Retry(String),
}

fn push_cockpit_telemetry(
    boot: &FleetBootstrap,
    machine_id: &str,
    token: &str,
    status: &kiri_node_proto::NodeStatus,
    peers: &[kiri_node_proto::fleet::MeshPeer],
) {
    let mut targets: Vec<(&str, std::net::SocketAddr)> = Vec::new();
    if let Ok((host, port, _)) = parse_controller_url(&boot.controller_url)
        && let Ok(mut addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
        && let Some(addr) = addrs.next()
    {
        targets.push(("ctrl", addr));
    }
    let peer_labels = ["peer-1", "peer-2"];
    for (idx, peer) in peers.iter().take(2).enumerate() {
        if let Some(ep) = peer.endpoint.as_deref()
            && let Ok(addr) = ep.parse::<std::net::SocketAddr>()
        {
            targets.push((peer_labels[idx], addr));
        }
    }
    let payload = crate::telemetry::collect_cockpit_telemetry(status, &targets);
    let bearer = format!("Bearer {token}");
    if let Err(e) = pinned_post_json_with::<_, IgnoredAny>(
        &boot.controller_url,
        &boot.ca_fingerprint,
        &format!("/api/v1/machines/{machine_id}/telemetry"),
        &[
            ("Authorization", &bearer),
            ("X-Kiri-Machine-Id", machine_id),
        ],
        &payload,
    ) {
        eprintln!("fleet: cockpit telemetry push failed: {e}");
    }
}

fn push_logs(
    boot: &FleetBootstrap,
    machine_id: &str,
    token: &str,
    entries: &[LogLine],
) -> Result<(), PushError> {
    let bearer = format!("Bearer {token}");
    let answer = pinned_post_json_with::<_, IgnoredAny>(
        &boot.controller_url,
        &boot.ca_fingerprint,
        &format!("/api/v1/machines/{machine_id}/logs"),
        &[
            ("Authorization", &bearer),
            ("X-Kiri-Machine-Id", machine_id),
        ],
        &LogBatch { entries },
    );
    match answer {
        Ok((200..300, _)) => Ok(()),
        Ok((code @ (400 | 413), body)) => Err(PushError::Refused(format!(
            "HTTP {code}: {}",
            body.err().unwrap_or_default()
        ))),
        Ok((code, body)) => Err(PushError::Retry(format!(
            "HTTP {code}: {}",
            body.err().unwrap_or_default()
        ))),
        Err(e) => Err(PushError::Retry(e)),
    }
}

/// How far each log has been read, kept across restarts so that nothing is sent twice.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct LogCursors {
    #[serde(default)]
    boot_id: String,
    /// Next kernel message of this boot.
    #[serde(default)]
    kmsg_seq: u64,
    /// Bytes read, by path below the store root.
    #[serde(default)]
    files: BTreeMap<String, u64>,
}

/// Collects new log lines and sends them to the controller.
#[derive(Debug)]
struct LogShipper {
    store_root: PathBuf,
    cursor_path: PathBuf,
    cursors: LogCursors,
    saved: LogCursors,
    queue: VecDeque<LogLine>,
    kmsg: Option<fs::File>,
    next_push: Instant,
    failing: bool,
}

impl LogShipper {
    fn new(store_root: &Path, cursor_path: PathBuf, boot_id: String) -> Self {
        let saved: LogCursors = fs::read_to_string(&cursor_path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let mut cursors = saved.clone();
        if cursors.boot_id != boot_id {
            cursors.boot_id = boot_id;
            cursors.kmsg_seq = 0;
        }
        Self {
            store_root: store_root.to_path_buf(),
            cursor_path,
            cursors,
            saved,
            queue: VecDeque::new(),
            kmsg: open_kmsg(),
            next_push: Instant::now(),
            failing: false,
        }
    }

    /// Sends one batch when it is time to.
    fn tick(&mut self, push: impl FnOnce(&[LogLine]) -> Result<(), PushError>) {
        if Instant::now() < self.next_push {
            return;
        }
        self.next_push = Instant::now() + LOG_PUSH_INTERVAL;
        self.collect(crate::now_epoch_secs());
        let count = self.queue.len().min(LOG_BATCH_LINES);
        if count > 0 {
            match push(&self.queue.make_contiguous()[..count]) {
                Ok(()) => self.failing = false,
                Err(PushError::Refused(why)) => {
                    eprintln!(
                        "fleet: the controller refused {count} log lines, dropping them: {why}"
                    );
                }
                Err(PushError::Retry(why)) => {
                    if !std::mem::replace(&mut self.failing, true) {
                        eprintln!("fleet: could not send logs, will keep trying: {why}");
                    }
                    self.next_push = Instant::now() + LOG_PUSH_RETRY;
                    return;
                }
            }
            self.queue.drain(..count);
        }
        // Lines still in the queue are read again after a restart, not lost.
        if self.queue.is_empty() && self.cursors != self.saved {
            match serde_json::to_string(&self.cursors)
                .map(|text| fs::write(&self.cursor_path, text))
            {
                Ok(Ok(())) => self.saved = self.cursors.clone(),
                Ok(Err(e)) => eprintln!("fleet: could not save how far the logs were sent: {e}"),
                Err(e) => eprintln!("fleet: could not save how far the logs were sent: {e}"),
            }
        }
    }

    fn collect(&mut self, now: u64) {
        for (ts, line) in agent_log::take() {
            self.add("kiri-agent", guess_level(&line), &line, ts);
        }
        self.collect_kmsg(now);
        self.collect_file("kubelet", "logs/kubernetes.log", "", now);
        self.collect_file("hypervisor", "logs/hypervisor.log", "", now);
        let vms = fs::read_dir(self.store_root.join("vms"))
            .into_iter()
            .flatten()
            .flatten();
        let ids: BTreeSet<String> = vms
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        // Forget VMs that were deleted.
        self.cursors.files.retain(|file, _| {
            file.strip_prefix("vms/")
                .is_none_or(|f| ids.contains(f.split('/').next().unwrap_or("")))
        });
        for id in &ids {
            let file = format!("vms/{id}/serial.log");
            // The console page looks for lines that name the VM.
            self.collect_file("hypervisor", &file, &format!("{id} console: "), now);
            let path = self.store_root.join(&file);
            if fs::metadata(&path).is_ok_and(|m| m.len() > SERIAL_LOG_MAX_BYTES) {
                // QEMU appends, so it goes on writing at the new end.
                let _ = fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .and_then(|f| f.set_len(0));
            }
        }
    }

    fn add(&mut self, unit: &'static str, level: &'static str, message: &str, ts: u64) {
        let message = clean_line(message);
        if message.is_empty() {
            return;
        }
        if self.queue.len() >= LOG_QUEUE_LINES {
            self.queue.pop_front();
        }
        self.queue.push_back(LogLine {
            unit,
            level,
            message,
            ts,
        });
    }

    fn collect_file(&mut self, unit: &'static str, file: &str, prefix: &str, now: u64) {
        let mut offset = self.cursors.files.get(file).copied().unwrap_or(0);
        let Ok(lines) = read_new_lines(&self.store_root.join(file), &mut offset) else {
            return;
        };
        self.cursors.files.insert(file.to_string(), offset);
        for line in lines
            .iter()
            .map(|l| clean_line(l))
            .filter(|l| !l.is_empty())
        {
            self.add(unit, guess_level(&line), &format!("{prefix}{line}"), now);
        }
    }

    fn collect_kmsg(&mut self, now: u64) {
        let Some(mut kmsg) = self.kmsg.take() else {
            return;
        };
        let uptime = fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split('.').next()?.parse::<u64>().ok())
            .unwrap_or(0);
        let booted = now.saturating_sub(uptime);
        let mut buf = vec![0u8; 8192];
        // Each read gives one message, and `WouldBlock` once there are no more.
        for _ in 0..LOG_QUEUE_LINES {
            match kmsg.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(m) = parse_kmsg(&String::from_utf8_lossy(&buf[..n]))
                        && m.seq >= self.cursors.kmsg_seq
                    {
                        self.cursors.kmsg_seq = m.seq + 1;
                        self.add("dmesg", m.level, m.text, booted + m.since_boot_secs);
                    }
                }
                // Messages were overwritten before they were read. The next read goes on after them.
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                Err(_) => break,
            }
        }
        self.kmsg = Some(kmsg);
    }
}

fn open_kmsg() -> Option<fs::File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/kmsg")
            .inspect_err(|e| eprintln!("fleet: kernel messages will not be sent: /dev/kmsg: {e}"))
            .ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
struct KernelMessage<'a> {
    level: &'static str,
    seq: u64,
    since_boot_secs: u64,
    text: &'a str,
}

/// Parses `<priority>,<sequence>,<microseconds since boot>,<flags>;<text>`, which may be followed
/// by lines with device details.
fn parse_kmsg(raw: &str) -> Option<KernelMessage<'_>> {
    let (head, rest) = raw.split_once(';')?;
    let mut fields = head.split(',');
    let priority: u32 = fields.next()?.parse().ok()?;
    let seq = fields.next()?.parse().ok()?;
    let micros: u64 = fields.next()?.parse().ok()?;
    Some(KernelMessage {
        level: match priority & 7 {
            0..=3 => "error",
            4 => "warn",
            7 => "debug",
            _ => "info",
        },
        seq,
        since_boot_secs: micros / 1_000_000,
        text: rest.lines().next()?,
    })
}

/// Reads the complete lines added to a file since `offset`, and moves `offset` past them.
fn read_new_lines(path: &Path, offset: &mut u64) -> std::io::Result<Vec<String>> {
    use std::io::{Seek, SeekFrom};
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len < *offset {
        // It was rotated or emptied.
        *offset = 0;
    }
    let skipped = (len - *offset).saturating_sub(LOG_READ_MAX_BYTES);
    *offset += skipped;
    file.seek(SeekFrom::Start(*offset))?;
    let mut data = Vec::new();
    file.take(LOG_READ_MAX_BYTES).read_to_end(&mut data)?;
    let complete = match data.iter().rposition(|b| *b == b'\n') {
        Some(end) => end + 1,
        // A line that is longer than anything we send does not need its end.
        None if data.len() > LOG_LINE_MAX_BYTES => data.len(),
        None => 0,
    };
    *offset += complete as u64;
    let mut lines: Vec<String> = String::from_utf8_lossy(&data[..complete])
        .lines()
        .map(str::to_string)
        .collect();
    if skipped > 0 && !lines.is_empty() {
        // The first one is most likely cut.
        lines[0] = format!("({skipped} bytes of this log were not sent)");
    }
    Ok(lines)
}

/// Drops terminal escapes and control characters, and cuts very long lines.
fn clean_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len().min(LOG_LINE_MAX_BYTES));
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.next_if_eq(&'[').is_some() {
                // Up to and including the letter that ends the sequence.
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        let c = if c == '\t' { ' ' } else { c };
        if c.is_control() {
            continue;
        }
        if out.len() + c.len_utf8() > LOG_LINE_MAX_BYTES {
            break;
        }
        out.push(c);
    }
    out.trim().to_string()
}

/// The level a line gives itself: logfmt (`level=error`), klog (`E0102 ...`) or plain words.
fn guess_level(line: &str) -> &'static str {
    if let Some((_, rest)) = line.split_once("level=") {
        let word = rest.trim_start_matches('"');
        for (name, level) in [
            ("err", "error"),
            ("fatal", "error"),
            ("panic", "error"),
            ("warn", "warn"),
            ("debug", "debug"),
            ("info", "info"),
        ] {
            if word.starts_with(name) {
                return level;
            }
        }
    }
    let b = line.as_bytes();
    if b.len() > 5 && b[1..5].iter().all(u8::is_ascii_digit) {
        match b[0] {
            b'E' | b'F' => return "error",
            b'W' => return "warn",
            b'I' => return "info",
            _ => {}
        }
    }
    let lower = line.to_ascii_lowercase();
    if ["error", "failed", "panicked"]
        .iter()
        .any(|w| lower.contains(w))
    {
        "error"
    } else if lower.contains("warn") {
        "warn"
    } else {
        "info"
    }
}

/// What this process prints. PID 1 has only the console to print to, so its output is copied from
/// there: stderr becomes a pipe, and a thread passes every line on to the console and keeps it.
mod agent_log {
    use super::{Mutex, VecDeque, lock};

    const MAX_LINES: usize = 1000;
    static LINES: Mutex<VecDeque<(u64, String)>> = Mutex::new(VecDeque::new());

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn keep(ts: u64, line: String) {
        let mut lines = lock(&LINES);
        if lines.len() >= MAX_LINES {
            lines.pop_front();
        }
        lines.push_back((ts, line));
    }

    pub(super) fn take() -> VecDeque<(u64, String)> {
        std::mem::take(&mut lock(&LINES))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn capture() {
        if let Err(e) = try_capture() {
            eprintln!("fleet: the agent's own log will not be sent: {e}");
        }
    }

    #[cfg(target_os = "linux")]
    fn try_capture() -> std::io::Result<()> {
        use std::fs::File;
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};

        /// A longer line is passed on in pieces.
        const MAX_PIECE: u64 = 8192;

        let mut console = File::from(std::io::stderr().as_fd().try_clone_to_owned()?);
        let last_words = console.try_clone()?;
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe2(2) writes.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: pipe2(2) just opened both, and nothing else owns them.
        let (reader, writer) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };

        std::thread::Builder::new()
            .name("agent-log".into())
            .spawn(move || {
                // Must never print to stderr or panic: it is what empties the pipe.
                let mut reader = BufReader::new(File::from(reader));
                let mut line = Vec::new();
                loop {
                    line.clear();
                    match reader.by_ref().take(MAX_PIECE).read_until(b'\n', &mut line) {
                        Ok(0) => return,
                        Ok(_) => {
                            let _ = console.write_all(&line);
                            keep(
                                crate::now_epoch_secs(),
                                String::from_utf8_lossy(&line).trim_end().to_string(),
                            );
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => return,
                    }
                }
            })?;
        // The process may end before the thread has read a panic message, so that skips the pipe.
        std::panic::set_hook(Box::new(move |info| {
            let _ = writeln!(&mut &last_words, "kiri-initd: {info}");
        }));
        // SAFETY: both descriptors are open. Descriptor 2 is replaced in one step.
        if unsafe { libc::dup2(writer.as_raw_fd(), libc::STDERR_FILENO) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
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
    let (host_mode, boot_dir, current, cfg_keys, require_signed) = {
        let guard = engine.lock().unwrap();
        let (bd, slot) = match guard.ab.as_ref() {
            Some(ab) => (ab.boot_dir().to_path_buf(), ab.active_slot()),
            None => (PathBuf::from(BOOT_MOUNT), guard.active_slot),
        };
        (
            guard.host_mode,
            bd,
            slot,
            guard.config.security.release_signing_keys.clone(),
            guard.config.security.require_signed_releases,
        )
    };
    if host_mode {
        return Err(
            "A/B OS release upgrades are not supported on in-place Linux hosts (update kiri-initd and host OS packages directly)".into(),
        );
    }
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
fn reboot_into_new_slot(vms: &VmManager) {
    let disabled = std::env::var("KIRI_AUTO_REBOOT").is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"));
    if std::process::id() != 1 || disabled {
        eprintln!("fleet: auto-reboot skipped (not PID 1 or KIRI_AUTO_REBOOT disabled); reboot to boot the new slot");
    } else {
        vms.shutdown_all(HOST_VM_GRACE);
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
    Some(run_tool(&mut cmd, KUBECTL_TIMEOUT).and_then(|out| if out.success { Ok(out.stdout) } else { Err(out.stderr) }))
}

const NO_KUBERNETES: &str = "Kubernetes is not set up on this node.";

#[derive(Debug, Clone, PartialEq, Eq)]
enum DrainOutcome {
    /// No k3s binary or kubeconfig on this node (e.g. standalone container host).
    Skipped,
    /// Cordoned, and every pod that can leave has left.
    Drained,
    /// Cordoned, but `kubectl drain` did not finish.
    Incomplete(String),
    /// `kubectl cordon` returned an error or timed out; the API server may still have applied
    /// the cordon patch, so the caller MUST retain the drain marker for post-reboot uncordon.
    CordonFailed(String),
}

/// Keeps new pods off this node.
fn cordon_node(store_root: &Path, host: &str) -> Result<(), String> {
    let out = kubectl(store_root, &["cordon", host]).ok_or(NO_KUBERNETES)??;
    eprintln!("fleet: {out}");
    Ok(())
}

/// Best-effort `cordon` + `drain`, before an upgrade reboot or when the controller asks.
fn drain_node(store_root: &Path, host: &str) -> DrainOutcome {
    match cordon_node(store_root, host) {
        Err(e) if e == NO_KUBERNETES => {
            eprintln!("fleet: drain skipped: no k3s kubeconfig or binary on this node");
            return DrainOutcome::Skipped;
        }
        Err(e) => {
            eprintln!("fleet: cordon {host} failed: {e}");
            return DrainOutcome::CordonFailed(e);
        }
        Ok(()) => {}
    }
    let args = [
        "drain",
        host,
        "--ignore-daemonsets",
        "--delete-emptydir-data",
        "--force",
        "--timeout=45s",
    ];
    match kubectl(store_root, &args) {
        Some(Ok(_)) => {
            eprintln!("fleet: drained {host}");
            DrainOutcome::Drained
        }
        Some(Err(e)) => {
            eprintln!("fleet: drain {host} incomplete: {e}");
            DrainOutcome::Incomplete(e)
        }
        None => DrainOutcome::Incomplete(NO_KUBERNETES.into()),
    }
}

/// Best-effort `uncordon`. Returns `Ok` only once `kubectl uncordon` succeeds AND the node
/// object reports schedulable (`spec.unschedulable != true`), ensuring a node drained before an
/// A/B reboot is never stranded `SchedulingDisabled`.
fn uncordon_node(store_root: &Path, host: &str) -> Result<(), String> {
    let run =
        |args: &[&str]| kubectl(store_root, args).unwrap_or_else(|| Err(NO_KUBERNETES.into()));
    let done = run(&["uncordon", host]).and_then(|out| {
        eprintln!("fleet: {out}");
        match run(&["get", "node", host, "-o", "jsonpath={.spec.unschedulable}"]) {
            Ok(val) if val.trim() == "true" => {
                Err("the node still reports spec.unschedulable=true".into())
            }
            Ok(_) => Ok(()),
            Err(e) => Err(format!("could not check that it is schedulable: {e}")),
        }
    });
    if let Err(e) = &done {
        eprintln!("fleet: uncordon {host} not done yet: {e}");
    }
    done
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

fn read_wg_traffic(iface: &str) -> (u64, u64) {
    let rx = fs::read_to_string(format!("/sys/class/net/{iface}/statistics/rx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let tx = fs::read_to_string(format!("/sys/class/net/{iface}/statistics/tx_bytes"))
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
    fn edge_proxy_is_opt_in_and_never_falls_back_to_another_address() {
        let bind = |pairs: &[(&str, &str)]| {
            edge_bind_from(|k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()))
        };
        assert_eq!(bind(&[]), None);
        assert_eq!(bind(&[("kiri.edge", "0")]), None);
        assert_eq!(bind(&[("kiri.edge_bind", "127.0.0.1:8080")]), None);
        assert_eq!(bind(&[("kiri.edge", "1")]), Some("0.0.0.0:80".parse().unwrap()));
        assert_eq!(
            bind(&[("kiri.edge", "1"), ("kiri.edge_bind", "10.0.0.1:8080")]),
            Some("10.0.0.1:8080".parse().unwrap())
        );
        assert_eq!(bind(&[("kiri.edge", "1"), ("kiri.edge_bind", "localhost")]), None);
    }

    #[test]
    fn unreadable_hive_answers_do_not_quote_secrets() {
        for body in [
            r#"{"epoch":"hunter2hunter2","directives":[]}"#,
            r#"{"epoch":1,"directives":[{"kind":"hunter2hunter2"}]}"#,
            r#"{"epoch":1,"directives":[{"kind":"dispatch-task","secrets_b64":{"a":"hunter2hunter2""#,
        ] {
            let err = parse_hive_answer(body.as_bytes()).unwrap_err();
            assert!(!err.contains("hunter2"), "{err}");
        }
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

    use crate::vm::tests::{FakeRuntime, TempDir, spec};
    use serde_json::json;

    #[derive(Default)]
    struct FakeHost {
        calls: Mutex<Vec<&'static str>>,
        broken: bool,
    }

    impl FakeHost {
        fn call(&self, name: &'static str) -> Result<(), String> {
            lock(&self.calls).push(name);
            if self.broken {
                Err("no route to host".into())
            } else {
                Ok(())
            }
        }
    }

    impl HostOps for FakeHost {
        fn cordon(&self) -> Result<(), String> {
            self.call("cordon")
        }
        fn uncordon(&self) -> Result<(), String> {
            self.call("uncordon")
        }
        fn drain(&self) -> DrainOutcome {
            self.call("drain")
                .map_or_else(DrainOutcome::Incomplete, |()| DrainOutcome::Drained)
        }
        fn power_off(&self) -> Result<(), String> {
            self.call("poweroff")
        }
    }

    fn command(id: &str, kind: CommandKind, action: &str) -> PendingNodeCommand {
        PendingNodeCommand {
            id: id.into(),
            kind,
            action: action.into(),
            vm: (kind == CommandKind::Vm).then(|| spec("vm_a")),
            expires_epoch_secs: 1_000,
        }
    }

    fn new_queue(dir: &TempDir, boot: &str) -> (CommandQueue, Vec<String>) {
        CommandQueue::load(dir.0.join("commands.json"), boot)
    }

    fn fake_vms(dir: &TempDir) -> (FakeRuntime, VmManager) {
        let fake = FakeRuntime::default();
        let vms = VmManager::new(&dir.0, Box::new(fake.clone()), Duration::from_millis(20));
        (fake, vms)
    }

    #[test]
    fn command_wire_format_matches_the_controller() {
        let body = json!({
            "approved": true, "revoked": false, "pairing_code": "ABC123", "mesh_ip": "100.88.0.2",
            "mesh_prefix": 16, "desired_config_rev": 3, "cluster_name": null, "cluster_role": null,
            "pending_commands": [
                { "id": "cmd_1", "kind": "machine", "action": "cordon", "expires_epoch_secs": 9 },
                { "id": "cmd_2", "kind": "from-the-future", "action": "x", "expires_epoch_secs": 9 },
                { "id": "cmd_3", "kind": "vm", "action": "snapshot", "expires_epoch_secs": 9, "vm": {
                    "vm_id": "vm_a", "name": "a", "guest_os": "debian-12", "vcpus": 2,
                    "memory_mb": 512, "disk_gb": 8, "ip_address": "", "snapshot_id": "snap_1",
                    "snapshot_name": "s" } },
                { "id": "cmd_4", "kind": "cert-renew", "action": "renew-certificate", "expires_epoch_secs": 9 }
            ]
        });
        let (resp, pending) = split_sync_response(body).unwrap();
        assert_eq!(resp.desired_config_rev, 3);
        let ids: Vec<_> = pending.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            ["cmd_1", "cmd_3", "cmd_4"],
            "an unknown kind does not break the sync"
        );
        assert_eq!(
            pending[1].vm.as_ref().unwrap().snapshot_id.as_deref(),
            Some("snap_1")
        );

        let result = NodeCommandResult {
            id: "cmd_3".into(),
            status: CommandStatus::Completed,
            detail: "ok".into(),
            ip_address: None,
            size_mb: Some(7),
            sha256: None,
        };
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            json!({ "id": "cmd_3", "status": "completed", "detail": "ok", "ip_address": null, "size_mb": 7 })
        );

        let clone: VmCommandSpec = serde_json::from_value(json!({
            "vm_id": "vm_b", "name": "b", "guest_os": "x", "vcpus": 2, "memory_mb": 512, "disk_gb": 8,
            "iso_url": "https://a.example/x.iso", "network_bridge": "vmbr0", "uefi": true,
            "gpu_pci_bdf": "0000:01:00.0", "source_vm_id": "vm_a", "full_clone": true
        }))
        .unwrap();
        assert_eq!(clone.source_vm_id.as_deref(), Some("vm_a"));
        assert!(clone.full_clone && !clone.is_template && clone.uefi == Some(true));
        let state = VmLiveState { vm_id: "vm_a".into(), running: true };
        assert_eq!(serde_json::to_value(state).unwrap(), json!({ "vm_id": "vm_a", "running": true }));
    }

    #[test]
    fn unacknowledged_completion_survives_a_failed_sync_and_restart() {
        let dir = TempDir::new("sync-retry");
        let (mut queue, _) = new_queue(&dir, "boot-1");
        queue.accept(vec![command("cmd_retry", CommandKind::Machine, "cordon")], 10);
        queue.acknowledge(&queue.unsent(), 11);
        queue.finish("cmd_retry", Ok(CommandOutcome::new("cordoned")));
        let sent = queue.unsent();
        assert_eq!(sent[0].status, CommandStatus::Completed);
        // A failed sync never reaches acknowledge().
        drop(queue);
        let (mut queue, _) = new_queue(&dir, "boot-1");
        assert_eq!(queue.unsent(), sent);
        queue.acknowledge(&sent, 12);
        assert!(queue.unsent().is_empty());
    }

    #[test]
    fn a_command_starts_only_after_the_controller_knows() {
        let dir = TempDir::new("queue");
        let (mut q, _) = new_queue(&dir, "boot-1");
        let off = || command("cmd_off", CommandKind::Machine, "poweroff");
        assert!(q.accept(vec![off()], 10));
        let sent = q.unsent();
        assert_eq!((sent.len(), sent[0].status), (1, CommandStatus::Running));

        // That sync failed, so nothing was acknowledged. The controller sends it again.
        assert!(!q.accept(vec![off()], 12), "already known");
        assert_eq!(q.unsent(), sent);

        let ready = q.acknowledge(&sent, 14);
        assert_eq!(ready.len(), 1);
        assert!(q.unsent().is_empty());
        assert!(q.acknowledge(&sent, 15).is_empty(), "it starts once");
        assert!(!q.accept(vec![off()], 16));
        let again = q.unsent();
        assert_eq!(again, sent, "the controller lost our answer");
        assert!(
            q.acknowledge(&again, 17).is_empty(),
            "and still it starts once"
        );
    }

    #[test]
    fn finished_and_expired_commands_do_not_run() {
        let dir = TempDir::new("dedupe");
        let (mut q, _) = new_queue(&dir, "boot-1");
        let cordon = || command("cmd_c", CommandKind::Machine, "cordon");
        assert!(!q.accept(vec![cordon()], 1_000), "expired");
        assert!(q.unsent().is_empty());

        assert!(q.accept(vec![cordon()], 10));
        let running = q.unsent();
        assert_eq!(q.acknowledge(&running, 11).len(), 1);
        q.finish("cmd_c", Ok(CommandOutcome::new("done")));
        // An acknowledgement of the older `running` does not count for the result.
        assert!(q.acknowledge(&running, 12).is_empty());
        let finished = q.unsent();
        assert_eq!(finished[0].status, CommandStatus::Completed);
        q.acknowledge(&finished, 13);
        assert!(q.unsent().is_empty());

        // Also after a restart of the agent.
        drop(q);
        let (mut q, _) = new_queue(&dir, "boot-2");
        assert!(q.unsent().is_empty());
        assert!(!q.accept(vec![cordon()], 14));
        assert_eq!(q.unsent(), finished);

        // Accepted in time, but the controller heard of it too late.
        q.accept(
            vec![command("cmd_late", CommandKind::Machine, "poweroff")],
            990,
        );
        let sent = q.unsent();
        assert!(q.acknowledge(&sent, 1_000).is_empty());
        assert_eq!(q.unsent()[0].status, CommandStatus::Failed);
    }

    #[test]
    fn a_restart_settles_what_it_cut_short() {
        let after_restart = |boot: &str, start: bool| {
            let dir = TempDir::new("restart");
            let (mut q, _) = new_queue(&dir, "boot-1");
            q.accept(
                vec![
                    command("cmd_off", CommandKind::Machine, "poweroff"),
                    command("cmd_vm", CommandKind::Vm, "create"),
                ],
                10,
            );
            if start {
                q.acknowledge(&q.unsent(), 11);
            }
            let (q, unfinished) = new_queue(&dir, boot);
            let status: Vec<_> = q.unsent().iter().map(|r| r.status).collect();
            (status, unfinished)
        };
        use CommandStatus::{Completed, Failed};
        assert_eq!(
            after_restart("boot-2", true),
            (vec![Completed, Failed], vec!["vm_a".to_string()])
        );
        assert_eq!(
            after_restart("boot-1", true),
            (vec![Failed, Failed], vec!["vm_a".to_string()])
        );
        assert_eq!(
            after_restart("boot-2", false),
            (vec![Failed, Failed], vec![])
        );
    }

    #[test]
    fn vm_details_are_reported_and_secrets_forgotten() {
        let dir = TempDir::new("secrets");
        let (mut q, _) = new_queue(&dir, "boot-1");
        let mut create = command("cmd_vm", CommandKind::Vm, "clone");
        create.vm.as_mut().unwrap().cloud_init_user_data = Some("password: hunter2".into());
        q.accept(vec![create], 10);
        q.acknowledge(&q.unsent(), 11);
        let (_, unfinished) = new_queue(&dir, "boot-1");
        assert_eq!(unfinished, ["vm_a"], "a clone that was cut short is removed");
        let sha256 = Some("ab".repeat(32));
        q.finish("cmd_vm", Ok(CommandOutcome { sha256: sha256.clone(), ..Default::default() }));
        assert_eq!(q.unsent()[0].sha256, sha256);
        let saved = fs::read_to_string(dir.0.join("commands.json")).unwrap();
        assert!(!saved.contains("hunter2"));
    }

    #[test]
    fn the_command_log_does_not_grow_without_end() {
        let dir = TempDir::new("prune");
        let (mut q, _) = new_queue(&dir, "b");
        for n in 0..MAX_REMEMBERED_COMMANDS + 50 {
            q.log.commands.push(RememberedCommand {
                command: command(&format!("cmd_{n}"), CommandKind::Machine, "cordon"),
                result: NodeCommandResult {
                    id: format!("cmd_{n}"),
                    status: if n == 0 {
                        CommandStatus::Running
                    } else {
                        CommandStatus::Completed
                    },
                    detail: String::new(),
                    ip_address: None,
                    size_mb: None,
                    sha256: None,
                },
                delivered: true,
                started: true,
            });
        }
        q.accept(vec![command("cmd_new", CommandKind::Machine, "cordon")], 10);
        assert_eq!(q.log.commands.len(), MAX_REMEMBERED_COMMANDS);
        assert_eq!(q.log.commands[0].command.id, "cmd_0", "still running");
        assert_eq!(q.log.commands.last().unwrap().command.id, "cmd_new");
    }

    #[test]
    fn commands_reach_the_host_and_the_vms() {
        let dir = TempDir::new("dispatch");
        let (fake, vms) = fake_vms(&dir);
        let run = |host: &FakeHost, c: PendingNodeCommand| {
            let store = TempDir::new("one");
            let queue = Mutex::new(new_queue(&store, "b").0);
            lock(&queue).accept(vec![c.clone()], 10);
            let sent = lock(&queue).unsent();
            assert_eq!(lock(&queue).acknowledge(&sent, 11).len(), 1);
            run_command(&c, &queue, host, &vms);
            lock(&queue).unsent().pop()
        };
        let machine = |action: &str| command("cmd", CommandKind::Machine, action);
        let ok = FakeHost::default();
        for action in ["cordon", "uncordon", "drain"] {
            assert_eq!(
                run(&ok, machine(action)).unwrap().status,
                CommandStatus::Completed,
                "{action}"
            );
        }
        assert!(
            run(&ok, machine("poweroff")).is_none(),
            "it stays `running` while the node goes down"
        );
        assert_eq!(
            *lock(&ok.calls),
            ["cordon", "uncordon", "drain", "poweroff"]
        );

        let bad = FakeHost {
            broken: true,
            ..Default::default()
        };
        for action in ["cordon", "uncordon", "drain", "poweroff"] {
            let result = run(&bad, machine(action)).unwrap();
            assert_eq!(result.status, CommandStatus::Failed, "{action}");
            assert!(result.detail.contains("no route to host"), "{result:?}");
        }

        for c in [
            machine("reboot"),
            machine("self-destruct"),
            command("cmd", CommandKind::CertRenew, "renew-certificate"),
            PendingNodeCommand {
                vm: None,
                ..command("cmd", CommandKind::Vm, "start")
            },
        ] {
            assert_eq!(run(&ok, c).unwrap().status, CommandStatus::Failed);
        }

        let created = run(&ok, command("cmd", CommandKind::Vm, "create")).unwrap();
        assert_eq!(created.status, CommandStatus::Completed);
        assert_eq!(created.ip_address.as_deref(), Some("10.0.0.5"));
        let mut snapshot = command("cmd", CommandKind::Vm, "snapshot");
        snapshot.vm.as_mut().unwrap().snapshot_id = Some("snap_1".into());
        assert_eq!(run(&ok, snapshot).unwrap().size_mb, Some(700));
        fake.state().broken.insert("reset");
        fake.state().broken.insert("terminate");
        let failed = run(&ok, command("cmd", CommandKind::Vm, "reboot")).unwrap();
        assert_eq!(failed.status, CommandStatus::Failed);
    }

    #[test]
    fn kubernetes_actions_say_when_there_is_no_kubernetes() {
        if KUBECONFIGS.iter().any(|p| Path::new(p).exists()) {
            return;
        }
        let dir = TempDir::new("nok8s");
        assert_eq!(cordon_node(&dir.0, "n").unwrap_err(), NO_KUBERNETES);
        assert_eq!(uncordon_node(&dir.0, "n").unwrap_err(), NO_KUBERNETES);
        assert_eq!(drain_node(&dir.0, "n"), DrainOutcome::Skipped);
    }

    #[test]
    fn lanes_keep_order_and_do_not_wait_for_each_other() {
        let lanes = Lanes::default();
        let (tx, rx) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        lanes.run("a".into(), move || {
            let _ = blocked.recv();
        });
        for n in 0..5 {
            let tx = tx.clone();
            lanes.run("a".into(), move || tx.send(n).unwrap());
        }
        lanes.run("b".into(), move || tx.send(99).unwrap());
        let next = || rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(next(), 99);
        release.send(()).unwrap();
        assert_eq!((0..5).map(|_| next()).collect::<Vec<_>>(), [0, 1, 2, 3, 4]);
    }

    #[test]
    fn log_files_are_read_once_and_survive_rotation() {
        let dir = TempDir::new("tail");
        let path = dir.0.join("x.log");
        let append = |text: &str| {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(text.as_bytes()).unwrap();
        };
        let mut at = 0;
        assert!(read_new_lines(&path, &mut at).is_err());
        append("one\ntwo\nthr");
        assert_eq!(read_new_lines(&path, &mut at).unwrap(), ["one", "two"]);
        assert!(read_new_lines(&path, &mut at).unwrap().is_empty());
        append("ee\n");
        assert_eq!(read_new_lines(&path, &mut at).unwrap(), ["three"]);
        fs::write(&path, "new\n").unwrap();
        assert_eq!(read_new_lines(&path, &mut at).unwrap(), ["new"]);

        append(&"filler line\n".repeat(20_000));
        append("last\n");
        let lines = read_new_lines(&path, &mut at).unwrap();
        assert!(lines[0].contains("were not sent"), "{}", lines[0]);
        assert_eq!(lines.last().unwrap(), "last");
        assert_eq!(at, fs::metadata(&path).unwrap().len());
    }

    #[test]
    fn log_lines_are_cleaned_and_levelled() {
        assert_eq!(clean_line("\x1b[1;31mred\x1b[0m\tx\r\0"), "red x");
        assert_eq!(
            clean_line(&"\u{e9}".repeat(5_000)).len(),
            LOG_LINE_MAX_BYTES
        );
        for (line, level) in [
            ("time=\"x\" level=error msg=\"boom\"", "error"),
            ("time=\"x\" level=info msg=\"no error\"", "info"),
            ("time=\"x\" level=warning msg=y", "warn"),
            ("E1225 10:00:00.0 1 a.go:1] x", "error"),
            ("W1225 10:00:00.0 1 a.go:1] x", "warn"),
            ("fleet: flashing failed: x", "error"),
            ("fleet: wg0 synced", "info"),
        ] {
            assert_eq!(guess_level(line), level, "{line}");
        }
        let m = parse_kmsg("4,1234,5000001,-;eth0: link down\n SUBSYSTEM=net\n").unwrap();
        assert_eq!(
            (m.level, m.seq, m.since_boot_secs, m.text),
            ("warn", 1234, 5, "eth0: link down")
        );
        assert_eq!(
            parse_kmsg("27,1,0,-;x").unwrap().level,
            "error",
            "facility 3, priority 3"
        );
        assert!(parse_kmsg("junk").is_none());
    }

    #[test]
    fn logs_are_pushed_once_and_kept_when_the_controller_is_away() {
        let dir = TempDir::new("ship");
        fs::create_dir_all(dir.0.join("logs")).unwrap();
        fs::create_dir_all(dir.0.join("vms/vm_a")).unwrap();
        fs::write(dir.0.join("logs/kubernetes.log"), "level=error msg=k\n").unwrap();
        fs::write(
            dir.0.join("logs/hypervisor.log"),
            "vm_a: create completed.\n",
        )
        .unwrap();
        fs::write(dir.0.join("vms/vm_a/serial.log"), "Booting\n\n").unwrap();
        // The host's own kernel and agent messages would make the result depend on the machine.
        let shipper = || LogShipper {
            kmsg: None,
            ..LogShipper::new(&dir.0, dir.0.join("cursors.json"), "b".into())
        };
        let tick = |s: &mut LogShipper, answer: Result<(), PushError>| {
            let mut got = None;
            s.next_push = Instant::now();
            s.tick(|lines| {
                got = Some(
                    lines
                        .iter()
                        .filter(|l| l.unit != "kiri-agent")
                        .cloned()
                        .collect::<Vec<_>>(),
                );
                answer
            });
            got.unwrap_or_default()
        };

        let mut s = shipper();
        let first = tick(&mut s, Err(PushError::Retry("away".into())));
        let short: Vec<_> = first
            .iter()
            .map(|l| (l.unit, l.level, l.message.as_str()))
            .collect();
        assert_eq!(
            short,
            [
                ("kubelet", "error", "level=error msg=k"),
                ("hypervisor", "info", "vm_a: create completed."),
                ("hypervisor", "info", "vm_a console: Booting"),
            ]
        );
        assert!(
            s.next_push > Instant::now() + LOG_PUSH_INTERVAL,
            "it waits longer after a failure"
        );
        assert!(!dir.0.join("cursors.json").exists(), "nothing arrived yet");
        assert_eq!(
            tick(&mut shipper(), Err(PushError::Retry("away".into()))).len(),
            3,
            "a restart loses nothing"
        );
        assert_eq!(tick(&mut s, Ok(())), first);
        assert!(tick(&mut s, Ok(())).is_empty());
        assert!(
            tick(&mut shipper(), Ok(())).is_empty(),
            "nor does it send anything twice"
        );

        fs::write(
            dir.0.join("logs/kubernetes.log"),
            "level=error msg=k\nmore\n",
        )
        .unwrap();
        assert_eq!(tick(&mut s, Err(PushError::Refused("bad".into()))).len(), 1);
        assert!(
            tick(&mut s, Ok(())).is_empty(),
            "a refused batch does not block the rest"
        );

        // Many lines go in several requests, and the queue has an end.
        for n in 0..LOG_QUEUE_LINES + 10 {
            s.add("dmesg", "info", &format!("line {n}"), 1);
        }
        assert_eq!(s.queue.len(), LOG_QUEUE_LINES);
        assert_eq!(tick(&mut s, Ok(()))[0].message, "line 10");
        assert!(s.queue.len() >= LOG_QUEUE_LINES - LOG_BATCH_LINES);

        let batch = LogBatch {
            entries: &first[..1],
        };
        let body = serde_json::to_value(&batch).unwrap();
        assert_eq!(body["entries"][0]["unit"], "kubelet");
        assert!(body["entries"][0]["ts"].as_u64().is_some());

        fs::remove_dir_all(dir.0.join("vms/vm_a")).unwrap();
        s.collect(1);
        assert!(!s.cursors.files.keys().any(|f| f.starts_with("vms/")));
    }
}
