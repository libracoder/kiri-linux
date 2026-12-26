//! Pure-Rust Network Boot (PXE / iPXE / UEFI HTTP Boot) server for `kiri-fleetd`.
//!
//! Enables any PC or server on the local Ethernet network to boot Kiri Linux (`89.4 MiB`)
//! straight over the network with zero USB sticks and zero router DHCP modifications:
//! - **HTTP Netboot (`/netboot/boot.ipxe`, `/netboot/vmlinuz`, `/netboot/initramfs.cpio.gz`):**
//!   Serves the interactive iPXE boot menu and extracts/streams kernel + initramfs directly from
//!   the staged `--releases-dir` A/B bundle.
//! - **ProxyDHCP (`UDP 67` / `UDP 4011`):** Responds only to `PXEClient` broadcasts (leaving
//!   your existing router DHCP server untouched), directing BIOS/UEFI clients to chainload iPXE
//!   and directing iPXE clients directly to `http://<ip>:<port>/netboot/boot.ipxe`.
//! - **TFTP (`UDP 69`):** RFC 1350 + RFC 2347/2348 (`blksize`/`tsize`) server for PXE chainload
//!   images (`undionly.kpxe`, `ipxe-x86_64.efi`, `ipxe-arm64.efi`).

use flate2::read::GzDecoder;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tar::Archive;

const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const TFTP_DEFAULT_BLKSIZE: usize = 512;
const TFTP_MAX_BLKSIZE: usize = 1468;

/// Configuration for the built-in Kiri Fleet network boot server.
#[derive(Debug, Clone)]
pub struct NetbootConfig {
    pub http_listen: String,
    pub advertise_ip: Ipv4Addr,
    pub http_port: u16,
    pub fleet_url: String,
    pub ca_fingerprint: String,
    pub default_join_token: Option<String>,
    pub releases_dir: Option<PathBuf>,
    pub tftp_dir: Option<PathBuf>,
    pub enable_pxe_udp: bool,
}

/// Live runtime status reported by `GET /netboot/status` and startup banner.
#[derive(Debug, Clone)]
pub struct NetbootStatus {
    pub http_addr: SocketAddr,
    pub ipxe_url: String,
    pub advertise_ip: Ipv4Addr,
    pub proxy_dhcp_bound: bool,
    pub tftp_bound: bool,
    pub active_release: Option<String>,
}

/// Base URLs (`http://ip:port`) of the netboot servers running in this process, by fleet CA fingerprint.
static NETBOOT_BASES: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// Base URL machines can netboot from, when this fleet's plain-HTTP netboot server is running.
pub fn advertised_base(ca_fingerprint: &str) -> Option<String> {
    NETBOOT_BASES.lock().unwrap_or_else(PoisonError::into_inner).get(ca_fingerprint).cloned()
}

/// Resolves a request path to the `(arch, file)` it serves, or `None` when it is not a boot asset.
pub fn boot_asset_for_path(path: &str) -> Option<(&'static str, &'static str)> {
    let (arch, file) = match path.strip_prefix("/netboot/")?.split_once('/') {
        Some(("x86_64", file)) => ("x86_64", file),
        Some(("arm64", file)) => ("arm64", file),
        Some(_) => return None,
        None => ("x86_64", path.strip_prefix("/netboot/")?),
    };
    match file {
        "vmlinuz" => Some((arch, "vmlinuz")),
        "initramfs.cpio.gz" => Some((arch, "initramfs.cpio.gz")),
        _ => None,
    }
}

/// Boot assets already read by the controller's own HTTP server, keyed by release directory and file.
#[derive(Debug, Default)]
pub struct BootAssetCache {
    files: HashMap<(PathBuf, &'static str), Vec<u8>>,
}

impl BootAssetCache {
    /// Reads an asset of the newest staged release, unpacking its bundle at most once per release.
    pub fn load(&mut self, releases_dir: &Path, arch: &str, file: &'static str) -> Result<Vec<u8>, String> {
        let (_, dir) = find_latest_release_dir(releases_dir, arch)
            .ok_or_else(|| format!("no staged release for {arch}"))?;
        let key = (dir, file);
        if let Some(bytes) = self.files.get(&key) {
            return Ok(bytes.clone());
        }
        let bytes = load_boot_asset(releases_dir, arch, file)?;
        // An older release of the same architecture is not asked for again.
        self.files.retain(|(dir, _), _| dir.file_name() != key.0.file_name() || *dir == key.0);
        self.files.insert(key, bytes.clone());
        Ok(bytes)
    }
}

/// Cache of extracted kernel/initramfs bytes keyed by `(arch, asset_name)`.
#[derive(Debug, Default)]
struct AssetCache {
    files: HashMap<(String, String), Vec<u8>>,
}

/// Best-effort detection of the host's primary outbound LAN IPv4 address.
pub fn detect_lan_ipv4() -> Ipv4Addr {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
        && sock.connect("1.1.1.1:80").is_ok()
        && let Ok(SocketAddr::V4(v4)) = sock.local_addr()
        && !v4.ip().is_loopback()
        && !v4.ip().is_unspecified()
    {
        return *v4.ip();
    }
    Ipv4Addr::LOCALHOST
}

/// Renders the dynamic `#!ipxe` interactive boot menu for any PXE / iPXE / UEFI HTTP client.
pub fn render_ipxe_menu(
    cfg: &NetbootConfig,
    arch: &str,
    token_override: Option<&str>,
    default_entry: &str,
) -> String {
    let base = format!("http://{}:{}", cfg.advertise_ip, cfg.http_port);
    let safe_arch = match arch {
        "arm64" | "aarch64" => "arm64",
        _ => "x86_64",
    };
    let mut fleet_args = format!(
        "kiri.fleet={} kiri.ca_fp={}",
        cfg.fleet_url.trim(),
        cfg.ca_fingerprint.trim()
    );
    if let Some(tok) = token_override.or(cfg.default_join_token.as_deref()) {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            fleet_args.push_str(&format!(" kiri.join={trimmed}"));
        }
    }
    let default_target = match default_entry {
        "live-fleet" | "install-tui" | "auto-install" => default_entry,
        _ => "install-gui",
    };

    format!(
        "#!ipxe\n\
         # Kiri Linux Network Boot Menu (served by kiri-fleetd)\n\
         set base {base}/netboot/{safe_arch}\n\
         set cmdline_base console=tty0 console=ttyS0,115200n8 quiet\n\
         set fleet_args {fleet_args}\n\n\
         :start\n\
         menu Kiri Linux Network Boot ({safe_arch}) - {base}\n\
         item --gap --             ------------------------- Select Boot Mode -------------------------\n\
         item install-gui          Install Kiri Linux to Local Disk (Graphical Installer UI)\n\
         item live-fleet           Boot Diskless in RAM & Join Kiri Fleet (Zero Disk Touch)\n\
         item install-tui          Install Kiri Linux to Local Disk (Serial / Text TUI)\n\
         item auto-install         Unattended Auto-Install to /dev/sda & Join Fleet\n\
         item --gap --             --------------------------------------------------------------------\n\
         item shell                Drop to iPXE Shell\n\
         item reboot               Reboot Machine\n\
         choose --timeout 8000 --default {default_target} target && goto ${{target}}\n\n\
         :install-gui\n\
         echo Booting Kiri Linux Graphical Installer UI over HTTP...\n\
         kernel ${{base}}/vmlinuz initrd=initramfs.cpio.gz ${{cmdline_base}} kiri.slot=a kiri.install=1 kiri.install_ui=gui ${{fleet_args}}\n\
         initrd ${{base}}/initramfs.cpio.gz\n\
         boot\n\n\
         :live-fleet\n\
         echo Booting Kiri Linux Diskless in RAM and enrolling into Kiri Fleet...\n\
         kernel ${{base}}/vmlinuz initrd=initramfs.cpio.gz ${{cmdline_base}} kiri.slot=a ${{fleet_args}}\n\
         initrd ${{base}}/initramfs.cpio.gz\n\
         boot\n\n\
         :install-tui\n\
         echo Booting Kiri Linux Serial / Text Installer TUI...\n\
         kernel ${{base}}/vmlinuz initrd=initramfs.cpio.gz ${{cmdline_base}} kiri.slot=a kiri.install=1 kiri.install_ui=tui ${{fleet_args}}\n\
         initrd ${{base}}/initramfs.cpio.gz\n\
         boot\n\n\
         :auto-install\n\
         echo Booting Kiri Linux Unattended Auto-Installer (/dev/sda)...\n\
         kernel ${{base}}/vmlinuz initrd=initramfs.cpio.gz ${{cmdline_base}} kiri.slot=a kiri.install=auto kiri.disk=/dev/sda ${{fleet_args}}\n\
         initrd ${{base}}/initramfs.cpio.gz\n\
         boot\n\n\
         :shell\n\
         shell\n\n\
         :reboot\n\
         reboot\n"
    )
}

/// Finds the latest staged release version directory under `releases_dir` for `arch`.
pub fn find_latest_release_dir(releases_dir: &Path, arch: &str) -> Option<(String, PathBuf)> {
    let direct_arch = releases_dir.join(arch);
    if direct_arch.join("vmlinuz").is_file() || direct_arch.join("bundle.tar.gz").is_file() {
        return Some(("local".to_string(), direct_arch));
    }
    if releases_dir.join("vmlinuz").is_file() || releases_dir.join("bundle.tar.gz").is_file() {
        return Some(("local".to_string(), releases_dir.to_path_buf()));
    }

    let entries = fs::read_dir(releases_dir).ok()?;
    let mut versions: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let cand = e.path().join(arch);
            if cand.join("vmlinuz").is_file() || cand.join("bundle.tar.gz").is_file() {
                Some((name, cand))
            } else {
                None
            }
        })
        .collect();
    versions.sort_by(|a, b| a.0.cmp(&b.0));
    versions.pop()
}

/// Loads `vmlinuz` or `initramfs.cpio.gz` from a staged release dir (either direct file or inside `bundle.tar.gz`).
pub fn load_boot_asset(releases_dir: &Path, arch: &str, asset: &str) -> Result<Vec<u8>, String> {
    let (_, dir) = find_latest_release_dir(releases_dir, arch)
        .ok_or_else(|| format!("no staged release found for arch '{arch}' in {}", releases_dir.display()))?;

    let direct = dir.join(asset);
    if direct.is_file() {
        return fs::read(&direct).map_err(|e| format!("read {}: {e}", direct.display()));
    }

    let bundle_path = dir.join("bundle.tar.gz");
    if !bundle_path.is_file() {
        return Err(format!("missing {asset} and bundle.tar.gz in {}", dir.display()));
    }
    let file = fs::File::open(&bundle_path)
        .map_err(|e| format!("open {}: {e}", bundle_path.display()))?;
    let mut archive = Archive::new(GzDecoder::new(file));
    let entries = archive
        .entries()
        .map_err(|e| format!("read tar {}: {e}", bundle_path.display()))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("tar entry: {e}"))?;
        let path = entry.path().map_err(|e| format!("tar path: {e}"))?;
        let matches = path.file_name().and_then(|n| n.to_str()) == Some(asset);
        if matches {
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| format!("extract {asset}: {e}"))?;
            return Ok(buf);
        }
    }
    Err(format!("asset '{asset}' not found inside {}", bundle_path.display()))
}

/// Parsed subset of a PXE client DHCP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PxeDhcpRequest {
    pub xid: [u8; 4],
    pub flags: [u8; 2],
    pub chaddr: [u8; 16],
    pub hlen: u8,
    pub msg_type: u8,
    pub client_arch: Option<u16>,
    pub is_ipxe: bool,
}

/// Parses a BOOTP/DHCP packet and returns `Some(PxeDhcpRequest)` only when it is a valid
/// `PXEClient` DISCOVER (1) or REQUEST (3) packet. Normal LAN DHCP traffic returns `None`.
pub fn parse_pxe_dhcp_request(pkt: &[u8]) -> Option<PxeDhcpRequest> {
    if pkt.len() < 240 || pkt[0] != 1 {
        return None;
    }
    if pkt[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let hlen = pkt[2];
    let xid: [u8; 4] = pkt[4..8].try_into().ok()?;
    let flags: [u8; 2] = pkt[10..12].try_into().ok()?;
    let chaddr: [u8; 16] = pkt[28..44].try_into().ok()?;

    let mut msg_type = None;
    let mut is_pxe = false;
    let mut is_ipxe = false;
    let mut client_arch = None;

    let mut idx = 240;
    while idx < pkt.len() {
        let opt = pkt[idx];
        idx += 1;
        if opt == 0 {
            continue;
        }
        if opt == 255 {
            break;
        }
        if idx >= pkt.len() {
            break;
        }
        let len = pkt[idx] as usize;
        idx += 1;
        if idx + len > pkt.len() {
            break;
        }
        let val = &pkt[idx..idx + len];
        idx += len;

        match opt {
            53 if len == 1 => msg_type = Some(val[0]),
            60 => {
                if val.starts_with(b"PXEClient") {
                    is_pxe = true;
                }
            }
            77 => {
                if val.windows(4).any(|w| w == b"iPXE") {
                    is_ipxe = true;
                }
            }
            93 if len >= 2 => {
                client_arch = Some(u16::from_be_bytes([val[0], val[1]]));
            }
            _ => {}
        }
    }

    let msg_type = msg_type?;
    if !is_pxe || (msg_type != 1 && msg_type != 3) {
        return None;
    }
    Some(PxeDhcpRequest {
        xid,
        flags,
        chaddr,
        hlen,
        msg_type,
        client_arch,
        is_ipxe,
    })
}

/// Selects the PXE boot filename or HTTP iPXE URL for a parsed PXE client request.
pub fn select_pxe_bootfile(req: &PxeDhcpRequest, advertise_ip: Ipv4Addr, http_port: u16) -> String {
    if req.is_ipxe {
        let arch = match req.client_arch {
            Some(0x000B) => "arm64",
            _ => "x86_64",
        };
        return format!("http://{advertise_ip}:{http_port}/netboot/boot.ipxe?arch={arch}");
    }
    match req.client_arch {
        Some(0x0007) | Some(0x0009) => "ipxe-x86_64.efi".to_string(),
        Some(0x000B) => "ipxe-arm64.efi".to_string(),
        _ => "undionly.kpxe".to_string(),
    }
}

/// Builds a ProxyDHCP `DHCPOFFER` (2) or `DHCPACK` (5) reply packet.
/// Leaves `yiaddr` as `0.0.0.0` so the LAN's primary router assigns the IP address.
pub fn build_proxy_dhcp_reply(
    req: &PxeDhcpRequest,
    advertise_ip: Ipv4Addr,
    http_port: u16,
) -> Vec<u8> {
    let mut out = vec![0u8; 300];
    out[0] = 2; // BOOTREPLY
    out[1] = 1; // Ethernet
    out[2] = req.hlen;
    out[4..8].copy_from_slice(&req.xid);
    out[10..12].copy_from_slice(&req.flags);
    // yiaddr (16..20) intentionally stays 0.0.0.0 (ProxyDHCP does not lease IPs).
    out[20..24].copy_from_slice(&advertise_ip.octets()); // siaddr (next-server)
    out[28..44].copy_from_slice(&req.chaddr);

    let bootfile = select_pxe_bootfile(req, advertise_ip, http_port);
    let bf_bytes = bootfile.as_bytes();
    let copy_len = bf_bytes.len().min(127);
    out[108..108 + copy_len].copy_from_slice(&bf_bytes[..copy_len]);

    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    let mut p = 240;
    let reply_type = if req.msg_type == 1 { 2u8 } else { 5u8 }; // OFFER or ACK
    let push_opt = |buf: &mut Vec<u8>, pos: &mut usize, code: u8, data: &[u8]| {
        if *pos + 2 + data.len() + 1 > buf.len() {
            buf.resize(*pos + 2 + data.len() + 16, 0);
        }
        buf[*pos] = code;
        buf[*pos + 1] = data.len() as u8;
        buf[*pos + 2..*pos + 2 + data.len()].copy_from_slice(data);
        *pos += 2 + data.len();
    };
    push_opt(&mut out, &mut p, 53, &[reply_type]);
    push_opt(&mut out, &mut p, 54, &advertise_ip.octets());
    push_opt(&mut out, &mut p, 60, b"PXEClient");
    push_opt(&mut out, &mut p, 67, bf_bytes);
    out[p] = 255;
    out.truncate(p + 1);
    out
}

/// Validates a TFTP requested filename to prevent directory traversal.
pub fn sanitize_tftp_filename(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return None;
    }
    Some(trimmed)
}

/// Parses a TFTP RRQ packet (opcode 1), returning `(filename, requested_blksize, wants_tsize)`.
pub fn parse_tftp_rrq(pkt: &[u8]) -> Option<(String, Option<usize>, bool)> {
    if pkt.len() < 6 || u16::from_be_bytes([pkt[0], pkt[1]]) != 1 {
        return None;
    }
    let parts: Vec<&[u8]> = pkt[2..].split(|&b| b == 0).collect();
    if parts.len() < 2 {
        return None;
    }
    let filename = std::str::from_utf8(parts[0]).ok()?.to_string();
    let _mode = std::str::from_utf8(parts[1]).ok()?;

    let mut blksize = None;
    let mut wants_tsize = false;
    let mut i = 2;
    while i + 1 < parts.len() {
        let k = std::str::from_utf8(parts[i]).ok().unwrap_or("").to_ascii_lowercase();
        let v = std::str::from_utf8(parts[i + 1]).ok().unwrap_or("");
        if k == "blksize"
            && let Ok(n) = v.parse::<usize>()
        {
            blksize = Some(n.clamp(8, TFTP_MAX_BLKSIZE));
        } else if k == "tsize" {
            wants_tsize = true;
        }
        i += 2;
    }
    Some((filename, blksize, wants_tsize))
}

fn serve_tftp_transfer(peer: SocketAddr, data: Vec<u8>, blksize: Option<usize>, wants_tsize: bool) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));

    let effective_blk = blksize.unwrap_or(TFTP_DEFAULT_BLKSIZE);
    if blksize.is_some() || wants_tsize {
        let mut oack = vec![0u8, 6u8]; // OACK
        if let Some(bs) = blksize {
            oack.extend_from_slice(b"blksize\0");
            oack.extend_from_slice(bs.to_string().as_bytes());
            oack.push(0);
        }
        if wants_tsize {
            oack.extend_from_slice(b"tsize\0");
            oack.extend_from_slice(data.len().to_string().as_bytes());
            oack.push(0);
        }
        if sock.send_to(&oack, peer).is_err() {
            return;
        }
        let mut ack = [0u8; 64];
        let Ok((n, _)) = sock.recv_from(&mut ack) else {
            return;
        };
        if n < 4 || u16::from_be_bytes([ack[0], ack[1]]) != 4 || u16::from_be_bytes([ack[2], ack[3]]) != 0 {
            return;
        }
    }

    let mut block_num: u16 = 1;
    let mut offset = 0usize;
    loop {
        let end = (offset + effective_blk).min(data.len());
        let chunk = &data[offset..end];
        let mut pkt = Vec::with_capacity(4 + chunk.len());
        pkt.extend_from_slice(&3u16.to_be_bytes()); // DATA
        pkt.extend_from_slice(&block_num.to_be_bytes());
        pkt.extend_from_slice(chunk);

        let mut acked = false;
        for _ in 0..4 {
            if sock.send_to(&pkt, peer).is_err() {
                return;
            }
            let mut ack = [0u8; 64];
            if let Ok((n, _)) = sock.recv_from(&mut ack)
                && n >= 4
                && u16::from_be_bytes([ack[0], ack[1]]) == 4
                && u16::from_be_bytes([ack[2], ack[3]]) == block_num
            {
                acked = true;
                break;
            }
        }
        if !acked {
            return;
        }
        if chunk.len() < effective_blk {
            break;
        }
        offset = end;
        block_num = block_num.wrapping_add(1);
    }
}

fn spawn_tftp_server(bind_addr: &str, tftp_dir: PathBuf) -> bool {
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return false;
    };
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                continue;
            };
            let Some((raw_name, blksize, wants_tsize)) = parse_tftp_rrq(&buf[..n]) else {
                continue;
            };
            let Some(clean_name) = sanitize_tftp_filename(&raw_name) else {
                let err = build_tftp_error(2, "invalid filename");
                let _ = sock.send_to(&err, peer);
                continue;
            };
            let path = tftp_dir.join(clean_name);
            match fs::read(&path) {
                Ok(bytes) => {
                    std::thread::spawn(move || serve_tftp_transfer(peer, bytes, blksize, wants_tsize));
                }
                Err(_) => {
                    let err = build_tftp_error(1, "file not found");
                    let _ = sock.send_to(&err, peer);
                }
            }
        }
    });
    true
}

fn build_tftp_error(code: u16, msg: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + msg.len());
    out.extend_from_slice(&5u16.to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(msg.as_bytes());
    out.push(0);
    out
}

fn spawn_proxy_dhcp_listener(bind_addr: &str, advertise_ip: Ipv4Addr, http_port: u16) -> bool {
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return false;
    };
    let _ = sock.set_broadcast(true);
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                continue;
            };
            let Some(req) = parse_pxe_dhcp_request(&buf[..n]) else {
                continue;
            };
            let reply = build_proxy_dhcp_reply(&req, advertise_ip, http_port);
            let target = if peer.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 68)
            } else {
                peer
            };
            let _ = sock.send_to(&reply, target);
        }
    });
    true
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn write_http_response(stream: &mut TcpStream, status: u16, reason: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_netboot_http_conn(
    mut stream: TcpStream,
    cfg: &NetbootConfig,
    cache: &Mutex<AssetCache>,
    proxy_dhcp_bound: bool,
    tftp_bound: bool,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_http_response(&mut stream, 400, "Bad Request", "text/plain", b"bad request\n");
        return;
    }
    let method = parts[0];
    let target = parts[1];
    if method != "GET" && method != "HEAD" {
        write_http_response(&mut stream, 405, "Method Not Allowed", "text/plain", b"method not allowed\n");
        return;
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let params = parse_query_params(query);

    if path == "/netboot/boot.ipxe" || path == "/boot.ipxe" {
        let arch = params.get("arch").map(String::as_str).unwrap_or("x86_64");
        let tok = params.get("token").map(String::as_str);
        let def = params.get("default").map(String::as_str).unwrap_or("install-gui");
        let script = render_ipxe_menu(cfg, arch, tok, def);
        let body = if method == "HEAD" { b"".as_slice() } else { script.as_bytes() };
        write_http_response(&mut stream, 200, "OK", "text/plain; charset=utf-8", body);
        return;
    }

    if path == "/netboot/status" {
        let active_release = cfg
            .releases_dir
            .as_deref()
            .and_then(|d| find_latest_release_dir(d, "x86_64"))
            .map(|(v, _)| v);
        let payload = serde_json::json!({
            "ready": active_release.is_some(),
            "advertise_ip": cfg.advertise_ip.to_string(),
            "http_port": cfg.http_port,
            "ipxe_url": format!("http://{}:{}/netboot/boot.ipxe", cfg.advertise_ip, cfg.http_port),
            "active_release": active_release,
            "proxy_dhcp": proxy_dhcp_bound,
            "tftp": tftp_bound,
        });
        let bytes = serde_json::to_vec_pretty(&payload).unwrap_or_default();
        write_http_response(&mut stream, 200, "OK", "application/json", &bytes);
        return;
    }

    if let Some((arch, file)) = boot_asset_for_path(path) {
        let Some(rel_dir) = cfg.releases_dir.as_deref() else {
            write_http_response(
                &mut stream,
                404,
                "Not Found",
                "text/plain",
                b"releases_dir not configured\n",
            );
            return;
        };
        let key = (arch.to_string(), file.to_string());
        let cached = cache.lock().unwrap().files.get(&key).cloned();
        let bytes_res = match cached {
            Some(b) => Ok(b),
            None => load_boot_asset(rel_dir, arch, file).inspect(|b| {
                cache.lock().unwrap().files.insert(key, b.clone());
            }),
        };
        match bytes_res {
            Ok(bytes) => {
                let body = if method == "HEAD" { b"".as_slice() } else { bytes.as_slice() };
                write_http_response(&mut stream, 200, "OK", "application/octet-stream", body);
            }
            Err(e) => {
                write_http_response(&mut stream, 404, "Not Found", "text/plain", e.as_bytes());
            }
        }
        return;
    }

    write_http_response(&mut stream, 404, "Not Found", "text/plain", b"not found\n");
}

/// Starts the background Netboot HTTP, ProxyDHCP, and TFTP listeners.
pub fn spawn_netboot(mut cfg: NetbootConfig) -> Result<NetbootStatus, String> {
    let listener = TcpListener::bind(&cfg.http_listen)
        .map_err(|e| format!("failed to bind netboot HTTP on '{}': {e}", cfg.http_listen))?;
    let http_addr = listener
        .local_addr()
        .map_err(|e| format!("netboot local_addr: {e}"))?;
    cfg.http_port = http_addr.port();

    let mut proxy_dhcp_bound = false;
    let mut tftp_bound = false;
    if cfg.enable_pxe_udp {
        let b67 = spawn_proxy_dhcp_listener("0.0.0.0:67", cfg.advertise_ip, cfg.http_port);
        let b4011 = spawn_proxy_dhcp_listener("0.0.0.0:4011", cfg.advertise_ip, cfg.http_port);
        proxy_dhcp_bound = b67 || b4011;
        if let Some(dir) = cfg
            .tftp_dir
            .clone()
            .or_else(|| cfg.releases_dir.as_ref().map(|d| d.join("netboot")))
        {
            tftp_bound = spawn_tftp_server("0.0.0.0:69", dir);
        }
    }

    let active_release = cfg
        .releases_dir
        .as_deref()
        .and_then(|d| find_latest_release_dir(d, "x86_64"))
        .map(|(v, _)| v);

    let status = NetbootStatus {
        http_addr,
        ipxe_url: format!("http://{}:{}/netboot/boot.ipxe", cfg.advertise_ip, cfg.http_port),
        advertise_ip: cfg.advertise_ip,
        proxy_dhcp_bound,
        tftp_bound,
        active_release,
    };

    NETBOOT_BASES.lock().unwrap_or_else(PoisonError::into_inner).insert(
        cfg.ca_fingerprint.trim().to_string(),
        format!("http://{}:{}", cfg.advertise_ip, cfg.http_port),
    );

    let cfg_arc = Arc::new(cfg);
    let cache = Arc::new(Mutex::new(AssetCache::default()));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let c = Arc::clone(&cfg_arc);
            let ca = Arc::clone(&cache);
            std::thread::spawn(move || {
                handle_netboot_http_conn(stream, &c, &ca, proxy_dhcp_bound, tftp_bound);
            });
        }
    });

    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn sample_cfg(releases_dir: Option<PathBuf>) -> NetbootConfig {
        NetbootConfig {
            http_listen: "127.0.0.1:0".into(),
            advertise_ip: Ipv4Addr::new(192, 168, 1, 10),
            http_port: 8080,
            fleet_url: "https://192.168.1.10:8443".into(),
            ca_fingerprint: "9c4e7f2a88d01b22".into(),
            default_join_token: Some("kjt_lan_test".into()),
            releases_dir,
            tftp_dir: None,
            enable_pxe_udp: false,
        }
    }

    fn build_pxe_discover(arch: u16, is_ipxe: bool, pxe_vendor: bool) -> Vec<u8> {
        let mut pkt = vec![0u8; 240];
        pkt[0] = 1; // BOOTREQUEST
        pkt[1] = 1;
        pkt[2] = 6;
        pkt[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        pkt[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        // Option 53 = DHCPDISCOVER (1)
        pkt.extend_from_slice(&[53, 1, 1]);
        if pxe_vendor {
            let v = b"PXEClient:Arch:00007:UNDI:003016";
            pkt.push(60);
            pkt.push(v.len() as u8);
            pkt.extend_from_slice(v);
        }
        // Option 93 = Client System Architecture
        pkt.extend_from_slice(&[93, 2, (arch >> 8) as u8, (arch & 0xff) as u8]);
        if is_ipxe {
            pkt.extend_from_slice(&[77, 4, b'i', b'P', b'X', b'E']);
        }
        pkt.push(255);
        pkt
    }

    #[test]
    fn proxy_dhcp_ignores_non_pxe_and_breaks_ipxe_loop() {
        let normal = build_pxe_discover(0x0007, false, false);
        assert!(parse_pxe_dhcp_request(&normal).is_none());

        let uefi = build_pxe_discover(0x0007, false, true);
        let req_uefi = parse_pxe_dhcp_request(&uefi).expect("uefi pxe");
        assert_eq!(
            select_pxe_bootfile(&req_uefi, Ipv4Addr::new(192, 168, 1, 10), 8080),
            "ipxe-x86_64.efi"
        );

        let ipxe = build_pxe_discover(0x0007, true, true);
        let req_ipxe = parse_pxe_dhcp_request(&ipxe).expect("ipxe pxe");
        assert_eq!(
            select_pxe_bootfile(&req_ipxe, Ipv4Addr::new(192, 168, 1, 10), 8080),
            "http://192.168.1.10:8080/netboot/boot.ipxe?arch=x86_64"
        );

        let reply = build_proxy_dhcp_reply(&req_ipxe, Ipv4Addr::new(192, 168, 1, 10), 8080);
        assert_eq!(reply[0], 2); // BOOTREPLY
        assert_eq!(&reply[16..20], &[0, 0, 0, 0]); // ProxyDHCP yiaddr == 0.0.0.0
        assert_eq!(&reply[20..24], &[192, 168, 1, 10]); // siaddr
    }

    #[test]
    fn tftp_round_trip_transfers_file_over_udp() {
        let dir = std::env::temp_dir().join(format!("kiri-tftp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let payload: Vec<u8> = (0..3200u32).map(|i| (i % 251) as u8).collect();
        fs::write(dir.join("ipxe-x86_64.efi"), &payload).unwrap();

        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let dir_clone = dir.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            if let Ok((n, peer)) = srv.recv_from(&mut buf)
                && let Some((name, bs, ts)) = parse_tftp_rrq(&buf[..n])
            {
                let bytes = fs::read(dir_clone.join(sanitize_tftp_filename(&name).unwrap())).unwrap();
                serve_tftp_transfer(peer, bytes, bs, ts);
            }
        });

        let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut rrq = vec![0u8, 1u8];
        rrq.extend_from_slice(b"ipxe-x86_64.efi\0octet\0blksize\x001024\0");
        cli.send_to(&rrq, srv_addr).unwrap();

        let mut buf = [0u8; 1500];
        let (n, xfer_peer) = cli.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 6); // OACK
        assert!(n > 2);
        cli.send_to(&[0, 4, 0, 0], xfer_peer).unwrap(); // ACK 0

        let mut received = Vec::new();
        loop {
            let (dn, _) = cli.recv_from(&mut buf).unwrap();
            assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 3); // DATA
            let blk = u16::from_be_bytes([buf[2], buf[3]]);
            received.extend_from_slice(&buf[4..dn]);
            let mut ack = [0, 4, 0, 0];
            ack[2..4].copy_from_slice(&blk.to_be_bytes());
            cli.send_to(&ack, xfer_peer).unwrap();
            if dn - 4 < 1024 {
                break;
            }
        }
        assert_eq!(received, payload);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_netboot_serves_ipxe_menu_and_extracts_kernel_from_bundle() {
        let dir = std::env::temp_dir().join(format!("kiri-netboot-http-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rel = dir.join("v0.2.0-beta.3/x86_64");
        fs::create_dir_all(&rel).unwrap();

        // Write a tiny valid tar.gz containing vmlinuz + initramfs.cpio.gz
        let bundle_file = fs::File::create(rel.join("bundle.tar.gz")).unwrap();
        let enc = GzEncoder::new(bundle_file, Compression::fast());
        let mut tar = tar::Builder::new(enc);
        for (name, data) in [("vmlinuz", b"KIRI-KERNEL-BYTES".as_slice()), ("initramfs.cpio.gz", b"KIRI-INITRAMFS".as_slice())] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, name, data).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();

        let status = spawn_netboot(sample_cfg(Some(dir.clone()))).expect("spawn netboot");
        assert_eq!(status.active_release.as_deref(), Some("v0.2.0-beta.3"));

        let get = |path: &str| -> String {
            let mut s = TcpStream::connect(status.http_addr).unwrap();
            write!(s, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        };

        let menu = get("/netboot/boot.ipxe");
        assert!(menu.contains("#!ipxe"));
        assert!(menu.contains("kiri.install=1 kiri.install_ui=gui"));
        assert!(menu.contains("kiri.fleet=https://192.168.1.10:8443"));
        assert!(menu.contains("kiri.join=kjt_lan_test"));

        let kernel = get("/netboot/x86_64/vmlinuz");
        assert!(kernel.contains("200 OK"));
        assert!(kernel.ends_with("KIRI-KERNEL-BYTES"));

        let st_json = get("/netboot/status");
        assert!(st_json.contains("\"ready\": true"));
        let _ = fs::remove_dir_all(&dir);
    }
}
