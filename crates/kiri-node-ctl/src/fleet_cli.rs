//! `kirictl fleet ...`: admin client for `kiri-fleetd`.
//!
//! Talks HTTP/1.1 over TLS pinned to the Fleet CA's SHA-256 fingerprint, authenticated with
//! `Authorization: Bearer <admin-token>`. Settings come from `KIRI_CONFIG` (or `~/.kiri/config.toml`),
//! then the `KIRI_FLEET` / `KIRI_CA_FP` / `KIRI_ADMIN_TOKEN` env vars, then command-line flags.

use kiri_node_config::NodeConfig;
use kiri_node_proto::fleet::{
    AuditEvent, CreateTokenResponse, CreateUserResponse, ExportKiriConfigResponse, FleetOverview, JoinTokenSummary, KiriCluster,
    KiriMachine, ReleaseArtifact, TeamUserSummary,
};
use kiri_node_proto::observe::{
    AlertSeverity, MachineGpuTelemetry, MachineMetricPoint, MachineNetworkFlow, ObserveAlertsResponse, ObserveFlowsResponse,
    ObserveGpusResponse, ObserveMetricsResponse, ObserveOverviewResponse, RuntimeSecurityAlert, UnifiedAuditEntry,
    UnifiedAuditSearchResponse,
};
use kiri_node_proto::tls;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

// -------------------------------------------------------------------------------------------------
// Settings: config file, env vars, flags
// -------------------------------------------------------------------------------------------------

/// Defaults for both Fleet controller and direct machine commands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KiriSettings {
    pub fleet_url: Option<String>,
    pub ca_fp: Option<String>,
    pub admin_token: Option<String>,
    pub addr: Option<String>,
    pub pki_dir: Option<PathBuf>,
    pub role: Option<String>,
    pub active_cluster: Option<String>,
}

#[derive(Serialize)]
struct SettingsFile<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    fleet_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_fp: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admin_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    addr: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pki_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_cluster: Option<&'a str>,
}

/// Where the settings file lives: `KIRI_CONFIG`, else `$HOME/.kiri/config.toml` (or `%USERPROFILE%\.kiri\config.toml` on Windows).
pub fn config_path(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(p) = env("KIRI_CONFIG").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    crate::home_dir_from_env(env).map(|h| h.join(".kiri").join("config.toml"))
}

fn toml_str(table: &toml::Table, key: &str) -> Option<String> {
    table.get(key).and_then(|v| v.as_str()).map(str::to_string).filter(|s| !s.is_empty())
}

fn toml_sub<'a>(table: &'a toml::Table, section: &str) -> Option<&'a toml::Table> {
    table.get(section).and_then(|v| v.as_table())
}

/// Parses settings TOML. Accepts the flat format written by `kirictl fleet context set` and the
/// `kiri-config.toml` written by `kirictl fleet config export` (`[target]`, `[fleet]`, `[tls]`).
/// A relative `pki_dir` resolves against `base_dir` (the file's folder); the export format's
/// `pki_dir` is that folder itself.
pub fn parse_settings(raw: &str, base_dir: Option<&Path>) -> Result<KiriSettings, String> {
    let table: toml::Table = raw.parse().map_err(|e| format!("invalid settings TOML: {e}"))?;
    let mut s = KiriSettings {
        fleet_url: toml_str(&table, "fleet_url"),
        ca_fp: toml_str(&table, "ca_fp"),
        admin_token: toml_str(&table, "admin_token"),
        addr: toml_str(&table, "addr"),
        pki_dir: toml_str(&table, "pki_dir").map(PathBuf::from),
        role: toml_str(&table, "role"),
        active_cluster: toml_str(&table, "active_cluster"),
    };
    if let Some(target) = toml_sub(&table, "target") {
        s.addr = s.addr.or_else(|| toml_str(target, "addr"));
    }
    if let Some(fleet) = toml_sub(&table, "fleet") {
        s.fleet_url = s.fleet_url.or_else(|| toml_str(fleet, "controller"));
        s.ca_fp = s.ca_fp.or_else(|| toml_str(fleet, "ca_fingerprint"));
    }
    if let Some(tls_sec) = toml_sub(&table, "tls") {
        s.role = s.role.or_else(|| toml_str(tls_sec, "role"));
        if s.pki_dir.is_none() && tls_sec.contains_key("client_cert") {
            s.pki_dir = Some(PathBuf::from("."));
        }
    }
    if let (Some(dir), Some(base)) = (s.pki_dir.as_ref(), base_dir)
        && dir.is_relative()
    {
        s.pki_dir = Some(if dir == Path::new(".") { base.to_path_buf() } else { base.join(dir) });
    }
    Ok(s)
}

/// Serializes settings in the flat format.
pub fn render_settings(s: &KiriSettings) -> String {
    let file = SettingsFile {
        fleet_url: s.fleet_url.as_deref(),
        ca_fp: s.ca_fp.as_deref(),
        admin_token: s.admin_token.as_deref(),
        addr: s.addr.as_deref(),
        pki_dir: s.pki_dir.as_ref().map(|p| p.display().to_string()),
        role: s.role.as_deref(),
        active_cluster: s.active_cluster.as_deref(),
    };
    toml::to_string(&file).unwrap_or_default()
}

/// Loads settings from `path`; a missing file gives empty settings.
pub fn load_settings_file(path: &Path) -> Result<KiriSettings, String> {
    match fs::read_to_string(path) {
        Ok(raw) => parse_settings(&raw, path.parent()).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(KiriSettings::default()),
        Err(e) => Err(format!("failed to read {}: {e}", path.display())),
    }
}

/// Writes settings to `path` (mode 0600, parent folder created with mode 0700).
pub fn save_settings_file(path: &Path, s: &KiriSettings) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && !parent.exists()
    {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        #[cfg(unix)]
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    write_private(path, render_settings(s).as_bytes())
}

/// Loads settings from the default file (`KIRI_CONFIG` or `~/.kiri/config.toml`) using the process env.
pub fn load_default_settings() -> Result<KiriSettings, String> {
    let env = |k: &str| std::env::var(k).ok();
    match config_path(&env) {
        Some(p) => load_settings_file(&p),
        None => Ok(KiriSettings::default()),
    }
}

/// Overrides file settings with `KIRI_FLEET`, `KIRI_CA_FP` and `KIRI_ADMIN_TOKEN`.
pub fn apply_env(s: &mut KiriSettings, env: &dyn Fn(&str) -> Option<String>) {
    let get = |k: &str| env(k).filter(|v| !v.is_empty());
    if let Some(v) = get("KIRI_FLEET") {
        s.fleet_url = Some(v);
    }
    if let Some(v) = get("KIRI_CA_FP") {
        s.ca_fp = Some(v);
    }
    if let Some(v) = get("KIRI_ADMIN_TOKEN") {
        s.admin_token = Some(v);
    }
}

/// Overrides settings with `--fleet`/`--url`, `--ca-fp`, and `--admin-token`/`--token`.
fn apply_flags(s: &mut KiriSettings, args: &FleetArgs) {
    if let Some(v) = args.value("--fleet").or_else(|| args.value("--url")) {
        s.fleet_url = Some(v.to_string());
    }
    if let Some(v) = args.value("--ca-fp") {
        s.ca_fp = Some(v.to_string());
    }
    if let Some(v) = args.value("--admin-token").or_else(|| args.value("--token")) {
        s.admin_token = Some(v.to_string());
    }
}

pub fn is_fleet_logged_in() -> bool {
    let env = |k: &str| std::env::var(k).ok();
    let mut s = match config_path(&env) {
        Some(p) => load_settings_file(&p).unwrap_or_default(),
        None => KiriSettings::default(),
    };
    apply_env(&mut s, &env);
    s.fleet_url.is_some() && s.ca_fp.is_some() && s.admin_token.is_some()
}

/// `kirictl login [https://host:8443] --ca-fp <sha256> --token <key> [--out <path>]`
pub fn run_login(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!(
            "{}",
            crate::format_usage(
                "Usage: kirictl login [https://host:8443] --ca-fp <sha256> --token <key> [--out <path>]"
            )
        );
        return Ok(());
    }
    let a = FleetArgs::parse(args)?;
    let env = |k: &str| std::env::var(k).ok();
    let path = match a.value("--out").or_else(|| a.value("-o")) {
        Some(p) => PathBuf::from(p),
        None => config_path(&env)
            .ok_or("cannot find a settings path: set HOME/USERPROFILE or KIRI_CONFIG, or pass --out")?,
    };
    let mut s = load_settings_file(&path)?;
    let fleet = a
        .value("--url")
        .or_else(|| a.value("--fleet"))
        .or_else(|| a.pos.first().map(String::as_str))
        .ok_or("usage: kirictl login <https://host:8443> --ca-fp <sha256> --token <key>")?;
    parse_fleet_url(fleet)?;
    let ca_fp = a
        .value("--ca-fp")
        .ok_or("login needs --ca-fp <sha256>")?;
    let token = a
        .value("--token")
        .or_else(|| a.value("--admin-token"))
        .ok_or("login needs --token <key>")?;
    s.fleet_url = Some(fleet.to_string());
    s.ca_fp = Some(validate_ca_fp(ca_fp)?);
    s.admin_token = Some(token.trim().to_string());
    save_settings_file(&path, &s)?;
    #[cfg(unix)]
    println!("Logged in to {fleet} (saved to {}, mode 0600)", path.display());
    #[cfg(not(unix))]
    println!("Logged in to {fleet} (saved to {})", path.display());
    Ok(())
}

/// `kirictl logout`
pub fn run_logout(args: &[String]) -> Result<(), String> {
    let env = |k: &str| std::env::var(k).ok();
    run_logout_with_env(args, &env)
}

fn run_logout_with_env(args: &[String], env: &dyn Fn(&str) -> Option<String>) -> Result<(), String> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help" | "help")) {
        println!("{}", crate::format_usage("Usage: kirictl logout"));
        return Ok(());
    }
    if let Some(bad) = args.first() {
        let arg = bad.split('=').next().unwrap_or(bad.as_str());
        return Err(format!("unknown argument '{arg}' for logout"));
    }
    let Some(path) = config_path(env) else {
        println!("Not logged in.");
        return Ok(());
    };
    let mut s = load_settings_file(&path)?;
    let had_url = s.fleet_url.take().is_some();
    let had_token = s.admin_token.take().is_some();
    let had_ca = s.ca_fp.take().is_some();
    let was = had_url || had_token || had_ca;
    save_settings_file(&path, &s)?;
    if was {
        println!("Logged out (cleared Fleet credentials from {}).", path.display());
    } else {
        println!("Not logged in.");
    }
    Ok(())
}

/// `kirictl whoami [--json]`
pub fn run_whoami(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!("{}", crate::format_usage("Usage: kirictl whoami [--json]"));
        return Ok(());
    }
    let a = FleetArgs::parse(args)?;
    let json = a.flag("--json");
    let env = |k: &str| std::env::var(k).ok();
    let path = config_path(&env);
    let mut s = match &path {
        Some(p) => load_settings_file(p)?,
        None => KiriSettings::default(),
    };
    apply_env(&mut s, &env);
    apply_flags(&mut s, &a);

    if s.fleet_url.is_some()
        && s.ca_fp.is_some()
        && s.admin_token.is_some()
        && let Ok(client) = FleetClient::from_settings(&s)
        && let Ok(r) = client.get("whoami")
    {
        if json {
            return print_json_body(&r);
        }
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&r.body) {
            println!("fleet:   {}", s.fleet_url.as_deref().unwrap_or("-"));
            println!("user:    {}", v.get("name").and_then(|x| x.as_str()).unwrap_or("-"));
            println!("role:    {}", v.get("role").and_then(|x| x.as_str()).unwrap_or("-"));
            println!("cluster: {}", s.active_cluster.as_deref().unwrap_or("(none)"));
            return Ok(());
        }
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "fleet_url": s.fleet_url,
                "active_cluster": s.active_cluster,
                "addr": s.addr,
                "config_file": path.as_ref().map(|p| p.display().to_string()),
            }))
            .unwrap_or_default()
        );
        return Ok(());
    }
    println!("fleet:   {}", s.fleet_url.as_deref().unwrap_or("(local / not logged in)"));
    println!("cluster: {}", s.active_cluster.as_deref().unwrap_or("(none)"));
    if let Some(addr) = &s.addr {
        println!("node:    {addr}");
    }
    Ok(())
}

/// `kirictl use [<cluster> | --none]`
pub fn run_use(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!(
            "{}",
            crate::format_usage("Usage: kirictl use [<cluster> | --none]")
        );
        return Ok(());
    }
    if args.len() > 1 {
        let bad = args[1].split('=').next().unwrap_or(args[1].as_str());
        return Err(format!(
            "unexpected argument '{bad}' (usage: kirictl use [<cluster> | --none])"
        ));
    }
    let env = |k: &str| std::env::var(k).ok();
    let path = config_path(&env).ok_or("cannot find a settings path: set HOME/USERPROFILE or KIRI_CONFIG")?;
    let mut s = load_settings_file(&path)?;

    if args.is_empty() {
        match &s.active_cluster {
            Some(c) => println!("{c}"),
            None => println!(
                "{}",
                crate::format_usage("(no active cluster; run `kirictl use <cluster>`)")
            ),
        }
        return Ok(());
    }
    if matches!(args[0].as_str(), "--none" | "--clear" | "-") {
        s.active_cluster = None;
        save_settings_file(&path, &s)?;
        println!("Cleared active cluster.");
        return Ok(());
    }
    let name = args[0].trim();
    s.active_cluster = Some(name.to_string());
    save_settings_file(&path, &s)?;
    println!("Active cluster set to '{name}'.");
    Ok(())
}

fn validate_ca_fp(fp: &str) -> Result<String, String> {
    let n = fp.trim().trim_start_matches("sha256:").replace(':', "").to_ascii_lowercase();
    if n.len() != 64 || !n.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid CA fingerprint '{fp}': expected 64 hex characters (SHA-256)"));
    }
    Ok(n)
}

fn mask_token(tok: &str) -> String {
    let prefix: String = tok.chars().take(6).collect();
    if tok.chars().count() <= 6 { "****".into() } else { format!("{prefix}****") }
}

// -------------------------------------------------------------------------------------------------
// URL and label parsing
// -------------------------------------------------------------------------------------------------

/// A parsed `https://host[:port]` fleet URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetUrl {
    pub host: String,
    pub port: u16,
}

impl FleetUrl {
    /// `host:port`, bracketing IPv6 literals.
    pub fn authority(&self) -> String {
        if self.host.contains(':') { format!("[{}]:{}", self.host, self.port) } else { format!("{}:{}", self.host, self.port) }
    }
}

/// Parses `https://host[:port][/path]`. Port defaults to 443. Plain `http://` is refused.
pub fn parse_fleet_url(url: &str) -> Result<FleetUrl, String> {
    let url = url.trim();
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if url.starts_with("http://") {
        return Err(format!("fleet URL '{url}' must use https:// (kirictl only talks CA-pinned TLS)"));
    } else if url.contains("://") {
        return Err(format!("unsupported scheme in fleet URL '{url}'"));
    } else {
        url
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(format!("fleet URL '{url}' has no host"));
    }
    if authority.contains('@') {
        return Err(format!("fleet URL '{url}' must not carry credentials"));
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (h, tail) = after.split_once(']').ok_or_else(|| format!("unterminated IPv6 literal in '{url}'"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(p),
            None if tail.is_empty() => None,
            None => return Err(format!("invalid authority in fleet URL '{url}'")),
        };
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    if host.is_empty() {
        return Err(format!("fleet URL '{url}' has no host"));
    }
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| format!("invalid port '{p}' in fleet URL '{url}'"))?,
        None => 443,
    };
    Ok(FleetUrl { host, port })
}

/// Parses `k=v,k2=v2` into a label map.
pub fn parse_labels(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').ok_or_else(|| format!("invalid label '{part}': expected key=value"))?;
        let k = k.trim();
        if k.is_empty() {
            return Err(format!("invalid label '{part}': empty key"));
        }
        out.insert(k.to_string(), v.trim().to_string());
    }
    Ok(out)
}

fn parse_id_list(raw: &str) -> Vec<String> {
    raw.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
}

/// Percent-encodes a single path segment (RFC 3986 unreserved characters pass through).
pub fn encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Appends non-empty percent-encoded query parameters to an API path.
pub fn append_query(base: &str, params: &[(&str, String)]) -> String {
    let mut out = base.to_string();
    let mut first = !base.contains('?');
    for (k, v) in params {
        if v.is_empty() {
            continue;
        }
        out.push(if first { '?' } else { '&' });
        first = false;
        out.push_str(&encode_segment(k));
        out.push('=');
        out.push_str(&encode_segment(v));
    }
    out
}

// -------------------------------------------------------------------------------------------------
// HTTP over CA-pinned TLS
// -------------------------------------------------------------------------------------------------

/// A parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpReply {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Ok for status < 400; otherwise an error naming the status and the server's `error` message.
    pub fn check(self) -> Result<Self, String> {
        if self.status < 400 {
            return Ok(self);
        }
        let msg = serde_json::from_slice::<serde_json::Value>(&self.body)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .unwrap_or_else(|| {
                let t = self.body_text();
                let t = t.trim();
                if t.is_empty() { "(no body)".into() } else { t.chars().take(500).collect() }
            });
        Err(format!("kiri-fleetd returned HTTP {}: {msg}", self.status))
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_slice(&self.body).map_err(|e| format!("unexpected response from kiri-fleetd: {e}"))
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Reads one HTTP/1.1 response: headers, then `Content-Length` bytes or everything up to EOF.
/// A TLS peer that closes without `close_notify` counts as EOF once the body is complete.
pub fn read_http_response<R: Read>(reader: &mut R) -> Result<HttpReply, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let mut eof = false;
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err("response headers too large".into());
        }
        match reader.read(&mut chunk) {
            Ok(0) => return Err(if buf.is_empty() { "connection closed with no response".into() } else { "connection closed inside response headers".into() }),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err("connection closed inside response headers".into()),
            Err(e) => return Err(format!("read error: {e}")),
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| "response headers are not UTF-8".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(format!("malformed HTTP status line '{status_line}'"));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or_else(|| format!("malformed HTTP status line '{status_line}'"))?;
    let mut headers = HashMap::new();
    for line in lines.filter(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    if headers.get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        return Err("chunked responses are not supported".into());
    }
    let content_length = match headers.get("content-length") {
        Some(v) => Some(v.parse::<usize>().map_err(|_| format!("invalid Content-Length '{v}'"))?),
        None => None,
    };
    if content_length.is_some_and(|n| n > MAX_RESPONSE_BYTES) {
        return Err("response body too large".into());
    }
    let mut body = buf[header_end + 4..].to_vec();
    loop {
        if let Some(n) = content_length
            && body.len() >= n
        {
            body.truncate(n);
            break;
        }
        if eof {
            break;
        }
        if body.len() > MAX_RESPONSE_BYTES {
            return Err("response body too large".into());
        }
        match reader.read(&mut chunk) {
            Ok(0) => eof = true,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => eof = true,
            Err(e) => return Err(format!("read error: {e}")),
        }
    }
    if let Some(n) = content_length
        && body.len() < n
    {
        return Err(format!("response body truncated: got {} of {n} bytes", body.len()));
    }
    Ok(HttpReply { status, headers, body })
}

/// Builds the raw request bytes.
pub fn build_request(method: &str, host: &str, path: &str, token: &str, body: Option<&[u8]>) -> Vec<u8> {
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nUser-Agent: kirictl\r\nConnection: close\r\n"
    );
    if let Some(b) = body {
        head.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    } else if method != "GET" {
        head.push_str("Content-Length: 0\r\n");
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    out
}

/// Admin client for one `kiri-fleetd`.
#[derive(Debug, Clone)]
pub struct FleetClient {
    url: FleetUrl,
    ca_fp: String,
    token: String,
}

impl FleetClient {
    pub fn from_settings(s: &KiriSettings) -> Result<Self, String> {
        let url = s.fleet_url.as_deref().ok_or("no fleet URL: pass --fleet, set KIRI_FLEET, or run `kirictl fleet context set`")?;
        let fp = s.ca_fp.as_deref().ok_or("no CA fingerprint: pass --ca-fp, set KIRI_CA_FP, or run `kirictl fleet context set`")?;
        let token = s
            .admin_token
            .as_deref()
            .ok_or("no admin token: pass --admin-token, set KIRI_ADMIN_TOKEN, or run `kirictl fleet context set`")?;
        Ok(Self {
            url: parse_fleet_url(url)?,
            ca_fp: validate_ca_fp(fp)?,
            token: token.trim().to_string(),
        })
    }

    /// Sends `method /api/v1/<path>` and returns the response, failing on HTTP >= 400.
    pub fn call(&self, method: &str, api_path: &str, body: Option<&[u8]>) -> Result<HttpReply, String> {
        let authority = self.url.authority();
        let cfg = tls::client_config_pinned_ca_fingerprint(&self.ca_fp).map_err(|e| format!("TLS setup failed: {e}"))?;
        let sni = tls::server_name_from_addr(&authority).map_err(|e| format!("invalid fleet host: {e}"))?;
        let tcp = TcpStream::connect(&authority).map_err(|e| format!("failed to connect to {authority}: {e}"))?;
        let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
        let conn = rustls::ClientConnection::new(cfg, sni).map_err(|e| format!("TLS init error: {e}"))?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        let path = format!("/api/v1/{api_path}");
        let req = build_request(method, &authority, &path, &self.token, body);
        stream
            .write_all(&req)
            .and_then(|_| stream.flush())
            .map_err(|e| format!("TLS error talking to {authority} (is --ca-fp right?): {e}"))?;
        let reply = read_http_response(&mut stream).map_err(|e| format!("{method} {path}: {e}"))?;
        reply.check()
    }

    fn get(&self, p: &str) -> Result<HttpReply, String> {
        self.call("GET", p, None)
    }

    fn post<T: Serialize>(&self, p: &str, body: &T) -> Result<HttpReply, String> {
        let b = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        self.call("POST", p, Some(&b))
    }

    fn post_empty(&self, p: &str) -> Result<HttpReply, String> {
        self.call("POST", p, None)
    }

    fn delete(&self, p: &str) -> Result<HttpReply, String> {
        self.call("DELETE", p, None)
    }
}

// -------------------------------------------------------------------------------------------------
// Tables
// -------------------------------------------------------------------------------------------------

/// Renders left-aligned columns separated by two spaces, no trailing whitespace.
pub fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    let line = |cells: Vec<&str>| {
        let mut s = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i + 1 == cells.len() {
                s.push_str(c);
            } else {
                s.push_str(c);
                s.push_str(&" ".repeat(widths[i] - c.chars().count() + 2));
            }
        }
        s.trim_end().to_string()
    };
    let mut out = line(headers.to_vec());
    out.push('\n');
    for row in rows {
        out.push_str(&line(row.iter().map(String::as_str).collect()));
        out.push('\n');
    }
    out
}

fn dash(o: Option<&str>) -> String {
    o.filter(|s| !s.is_empty()).unwrap_or("-").to_string()
}

fn enum_str<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_else(|| "-".into())
}

fn labels_str(l: &BTreeMap<String, String>) -> String {
    if l.is_empty() {
        return "-".into();
    }
    l.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")
}

pub fn machines_table(machines: &[KiriMachine]) -> String {
    let rows: Vec<Vec<String>> = machines
        .iter()
        .map(|m| {
            vec![
                m.id.clone(),
                m.hostname.clone(),
                m.pairing_code.clone(),
                enum_str(&m.state),
                dash(Some(&m.mesh_ip)),
                format!("{:?}", m.active_slot),
                dash(m.cluster.as_deref()),
                m.role.map(|r| r.as_str().to_string()).unwrap_or_else(|| "-".into()),
                m.arch.clone(),
                labels_str(&m.labels),
            ]
        })
        .collect();
    render_table(&["ID", "HOST", "CODE", "STATE", "MESH IP", "SLOT", "CLUSTER", "ROLE", "ARCH", "LABELS"], &rows)
}

fn rollout_str(c: &KiriCluster) -> String {
    match &c.rollout {
        None => "-".into(),
        Some(r) => {
            let done = r.nodes.iter().filter(|n| enum_str(&n.status) == "done").count();
            format!("{} {done}/{} -> {}", enum_str(&r.status), r.nodes.len(), r.target_image)
        }
    }
}

pub fn clusters_table(clusters: &[KiriCluster]) -> String {
    let rows: Vec<Vec<String>> = clusters
        .iter()
        .map(|c| {
            vec![
                c.name.clone(),
                c.control_plane.join(","),
                if c.workers.is_empty() { "-".into() } else { c.workers.join(",") },
                if c.k3s_enabled { c.k3s_version.clone() } else { "off".into() },
                dash(Some(&c.desired_image)),
                if c.has_kubeconfig { "yes".into() } else { "no".into() },
                rollout_str(c),
            ]
        })
        .collect();
    render_table(&["NAME", "CONTROL PLANE", "WORKERS", "K3S", "IMAGE", "KUBECONFIG", "ROLLOUT"], &rows)
}

pub fn users_table(users: &[TeamUserSummary]) -> String {
    let rows: Vec<Vec<String>> = users
        .iter()
        .map(|u| {
            vec![
                u.id.clone(),
                u.name.clone(),
                dash(Some(&u.email)),
                u.role.clone(),
                u.token_prefix.clone(),
                if u.revoked { "revoked".into() } else { "active".into() },
            ]
        })
        .collect();
    render_table(&["ID", "NAME", "EMAIL", "ROLE", "KEY", "STATE"], &rows)
}

pub fn releases_table(releases: &[ReleaseArtifact]) -> String {
    let rows: Vec<Vec<String>> = releases
        .iter()
        .map(|r| {
            let sig = match (&r.signature_ed25519, &r.signing_key_id) {
                (Some(_), Some(kid)) => format!("ed25519:{kid}"),
                (Some(_), None) => "ed25519".into(),
                (None, _) => "unsigned".into(),
            };
            vec![
                r.image.clone(),
                r.arch.clone(),
                r.size_bytes.to_string(),
                r.sha256.chars().take(16).collect(),
                sig,
            ]
        })
        .collect();
    render_table(&["IMAGE", "ARCH", "SIZE", "SHA256", "SIGNATURE"], &rows)
}

pub fn tokens_table(tokens: &[JoinTokenSummary]) -> String {
    let rows: Vec<Vec<String>> = tokens
        .iter()
        .map(|t| {
            vec![
                t.id.clone(),
                t.prefix.clone(),
                dash(Some(&t.label)),
                labels_str(&t.labels),
                format!("{}/{}", t.used_count, t.max_uses),
                if t.auto_approve { "yes".into() } else { "no".into() },
                t.expires_epoch_secs.to_string(),
                if t.revoked { "revoked".into() } else { "active".into() },
            ]
        })
        .collect();
    render_table(&["ID", "PREFIX", "LABEL", "LABELS", "USES", "AUTO", "EXPIRES", "STATE"], &rows)
}

pub fn audit_table(events: &[AuditEvent]) -> String {
    let rows: Vec<Vec<String>> = events
        .iter()
        .map(|e| vec![e.epoch_secs.to_string(), e.actor.clone(), e.action.clone(), e.target.clone(), e.detail.clone()])
        .collect();
    render_table(&["TIME", "ACTOR", "ACTION", "TARGET", "DETAIL"], &rows)
}

fn fmt_bytes_human(b: u64) -> String {
    if b < 1024 {
        format!("{b}B")
    } else if b < 1024 * 1024 {
        format!("{:.1}KiB", b as f64 / 1024.0)
    } else if b < 1024 * 1024 * 1024 {
        format!("{:.1}MiB", b as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2}GiB", b as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn fmt_kib_human(kib: u64) -> String {
    if kib == 0 {
        return "0MiB".into();
    }
    let gib = kib as f64 / (1024.0 * 1024.0);
    if gib >= 1.0 {
        format!("{gib:.1}GiB")
    } else {
        format!("{}MiB", kib / 1024)
    }
}

pub fn observe_overview_text(o: &ObserveOverviewResponse) -> String {
    let avg_temp = o
        .avg_gpu_temp_celsius
        .map(|t| format!("{t:.1} C"))
        .unwrap_or_else(|| "n/a".into());
    let vram = if o.total_vram_total_mib > 0 {
        format!("{}/{} MiB", o.total_vram_used_mib, o.total_vram_total_mib)
    } else {
        "n/a".into()
    };
    let rows = [
        (
            "Machines",
            format!(
                "{} total, {} eBPF active, {} enforcing",
                o.total_machines, o.ebpf_active_machines, o.enforcing_machines
            ),
        ),
        (
            "Network flows",
            format!("{} active, {} dropped packets", o.active_flows, o.dropped_packets),
        ),
        (
            "GPUs",
            format!(
                "{} total, {:.1} W, avg temp {}, VRAM {}",
                o.total_gpus, o.total_gpu_power_watts, avg_temp, vram
            ),
        ),
        (
            "Runtime alerts",
            format!(
                "{} open ({} critical, {} high), {} blocked anomalies",
                o.open_alerts, o.critical_alerts, o.high_alerts, o.total_blocked_anomalies
            ),
        ),
        ("Audit entries", o.total_audit_entries.to_string()),
    ];
    rows.iter().map(|(k, v)| format!("{k:<16}{v}\n")).collect()
}

pub fn observe_flows_table(flows: &[MachineNetworkFlow]) -> String {
    let rows: Vec<Vec<String>> = flows
        .iter()
        .map(|f| {
            let host = if !f.hostname.is_empty() {
                f.hostname.clone()
            } else {
                dash(Some(&f.machine_id))
            };
            let proc_str = if !f.flow.process_name.is_empty() {
                if f.flow.pid > 0 {
                    format!("{}({})", f.flow.process_name, f.flow.pid)
                } else {
                    f.flow.process_name.clone()
                }
            } else if f.flow.pid > 0 {
                format!("pid:{}", f.flow.pid)
            } else {
                "-".into()
            };
            vec![
                host,
                f.flow.proto.clone(),
                f.flow.direction.as_str().to_string(),
                format!("{}:{}", f.flow.src_ip, f.flow.src_port),
                format!("{}:{}", f.flow.dst_ip, f.flow.dst_port),
                proc_str,
                f.flow.packets.to_string(),
                fmt_bytes_human(f.flow.bytes),
                f.flow.dropped_packets.to_string(),
                f.flow.verdict.as_str().to_string(),
            ]
        })
        .collect();
    render_table(
        &["MACHINE", "PROTO", "DIR", "SOURCE", "DESTINATION", "PROCESS", "PACKETS", "BYTES", "DROPPED", "VERDICT"],
        &rows,
    )
}

pub fn observe_alerts_table(alerts: &[RuntimeSecurityAlert]) -> String {
    let rows: Vec<Vec<String>> = alerts
        .iter()
        .map(|al| {
            let host = if !al.hostname.is_empty() {
                al.hostname.clone()
            } else {
                dash(Some(&al.machine_id))
            };
            let proc_str = if !al.comm.is_empty() {
                format!("{}({})", al.comm, al.pid)
            } else {
                format!("pid:{}", al.pid)
            };
            vec![
                al.id.clone(),
                al.epoch_secs.to_string(),
                al.severity.as_str().to_ascii_uppercase(),
                al.action.as_str().to_ascii_uppercase(),
                al.rule_id.clone(),
                al.syscall.clone(),
                host,
                proc_str,
                if al.acknowledged { "yes".into() } else { "no".into() },
                al.detail.clone(),
            ]
        })
        .collect();
    render_table(
        &["ID", "TIME", "SEVERITY", "ACTION", "RULE", "SYSCALL", "MACHINE", "PROCESS", "ACK", "DETAIL"],
        &rows,
    )
}

pub fn observe_gpus_table(gpus: &[MachineGpuTelemetry]) -> String {
    let rows: Vec<Vec<String>> = gpus
        .iter()
        .map(|g| {
            let host = if !g.hostname.is_empty() {
                g.hostname.clone()
            } else {
                dash(Some(&g.machine_id))
            };
            let temp = g
                .gpu
                .temp_celsius
                .map(|t| format!("{t:.0}C"))
                .unwrap_or_else(|| "-".into());
            let power = match (g.gpu.power_watts, g.gpu.power_limit_watts) {
                (Some(p), Some(lim)) => format!("{p:.1}/{lim:.0}W"),
                (Some(p), None) => format!("{p:.1}W"),
                _ => "-".into(),
            };
            let vram = match (g.gpu.vram_used_mib, g.gpu.vram_total_mib) {
                (Some(u), Some(t)) => format!("{u}/{t}MiB"),
                (Some(u), None) => format!("{u}MiB"),
                _ => "-".into(),
            };
            let util = g
                .gpu
                .utilization_pct
                .map(|u| format!("{u}%"))
                .unwrap_or_else(|| "-".into());
            vec![
                host,
                g.gpu.bdf.clone(),
                g.gpu.vendor.clone(),
                g.gpu.model.clone(),
                g.gpu.driver.clone(),
                temp,
                power,
                vram,
                util,
            ]
        })
        .collect();
    render_table(&["MACHINE", "BDF", "VENDOR", "MODEL", "DRIVER", "TEMP", "POWER", "VRAM", "UTIL"], &rows)
}

pub fn observe_metrics_table(points: &[MachineMetricPoint]) -> String {
    let rows: Vec<Vec<String>> = points
        .iter()
        .map(|p| {
            let host = if !p.hostname.is_empty() {
                p.hostname.clone()
            } else {
                dash(Some(&p.machine_id))
            };
            vec![
                p.sample.epoch_secs.to_string(),
                host,
                if p.ebpf_active { "yes".into() } else { "no".into() },
                format!("{:.2}/{:.2}/{:.2}", p.sample.load_1m, p.sample.load_5m, p.sample.load_15m),
                format!("{}/{}", fmt_kib_human(p.sample.mem_used_kib), fmt_kib_human(p.sample.mem_total_kib)),
                format!("{}/{}", fmt_bytes_human(p.sample.rx_bytes), fmt_bytes_human(p.sample.tx_bytes)),
                p.sample.active_flows.to_string(),
                p.sample.dropped_packets.to_string(),
                p.sec_enforced_blocks.to_string(),
            ]
        })
        .collect();
    render_table(
        &["TIME", "MACHINE", "EBPF", "LOAD(1/5/15)", "MEM", "NET RX/TX", "FLOWS", "DROPPED", "BLOCKS"],
        &rows,
    )
}

pub fn observe_audit_table(entries: &[UnifiedAuditEntry]) -> String {
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            let host = e
                .hostname
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| e.machine_id.as_deref().filter(|s| !s.is_empty()))
                .unwrap_or("-");
            vec![
                e.epoch_secs.to_string(),
                e.source.clone(),
                e.severity.clone(),
                e.actor.clone(),
                e.action.clone(),
                e.target.clone(),
                host.to_string(),
                e.detail.clone(),
            ]
        })
        .collect();
    render_table(&["TIME", "SOURCE", "SEVERITY", "ACTOR", "ACTION", "TARGET", "MACHINE", "DETAIL"], &rows)
}

fn overview_text(o: &FleetOverview) -> String {
    let rows = [
        ("Fleet", o.fleet_name.clone()),
        ("Controller", o.controller_url.clone()),
        ("CA fingerprint", o.ca_fingerprint.clone()),
        ("Mesh CIDR", o.mesh_cidr.clone()),
        (
            "Machines",
            format!(
                "{} total, {} pending, {} free, {} in clusters, {} rolled back",
                o.total_machines, o.pending_machines, o.free_machines, o.cluster_machines, o.rolled_back_machines
            ),
        ),
        ("Clusters", o.total_clusters.to_string()),
        ("Rollouts", format!("{} active, {} paused", o.active_rollouts, o.paused_rollouts)),
        ("Latest image", dash(Some(&o.latest_image))),
    ];
    rows.iter().map(|(k, v)| format!("{k:<16}{v}\n")).collect()
}

fn machine_line(verb: &str, m: &KiriMachine) -> String {
    format!("{verb} {} ({}, code {}): state={}, mesh_ip={}", m.id, m.hostname, m.pairing_code, enum_str(&m.state), m.mesh_ip)
}

fn cluster_line(verb: &str, c: &KiriCluster) -> String {
    format!("{verb} cluster {}: rollout {}", c.name, rollout_str(c))
}

// -------------------------------------------------------------------------------------------------
// Arguments
// -------------------------------------------------------------------------------------------------

const VALUE_FLAGS: &[&str] = &[
    "--fleet",
    "--ca-fp",
    "--admin-token",
    "--out",
    "--label",
    "--labels",
    "--ttl",
    "--max-uses",
    "--control-plane",
    "--cp",
    "--workers",
    "--k3s-version",
    "--rollback-timeout",
    "--tail",
    "--runtime",
    "--name",
    "--email",
    "--role",
    "--disk",
    "--url",
    "--token",
    "-o",
    "--machine",
    "--proto",
    "--verdict",
    "--q",
    "--limit",
    "--severity",
    "--rule",
    "--since",
    "--until",
    "--source",
    "--actor",
    "--action",
];
const BOOL_FLAGS: &[&str] = &["--json", "--auto-approve", "--no-k8s", "--ha", "--all", "--unacked", "--help", "-h"];

#[derive(Debug, Default)]
struct FleetArgs {
    values: HashMap<String, String>,
    bools: HashSet<String>,
    pos: Vec<String>,
}

impl FleetArgs {
    fn parse(args: &[String]) -> Result<Self, String> {
        Self::parse_with(args, false)
    }

    fn parse_with(args: &[String], allow_cluster: bool) -> Result<Self, String> {
        let mut out = Self::default();
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            let is_cluster_flag = |k: &str| allow_cluster && matches!(k, "-c" | "--cluster");
            if let Some((k, v)) = a
                .split_once('=')
                .filter(|(k, _)| VALUE_FLAGS.contains(k) || is_cluster_flag(k))
            {
                out.values.insert(k.to_string(), v.to_string());
                i += 1;
            } else if VALUE_FLAGS.contains(&a) || is_cluster_flag(a) {
                let v = args.get(i + 1).ok_or_else(|| format!("{a} needs a value"))?;
                if matches!(v.as_str(), "-h" | "--help") {
                    out.bools.insert(v.clone());
                    return Ok(out);
                }
                out.values.insert(a.to_string(), v.clone());
                i += 2;
            } else if BOOL_FLAGS.contains(&a) {
                out.bools.insert(a.to_string());
                i += 1;
            } else if a.starts_with("--") || a == "-c" || a.starts_with("-c=") {
                let flag = a.split('=').next().unwrap_or(a);
                return Err(format!("unknown flag '{flag}' (see `kirictl fleet help`)"));
            } else {
                out.pos.push(a.to_string());
                i += 1;
            }
        }
        Ok(out)
    }

    fn value(&self, k: &str) -> Option<&str> {
        self.values.get(k).map(String::as_str)
    }

    fn flag(&self, k: &str) -> bool {
        self.bools.contains(k)
    }

    fn num<T: std::str::FromStr>(&self, k: &str) -> Result<Option<T>, String> {
        self.value(k).map(|v| v.parse::<T>().map_err(|_| format!("invalid {k} '{v}'"))).transpose()
    }
}

// -------------------------------------------------------------------------------------------------
// Output helpers
// -------------------------------------------------------------------------------------------------

fn print_json_body(reply: &HttpReply) -> Result<(), String> {
    match serde_json::from_slice::<serde_json::Value>(&reply.body) {
        Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()),
        Err(_) => println!("{}", reply.body_text()),
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    kiri_node_proto::fs_private::write_private_file(path, bytes)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if mode == 0o600 {
        return write_private(path, bytes);
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    f.write_all(bytes).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    #[cfg(unix)]
    // `mode` applies only on create; force it for existing files too.
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("failed to chmod {}: {e}", path.display()))?;
    Ok(())
}

pub fn fleet_usage() -> &'static str {
    "Fleet commands (talk to kiri-fleetd over CA-pinned HTTPS with an admin token):
  kirictl fleet context set --fleet https://host:8443 --ca-fp <sha256> --admin-token <tok> [--out <path>]
  kirictl fleet context show [--json]
  kirictl fleet overview [--json]
  kirictl fleet token create [--label <text>] [--labels k=v,k2=v2] [--ttl <secs>] [--max-uses <n>] [--auto-approve] [--json]
  kirictl fleet token list [--json]
  kirictl fleet token revoke <id>
  kirictl fleet machines [--json]
  kirictl fleet approve|reject|revoke [machine-id...] [--all] [--json]
  kirictl fleet join-cmd [--label <text>] [--labels k=v,...] [--ttl <secs>] [--max-uses <n>] [--auto-approve] [--json]
                         (prints safe in-place Linux server join command, no disk wipe; pass --disk <dev> for whole-disk flash)
  kirictl fleet install-cmd [--disk /dev/sda] [--label <text>] [--labels k=v,...] [--ttl <secs>] [--max-uses <n>] [--auto-approve] [--json]
                            (prints whole-disk Kiri OS flash command)
  kirictl fleet config apply <machine-id> <file.toml> [--json]
  kirictl fleet config export <machine-id> --out <dir> [--json]
  kirictl fleet cluster create [name] [--cp <id1[,id2]>] [--workers <id3[,id4]>]
                               [--runtime <auto|kiri|containerd>] [--k3s-version <ver>] [--ha] [--no-k8s]
                               [--rollback-timeout <secs>] [--json]
                               (omitting --cp auto-assigns all Free machines: 1-2 -> 1 CP + workers, 3+ -> 3 HA CPs + workers)
  kirictl fleet cluster join [name] [machine-id...] [--role worker|cp] [--json]
  kirictl fleet cluster remove [name] <machine-id...> [--json]
  kirictl fleet cluster list [--json]
  kirictl fleet cluster delete <name>
  kirictl fleet cluster upgrade <name> <target-image> [--json]
  kirictl fleet cluster rollout-abort <name> [--json]
  kirictl fleet cluster rollout-retry <name> <machine-id> [--json]
  kirictl fleet cluster kubeconfig [name] [--out|-o <path>]
  kirictl fleet users list [--json]                               (Enterprise)
  kirictl fleet users create --name <name> [--email <email>] [--role admin|operator|viewer] [--json]  (Enterprise)
  kirictl fleet users revoke <id> [--json]                        (Enterprise)
  kirictl fleet releases [--json]
  kirictl fleet audit [--tail <n>] [--json]
  kirictl fleet observe [overview|flows|alerts|ack|gpus|metrics|audit] [--help] [--json]

  Every fleet command takes --fleet, --ca-fp and --admin-token, which override the env vars
  KIRI_FLEET, KIRI_CA_FP and KIRI_ADMIN_TOKEN, which override the settings file
  (KIRI_CONFIG, default ~/.kiri/config.toml)."
}

pub fn observe_usage() -> &'static str {
    "Fleet Observe & Runtime Security commands:
  kirictl fleet observe [overview] [--json]
  kirictl fleet observe flows [--machine <m>] [--proto tcp|udp|icmp] [--verdict allow|drop] [--q <filter>] [--since <epoch>] [--limit <n>] [--json]
  kirictl fleet observe alerts [--machine <m>] [--severity critical|high|medium|low] [--rule <id>] [--unacked] [--limit <n>] [--json]  (Enterprise)
  kirictl fleet observe ack <alert-id> [--json]                   (Enterprise)
  kirictl fleet observe gpus [--machine <m>] [--since <epoch>] [--limit <n>] [--json]
  kirictl fleet observe metrics [--machine <m>] [--since <epoch>] [--limit <n>] [--json]
  kirictl fleet observe audit [--q <query>] [--source all|fleet|security] [--severity <sev>] [--actor <a>] [--action <act>] [--machine <m>] [--since <epoch>] [--until <epoch>] [--limit <n>] [--json]"
}

fn build_observe_flows_path(a: &FleetArgs) -> Result<String, String> {
    let mut params: Vec<(&str, String)> = Vec::new();
    if let Some(m) = a.value("--machine") {
        params.push(("machine", m.to_string()));
    }
    if let Some(p) = a.value("--proto") {
        let p = p.trim().to_ascii_lowercase();
        if !matches!(p.as_str(), "tcp" | "udp" | "icmp") {
            return Err(format!("invalid --proto '{p}' (use tcp, udp or icmp)"));
        }
        params.push(("proto", p));
    }
    if let Some(v) = a.value("--verdict") {
        let v = v.trim().to_ascii_lowercase();
        if !matches!(v.as_str(), "allow" | "drop") {
            return Err(format!("invalid --verdict '{v}' (use allow or drop)"));
        }
        params.push(("verdict", v));
    }
    if let Some(q) = a.value("--q") {
        params.push(("q", q.to_string()));
    }
    if let Some(s) = a.num::<u64>("--since")? {
        params.push(("since", s.to_string()));
    }
    if let Some(l) = a.num::<usize>("--limit")? {
        params.push(("limit", l.to_string()));
    }
    Ok(append_query("observe/flows", &params))
}

fn build_observe_alerts_path(a: &FleetArgs) -> Result<String, String> {
    let mut params: Vec<(&str, String)> = Vec::new();
    if let Some(m) = a.value("--machine") {
        params.push(("machine", m.to_string()));
    }
    if let Some(s) = a.value("--severity") {
        let sev = AlertSeverity::parse_str(s)
            .ok_or_else(|| format!("invalid --severity '{s}' (use critical, high, medium or low)"))?;
        params.push(("severity", sev.as_str().to_string()));
    }
    if let Some(r) = a.value("--rule") {
        params.push(("rule", r.to_string()));
    }
    if a.flag("--unacked") {
        params.push(("unacked", "true".into()));
    }
    if let Some(l) = a.num::<usize>("--limit")? {
        params.push(("limit", l.to_string()));
    }
    Ok(append_query("observe/alerts", &params))
}

fn build_observe_gpus_path(a: &FleetArgs) -> Result<String, String> {
    let mut params: Vec<(&str, String)> = Vec::new();
    if let Some(m) = a.value("--machine") {
        params.push(("machine", m.to_string()));
    }
    if let Some(s) = a.num::<u64>("--since")? {
        params.push(("since", s.to_string()));
    }
    if let Some(l) = a.num::<usize>("--limit")? {
        params.push(("limit", l.to_string()));
    }
    Ok(append_query("observe/gpus", &params))
}

fn build_observe_metrics_path(a: &FleetArgs) -> Result<String, String> {
    let mut params: Vec<(&str, String)> = Vec::new();
    if let Some(m) = a.value("--machine") {
        params.push(("machine", m.to_string()));
    }
    if let Some(s) = a.num::<u64>("--since")? {
        params.push(("since", s.to_string()));
    }
    if let Some(l) = a.num::<usize>("--limit")? {
        params.push(("limit", l.to_string()));
    }
    Ok(append_query("observe/metrics", &params))
}

fn build_observe_audit_path(a: &FleetArgs) -> Result<String, String> {
    let mut params: Vec<(&str, String)> = Vec::new();
    if let Some(q) = a.value("--q") {
        params.push(("q", q.to_string()));
    }
    if let Some(src) = a.value("--source") {
        let src = src.trim().to_ascii_lowercase();
        if !matches!(src.as_str(), "all" | "fleet" | "security") {
            return Err(format!("invalid --source '{src}' (use all, fleet or security)"));
        }
        params.push(("source", src));
    }
    if let Some(sev) = a.value("--severity") {
        let sev = sev.trim().to_ascii_lowercase();
        if !matches!(sev.as_str(), "info" | "low" | "medium" | "high" | "critical") {
            return Err(format!("invalid --severity '{sev}' (use info, low, medium, high or critical)"));
        }
        params.push(("severity", sev));
    }
    if let Some(actor) = a.value("--actor") {
        params.push(("actor", actor.to_string()));
    }
    if let Some(act) = a.value("--action") {
        params.push(("action", act.to_string()));
    }
    if let Some(m) = a.value("--machine") {
        params.push(("machine", m.to_string()));
    }
    if let Some(s) = a.num::<u64>("--since")? {
        params.push(("since", s.to_string()));
    }
    if let Some(u) = a.num::<u64>("--until")? {
        params.push(("until", u.to_string()));
    }
    if let Some(l) = a.num::<usize>("--limit")? {
        params.push(("limit", l.to_string()));
    }
    Ok(append_query("observe/audit", &params))
}

/// POSIX shell quoting for command-line arguments: leaves safe plain tokens unquoted and wraps
/// anything containing spaces or shell metacharacters in single quotes.
fn sh_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b':' | b'.' | b'-' | b'_' | b'=' | b',')
        })
    {
        return arg.to_string();
    }
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// Formats a parsed label map into a canonical, deduplicated `k=v,k2=v2` string suitable for
/// `scripts/install.sh --labels` and `NodeConfig::parse_toml`, rejecting invalid label keys.
fn format_canonical_labels(labels: &BTreeMap<String, String>) -> Result<String, String> {
    let mut parts = Vec::with_capacity(labels.len());
    for (k, v) in labels {
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
        {
            return Err(format!(
                "invalid label key '{k}': allowed characters are letters, digits, '.', '_', '/', '-'"
            ));
        }
        parts.push(format!("{k}={v}"));
    }
    Ok(parts.join(","))
}

/// Builds the one-line server onboarding command. Defaults to safe in-place Linux host join
/// (`install.sh ... join`, zero disk wipe); emits the whole-disk Kiri OS flash command
/// (`install.sh ... disk <dev>`) only when `disk` is explicitly set.
fn render_join_command(
    disk: Option<&str>,
    controller_url: &str,
    ca_fingerprint: &str,
    token: &str,
    labels: Option<&str>,
) -> String {
    let labels_flag = labels
        .map(|l| format!(" --labels {}", sh_quote(l)))
        .unwrap_or_default();
    let url = sh_quote(controller_url);
    let fp = sh_quote(ca_fingerprint);
    let tok = sh_quote(token);
    if let Some(dev) = disk {
        let dev_q = sh_quote(dev);
        format!(
            "curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk {dev_q} --fleet {url} --ca-fp {fp} --join {tok}{labels_flag}"
        )
    } else {
        format!(
            "curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- join --fleet {url} --ca-fp {fp} --join {tok}{labels_flag}"
        )
    }
}

// -------------------------------------------------------------------------------------------------
// Entry point
// -------------------------------------------------------------------------------------------------

/// Runs `kirictl fleet <args...>`.
pub fn run(args: &[String]) -> Result<(), String> {
    let a = FleetArgs::parse_with(args, true)?;
    let pos: Vec<&str> = a.pos.iter().map(String::as_str).collect();
    let json = a.flag("--json");
    let env = |k: &str| std::env::var(k).ok();

    if pos.first().copied() == Some("observe")
        && (a.flag("--help") || a.flag("-h") || matches!(pos.get(1).copied(), Some("help")))
    {
        println!("{}", crate::format_usage(observe_usage()));
        return Ok(());
    }

    if a.flag("--help") || a.flag("-h") || pos.is_empty() || pos[0] == "help" {
        println!("{}", crate::format_usage(fleet_usage()));
        return Ok(());
    }

    if (a.value("--cluster").is_some() || a.value("-c").is_some()) && pos.as_slice() != ["machines"] {
        let flag = if a.value("--cluster").is_some() { "--cluster" } else { "-c" };
        return Err(format!("unknown flag '{flag}' (see `kirictl fleet help`)"));
    }

    // Context commands work without a reachable fleet.
    if pos[0] == "context" {
        return match pos.get(1).copied() {
            Some("set") => context_set(&a, &env),
            Some("show") => context_show(&a, &env, json),
            _ => Err("usage: kirictl fleet context set|show".into()),
        };
    }

    let mut settings = match config_path(&env) {
        Some(p) => load_settings_file(&p)?,
        None => KiriSettings::default(),
    };
    apply_env(&mut settings, &env);
    apply_flags(&mut settings, &a);
    let client = FleetClient::from_settings(&settings)?;

    match pos.as_slice() {
        ["overview"] => {
            let r = client.get("overview")?;
            if json {
                return print_json_body(&r);
            }
            print!("{}", overview_text(&r.json::<FleetOverview>()?));
            Ok(())
        }
        ["token", "create"] => {
            let mut body = serde_json::Map::new();
            if let Some(l) = a.value("--label") {
                body.insert("label".into(), l.into());
            }
            if let Some(l) = a.value("--labels") {
                body.insert("labels".into(), serde_json::to_value(parse_labels(l)?).unwrap_or_default());
            }
            if let Some(t) = a.num::<u64>("--ttl")? {
                body.insert("ttl_secs".into(), t.into());
            }
            if let Some(m) = a.num::<u32>("--max-uses")? {
                body.insert("max_uses".into(), m.into());
            }
            if a.flag("--auto-approve") {
                body.insert("auto_approve".into(), true.into());
            }
            let r = client.post("tokens", &serde_json::Value::Object(body))?;
            if json {
                return print_json_body(&r);
            }
            let t: CreateTokenResponse = r.json()?;
            println!("Join token (shown once): {}", t.token);
            println!("  id:          {}", t.summary.id);
            println!("  label:       {}", dash(Some(&t.summary.label)));
            println!("  labels:      {}", labels_str(&t.summary.labels));
            println!("  max uses:    {}", t.summary.max_uses);
            println!("  auto-approve {}", t.summary.auto_approve);
            println!("  expires:     {} (epoch secs)", t.summary.expires_epoch_secs);
            println!("  controller:  {}", t.controller_url);
            println!("  CA sha256:   {}", t.ca_fingerprint);
            println!("Kernel command line for new machines:");
            println!("  {}", t.kernel_cmdline);
            Ok(())
        }
        ["token", "list"] => {
            let r = client.get("tokens")?;
            if json {
                return print_json_body(&r);
            }
            print!("{}", tokens_table(&r.json::<Vec<JoinTokenSummary>>()?));
            Ok(())
        }
        ["token", "revoke", id] => {
            let r = client.delete(&format!("tokens/{}", encode_segment(id)))?;
            if json {
                return print_json_body(&r);
            }
            println!("Revoked join token {id}");
            Ok(())
        }
        ["machines"] => {
            let r = client.get("machines")?;
            let cluster_filter = a.value("--cluster").or_else(|| a.value("-c"));
            if let Some(cf) = cluster_filter {
                let mut ms: Vec<KiriMachine> = r.json()?;
                ms.retain(|m| m.cluster.as_deref() == Some(cf));
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&ms)
                            .map_err(|e| format!("serialize machines: {e}"))?
                    );
                    return Ok(());
                }
                print!("{}", machines_table(&ms));
                return Ok(());
            }
            if json {
                return print_json_body(&r);
            }
            print!("{}", machines_table(&r.json::<Vec<KiriMachine>>()?));
            Ok(())
        }
        ["approve"] => {
            let ms: Vec<KiriMachine> = client.get("machines")?.json()?;
            let pending: Vec<String> = ms
                .into_iter()
                .filter(|m| m.state == kiri_node_proto::fleet::MachineState::Pending)
                .map(|m| m.id)
                .collect();
            if pending.is_empty() {
                println!("No pending machines.");
                return Ok(());
            }
            let mut approved = Vec::new();
            for id in pending {
                let r = client.post_empty(&format!("machines/{}/approve", encode_segment(&id)))?;
                let m: KiriMachine = r.json()?;
                if !json {
                    println!("{}", machine_line("Approved", &m));
                }
                approved.push(m);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&approved).unwrap_or_default());
            }
            Ok(())
        }
        [verb @ ("approve" | "reject" | "revoke"), ids @ ..] if !ids.is_empty() => {
            let mut results = Vec::new();
            for raw in ids {
                for id in parse_id_list(raw) {
                    let r = client.post_empty(&format!("machines/{}/{verb}", encode_segment(&id)))?;
                    if *verb == "reject" {
                        if !json {
                            println!("Rejected machine {id}");
                        }
                        if json && ids.len() == 1 {
                            return print_json_body(&r);
                        }
                        continue;
                    }
                    let m: KiriMachine = r.json()?;
                    if !json {
                        let label = if *verb == "approve" { "Approved" } else { "Revoked" };
                        println!("{}", machine_line(label, &m));
                    }
                    results.push(m);
                }
            }
            if json && !results.is_empty() {
                if results.len() == 1 {
                    println!("{}", serde_json::to_string_pretty(&results[0]).unwrap_or_default());
                } else {
                    println!("{}", serde_json::to_string_pretty(&results).unwrap_or_default());
                }
            }
            Ok(())
        }
        ["join-cmd"] | ["install-cmd"] => {
            let is_install = pos.as_slice() == ["install-cmd"];
            let ov: FleetOverview = client.get("overview")?.json()?;
            let mut body = serde_json::json!({
                "label": a.value("--label").unwrap_or(if is_install { "install" } else { "join" }),
                "ttl_secs": a.num::<u64>("--ttl")?.unwrap_or(3600),
                "max_uses": a.num::<u32>("--max-uses")?.unwrap_or(5),
                "auto_approve": a.flag("--auto-approve"),
            });
            let mut normalized_labels: Option<String> = None;
            if let Some(raw) = a.value("--labels") {
                let parsed = parse_labels(raw)?;
                if !parsed.is_empty() {
                    normalized_labels = Some(format_canonical_labels(&parsed)?);
                }
                body["labels"] = serde_json::to_value(parsed).unwrap_or_default();
            }
            let created: CreateTokenResponse = client.post("tokens", &body)?.json()?;
            let disk = if is_install {
                Some(a.value("--disk").unwrap_or("/dev/sda"))
            } else {
                a.value("--disk")
            };
            let cmd = render_join_command(
                disk,
                &ov.controller_url,
                &ov.ca_fingerprint,
                &created.token,
                normalized_labels.as_deref(),
            );
            if json {
                let mut obj = serde_json::json!({
                    "mode": if disk.is_some() { "disk" } else { "join" },
                    "command": cmd,
                    "token": created.token,
                    "fleet_url": ov.controller_url,
                    "ca_fp": ov.ca_fingerprint,
                });
                if let Some(d) = disk {
                    obj["disk"] = serde_json::Value::String(d.to_string());
                }
                println!("{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
                return Ok(());
            }
            println!("{cmd}");
            Ok(())
        }
        ["config", "apply", id, file] => {
            let raw = fs::read_to_string(file).map_err(|e| format!("failed to read {file}: {e}"))?;
            NodeConfig::parse_toml(&raw).map_err(|e| format!("{file}: {e}"))?;
            if a.flag("--dry-run") {
                let r = client.post(
                    &format!("machines/{}/config/diff", encode_segment(id)),
                    &serde_json::json!({ "config_toml": raw }),
                )?;
                if json {
                    return print_json_body(&r);
                }
                let v: serde_json::Value = r.json()?;
                let hostname = v["hostname"].as_str().unwrap_or(id);
                let items = v["diff"]["items"].as_array().map(Vec::as_slice).unwrap_or(&[]);
                let reboot = v["diff"]["reboot_required"].as_bool().unwrap_or(false);
                println!("Dry-run config diff for {id} ({hostname}, no changes pushed):");
                if items.is_empty() {
                    println!("  (no changes)");
                } else {
                    for item in items {
                        let op = item["op"].as_str().unwrap_or("change");
                        let path = item["path"].as_str().unwrap_or("");
                        let detail = item["detail"].as_str().unwrap_or("");
                        println!("  [{op}] {path}: {detail}");
                    }
                    if reboot {
                        println!("  note: reboot required");
                    }
                }
                return Ok(());
            }
            let r = client.post(&format!("machines/{}/config", encode_segment(id)), &serde_json::json!({ "config_toml": raw }))?;
            if json {
                return print_json_body(&r);
            }
            let m: KiriMachine = r.json()?;
            println!("Pushed {file} to {} ({}): desired fleet rev {}, applied {}", m.id, m.hostname, m.desired_fleet_rev, m.applied_fleet_rev);
            Ok(())
        }
        ["config", "export", id] => {
            let dir = PathBuf::from(a.value("--out").ok_or("usage: kirictl fleet config export <machine-id> --out <dir>")?);
            let r = client.get(&format!("machines/{}/kiri-config", encode_segment(id)))?;
            let e: ExportKiriConfigResponse = r.json()?;
            let written = export_to_dir(&dir, &e)?;
            if json {
                let files: Vec<String> = written.iter().map(|p| p.display().to_string()).collect();
                let v = serde_json::json!({ "machine_id": e.machine_id, "hostname": e.hostname, "addr": e.addr, "dir": dir.display().to_string(), "files": files });
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                return Ok(());
            }
            println!("Exported admin mTLS credentials for {} ({}) to {}", e.hostname, e.machine_id, dir.display());
            for p in &written {
                println!("  {}", p.display());
            }
            println!("Use them with:");
            println!(
                "{}",
                crate::format_usage(&format!(
                    "  kirictl status --addr {} --pki-dir {}",
                    e.addr,
                    dir.display()
                ))
            );
            println!(
                "{}",
                crate::format_usage(&format!(
                    "  KIRI_CONFIG={} kirictl status",
                    dir.join("kiri-config.toml").display()
                ))
            );
            Ok(())
        }
        ["cluster", "create"] | ["cluster", "create", _] => {
            let name = pos.get(2).copied().unwrap_or("default");
            let explicit_cp = a.value("--control-plane").or_else(|| a.value("--cp"));
            let (cp, auto_workers, auto_ha) = if let Some(raw) = explicit_cp {
                let ids = parse_id_list(raw);
                if ids.is_empty() {
                    return Err("--cp / --control-plane needs at least one machine id".into());
                }
                (ids, Vec::new(), a.flag("--ha"))
            } else {
                let mut free: Vec<String> = client
                    .get("machines")?
                    .json::<Vec<KiriMachine>>()?
                    .into_iter()
                    .filter(|m| m.state == kiri_node_proto::fleet::MachineState::Free && m.cluster.is_none())
                    .map(|m| m.id)
                    .collect();
                free.sort();
                if free.is_empty() {
                    return Err("no free machines available (boot servers and run `kirictl approve` first)".into());
                }
                let cp_count = if free.len() >= 3 { 3 } else { 1 };
                let workers = free.split_off(cp_count);
                // Enable embedded etcd on auto-created clusters so you can grow to 3-node HA later.
                (free, workers, true)
            };

            let mut body = serde_json::json!({ "name": name, "control_plane": cp });
            let workers = match a.value("--workers") {
                Some(w) => parse_id_list(w),
                None => auto_workers,
            };
            if !workers.is_empty() {
                body["workers"] = serde_json::to_value(workers).unwrap_or_default();
            }
            if let Some(v) = a.value("--k3s-version") {
                body["k3s_version"] = v.into();
            }
            if a.flag("--no-k8s") {
                body["k3s_enabled"] = false.into();
            }
            if auto_ha || a.flag("--ha") {
                body["ha_enabled"] = true.into();
            }
            let rt = a.value("--runtime").unwrap_or("kiri").trim().to_ascii_lowercase();
            if !matches!(rt.as_str(), "auto" | "kiri" | "containerd") {
                return Err(format!("invalid --runtime '{rt}' (use auto, kiri or containerd)"));
            }
            body["runtime_engine"] = rt.into();
            if let Some(t) = a.num::<u64>("--rollback-timeout")? {
                body["rollback_timeout_secs"] = t.into();
            }
            let r = client.post("clusters", &body)?;
            if json {
                return print_json_body(&r);
            }
            let c: KiriCluster = r.json()?;
            println!("Created cluster {}", c.name);
            print!("{}", clusters_table(std::slice::from_ref(&c)));
            Ok(())
        }
        ["cluster", "join", rest @ ..] => {
            let clusters: Vec<KiriCluster> = client.get("clusters")?.json()?;
            let (cluster_name, raw_ids): (String, Vec<&str>) = match rest.first().copied() {
                Some(first) if clusters.iter().any(|c| c.name == first) => {
                    (first.to_string(), rest[1..].to_vec())
                }
                _ if clusters.len() == 1 => (clusters[0].name.clone(), rest.to_vec()),
                _ if clusters.is_empty() => {
                    return Err("no clusters exist yet (run `kirictl up` first)".into());
                }
                _ => {
                    let names: Vec<&str> = clusters.iter().map(|c| c.name.as_str()).collect();
                    return Err(format!(
                        "multiple clusters exist ({}); specify which one: kirictl join <cluster> [machine-id...]",
                        names.join(", ")
                    ));
                }
            };

            let raw_role = a.value("--role").unwrap_or("worker").trim().to_ascii_lowercase();
            let role = match raw_role.as_str() {
                "worker" | "wk" | "agent" => "worker",
                "control-plane" | "cp" | "server" => "control-plane",
                other => return Err(format!("invalid --role '{other}' (use worker or cp/control-plane)")),
            };

            let machine_ids: Vec<String> = if raw_ids.is_empty() {
                let mut free: Vec<String> = client
                    .get("machines")?
                    .json::<Vec<KiriMachine>>()?
                    .into_iter()
                    .filter(|m| m.state == kiri_node_proto::fleet::MachineState::Free && m.cluster.is_none())
                    .map(|m| m.id)
                    .collect();
                free.sort();
                if free.is_empty() {
                    return Err("no free machines to join (boot a server and run `kirictl approve` first)".into());
                }
                free
            } else {
                raw_ids.iter().flat_map(|s| parse_id_list(s)).collect()
            };

            let mut last: Option<KiriCluster> = None;
            for mid in &machine_ids {
                let r = client.post(
                    &format!("clusters/{}/join", encode_segment(&cluster_name)),
                    &serde_json::json!({ "machine_id": mid, "role": role }),
                )?;
                last = Some(r.json()?);
            }
            let c = last.ok_or("no machines joined")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&c).unwrap_or_default());
                return Ok(());
            }
            println!("Joined {} into cluster {} as {role}", machine_ids.join(", "), c.name);
            print!("{}", clusters_table(std::slice::from_ref(&c)));
            Ok(())
        }
        ["cluster", "remove", rest @ ..] if !rest.is_empty() => {
            let clusters: Vec<KiriCluster> = client.get("clusters")?.json()?;
            let (cluster_name, raw_ids): (String, Vec<&str>) = match rest.first().copied() {
                Some(first) if clusters.iter().any(|c| c.name == first) => {
                    (first.to_string(), rest[1..].to_vec())
                }
                _ if clusters.len() == 1 => (clusters[0].name.clone(), rest.to_vec()),
                _ => {
                    return Err("usage: kirictl leave <cluster> <machine-id...>".into());
                }
            };
            if raw_ids.is_empty() {
                return Err("usage: kirictl leave [cluster] <machine-id...>".into());
            }
            let mut last: Option<KiriCluster> = None;
            let mut removed = Vec::new();
            for raw in raw_ids {
                for mid in parse_id_list(raw) {
                    let r = client.delete(&format!(
                        "clusters/{}/machines/{}",
                        encode_segment(&cluster_name),
                        encode_segment(&mid)
                    ))?;
                    last = Some(r.json()?);
                    removed.push(mid);
                }
            }
            let c = last.ok_or("no machines removed")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&c).unwrap_or_default());
                return Ok(());
            }
            println!("Removed {} from cluster {}", removed.join(", "), c.name);
            print!("{}", clusters_table(std::slice::from_ref(&c)));
            Ok(())
        }
        ["cluster", "list"] => {
            let r = client.get("clusters")?;
            if json {
                return print_json_body(&r);
            }
            print!("{}", clusters_table(&r.json::<Vec<KiriCluster>>()?));
            Ok(())
        }
        ["cluster", "delete", name] => {
            let r = client.delete(&format!("clusters/{}", encode_segment(name)))?;
            if json {
                return print_json_body(&r);
            }
            println!("Deleted cluster {name}");
            Ok(())
        }
        ["cluster", "upgrade", name, image] => {
            let r = client.post(&format!("clusters/{}/upgrade", encode_segment(name)), &serde_json::json!({ "target_image": image }))?;
            if json {
                return print_json_body(&r);
            }
            println!("{}", cluster_line("Started upgrade of", &r.json::<KiriCluster>()?));
            Ok(())
        }
        ["cluster", "rollout-abort", name] => {
            let r = client.post_empty(&format!("clusters/{}/rollout/abort", encode_segment(name)))?;
            if json {
                return print_json_body(&r);
            }
            println!("{}", cluster_line("Aborted rollout of", &r.json::<KiriCluster>()?));
            Ok(())
        }
        ["cluster", "rollout-retry", name, mid] => {
            let r = client.post_empty(&format!("clusters/{}/rollout/retry/{}", encode_segment(name), encode_segment(mid)))?;
            if json {
                return print_json_body(&r);
            }
            println!("{}", cluster_line(&format!("Retrying {mid} in"), &r.json::<KiriCluster>()?));
            Ok(())
        }
        ["cluster", "backup"] | ["cluster", "backup", _] => {
            let name = match pos.get(2).copied() {
                Some(n) => n.to_string(),
                None => {
                    let clusters: Vec<KiriCluster> = client.get("clusters")?.json()?;
                    match clusters.as_slice() {
                        [only] => only.name.clone(),
                        [] => return Err("no clusters found".into()),
                        many => {
                            let names: Vec<&str> = many.iter().map(|c| c.name.as_str()).collect();
                            return Err(format!("multiple clusters exist ({}); specify one", names.join(", ")));
                        }
                    }
                }
            };
            let list_only = a.flag("--ls") || a.flag("--list");
            let r = if list_only {
                client.get(&format!("clusters/{}/backups", encode_segment(&name)))?
            } else {
                let body = kiri_node_proto::fleet::ClusterBackupRequest {
                    name: a.value("--name").map(str::to_string),
                };
                client.post(&format!("clusters/{}/backup", encode_segment(&name)), &body)?
            };
            if json {
                return print_json_body(&r);
            }
            let info: kiri_node_proto::fleet::ClusterBackupsResponse = r.json()?;
            if let Some(pending) = &info.pending_action {
                println!("Cluster {}: queued etcd action {:?}", info.cluster, pending);
            }
            if info.snapshots.is_empty() {
                println!("No etcd snapshots recorded yet for cluster {}.", info.cluster);
            } else {
                let rows: Vec<Vec<String>> = info
                    .snapshots
                    .iter()
                    .map(|s| {
                        vec![
                            s.name.clone(),
                            s.size_bytes.to_string(),
                            s.modified_epoch_secs.to_string(),
                            s.sha256.chars().take(16).collect(),
                        ]
                    })
                    .collect();
                print!("{}", render_table(&["SNAPSHOT", "SIZE", "MODIFIED", "SHA256"], &rows));
            }
            Ok(())
        }
        ["cluster", "restore"] | ["cluster", "restore", _] => {
            let name = match pos.get(2).copied() {
                Some(n) => n.to_string(),
                None => {
                    let clusters: Vec<KiriCluster> = client.get("clusters")?.json()?;
                    match clusters.as_slice() {
                        [only] => only.name.clone(),
                        [] => return Err("no clusters found".into()),
                        many => {
                            let names: Vec<&str> = many.iter().map(|c| c.name.as_str()).collect();
                            return Err(format!("multiple clusters exist ({}); specify one", names.join(", ")));
                        }
                    }
                }
            };
            let snapshot = a
                .value("--snapshot")
                .ok_or("missing --snapshot <name> (list with `kirictl cluster backup --ls`)")?
                .to_string();
            let r = client.post(
                &format!("clusters/{}/restore", encode_segment(&name)),
                &kiri_node_proto::fleet::ClusterRestoreRequest { snapshot: snapshot.clone() },
            )?;
            if json {
                return print_json_body(&r);
            }
            let info: kiri_node_proto::fleet::ClusterBackupsResponse = r.json()?;
            println!("Queued etcd restore of cluster {} from snapshot '{}'", info.cluster, snapshot);
            Ok(())
        }
        ["cluster", "kubeconfig"] | ["cluster", "kubeconfig", _] => {
            let name = match pos.get(2).copied() {
                Some(n) => n.to_string(),
                None => {
                    let clusters: Vec<KiriCluster> = client.get("clusters")?.json()?;
                    match clusters.as_slice() {
                        [only] => only.name.clone(),
                        [] => return Err("no clusters found (run `kirictl up` first)".into()),
                        many => {
                            let names: Vec<&str> = many.iter().map(|c| c.name.as_str()).collect();
                            return Err(format!(
                                "multiple clusters exist ({}); specify one: kirictl kubeconfig <cluster>",
                                names.join(", ")
                            ));
                        }
                    }
                }
            };
            let r = client.get(&format!("clusters/{}/kubeconfig", encode_segment(&name)))?;
            match a.value("--out").or_else(|| a.value("-o")) {
                Some(out) => {
                    write_private(Path::new(out), &r.body)?;
                    eprintln!("Wrote kubeconfig for {name} to {out}");
                }
                None => {
                    let mut so = io::stdout();
                    so.write_all(&r.body).and_then(|_| so.flush()).map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        }
        ["users", "list"] => {
            let r = client.get("users")?;
            if json {
                return print_json_body(&r);
            }
            print!("{}", users_table(&r.json::<Vec<TeamUserSummary>>()?));
            Ok(())
        }
        ["users", "create"] => {
            let name = a.value("--name").ok_or("usage: kirictl fleet users create --name <name> [--email <email>] [--role admin|operator|viewer]")?;
            let mut body = serde_json::json!({ "name": name });
            if let Some(e) = a.value("--email") {
                body["email"] = e.into();
            }
            if let Some(role) = a.value("--role") {
                let role = role.trim().to_ascii_lowercase();
                if !matches!(role.as_str(), "admin" | "operator" | "viewer") {
                    return Err(format!("invalid --role '{role}' (use admin, operator or viewer)"));
                }
                body["role"] = role.into();
            }
            let r = client.post("users", &body)?;
            if json {
                return print_json_body(&r);
            }
            let c: CreateUserResponse = r.json()?;
            println!("API key for {} (shown once): {}", c.user.name, c.token);
            println!("  id:    {}", c.user.id);
            println!("  role:  {}", c.user.role);
            println!("  email: {}", dash(Some(&c.user.email)));
            Ok(())
        }
        ["users", "revoke", id] => {
            let r = client.delete(&format!("users/{}", encode_segment(id)))?;
            if json {
                return print_json_body(&r);
            }
            println!("Revoked user {id}");
            Ok(())
        }
        ["releases"] => {
            let r = client.get("releases")?;
            if json {
                return print_json_body(&r);
            }
            print!("{}", releases_table(&r.json::<Vec<ReleaseArtifact>>()?));
            Ok(())
        }
        ["audit"] => {
            let r = client.get("audit")?;
            let mut events: Vec<AuditEvent> = r.json()?;
            if let Some(n) = a.num::<usize>("--tail")? {
                events.truncate(n);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&events).unwrap_or_default());
                return Ok(());
            }
            print!("{}", audit_table(&events));
            Ok(())
        }
        ["observe"] | ["observe", "overview"] => {
            let r = client.get("observe/overview")?;
            if json {
                return print_json_body(&r);
            }
            print!("{}", observe_overview_text(&r.json::<ObserveOverviewResponse>()?));
            Ok(())
        }
        ["observe", "flows"] => {
            let path = build_observe_flows_path(&a)?;
            let r = client.get(&path)?;
            if json {
                return print_json_body(&r);
            }
            let resp: ObserveFlowsResponse = r.json()?;
            print!("{}", observe_flows_table(&resp.flows));
            println!(
                "Summary: {} flows, {} edges, {} packets, {}, {} dropped",
                resp.flows.len(),
                resp.edges.len(),
                resp.total_packets,
                fmt_bytes_human(resp.total_bytes),
                resp.total_dropped
            );
            Ok(())
        }
        ["observe", "alerts"] => {
            let path = build_observe_alerts_path(&a)?;
            let r = client.get(&path)?;
            if json {
                return print_json_body(&r);
            }
            let resp: ObserveAlertsResponse = r.json()?;
            print!("{}", observe_alerts_table(&resp.alerts));
            println!(
                "Summary: {} alerts shown ({} open, {} blocked anomalies)",
                resp.alerts.len(),
                resp.total_open,
                resp.total_blocked
            );
            Ok(())
        }
        ["observe", "ack", id] => {
            let r = client.post_empty(&format!("observe/alerts/{}/ack", encode_segment(id)))?;
            if json {
                return print_json_body(&r);
            }
            println!("Acknowledged alert {id}");
            Ok(())
        }
        ["observe", "ack"] => Err("usage: kirictl fleet observe ack <alert-id> [--json]".into()),
        ["observe", "gpus"] => {
            let path = build_observe_gpus_path(&a)?;
            let r = client.get(&path)?;
            if json {
                return print_json_body(&r);
            }
            let resp: ObserveGpusResponse = r.json()?;
            print!("{}", observe_gpus_table(&resp.gpus));
            Ok(())
        }
        ["observe", "metrics"] => {
            let path = build_observe_metrics_path(&a)?;
            let r = client.get(&path)?;
            if json {
                return print_json_body(&r);
            }
            let resp: ObserveMetricsResponse = r.json()?;
            print!("{}", observe_metrics_table(&resp.points));
            Ok(())
        }
        ["observe", "audit"] => {
            let path = build_observe_audit_path(&a)?;
            let r = client.get(&path)?;
            if json {
                return print_json_body(&r);
            }
            let resp: UnifiedAuditSearchResponse = r.json()?;
            print!("{}", observe_audit_table(&resp.entries));
            println!("Matched: {} entries", resp.total_matched);
            Ok(())
        }
        ["observe", rest @ ..] => Err(format!(
            "unknown observe command '{}'\n\n{}",
            rest.join(" "),
            observe_usage()
        )),
        _ => Err(format!("unknown fleet command '{}'\n\n{}", a.pos.join(" "), fleet_usage())),
    }
}

/// Writes exported credentials into `dir`: `ca.crt`, `client.crt`, `client.key` (0600), `kiri-config.toml`.
fn export_to_dir(dir: &Path, e: &ExportKiriConfigResponse) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(dir).map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
    let files: [(&str, &str, u32); 4] = [
        ("ca.crt", &e.ca_cert_pem, 0o644),
        ("client.crt", &e.client_cert_pem, 0o644),
        ("client.key", &e.client_key_pem, 0o600),
        ("kiri-config.toml", &e.kiri_config_toml, 0o600),
    ];
    let mut out = Vec::new();
    for (name, content, mode) in files {
        let p = dir.join(name);
        write_mode(&p, content.as_bytes(), mode)?;
        out.push(p);
    }
    Ok(out)
}

fn context_set(a: &FleetArgs, env: &dyn Fn(&str) -> Option<String>) -> Result<(), String> {
    let path = match a.value("--out") {
        Some(p) => PathBuf::from(p),
        None => config_path(env)
            .ok_or("cannot find a settings path: set HOME/USERPROFILE or KIRI_CONFIG, or pass --out")?,
    };
    let mut s = load_settings_file(&path)?;
    let fleet = a.value("--fleet").ok_or("context set needs --fleet https://host:port")?;
    parse_fleet_url(fleet)?;
    s.fleet_url = Some(fleet.to_string());
    s.ca_fp = Some(validate_ca_fp(a.value("--ca-fp").ok_or("context set needs --ca-fp <sha256>")?)?);
    s.admin_token = Some(a.value("--admin-token").ok_or("context set needs --admin-token <tok>")?.trim().to_string());
    save_settings_file(&path, &s)?;
    #[cfg(unix)]
    println!("Saved fleet context to {} (mode 0600)", path.display());
    #[cfg(not(unix))]
    println!("Saved fleet context to {}", path.display());
    Ok(())
}

fn context_show(a: &FleetArgs, env: &dyn Fn(&str) -> Option<String>, json: bool) -> Result<(), String> {
    let path = config_path(env);
    let mut s = match &path {
        Some(p) => load_settings_file(p)?,
        None => KiriSettings::default(),
    };
    apply_env(&mut s, env);
    apply_flags(&mut s, a);
    let token = s.admin_token.as_deref().map(mask_token);
    if json {
        let v = serde_json::json!({
            "config_file": path.as_ref().map(|p| p.display().to_string()),
            "fleet_url": s.fleet_url,
            "ca_fp": s.ca_fp,
            "admin_token": token,
            "addr": s.addr,
            "pki_dir": s.pki_dir.as_ref().map(|p| p.display().to_string()),
            "role": s.role,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let unset = || "(not set)".to_string();
    println!("config file:  {}", path.map(|p| p.display().to_string()).unwrap_or_else(unset));
    println!("fleet:        {}", s.fleet_url.unwrap_or_else(unset));
    println!("ca fp:        {}", s.ca_fp.unwrap_or_else(unset));
    println!("admin token:  {}", token.unwrap_or_else(unset));
    println!("addr:         {}", s.addr.unwrap_or_else(unset));
    println!("pki dir:      {}", s.pki_dir.map(|p| p.display().to_string()).unwrap_or_else(unset));
    println!("role:         {}", s.role.unwrap_or_else(unset));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_node_proto::Slot;
    use kiri_node_proto::fleet::{ClusterRole, ClusterRollout, MachineState, RolloutNodeProgress, RolloutNodeStatus, RolloutStatus};
    use std::io::Cursor;

    const FP: &str = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kirictl-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k: &str| m.get(k).cloned()
    }

    fn args(v: &[&str]) -> FleetArgs {
        FleetArgs::parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    // ---- settings ----

    #[test]
    fn config_path_prefers_kiri_config_then_home() {
        let e = env_of(&[("KIRI_CONFIG", "/x/c.toml"), ("HOME", "/home/u")]);
        assert_eq!(config_path(&e), Some(PathBuf::from("/x/c.toml")));
        let e = env_of(&[("HOME", "/home/u")]);
        assert_eq!(config_path(&e), Some(PathBuf::from("/home/u/.kiri/config.toml")));
        let e = env_of(&[("USERPROFILE", "C:/Users/u")]);
        assert_eq!(
            config_path(&e),
            Some(PathBuf::from("C:/Users/u").join(".kiri").join("config.toml"))
        );
        assert_eq!(config_path(&env_of(&[])), None);
    }

    #[test]
    fn settings_save_and_load_roundtrip_with_private_mode() {
        let d = tmpdir("roundtrip");
        let p = d.join("sub").join("config.toml");
        let s = KiriSettings {
            fleet_url: Some("https://fleet.lan:8443".into()),
            ca_fp: Some(FP.into()),
            admin_token: Some("kfa_secret".into()),
            addr: Some("10.0.0.5:7443".into()),
            pki_dir: Some(PathBuf::from("/etc/kiri/pki")),
            role: Some("operator".into()),
            active_cluster: Some("prod".into()),
        };
        save_settings_file(&p, &s).unwrap();
        #[cfg(unix)]
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(load_settings_file(&p).unwrap(), s);
        assert_eq!(load_settings_file(&d.join("missing.toml")).unwrap(), KiriSettings::default());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn settings_relative_pki_dir_resolves_against_file_dir() {
        let s = parse_settings("pki_dir = \"pki\"\n", Some(Path::new("/cfg"))).unwrap();
        assert_eq!(s.pki_dir, Some(PathBuf::from("/cfg/pki")));
    }

    #[test]
    fn settings_roundtrip_escapes_windows_backslash_paths() {
        let s = KiriSettings {
            addr: Some("127.0.0.1:7443".into()),
            pki_dir: Some(PathBuf::from(r"C:\Users\Alice\.kiri\clusters\prod\pki")),
            role: Some("admin".into()),
            ..KiriSettings::default()
        };
        let rendered = render_settings(&s);
        let parsed = parse_settings(&rendered, None).expect("valid TOML for Windows paths");
        assert_eq!(parsed, s);
    }

    #[test]
    fn logout_clears_all_credentials_and_help_is_readonly() {
        let d = tmpdir("logout-clear");
        let p = d.join("config.toml");
        let p_str = p.to_string_lossy().into_owned();
        let s = KiriSettings {
            fleet_url: Some("https://fleet.lan:8443".into()),
            ca_fp: Some(FP.into()),
            admin_token: Some("kfa_secret".into()),
            ..KiriSettings::default()
        };
        save_settings_file(&p, &s).unwrap();
        let env = |k: &str| (k == "KIRI_CONFIG").then(|| p_str.clone());
        // Verify --help leaves credentials untouched.
        assert!(run_logout_with_env(&["--help".into()], &env).is_ok());
        assert_eq!(load_settings_file(&p).unwrap().admin_token.as_deref(), Some("kfa_secret"));

        // Exercise the real logout path: all three credential fields must be cleared.
        assert!(run_logout_with_env(&[], &env).is_ok());
        let after = load_settings_file(&p).unwrap();
        assert_eq!(after.fleet_url, None);
        assert_eq!(after.ca_fp, None);
        assert_eq!(after.admin_token, None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn settings_parse_exported_kiri_config_format() {
        let raw = "[target]\nmachine_id = \"km-1\"\naddr = \"100.88.0.10:7443\"\n\n[fleet]\ncontroller = \"https://f:8443\"\nca_fingerprint = \"abc\"\n\n[tls]\nca_cert = \"ca.crt\"\nclient_cert = \"client.crt\"\nclient_key = \"client.key\"\nrole = \"admin\"\n";
        let s = parse_settings(raw, Some(Path::new("/exp"))).unwrap();
        assert_eq!(s.addr.as_deref(), Some("100.88.0.10:7443"));
        assert_eq!(s.fleet_url.as_deref(), Some("https://f:8443"));
        assert_eq!(s.ca_fp.as_deref(), Some("abc"));
        assert_eq!(s.role.as_deref(), Some("admin"));
        assert_eq!(s.pki_dir, Some(PathBuf::from("/exp")));
        assert!(s.admin_token.is_none());
    }

    #[test]
    fn settings_invalid_toml_is_an_error() {
        assert!(parse_settings("fleet_url = ", None).is_err());
    }

    #[test]
    fn precedence_is_file_then_env_then_flags() {
        let mut s = parse_settings("fleet_url = \"https://file:1\"\nca_fp = \"file\"\nadmin_token = \"file\"\n", None).unwrap();
        apply_env(&mut s, &env_of(&[("KIRI_FLEET", "https://env:2"), ("KIRI_ADMIN_TOKEN", "env"), ("KIRI_CA_FP", "")]));
        assert_eq!(s.fleet_url.as_deref(), Some("https://env:2"));
        assert_eq!(s.admin_token.as_deref(), Some("env"));
        assert_eq!(s.ca_fp.as_deref(), Some("file"), "empty env var must not override");
        apply_flags(&mut s, &args(&["machines", "--fleet", "https://flag:3", "--ca-fp=flagfp"]));
        assert_eq!(s.fleet_url.as_deref(), Some("https://flag:3"));
        assert_eq!(s.ca_fp.as_deref(), Some("flagfp"));
        assert_eq!(s.admin_token.as_deref(), Some("env"));
    }

    #[test]
    fn client_from_settings_reports_missing_and_bad_values() {
        let mut s = KiriSettings::default();
        assert!(FleetClient::from_settings(&s).unwrap_err().contains("fleet URL"));
        s.fleet_url = Some("https://f:8443".into());
        assert!(FleetClient::from_settings(&s).unwrap_err().contains("CA fingerprint"));
        s.ca_fp = Some("nothex".into());
        s.admin_token = Some("t".into());
        assert!(FleetClient::from_settings(&s).unwrap_err().contains("64 hex"));
        s.ca_fp = Some(FP.to_uppercase());
        let c = FleetClient::from_settings(&s).unwrap();
        assert_eq!(c.ca_fp, FP);
        assert_eq!(c.url.authority(), "f:8443");
    }

    #[test]
    fn ca_fp_accepts_colon_and_prefix_forms() {
        let colon: String = FP.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(":");
        assert_eq!(validate_ca_fp(&colon).unwrap(), FP);
        assert_eq!(validate_ca_fp(&format!("sha256:{FP}")).unwrap(), FP);
        assert!(validate_ca_fp("abc").is_err());
    }

    #[test]
    fn token_is_masked() {
        assert_eq!(mask_token("kfa_abcdef123"), "kfa_ab****");
        assert_eq!(mask_token("abc"), "****");
    }

    // ---- URL + labels + args ----

    #[test]
    fn fleet_url_parsing() {
        assert_eq!(parse_fleet_url("https://fleet.lan:8443").unwrap(), FleetUrl { host: "fleet.lan".into(), port: 8443 });
        assert_eq!(parse_fleet_url("https://10.0.0.1:9443/console?x=1").unwrap(), FleetUrl { host: "10.0.0.1".into(), port: 9443 });
        assert_eq!(parse_fleet_url("https://fleet.lan").unwrap().port, 443);
        assert_eq!(parse_fleet_url("fleet.lan:7000").unwrap().port, 7000);
        let v6 = parse_fleet_url("https://[::1]:8443").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.authority(), "[::1]:8443");
        assert_eq!(parse_fleet_url("https://[fd00::1]").unwrap().port, 443);
        assert!(parse_fleet_url("http://fleet.lan:8443").is_err());
        assert!(parse_fleet_url("ftp://x").is_err());
        assert!(parse_fleet_url("https://").is_err());
        assert!(parse_fleet_url("https://h:notaport").is_err());
        assert!(parse_fleet_url("https://h:0").is_err());
        assert!(parse_fleet_url("https://u:p@h:1").is_err());
        assert!(parse_fleet_url("https://[::1").is_err());
    }

    #[test]
    fn label_parsing() {
        let l = parse_labels("zone=a, rack = r1 ,empty=").unwrap();
        assert_eq!(l.get("zone").map(String::as_str), Some("a"));
        assert_eq!(l.get("rack").map(String::as_str), Some("r1"));
        assert_eq!(l.get("empty").map(String::as_str), Some(""));
        assert!(parse_labels("").unwrap().is_empty());
        assert!(parse_labels("novalue").is_err());
        assert!(parse_labels("=v").is_err());
        assert_eq!(parse_id_list("a, b,,c"), vec!["a", "b", "c"]);
    }

    #[test]
    fn path_segments_are_encoded() {
        assert_eq!(encode_segment("km-01_a.b~"), "km-01_a.b~");
        assert_eq!(encode_segment("a/b c"), "a%2Fb%20c");
    }

    #[test]
    fn args_parse_values_bools_and_reject_unknown() {
        let a = args(&["token", "create", "--ttl", "60", "--auto-approve", "--labels=a=b", "--json"]);
        assert_eq!(a.pos, vec!["token", "create"]);
        assert_eq!(a.num::<u64>("--ttl").unwrap(), Some(60));
        assert_eq!(a.value("--labels"), Some("a=b"));
        assert!(a.flag("--auto-approve") && a.flag("--json"));
        assert!(a.num::<u32>("--max-uses").unwrap().is_none());
        let bad = FleetArgs::parse(&["--bogus".to_string()]);
        assert!(bad.is_err());
        assert!(FleetArgs::parse(&["--ttl".to_string()]).is_err());
        assert!(args(&["--ttl", "x"]).num::<u64>("--ttl").is_err());
    }

    // ---- tables ----

    fn machine(id: &str, host: &str) -> KiriMachine {
        KiriMachine {
            id: id.into(),
            hostname: host.into(),
            pairing_code: "4F7-K2Q".into(),
            arch: "x86_64".into(),
            kernel_version: "6.8".into(),
            os_image: "img:1".into(),
            active_slot: Slot::A,
            standby_image: None,
            cpu_cores: 4,
            mem_total_kib: 1,
            mem_available_kib: 1,
            lan_ip: None,
            mesh_ip: "100.88.0.10".into(),
            endpoint: None,
            wg_public_key: "k".into(),
            wg_listen_port: 51820,
            labels: BTreeMap::new(),
            state: MachineState::RolledBack,
            cluster: None,
            role: None,
            config_revision: 0,
            applied_fleet_rev: 0,
            desired_fleet_rev: 0,
            last_seen_epoch_secs: 0,
            rollback_reason: None,
            workloads: vec![],
            recent_events: vec![],
            uptime_secs: 0,
            load_avg: [0.0; 3],
            wg_rx_bytes: 0,
            wg_tx_bytes: 0,
            wg_peers: 0,
            online: true,
            containers: vec![],
        }
    }

    #[test]
    fn machines_table_layout() {
        let a = machine("km-1", "node-a");
        let mut b = machine("km-22", "n-b");
        b.state = MachineState::Running;
        b.cluster = Some("prod".into());
        b.role = Some(ClusterRole::ControlPlane);
        b.active_slot = Slot::B;
        b.labels = parse_labels("zone=a,rack=r1").unwrap();
        let t = machines_table(&[a, b]);
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "ID     HOST    CODE     STATE        MESH IP      SLOT  CLUSTER  ROLE           ARCH    LABELS");
        assert_eq!(lines[1], "km-1   node-a  4F7-K2Q  rolled-back  100.88.0.10  A     -        -              x86_64  -");
        assert_eq!(lines[2], "km-22  n-b     4F7-K2Q  running      100.88.0.10  B     prod     control-plane  x86_64  rack=r1,zone=a");
        assert!(lines.iter().all(|l| !l.ends_with(' ')));
        assert_eq!(machines_table(&[]).lines().count(), 1);
    }

    #[test]
    fn clusters_table_layout() {
        let mut c = KiriCluster {
            name: "prod".into(),
            control_plane: vec!["km-1".into(), "km-2".into()],
            workers: vec![],
            containers_enabled: true,
            k3s_enabled: true,
            k3s_version: "v1.31.4+k3s1".into(),
            runtime_engine: None,
            desired_image: "img:2".into(),
            rollback_timeout_secs: 90,
            created_epoch_secs: 0,
            has_kubeconfig: true,
            rollout: None,
        };
        let progress = |id: &str, st| RolloutNodeProgress {
            machine_id: id.into(),
            hostname: id.into(),
            role: ClusterRole::ControlPlane,
            status: st,
            detail: String::new(),
        };
        let mut edge = c.clone();
        edge.name = "edge".into();
        edge.k3s_enabled = false;
        edge.has_kubeconfig = false;
        edge.workers = vec!["km-3".into()];
        c.rollout = Some(ClusterRollout {
            from_image: "img:1".into(),
            target_image: "img:2".into(),
            started_by: "admin".into(),
            started_epoch_secs: 0,
            status: RolloutStatus::Paused,
            pause_reason: None,
            nodes: vec![progress("km-1", RolloutNodeStatus::Done), progress("km-2", RolloutNodeStatus::RolledBack)],
        });
        let t = clusters_table(&[c, edge]);
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines[0], "NAME  CONTROL PLANE  WORKERS  K3S           IMAGE  KUBECONFIG  ROLLOUT");
        assert_eq!(lines[1], "prod  km-1,km-2      -        v1.31.4+k3s1  img:2  yes         paused 1/2 -> img:2");
        assert_eq!(lines[2], "edge  km-1,km-2      km-3     off           img:2  no          -");
    }

    #[test]
    fn users_releases_and_runtime_flags_parse_and_render() {
        let a = FleetArgs::parse(
            &["users", "create", "--name", "Ada", "--email=ada@example.com", "--role", "viewer", "--runtime", "kiri"]
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(a.pos, vec!["users", "create"]);
        assert_eq!(a.value("--name"), Some("Ada"));
        assert_eq!(a.value("--email"), Some("ada@example.com"));
        assert_eq!(a.value("--role"), Some("viewer"));
        assert_eq!(a.value("--runtime"), Some("kiri"));

        let t = users_table(&[TeamUserSummary {
            id: "usr_1".into(),
            name: "Ada".into(),
            email: String::new(),
            role: "viewer".into(),
            token_prefix: "kfu_ab12".into(),
            created_epoch_secs: 0,
            revoked: false,
        }]);
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines[0], "ID     NAME  EMAIL  ROLE    KEY       STATE");
        assert_eq!(lines[1], "usr_1  Ada   -      viewer  kfu_ab12  active");

        let r = releases_table(&[ReleaseArtifact {
            image: "Kiri Linux 0.2.1".into(),
            arch: "x86_64".into(),
            bundle_path: "/v1/releases/0.2.1/x86_64/bundle.tar.gz".into(),
            sha256: "0123456789abcdef0123456789abcdef".into(),
            size_bytes: 42,
            signature_ed25519: None,
            signing_key_id: None,
        }]);
        assert!(r.lines().nth(1).unwrap().contains("0123456789abcdef"));
        assert!(fleet_usage().contains("--runtime <auto|kiri|containerd>"));
        assert!(fleet_usage().contains("users create"));
        assert!(fleet_usage().contains("kirictl fleet releases"));
    }

    #[test]
    fn tokens_and_audit_tables_render() {
        let t = JoinTokenSummary {
            id: "jt-1".into(),
            prefix: "kjt_ab".into(),
            label: "".into(),
            labels: BTreeMap::new(),
            auto_approve: true,
            max_uses: 10,
            used_count: 2,
            created_epoch_secs: 1,
            expires_epoch_secs: 901,
            revoked: false,
        };
        let out = tokens_table(&[t]);
        assert!(out.lines().nth(1).unwrap().starts_with("jt-1  kjt_ab  -      -       2/10  yes   901      active"));
        let a = audit_table(&[AuditEvent { epoch_secs: 5, actor: "admin".into(), action: "APPROVE".into(), target: "km-1".into(), detail: "ok".into() }]);
        assert_eq!(a.lines().nth(1).unwrap(), "5     admin  APPROVE  km-1    ok");
    }

    // ---- HTTP ----

    #[test]
    fn http_response_with_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"a\":true}\nEXTRA";
        let r = read_http_response(&mut Cursor::new(&raw[..])).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{\"a\":true}\n");
        assert_eq!(r.headers.get("content-type").map(String::as_str), Some("application/json"));
        assert!(r.check().is_ok());
    }

    #[test]
    fn http_response_until_eof_and_in_small_reads() {
        struct Trickle(Vec<u8>, usize);
        impl Read for Trickle {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.1 >= self.0.len() {
                    // Mimic rustls when the peer drops TCP without close_notify.
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
                }
                buf[0] = self.0[self.1];
                self.1 += 1;
                Ok(1)
            }
        }
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/yaml\r\n\r\napiVersion: v1\nkind: Config\n".to_vec();
        let r = read_http_response(&mut Trickle(raw, 0)).unwrap();
        assert_eq!(r.body_text(), "apiVersion: v1\nkind: Config\n");
    }

    #[test]
    fn http_error_status_surfaces_server_message() {
        let raw = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 30\r\n\r\n{\"error\":\"unauthorized: nope\"}";
        let r = read_http_response(&mut Cursor::new(&raw[..])).unwrap();
        assert_eq!(r.status, 401);
        assert_eq!(r.check().unwrap_err(), "kiri-fleetd returned HTTP 401: unauthorized: nope");
        let raw = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 4\r\n\r\noops";
        let err = read_http_response(&mut Cursor::new(&raw[..])).unwrap().check().unwrap_err();
        assert_eq!(err, "kiri-fleetd returned HTTP 502: oops");
    }

    #[test]
    fn http_malformed_and_truncated_responses_fail() {
        assert!(read_http_response(&mut Cursor::new(&b""[..])).is_err());
        assert!(read_http_response(&mut Cursor::new(&b"HTTP/1.1 200 OK\r\nContent-Le"[..])).is_err());
        assert!(read_http_response(&mut Cursor::new(&b"garbage\r\n\r\n"[..])).is_err());
        assert!(read_http_response(&mut Cursor::new(&b"HTTP/1.1 abc OK\r\n\r\n"[..])).is_err());
        assert!(read_http_response(&mut Cursor::new(&b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n"[..])).is_err());
        let err = read_http_response(&mut Cursor::new(&b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"[..])).unwrap_err();
        assert!(err.contains("truncated"), "{err}");
        assert!(read_http_response(&mut Cursor::new(&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..])).is_err());
    }

    #[test]
    fn request_bytes_carry_bearer_and_length() {
        let r = String::from_utf8(build_request("POST", "f:8443", "/api/v1/tokens", "tok", Some(b"{}"))).unwrap();
        assert!(r.starts_with("POST /api/v1/tokens HTTP/1.1\r\nHost: f:8443\r\nAuthorization: Bearer tok\r\n"));
        assert!(r.contains("Content-Length: 2\r\n"));
        assert!(r.ends_with("\r\n\r\n{}"));
        let d = String::from_utf8(build_request("DELETE", "f", "/api/v1/clusters/x", "t", None)).unwrap();
        assert!(d.contains("Content-Length: 0\r\n"));
        let g = String::from_utf8(build_request("GET", "f", "/api/v1/machines", "t", None)).unwrap();
        assert!(!g.contains("Content-Length"));
    }

    #[test]
    fn export_writes_four_files_with_private_key_mode() {
        let d = tmpdir("export");
        let out = d.join("creds");
        let e = ExportKiriConfigResponse {
            machine_id: "km-1".into(),
            hostname: "node-a".into(),
            addr: "100.88.0.10:7443".into(),
            mesh_ip: "100.88.0.10".into(),
            ca_cert_pem: "CA".into(),
            client_cert_pem: "CERT".into(),
            client_key_pem: "KEY".into(),
            kiri_config_toml: "[target]\naddr = \"100.88.0.10:7443\"\n[tls]\nclient_cert = \"client.crt\"\nrole = \"admin\"\n".into(),
        };
        let files = export_to_dir(&out, &e).unwrap();
        assert_eq!(files.len(), 4);
        assert_eq!(fs::read_to_string(out.join("client.key")).unwrap(), "KEY");
        #[cfg(unix)]
        assert_eq!(fs::metadata(out.join("client.key")).unwrap().permissions().mode() & 0o777, 0o600);
        let s = load_settings_file(&out.join("kiri-config.toml")).unwrap();
        assert_eq!(s.addr.as_deref(), Some("100.88.0.10:7443"));
        assert_eq!(s.pki_dir.as_deref(), Some(out.as_path()));
        let _ = fs::remove_dir_all(&d);
    }

    // ---- observe CLI ----

    #[test]
    fn append_query_percent_encodes_values_and_skips_empty() {
        let path = append_query(
            "observe/audit",
            &[
                ("q", "execve /bin/sh & rm=100%".into()),
                ("empty", String::new()),
                ("machine", "node a/b".into()),
            ],
        );
        assert_eq!(
            path,
            "observe/audit?q=execve%20%2Fbin%2Fsh%20%26%20rm%3D100%25&machine=node%20a%2Fb"
        );
        assert_eq!(append_query("observe/gpus", &[]), "observe/gpus");
        assert_eq!(
            append_query("observe/flows?proto=tcp", &[("verdict", "drop".into())]),
            "observe/flows?proto=tcp&verdict=drop"
        );
    }

    #[test]
    fn observe_query_builders_validate_and_encode() {
        let f = args(&[
            "observe",
            "flows",
            "--machine",
            "gpu node-1",
            "--proto",
            "TCP",
            "--verdict",
            "drop",
            "--q",
            "10.0.0.1:443&foo",
            "--since",
            "1700000000",
            "--limit",
            "50",
        ]);
        assert_eq!(
            build_observe_flows_path(&f).unwrap(),
            "observe/flows?machine=gpu%20node-1&proto=tcp&verdict=drop&q=10.0.0.1%3A443%26foo&since=1700000000&limit=50"
        );
        assert!(build_observe_flows_path(&args(&["observe", "flows", "--proto", "sctp"])).is_err());
        assert!(build_observe_flows_path(&args(&["observe", "flows", "--verdict", "maybe"])).is_err());

        let al = args(&[
            "observe",
            "alerts",
            "--machine",
            "km-1",
            "--severity",
            "CRITICAL",
            "--rule",
            "KIRI-SEC-001",
            "--unacked",
            "--limit",
            "25",
        ]);
        assert_eq!(
            build_observe_alerts_path(&al).unwrap(),
            "observe/alerts?machine=km-1&severity=critical&rule=KIRI-SEC-001&unacked=true&limit=25"
        );
        assert!(build_observe_alerts_path(&args(&["observe", "alerts", "--severity", "extreme"])).is_err());

        let g = args(&["observe", "gpus", "--machine", "gpu-01", "--since", "100", "--limit", "10"]);
        assert_eq!(build_observe_gpus_path(&g).unwrap(), "observe/gpus?machine=gpu-01&since=100&limit=10");

        let m = args(&["observe", "metrics", "--machine", "km-2", "--since", "1700000100", "--limit", "120"]);
        assert_eq!(
            build_observe_metrics_path(&m).unwrap(),
            "observe/metrics?machine=km-2&since=1700000100&limit=120"
        );

        let au = args(&[
            "observe",
            "audit",
            "--q",
            "ptrace attack",
            "--source",
            "security",
            "--severity",
            "high",
            "--actor",
            "root@node",
            "--action",
            "KILLED",
            "--machine",
            "km-9",
            "--since",
            "10",
            "--until",
            "20",
            "--limit",
            "30",
        ]);
        assert_eq!(
            build_observe_audit_path(&au).unwrap(),
            "observe/audit?q=ptrace%20attack&source=security&severity=high&actor=root%40node&action=KILLED&machine=km-9&since=10&until=20&limit=30"
        );
        assert!(build_observe_audit_path(&args(&["observe", "audit", "--source", "other"])).is_err());
        assert!(build_observe_audit_path(&args(&["observe", "audit", "--severity", "bogus"])).is_err());
    }

    #[test]
    fn observe_help_works_without_fleet_credentials() {
        assert!(fleet_usage().contains("kirictl fleet observe"));
        assert!(observe_usage().contains("kirictl fleet observe flows"));
        assert!(observe_usage().contains("kirictl fleet observe ack <alert-id>"));
        assert!(run(&["observe".into(), "--help".into()]).is_ok());
        assert!(run(&["observe".into(), "flows".into(), "--help".into()]).is_ok());
        assert!(run(&["observe".into(), "help".into()]).is_ok());
    }

    #[test]
    fn observe_tables_and_overview_render() {
        use kiri_node_proto::observe::{
            FlowDirection, FlowVerdict, GpuTelemetrySample, HostMetricSample, NetworkFlow, SecurityAction,
        };

        let ov = ObserveOverviewResponse {
            total_machines: 4,
            ebpf_active_machines: 3,
            enforcing_machines: 2,
            active_flows: 42,
            dropped_packets: 7,
            total_gpus: 2,
            total_gpu_power_watts: 412.5,
            avg_gpu_temp_celsius: Some(64.5),
            total_vram_used_mib: 16384,
            total_vram_total_mib: 49152,
            open_alerts: 3,
            critical_alerts: 1,
            high_alerts: 2,
            total_blocked_anomalies: 5,
            total_audit_entries: 99,
        };
        let ov_text = observe_overview_text(&ov);
        assert!(ov_text.contains("4 total, 3 eBPF active, 2 enforcing"));
        assert!(ov_text.contains("42 active, 7 dropped packets"));
        assert!(ov_text.contains("2 total, 412.5 W, avg temp 64.5 C, VRAM 16384/49152 MiB"));
        assert!(ov_text.contains("3 open (1 critical, 2 high), 5 blocked anomalies"));

        let flows_out = observe_flows_table(&[MachineNetworkFlow {
            machine_id: "km-1".into(),
            hostname: "edge-1".into(),
            flow: NetworkFlow {
                src_ip: "100.88.0.10".into(),
                src_port: 51234,
                dst_ip: "10.0.0.5".into(),
                dst_port: 443,
                proto: "tcp".into(),
                direction: FlowDirection::Egress,
                packets: 120,
                bytes: 65536,
                dropped_packets: 2,
                pid: 4321,
                process_name: "curl".into(),
                container_id: None,
                verdict: FlowVerdict::Drop,
                last_seen_epoch_secs: 1700000001,
            },
        }]);
        let flow_lines: Vec<&str> = flows_out.lines().collect();
        assert_eq!(flow_lines.len(), 2);
        assert!(flow_lines[0].starts_with("MACHINE"));
        assert!(flow_lines[1].contains("edge-1"));
        assert!(flow_lines[1].contains("100.88.0.10:51234"));
        assert!(flow_lines[1].contains("curl(4321)"));
        assert!(flow_lines[1].contains("64.0KiB"));
        assert!(flow_lines[1].ends_with("drop"));

        let alerts_out = observe_alerts_table(&[RuntimeSecurityAlert {
            id: "sec-1".into(),
            epoch_secs: 1700000010,
            machine_id: "km-1".into(),
            hostname: "edge-1".into(),
            rule_id: "KIRI-SEC-001".into(),
            severity: AlertSeverity::Critical,
            action: SecurityAction::Killed,
            syscall: "ptrace".into(),
            pid: 999,
            ppid: 1,
            uid: 0,
            comm: "evil".into(),
            exe: "/tmp/evil".into(),
            cmdline: "/tmp/evil --inject".into(),
            container_id: Some("ctr-1".into()),
            target_path: None,
            detail: "ptrace injection attempt".into(),
            acknowledged: false,
        }]);
        let alert_lines: Vec<&str> = alerts_out.lines().collect();
        assert_eq!(alert_lines.len(), 2);
        assert!(alert_lines[1].contains("CRITICAL"));
        assert!(alert_lines[1].contains("KILLED"));
        assert!(alert_lines[1].contains("evil(999)"));
        assert!(alert_lines[1].contains("no"));

        let gpus_out = observe_gpus_table(&[MachineGpuTelemetry {
            epoch_secs: 1700000020,
            machine_id: "km-gpu".into(),
            hostname: "gpu-node-1".into(),
            gpu: GpuTelemetrySample {
                bdf: "0000:82:00.0".into(),
                vendor: "NVIDIA".into(),
                model: "H100 80GB".into(),
                driver: "nvidia".into(),
                temp_celsius: Some(62.0),
                power_watts: Some(310.5),
                power_limit_watts: Some(700.0),
                vram_used_mib: Some(40960),
                vram_total_mib: Some(81920),
                utilization_pct: Some(88),
                fan_pct: Some(55),
            },
        }]);
        let gpu_lines: Vec<&str> = gpus_out.lines().collect();
        assert_eq!(gpu_lines.len(), 2);
        assert!(gpu_lines[1].contains("0000:82:00.0"));
        assert!(gpu_lines[1].contains("62C"));
        assert!(gpu_lines[1].contains("310.5/700W"));
        assert!(gpu_lines[1].contains("40960/81920MiB"));
        assert!(gpu_lines[1].ends_with("88%"));

        let metrics_out = observe_metrics_table(&[MachineMetricPoint {
            machine_id: "km-1".into(),
            hostname: "edge-1".into(),
            ebpf_active: true,
            sec_enforced_blocks: 3,
            sample: HostMetricSample {
                epoch_secs: 1700000030,
                load_1m: 1.25,
                load_5m: 0.90,
                load_15m: 0.75,
                mem_total_kib: 16 * 1024 * 1024,
                mem_used_kib: 4 * 1024 * 1024,
                mem_available_kib: 12 * 1024 * 1024,
                rx_bytes: 2048,
                tx_bytes: 1024,
                active_flows: 15,
                dropped_packets: 1,
                running_containers: 5,
                uptime_secs: 3600,
            },
        }]);
        let metric_lines: Vec<&str> = metrics_out.lines().collect();
        assert_eq!(metric_lines.len(), 2);
        assert!(metric_lines[1].contains("1.25/0.90/0.75"));
        assert!(metric_lines[1].contains("4.0GiB/16.0GiB"));
        assert!(metric_lines[1].contains("2.0KiB/1.0KiB"));

        let audit_out = observe_audit_table(&[UnifiedAuditEntry {
            id: "aud-1".into(),
            epoch_secs: 1700000040,
            source: "security".into(),
            severity: "critical".into(),
            actor: "kiri-sec".into(),
            action: "KILLED".into(),
            target: "pid:999".into(),
            machine_id: Some("km-1".into()),
            hostname: Some("edge-1".into()),
            detail: "blocked kernel module load".into(),
        }]);
        let audit_lines: Vec<&str> = audit_out.lines().collect();
        assert_eq!(audit_lines.len(), 2);
        assert!(audit_lines[1].contains("security"));
        assert!(audit_lines[1].contains("edge-1"));
        assert!(audit_lines[1].ends_with("blocked kernel module load"));
    }

    #[test]
    fn fleet_rejects_cluster_flag_outside_machines() {
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        for cmd in [
            &["cluster", "remove", "--cluster", "prod", "km-1"][..],
            &["cluster", "remove", "wk1", "--cluster=prod", "--fleet=https://127.0.0.1:1"][..],
            &["cluster", "join", "--cluster", "prod"][..],
            &["cluster", "backup", "--cluster", "prod"][..],
            &["approve", "--cluster", "prod"][..],
            &["audit", "-c", "prod"][..],
        ] {
            let err = run(&s(cmd)).expect_err("non-machines command must reject --cluster / -c");
            assert!(err.contains("unknown flag"), "{cmd:?} -> {err}");
        }
        // Standalone entrypoints (`login`, `whoami`, `logout`) must also reject `--cluster` and `-c`.
        for args_slice in [
            &["--cluster", "prod"][..],
            &["--cluster=prod"][..],
            &["-c", "prod"][..],
            &["-c=prod"][..],
        ] {
            assert!(run_whoami(&s(args_slice)).unwrap_err().contains("unknown flag"));
            assert!(run_login(&s(args_slice)).unwrap_err().contains("unknown flag"));
            assert!(run_logout(&s(args_slice)).unwrap_err().contains("unknown argument"));
        }
        // Unknown `--flag=SECRET` in FleetArgs::parse must never echo the secret value.
        let err = FleetArgs::parse(&s(&["overview", "--bogus=SECRETVAL"]))
            .expect_err("unknown flag must fail");
        assert!(err.contains("--bogus"), "{err}");
        assert!(!err.contains("SECRETVAL"), "{err}");
    }

    #[test]
    fn render_join_command_defaults_to_in_place_join_and_uses_disk_only_when_requested() {
        let in_place = render_join_command(
            None,
            "https://fleet.example:8443",
            "abcd",
            "kjt_123",
            Some("region=eu"),
        );
        assert!(in_place.contains("-- join --fleet https://fleet.example:8443"));
        assert!(in_place.contains("--ca-fp abcd --join kjt_123 --labels region=eu"));
        assert!(!in_place.contains("disk /dev/"));

        let whole_disk = render_join_command(
            Some("/dev/nvme0n1"),
            "https://fleet.example:8443",
            "abcd",
            "kjt_123",
            None,
        );
        assert!(whole_disk.contains("-- disk /dev/nvme0n1 --fleet https://fleet.example:8443"));
        assert!(whole_disk.contains("--ca-fp abcd --join kjt_123"));

        // Labels with spaces or shell metacharacters are single-quoted cleanly.
        let quoted = render_join_command(
            None,
            "https://fleet.example:8443",
            "abcd",
            "kjt_123",
            Some("note=eu west;rm"),
        );
        assert!(quoted.contains("--labels 'note=eu west;rm'"), "{quoted}");

        // `--help` after a value flag triggers help instead of being consumed as the flag's value.
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        run(&s(&["install-cmd", "--label", "--help"])).expect("install-cmd --label --help must print usage");

        // Canonical label formatting trims whitespace, deduplicates keys, and rejects bad keys.
        let normalized = format_canonical_labels(&parse_labels("zone=a, rack = r1 ,empty=").unwrap()).unwrap();
        assert_eq!(normalized, "empty=,rack=r1,zone=a");
        let deduped = format_canonical_labels(&parse_labels("zone=a,zone=b").unwrap()).unwrap();
        assert_eq!(deduped, "zone=b");
        assert!(format_canonical_labels(&parse_labels("bad key=v").unwrap()).is_err());
    }
}
