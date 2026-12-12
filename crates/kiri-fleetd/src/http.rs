//! Minimal, zero-dependency HTTP/1.1 server for `kiri-fleetd` over rustls TLS
//! (and optional plain local preview listener).

use crate::state::FleetStore;
use kiri_node_proto::fleet::{
    CreateClusterRequest, CreateTokenRequest, MachineJoinRequest, MachineSyncRequest,
    PushMachineConfigRequest, UpgradeClusterRequest,
};
use rustls::{ServerConnection, StreamOwned};
use serde::Serialize;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

const CONSOLE_HTML: &str = include_str!("../assets/fleet-console.html");

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    content_type: &'static str,
    extra_headers: Vec<(&'static str, &'static str)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json<T: Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            extra_headers: vec![("Cache-Control", "no-store")],
            body,
        }
    }

    fn error(status: u16, message: impl Into<String>) -> Self {
        let mut resp = Self::json(status, &serde_json::json!({ "error": message.into() }));
        if status == 401 {
            resp.extra_headers
                .push(("WWW-Authenticate", "Bearer realm=\"kiri-fleetd\""));
        }
        resp
    }

    fn text(status: u16, content_type: &'static str, text: String) -> Self {
        Self {
            status,
            content_type,
            extra_headers: vec![("Cache-Control", "no-store")],
            body: text.into_bytes(),
        }
    }

    fn write_to<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        let reason = status_reason(self.status);
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        for (k, v) in &self.extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        writer.write_all(head.as_bytes())?;
        writer.write_all(&self.body)?;
        writer.flush()
    }
}

/// Runs the strict-TLS accept loop on `listener`, spawning one worker thread per connection.
pub fn serve_tls(listener: TcpListener, store: Arc<FleetStore>) {
    for incoming in listener.incoming() {
        let Ok(tcp) = incoming else {
            continue;
        };
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
            let remote_ip = tcp.peer_addr().ok().map(|a| a.ip().to_string());
            let Ok(conn) = ServerConnection::new(store.tls_server_config()) else {
                return;
            };
            let mut tls_stream = StreamOwned::new(conn, tcp);
            handle_connection(&mut tls_stream, &store, remote_ip);
            tls_stream.conn.send_close_notify();
            let _ = tls_stream.conn.write_tls(&mut tls_stream.sock);
            let _ = tls_stream.sock.flush();
        });
    }
}

/// Runs an optional plain-HTTP accept loop (ONLY when the operator explicitly passes `--http-listen`).
pub fn serve_plain_http(listener: TcpListener, store: Arc<FleetStore>) {
    for incoming in listener.incoming() {
        let Ok(mut tcp) = incoming else {
            continue;
        };
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
            let remote_ip = tcp.peer_addr().ok().map(|a| a.ip().to_string());
            handle_connection(&mut tcp, &store, remote_ip);
        });
    }
}

/// Handles a single HTTP/1.1 request/response exchange on any `Read + Write` stream.
pub fn handle_connection<S: Read + Write>(
    stream: &mut S,
    store: &FleetStore,
    remote_ip: Option<String>,
) {
    let response = match read_request(stream) {
        Ok(Some(req)) => dispatch(store, &req, remote_ip),
        Ok(None) => return,
        Err((status, msg)) => HttpResponse::error(status, msg),
    };
    let _ = response.write_to(stream);
}

fn read_request<S: Read + Write>(stream: &mut S) -> Result<Option<HttpRequest>, (u16, String)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err((431, "request headers too large".into()));
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err((400, "unexpected EOF while reading HTTP headers".into()));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Ok(None),
        }
    };
    if header_end > MAX_HEADER_BYTES {
        return Err((431, "request headers too large".into()));
    }

    let head_bytes = &buf[..header_end];
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| (400, "HTTP headers are not valid UTF-8".into()))?;

    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| (400, "missing HTTP request line".into()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP method".into()))?
        .to_string();
    let raw_target = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP target".into()))?;
    let _version = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP version".into()))?;

    let path = raw_target
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length"
                && let Some(prev) = headers.get(&key)
                && prev != &val
            {
                return Err((400, "conflicting Content-Length headers".into()));
            }
            headers.insert(key, val);
        }
    }

    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        && !headers.contains_key("content-length")
    {
        return Err((
            411,
            "Content-Length header required; chunked transfer encoding is not supported".into(),
        ));
    }

    let content_length: usize = match headers.get("content-length") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| (400, "invalid Content-Length header".into()))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err((
            413,
            format!("request body exceeds maximum of {MAX_BODY_BYTES} bytes"),
        ));
    }

    let body_start = header_end + 4;
    let already_read = buf.len().saturating_sub(body_start);
    let mut body = Vec::with_capacity(content_length);
    if already_read > 0 {
        let take = already_read.min(content_length);
        body.extend_from_slice(&buf[body_start..body_start + take]);
    }
    if body.len() < content_length {
        if headers
            .get("expect")
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
        {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = stream.flush();
        }
        let remaining = content_length - body.len();
        let old_len = body.len();
        body.resize(content_length, 0);
        stream
            .read_exact(&mut body[old_len..old_len + remaining])
            .map_err(|_| (400, "incomplete HTTP request body".into()))?;
    }

    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn dispatch(store: &FleetStore, req: &HttpRequest, remote_ip: Option<String>) -> HttpResponse {
    // Public console UI + health check
    if req.path == "/" || req.path == "/index.html" {
        if req.method != "GET" && req.method != "HEAD" {
            return HttpResponse::error(405, "method not allowed");
        }
        let controller_json =
            serde_json::to_string(store.controller_url()).unwrap_or_else(|_| "\"\"".into());
        let ca_fp_json =
            serde_json::to_string(store.ca_fingerprint()).unwrap_or_else(|_| "\"\"".into());
        let html = CONSOLE_HTML
            .replace("__KIRI_CONTROLLER_URL__", &controller_json)
            .replace("__KIRI_CA_FINGERPRINT__", &ca_fp_json);
        let mut resp = HttpResponse::text(200, "text/html; charset=utf-8", html);
        if req.method == "HEAD" {
            resp.body.clear();
        }
        return resp;
    }

    if req.path == "/healthz" {
        if req.method != "GET" {
            return HttpResponse::error(405, "method not allowed");
        }
        return HttpResponse::json(200, &serde_json::json!({ "status": "ok" }));
    }

    // Machine-facing enrollment & sync APIs (authenticated via join_token / machine_token)
    if req.path == "/v1/machines/join" {
        if req.method != "POST" {
            return HttpResponse::error(405, "method not allowed");
        }
        let body: MachineJoinRequest = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error(400, format!("invalid join payload: {e}")),
        };
        return match store.join_machine(body, remote_ip) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((status, msg)) => HttpResponse::error(status, msg),
        };
    }

    if req.path == "/v1/machines/sync" {
        if req.method != "POST" {
            return HttpResponse::error(405, "method not allowed");
        }
        let body: MachineSyncRequest = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error(400, format!("invalid sync payload: {e}")),
        };
        return match store.sync_machine(body, remote_ip) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((status, msg)) => HttpResponse::error(status, msg),
        };
    }

    // Admin API (`/api/v1/*`): strictly require valid `Authorization: Bearer <admin-token>`
    if let Some(rest) = req.path.strip_prefix("/api/v1/") {
        if !check_admin_auth(store, req) {
            return HttpResponse::error(401, "unauthorized: valid Bearer admin token required");
        }
        return dispatch_admin(store, req, rest);
    }

    HttpResponse::error(404, "not found")
}

fn check_admin_auth(store: &FleetStore, req: &HttpRequest) -> bool {
    let Some(auth) = req.headers.get("authorization") else {
        return false;
    };
    let Some((scheme, token)) = auth.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let token = token.trim();
    if token.is_empty() {
        return false;
    }
    store.verify_admin_token(token)
}

fn dispatch_admin(store: &FleetStore, req: &HttpRequest, rest: &str) -> HttpResponse {
    let segs: Vec<String> = rest
        .trim_end_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(percent_decode)
        .collect();
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let actor = "admin";

    match (req.method.as_str(), seg_refs.as_slice()) {
        ("GET", ["overview"]) => HttpResponse::json(200, &store.overview()),
        ("GET", ["audit"]) => HttpResponse::json(200, &store.list_audit()),

        // Tokens
        ("GET", ["tokens"]) => HttpResponse::json(200, &store.list_tokens()),
        ("POST", ["tokens"]) => {
            let body: CreateTokenRequest = if req.body.is_empty() {
                serde_json::from_str("{}").expect("default token request")
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return HttpResponse::error(400, format!("invalid token payload: {e}"));
                    }
                }
            };
            match store.create_token(body, actor) {
                Ok(resp) => HttpResponse::json(201, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("DELETE", ["tokens", id]) => match store.revoke_token(id, actor) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },

        // Machines
        ("GET", ["machines"]) => HttpResponse::json(200, &store.list_machines()),
        ("GET", ["machines", id]) => match store.get_machine(id) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["machines", id, "approve"]) => match store.approve_machine(id, actor) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["machines", id, "reject"]) => match store.reject_machine(id, actor) {
            Ok(()) => HttpResponse::json(200, &serde_json::json!({ "rejected": id })),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["machines", id, "revoke"]) => match store.revoke_machine(id, actor) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["machines", id, "config"]) => {
            let body: PushMachineConfigRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid config payload: {e}"));
                }
            };
            match store.push_machine_config(id, &body.config_toml, actor) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("GET", ["machines", id, "kiri-config"]) => match store.export_kiri_config(id, actor) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("GET", ["machines", id, "logs"]) => match store.get_machine_logs(id) {
            Ok(streams) => HttpResponse::json(200, &serde_json::json!({ "machine_id": id, "streams": streams })),
            Err((s, m)) => HttpResponse::error(s, m),
        },

        // Clusters & rollouts
        ("GET", ["clusters"]) => HttpResponse::json(200, &store.list_clusters()),
        ("POST", ["clusters"]) => {
            let body: CreateClusterRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid cluster payload: {e}"));
                }
            };
            match store.create_cluster(body, actor) {
                Ok(resp) => HttpResponse::json(201, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("DELETE", ["clusters", name]) => match store.delete_cluster(name, actor) {
            Ok(()) => HttpResponse::json(200, &serde_json::json!({ "deleted": name })),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["clusters", name, "upgrade"]) => {
            let body: UpgradeClusterRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid upgrade payload: {e}"));
                }
            };
            match store.upgrade_cluster(name, body, actor) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("POST", ["clusters", name, "rollout", "abort"]) => match store.abort_rollout(name, actor) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["clusters", name, "rollout", "retry", machine_id]) => {
            match store.retry_rollout_node(name, machine_id, actor) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("GET", ["clusters", name, "kubeconfig"]) => match store.get_cluster_kubeconfig(name) {
            Ok(kc) => HttpResponse::text(200, "application/yaml; charset=utf-8", kc),
            Err((s, m)) => HttpResponse::error(s, m),
        },

        _ => HttpResponse::error(404, "unknown API endpoint"),
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::FleetStoreConfig;
    use kiri_node_proto::fleet::{
        AuditEvent, CreateTokenResponse, ExportKiriConfigResponse, KiriCluster, KiriMachine,
        MachineJoinResponse, MachineState, MachineSyncResponse, RolloutNodeStatus, RolloutStatus,
    };
    use kiri_node_proto::{BootState, ClientRole, HostTelemetry, NodeStatus, Slot, tls};
    use std::collections::BTreeMap;
    use std::net::{SocketAddr, TcpStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static HTTP_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestTlsServer {
        addr: SocketAddr,
        ca_fp: String,
        admin_token: String,
        store: Arc<FleetStore>,
        dir: PathBuf,
    }

    impl TestTlsServer {
        fn start(tag: &str) -> Self {
            let seq = HTTP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let dir = std::env::temp_dir().join(format!(
                "kiri-fleetd-http-{tag}-{}-{seq}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let admin_token = format!("kfa_http_test_secret_{seq}");
            let startup = FleetStore::open(FleetStoreConfig {
                data_dir: dir.clone(),
                fleet_name: "TLS Test Fleet".into(),
                controller_url: format!("https://{addr}"),
                extra_sans: vec!["127.0.0.1".into()],
                admin_token_override: Some(admin_token.clone()),
            })
            .unwrap();
            let ca_fp = startup.ca_fingerprint.clone();
            let store = Arc::clone(&startup.store);
            let srv_store = Arc::clone(&store);
            std::thread::spawn(move || serve_tls(listener, srv_store));
            Self {
                addr,
                ca_fp,
                admin_token,
                store,
                dir,
            }
        }
    }

    impl Drop for TestTlsServer {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn tls_request(
        addr: SocketAddr,
        ca_fp: &str,
        method: &str,
        path: &str,
        auth_header: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, String), String> {
        let cli_cfg = tls::client_config_pinned_ca_fingerprint(ca_fp).map_err(|e| e.to_string())?;
        let sni = tls::server_name_from_addr(&addr.to_string()).map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
        let conn = rustls::ClientConnection::new(cli_cfg, sni).map_err(|e| e.to_string())?;
        let mut stream = StreamOwned::new(conn, tcp);
        let payload = body.unwrap_or(&[]);
        let auth_hdr = auth_header
            .map(|h| format!("Authorization: {h}\r\n"))
            .unwrap_or_default();
        let content_hdr = if body.is_some() {
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            )
        } else {
            String::new()
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_hdr}{content_hdr}Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        if !payload.is_empty() {
            stream.write_all(payload).map_err(|e| e.to_string())?;
        }
        stream.flush().map_err(|e| e.to_string())?;

        let mut resp = String::new();
        stream.read_to_string(&mut resp).map_err(|e| e.to_string())?;
        let status = resp
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("bad HTTP response: {resp}"))?;
        let resp_body = resp
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        Ok((status, resp_body))
    }

    fn tls_get(addr: SocketAddr, ca_fp: &str, path: &str, auth: Option<&str>) -> Result<(u16, String), String> {
        let header = auth.map(|t| format!("Bearer {t}"));
        tls_request(addr, ca_fp, "GET", path, header.as_deref(), None)
    }

    fn tls_json<T: Serialize>(
        addr: SocketAddr,
        ca_fp: &str,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        payload: Option<&T>,
    ) -> Result<(u16, String), String> {
        let bytes = payload.map(|p| serde_json::to_vec(p).expect("serialize request"));
        let header = bearer.map(|t| format!("Bearer {t}"));
        tls_request(addr, ca_fp, method, path, header.as_deref(), bytes.as_deref())
    }

    fn sample_join_req(id: &str, host: &str, wg_pub: &str, token: &str, lan_ip: &str) -> MachineJoinRequest {
        MachineJoinRequest {
            machine_id: id.into(),
            join_token: token.into(),
            hostname: host.into(),
            arch: "aarch64".into(),
            kernel_version: "6.18.58".into(),
            os_image: "Kiri Linux 0.2.0".into(),
            active_slot: Slot::A,
            cpu_cores: 4,
            mem_total_kib: 4 * 1024 * 1024,
            mem_available_kib: 3 * 1024 * 1024,
            wg_public_key: wg_pub.into(),
            wg_listen_port: 51820,
            lan_ip: Some(lan_ip.into()),
            reported_endpoint: Some(format!("{lan_ip}:51820")),
            labels: BTreeMap::from([("env".into(), "test".into())]),
        }
    }

    fn sample_sync_req(
        id: &str,
        mtok: &str,
        host: &str,
        image: &str,
        applied_rev: u64,
        rolled_back: bool,
        kubeconfig: Option<String>,
    ) -> MachineSyncRequest {
        MachineSyncRequest {
            machine_id: id.into(),
            machine_token: mtok.into(),
            status: NodeStatus {
                hostname: host.into(),
                image: image.into(),
                active_slot: Slot::A,
                boot_state: BootState::Committed,
                config_revision: 1,
                ssh_enabled: false,
                break_glass_available: true,
                telemetry: HostTelemetry {
                    kernel_version: "6.18.58".into(),
                    arch: "aarch64".into(),
                    cpu_cores: 4,
                    mem_total_kib: 4 * 1024 * 1024,
                    mem_available_kib: 3 * 1024 * 1024,
                    state_disk_mounted: true,
                    ..Default::default()
                },
                workloads: Vec::new(),
            },
            lan_ip: Some("192.168.77.10".into()),
            wg_listen_port: 51820,
            reported_endpoint: None,
            applied_fleet_rev: applied_rev,
            rolled_back_on_boot: rolled_back,
            kubeconfig_pem: kubeconfig,
            wg_rx_bytes: 0,
            wg_tx_bytes: 0,
            wg_peers: 0,
            containers: Vec::new(),
            logs: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn live_tls_server_enforces_ca_pin_and_admin_auth() {
        let srv = TestTlsServer::start("pin-auth");

        // 1. Wrong CA pin is rejected at TLS handshake before any HTTP bytes.
        let bad_pin = tls_get(srv.addr, &"0".repeat(64), "/api/v1/overview", Some(&srv.admin_token));
        assert!(bad_pin.is_err(), "wrong CA pin must fail TLS handshake");

        // 2. Unauthenticated admin endpoint returns 401.
        let (st_unauth, _) = tls_get(srv.addr, &srv.ca_fp, "/api/v1/overview", None).unwrap();
        assert_eq!(st_unauth, 401);

        // 3. Authenticated admin endpoint returns 200 JSON with 100.88.0.0/16 mesh CIDR.
        let (st_ok, body) = tls_get(srv.addr, &srv.ca_fp, "/api/v1/overview", Some(&srv.admin_token)).unwrap();
        assert_eq!(st_ok, 200);
        assert!(body.contains("TLS Test Fleet"));
        assert!(body.contains("100.88.0.0/16"));

        // 4. GET / serves the embedded Fleet Console HTML.
        let (st_ui, html) = tls_get(srv.addr, &srv.ca_fp, "/", None).unwrap();
        assert_eq!(st_ui, 200);
        assert!(html.contains("Kiri Linux"));
    }

    #[test]
    fn all_admin_endpoints_require_bearer_auth() {
        let srv = TestTlsServer::start("admin-401");
        let endpoints: &[(&str, &str)] = &[
            ("GET", "/api/v1/overview"),
            ("GET", "/api/v1/audit"),
            ("GET", "/api/v1/tokens"),
            ("POST", "/api/v1/tokens"),
            ("DELETE", "/api/v1/tokens/tok_deadbeef"),
            ("GET", "/api/v1/machines"),
            ("GET", "/api/v1/machines/km-a"),
            ("POST", "/api/v1/machines/km-a/approve"),
            ("POST", "/api/v1/machines/km-a/reject"),
            ("POST", "/api/v1/machines/km-a/revoke"),
            ("POST", "/api/v1/machines/km-a/config"),
            ("GET", "/api/v1/machines/km-a/kiri-config"),
            ("GET", "/api/v1/machines/km-a/logs"),
            ("GET", "/api/v1/clusters"),
            ("POST", "/api/v1/clusters"),
            ("DELETE", "/api/v1/clusters/prod"),
            ("POST", "/api/v1/clusters/prod/upgrade"),
            ("POST", "/api/v1/clusters/prod/rollout/abort"),
            ("POST", "/api/v1/clusters/prod/rollout/retry/km-a"),
            ("GET", "/api/v1/clusters/prod/kubeconfig"),
        ];

        for &(method, path) in endpoints {
            let (st_none, _) = tls_request(srv.addr, &srv.ca_fp, method, path, None, Some(b"{}")).unwrap();
            assert_eq!(st_none, 401, "{method} {path} must reject missing Authorization");

            let (st_wrong, _) = tls_request(
                srv.addr,
                &srv.ca_fp,
                method,
                path,
                Some("Bearer kfa_wrong_token"),
                Some(b"{}"),
            )
            .unwrap();
            assert_eq!(st_wrong, 401, "{method} {path} must reject wrong Bearer token");

            let (st_empty, _) =
                tls_request(srv.addr, &srv.ca_fp, method, path, Some("Bearer "), Some(b"{}")).unwrap();
            assert_eq!(st_empty, 401, "{method} {path} must reject empty Bearer token");

            let (st_scheme, _) = tls_request(
                srv.addr,
                &srv.ca_fp,
                method,
                path,
                Some(&format!("Basic {}", srv.admin_token)),
                Some(b"{}"),
            )
            .unwrap();
            assert_eq!(st_scheme, 401, "{method} {path} must reject non-Bearer auth scheme");
        }
    }

    #[test]
    fn full_e2e_lifecycle_over_tls_with_ca_pinning() {
        let srv = TestTlsServer::start("e2e-lifecycle");
        let tok_admin = srv.admin_token.as_str();

        // 0. Health check.
        let (st, health) = tls_get(srv.addr, &srv.ca_fp, "/healthz", None).unwrap();
        assert_eq!(st, 200);
        assert!(health.contains("ok"));

        // 1. Create manual-approval token and auto-approve token.
        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/tokens",
            Some(tok_admin),
            Some(&CreateTokenRequest {
                label: "manual-cp".into(),
                labels: BTreeMap::from([("tier".into(), "cp".into())]),
                ttl_secs: 900,
                max_uses: 2,
                auto_approve: false,
            }),
        )
        .unwrap();
        assert_eq!(st, 201, "create manual token: {body}");
        let manual_tok: CreateTokenResponse = serde_json::from_str(&body).unwrap();

        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/tokens",
            Some(tok_admin),
            Some(&CreateTokenRequest {
                label: "auto-wk".into(),
                labels: BTreeMap::from([("tier".into(), "worker".into())]),
                ttl_secs: 900,
                max_uses: 5,
                auto_approve: true,
            }),
        )
        .unwrap();
        assert_eq!(st, 201, "create auto token: {body}");
        let auto_tok: CreateTokenResponse = serde_json::from_str(&body).unwrap();

        // 2. Join km-a with manual token -> Pending.
        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/v1/machines/join",
            None,
            Some(&sample_join_req("km-a", "cp-1", "pubKeyA", &manual_tok.token, "192.168.77.10")),
        )
        .unwrap();
        assert_eq!(st, 200, "join km-a: {body}");
        let join_a: MachineJoinResponse = serde_json::from_str(&body).unwrap();
        assert!(!join_a.approved);

        let (st, body) = tls_get(srv.addr, &srv.ca_fp, "/api/v1/machines/km-a", Some(tok_admin)).unwrap();
        assert_eq!(st, 200);
        let m_a_pending: KiriMachine = serde_json::from_str(&body).unwrap();
        assert_eq!(m_a_pending.state, MachineState::Pending);

        // 3. Approve km-a -> Free.
        let (st, body) = tls_json::<serde_json::Value>(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/machines/km-a/approve",
            Some(tok_admin),
            None,
        )
        .unwrap();
        assert_eq!(st, 200, "approve km-a: {body}");
        let m_a_free: KiriMachine = serde_json::from_str(&body).unwrap();
        assert_eq!(m_a_free.state, MachineState::Free);

        // 4. Join 2nd machine km-b with auto-approve token -> Free immediately.
        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/v1/machines/join",
            None,
            Some(&sample_join_req("km-b", "wk-1", "pubKeyB", &auto_tok.token, "192.168.77.11")),
        )
        .unwrap();
        assert_eq!(st, 200, "join km-b: {body}");
        let join_b: MachineJoinResponse = serde_json::from_str(&body).unwrap();
        assert!(join_b.approved);

        // 5. Create cluster "prod" with km-a (CP) and km-b (worker), k3s enabled.
        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/clusters",
            Some(tok_admin),
            Some(&CreateClusterRequest {
                name: "prod".into(),
                control_plane: vec!["km-a".into()],
                workers: vec!["km-b".into()],
                containers_enabled: true,
                k3s_enabled: true,
                k3s_version: "v1.31.4+k3s1".into(),
                rollback_timeout_secs: 90,
            }),
        )
        .unwrap();
        assert_eq!(st, 201, "create cluster: {body}");
        let cluster: KiriCluster = serde_json::from_str(&body).unwrap();
        assert_eq!(cluster.name, "prod");

        // 6. Sync both machines -> verify cluster-scoped peers, k3s configs, and kubeconfig upload.
        let raw_kc = concat!(
            "apiVersion: v1\n",
            "clusters:\n",
            "- cluster:\n",
            "    certificate-authority-data: Q0FfQ0VSVF9EQVRB\n",
            "    server: https://127.0.0.1:6443\n",
            "  name: default\n",
            "users:\n",
            "- name: default\n",
            "  user:\n",
            "    client-certificate-data: Q0xJRU5UX0NFUlQ=\n",
            "    client-key-data: Q0xJRU5UX0tFWQ==\n",
        );
        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/v1/machines/sync",
            None,
            Some(&sample_sync_req(
                "km-a",
                &join_a.machine_token,
                "cp-1",
                "Kiri Linux 0.2.0",
                0,
                false,
                Some(raw_kc.into()),
            )),
        )
        .unwrap();
        assert_eq!(st, 200, "sync km-a: {body}");
        let sync_a: MachineSyncResponse = serde_json::from_str(&body).unwrap();
        assert!(sync_a.approved);
        assert_eq!(sync_a.peers.len(), 1);
        assert_eq!(sync_a.peers[0].machine_id, "km-b");
        let cfg_a = sync_a.desired_config.expect("k3s server config for CP");
        assert_eq!(cfg_a.workloads.kubernetes.role.as_deref(), Some("server"));
        assert_eq!(cfg_a.workloads.kubernetes.node_ip.as_deref(), Some(join_a.mesh_ip.as_str()));

        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/v1/machines/sync",
            None,
            Some(&sample_sync_req(
                "km-b",
                &join_b.machine_token,
                "wk-1",
                "Kiri Linux 0.2.0",
                0,
                false,
                None,
            )),
        )
        .unwrap();
        assert_eq!(st, 200, "sync km-b: {body}");
        let sync_b: MachineSyncResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(sync_b.peers.len(), 1);
        assert_eq!(sync_b.peers[0].machine_id, "km-a");
        let cfg_b = sync_b.desired_config.expect("k3s agent config for worker");
        assert_eq!(cfg_b.workloads.kubernetes.role.as_deref(), Some("agent"));
        assert_eq!(
            cfg_b.workloads.kubernetes.server_url.as_deref(),
            Some(format!("https://{}:6443", join_a.mesh_ip).as_str())
        );

        // 7. Download rewritten kubeconfig via admin API.
        let (st, kc_body) = tls_get(
            srv.addr,
            &srv.ca_fp,
            "/api/v1/clusters/prod/kubeconfig",
            Some(tok_admin),
        )
        .unwrap();
        assert_eq!(st, 200, "get kubeconfig: {kc_body}");
        assert!(kc_body.contains(&format!("    server: https://{}:6443\n", join_a.mesh_ip)));
        assert!(!kc_body.contains("127.0.0.1"));
        assert!(kc_body.contains("certificate-authority-data: Q0FfQ0VSVF9EQVRB"));

        // 8. Push custom NodeConfig to km-a and verify delivery + non-delivery of stale rev.
        let custom_toml = r#"
schema = "kiri.node/v1"

[node]
hostname = "cp-1"
image = "Kiri Linux 0.2.0"

[network.interfaces.eth0]
dhcp = true
"#;
        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/machines/km-a/config",
            Some(tok_admin),
            Some(&PushMachineConfigRequest {
                config_toml: custom_toml.into(),
            }),
        )
        .unwrap();
        assert_eq!(st, 200, "push config: {body}");
        let pushed: KiriMachine = serde_json::from_str(&body).unwrap();
        assert_eq!(pushed.desired_fleet_rev, 2);

        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/v1/machines/sync",
            None,
            Some(&sample_sync_req(
                "km-a",
                &join_a.machine_token,
                "cp-1",
                "Kiri Linux 0.2.0",
                1,
                false,
                None,
            )),
        )
        .unwrap();
        assert_eq!(st, 200);
        let sync_a_cfg: MachineSyncResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(sync_a_cfg.desired_config_rev, 2);
        assert!(sync_a_cfg.desired_config.is_some());

        // Subsequent sync with applied_fleet_rev=2 must receive desired_config=None.
        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/v1/machines/sync",
            None,
            Some(&sample_sync_req(
                "km-a",
                &join_a.machine_token,
                "cp-1",
                "Kiri Linux 0.2.0",
                2,
                false,
                None,
            )),
        )
        .unwrap();
        assert_eq!(st, 200);
        let sync_a_stale: MachineSyncResponse = serde_json::from_str(&body).unwrap();
        assert!(sync_a_stale.desired_config.is_none());

        // 9. Export mTLS kiri-config for km-a.
        let (st, body) = tls_get(
            srv.addr,
            &srv.ca_fp,
            "/api/v1/machines/km-a/kiri-config",
            Some(tok_admin),
        )
        .unwrap();
        assert_eq!(st, 200, "export kiri-config: {body}");
        let exported: ExportKiriConfigResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(exported.addr, format!("{}:7443", join_a.mesh_ip));
        assert!(tls::client_config_from_pem(
            &exported.ca_cert_pem,
            &exported.client_cert_pem,
            &exported.client_key_pem,
        )
        .is_ok());
        let parsed_toml: toml::Value = toml::from_str(&exported.kiri_config_toml).unwrap();
        assert_eq!(parsed_toml["tls"]["role"].as_str(), Some(ClientRole::Admin.as_str()));

        // 10. Start canary upgrade -> rollback pause -> retry -> abort.
        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/clusters/prod/upgrade",
            Some(tok_admin),
            Some(&UpgradeClusterRequest {
                target_image: "Kiri Linux 0.2.1".into(),
                started_by: Some("release-bot".into()),
            }),
        )
        .unwrap();
        assert_eq!(st, 200, "upgrade cluster: {body}");
        let upg: KiriCluster = serde_json::from_str(&body).unwrap();
        assert_eq!(upg.rollout.as_ref().unwrap().status, RolloutStatus::Running);

        // Simulate rollback on km-a -> pauses rollout.
        let (st, _) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/v1/machines/sync",
            None,
            Some(&sample_sync_req(
                "km-a",
                &join_a.machine_token,
                "cp-1",
                "Kiri Linux 0.2.0",
                2,
                true,
                None,
            )),
        )
        .unwrap();
        assert_eq!(st, 200);

        let (st, body) = tls_get(srv.addr, &srv.ca_fp, "/api/v1/clusters", Some(tok_admin)).unwrap();
        assert_eq!(st, 200);
        let clusters: Vec<KiriCluster> = serde_json::from_str(&body).unwrap();
        let ro_paused = clusters[0].rollout.as_ref().unwrap();
        assert_eq!(ro_paused.status, RolloutStatus::Paused);
        assert_eq!(ro_paused.nodes[0].status, RolloutNodeStatus::RolledBack);

        // Retry km-a via admin API -> Running.
        let (st, body) = tls_json::<serde_json::Value>(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/clusters/prod/rollout/retry/km-a",
            Some(tok_admin),
            None,
        )
        .unwrap();
        assert_eq!(st, 200, "retry rollout: {body}");
        let retried: KiriCluster = serde_json::from_str(&body).unwrap();
        assert_eq!(retried.rollout.as_ref().unwrap().status, RolloutStatus::Running);
        assert_eq!(retried.rollout.as_ref().unwrap().nodes[0].status, RolloutNodeStatus::Staging);

        // Abort rollout via admin API -> Aborted.
        let (st, body) = tls_json::<serde_json::Value>(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/clusters/prod/rollout/abort",
            Some(tok_admin),
            None,
        )
        .unwrap();
        assert_eq!(st, 200, "abort rollout: {body}");
        let aborted: KiriCluster = serde_json::from_str(&body).unwrap();
        assert_eq!(aborted.rollout.as_ref().unwrap().status, RolloutStatus::Aborted);

        // 11. Revoke km-b -> stripped from km-a's peers and receives revoked=true.
        let (st, body) = tls_json::<serde_json::Value>(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/machines/km-b/revoke",
            Some(tok_admin),
            None,
        )
        .unwrap();
        assert_eq!(st, 200, "revoke km-b: {body}");
        let revoked_b: KiriMachine = serde_json::from_str(&body).unwrap();
        assert_eq!(revoked_b.state, MachineState::Revoked);

        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/v1/machines/sync",
            None,
            Some(&sample_sync_req(
                "km-b",
                &join_b.machine_token,
                "wk-1",
                "Kiri Linux 0.2.0",
                1,
                false,
                None,
            )),
        )
        .unwrap();
        assert_eq!(st, 200);
        let sync_b_rev: MachineSyncResponse = serde_json::from_str(&body).unwrap();
        assert!(sync_b_rev.revoked);
        assert!(!sync_b_rev.approved);

        // 12. Revoke token and delete cluster.
        let (st, _) = tls_json::<serde_json::Value>(
            srv.addr,
            &srv.ca_fp,
            "DELETE",
            &format!("/api/v1/tokens/{}", auto_tok.summary.id),
            Some(tok_admin),
            None,
        )
        .unwrap();
        assert_eq!(st, 200);

        let (st, _) = tls_json::<serde_json::Value>(
            srv.addr,
            &srv.ca_fp,
            "DELETE",
            "/api/v1/clusters/prod",
            Some(tok_admin),
            None,
        )
        .unwrap();
        assert_eq!(st, 200);

        // 13. Audit log captures the full lifecycle.
        let (st, body) = tls_get(srv.addr, &srv.ca_fp, "/api/v1/audit", Some(tok_admin)).unwrap();
        assert_eq!(st, 200);
        let events: Vec<AuditEvent> = serde_json::from_str(&body).unwrap();
        let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
        for expected in [
            "TOKEN_CREATE",
            "JOIN",
            "APPROVE",
            "CLUSTER_CREATE",
            "PUSH_CONFIG",
            "EXPORT_KIRI_CONFIG",
            "UPGRADE_START",
            "ROLLBACK",
            "ROLLOUT_RETRY",
            "ROLLOUT_ABORT",
            "REVOKE",
            "TOKEN_REVOKE",
            "CLUSTER_DELETE",
        ] {
            assert!(
                actions.contains(&expected),
                "audit log missing {expected}; got {actions:?}"
            );
        }
    }

    /// Mock stream that yields at most `max_chunk` bytes per `read()` call to test multi-chunk parsing.
    struct TrickleStream {
        input: Vec<u8>,
        pos: usize,
        max_chunk: usize,
        output: Vec<u8>,
    }

    impl TrickleStream {
        fn new(input: Vec<u8>, max_chunk: usize) -> Self {
            Self {
                input,
                pos: 0,
                max_chunk,
                output: Vec::new(),
            }
        }
    }

    impl Read for TrickleStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.input.len() {
                return Ok(0);
            }
            let remaining = self.input.len() - self.pos;
            let n = remaining.min(buf.len()).min(self.max_chunk);
            buf[..n].copy_from_slice(&self.input[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    impl Write for TrickleStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn large_chunked_bodies_join_and_sync_over_tls_and_trickle_stream() {
        let srv = TestTlsServer::start("large-body");
        let tok_admin = srv.admin_token.as_str();

        // Create auto-approve token.
        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/tokens",
            Some(tok_admin),
            Some(&CreateTokenRequest {
                label: "large".into(),
                labels: BTreeMap::new(),
                ttl_secs: 900,
                max_uses: 10,
                auto_approve: true,
            }),
        )
        .unwrap();
        assert_eq!(st, 201);
        let tok: CreateTokenResponse = serde_json::from_str(&body).unwrap();

        // 1. Trickle-stream test: large POST /v1/machines/join (~24 KiB with Expect: 100-continue)
        // delivered in 13-byte read() chunks.
        let mut big_join = sample_join_req("km-big", "cp-big", "pubKeyBig", &tok.token, "192.168.77.50");
        for i in 0..200 {
            big_join
                .labels
                .insert(format!("label-key-{i:04}"), "v".repeat(100));
        }
        let join_bytes = serde_json::to_vec(&big_join).unwrap();
        assert!(join_bytes.len() > 20 * 1024);
        let raw_join_http = [
            format!(
                "POST /v1/machines/join HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
                join_bytes.len()
            )
            .into_bytes(),
            join_bytes,
        ]
        .concat();
        let mut trickle_join = TrickleStream::new(raw_join_http, 13);
        handle_connection(&mut trickle_join, &srv.store, Some("127.0.0.1".into()));
        let join_resp_str = String::from_utf8(trickle_join.output).unwrap();
        assert!(join_resp_str.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"));
        let join_json = join_resp_str.rsplit_once("\r\n\r\n").unwrap().1;
        let join_big: MachineJoinResponse = serde_json::from_str(join_json).unwrap();
        assert!(join_big.approved);

        // Create cluster for km-big.
        let (st, _) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/api/v1/clusters",
            Some(tok_admin),
            Some(&CreateClusterRequest {
                name: "big-cluster".into(),
                control_plane: vec!["km-big".into()],
                workers: vec![],
                containers_enabled: true,
                k3s_enabled: true,
                k3s_version: "v1.31.4+k3s1".into(),
                rollback_timeout_secs: 90,
            }),
        )
        .unwrap();
        assert_eq!(st, 201);

        // 2. Build a >64 KiB kubeconfig_pem payload.
        let pad_cert = "A".repeat(66 * 1024);
        let large_kc = format!(
            "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: {pad_cert}\n    server: https://127.0.0.1:6443\n  name: default\n"
        );
        assert!(large_kc.len() > 64 * 1024);

        // 2a. Upload >64 KiB kubeconfig via trickle stream (17-byte read() chunks).
        let sync_req = sample_sync_req(
            "km-big",
            &join_big.machine_token,
            "cp-big",
            "Kiri Linux 0.2.0",
            0,
            false,
            Some(large_kc.clone()),
        );
        let sync_bytes = serde_json::to_vec(&sync_req).unwrap();
        assert!(sync_bytes.len() > 64 * 1024);
        let raw_sync_http = [
            format!(
                "POST /v1/machines/sync HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
                sync_bytes.len()
            )
            .into_bytes(),
            sync_bytes,
        ]
        .concat();
        let mut trickle_sync = TrickleStream::new(raw_sync_http, 17);
        handle_connection(&mut trickle_sync, &srv.store, Some("127.0.0.1".into()));
        let sync_resp_str = String::from_utf8(trickle_sync.output).unwrap();
        assert!(sync_resp_str.starts_with("HTTP/1.1 200 OK\r\n"));

        // 2b. Also upload >64 KiB kubeconfig over real TLS 1.3 (which splits across multiple 16 KiB TLS records).
        let (st, body) = tls_json(
            srv.addr,
            &srv.ca_fp,
            "POST",
            "/v1/machines/sync",
            None,
            Some(&sync_req),
        )
        .unwrap();
        assert_eq!(st, 200, "large TLS sync failed: {body}");

        // Verify downloaded kubeconfig has exact >64 KiB payload with rewritten server IP.
        let (st, downloaded_kc) = tls_get(
            srv.addr,
            &srv.ca_fp,
            "/api/v1/clusters/big-cluster/kubeconfig",
            Some(tok_admin),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(downloaded_kc.len() > 64 * 1024);
        assert!(downloaded_kc.contains(&format!("    server: https://{}:6443\n", join_big.mesh_ip)));
        assert!(downloaded_kc.contains(&pad_cert));
        assert!(!downloaded_kc.contains("127.0.0.1"));
    }
}
