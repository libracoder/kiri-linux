//! Minimal, zero-dependency HTTP/1.1 server for `kiri-fleetd` over rustls TLS
//! (and optional plain local preview listener).

use crate::state::{FleetStore, Principal, TeamRole, is_safe_path_component};
use kiri_node_proto::fleet::{
    ClusterBackupRequest, ClusterRestoreRequest, CreateClusterRequest, CreateTokenRequest,
    CreateUserRequest, JoinClusterRequest, MachineJoinRequest, MachineSyncRequest,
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
/// Chunk size used when streaming OS release bundles (never buffered whole in memory).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

const CONSOLE_HTML: &str = include_str!("../assets/fleet-console.html");

/// Edition and enabled modules reported by `GET /api/v1/capabilities`.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct FleetCapabilities {
    pub edition: String,
    pub version: String,
    pub modules: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_status: Option<String>,
}

impl FleetCapabilities {
    /// Default open-source capabilities for public `kiri-fleetd`.
    pub fn oss() -> Self {
        Self {
            edition: "oss".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            modules: Vec::new(),
            license_status: None,
        }
    }
}

/// Authenticated `/api/v1/*` request context passed to an external [`FleetExtension`].
#[derive(Debug)]
pub struct ExtensionRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub body: &'a [u8],
    pub principal: &'a Principal,
}

/// Bidirectional stream handed to [`FleetExtension::handle_upgrade`] for WebSocket or
/// long-lived streaming routes.
pub trait ExtensionStream: Read + Write {
    fn set_read_timeout(&mut self, dur: Option<Duration>);
    fn set_write_timeout(&mut self, dur: Option<Duration>);
}

impl ExtensionStream for std::net::TcpStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) {
        let _ = std::net::TcpStream::set_read_timeout(self, dur);
    }
    fn set_write_timeout(&mut self, dur: Option<Duration>) {
        let _ = std::net::TcpStream::set_write_timeout(self, dur);
    }
}

impl ExtensionStream for StreamOwned<ServerConnection, std::net::TcpStream> {
    fn set_read_timeout(&mut self, dur: Option<Duration>) {
        let _ = self.sock.set_read_timeout(dur);
    }
    fn set_write_timeout(&mut self, dur: Option<Duration>) {
        let _ = self.sock.set_write_timeout(dur);
    }
}

/// HTTP Upgrade request metadata passed to [`FleetExtension::handle_upgrade`].
#[derive(Debug)]
pub struct UpgradeRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HashMap<String, String>,
    pub principal: Option<&'a Principal>,
    pub remote_ip: Option<&'a str>,
}

/// Extension hook allowing an external wrapper crate to mount additional
/// routes, WebSocket upgrades, and UI without modifying the open-source `kiri-fleetd` codebase.
pub trait FleetExtension: Send + Sync + 'static {
    /// Capabilities advertised via `GET /api/v1/capabilities`.
    fn capabilities(&self) -> FleetCapabilities;

    /// Optional replacement HTML for `/` (falls back to the OSS console when `None`).
    fn console_html(&self) -> Option<&str> {
        None
    }

    /// Optional handler for authenticated `/api/v1/*` routes not matched by OSS `kiri-fleetd`.
    fn handle_admin_api(
        &self,
        _store: &FleetStore,
        _req: &ExtensionRequest<'_>,
    ) -> Option<HttpResponse> {
        None
    }

    /// Optional handler for HTTP Upgrade (e.g. WebSocket) connections on `/api/v1/*`.
    /// Returns `true` if the extension took ownership of `stream` and wrote the response.
    fn handle_upgrade(
        &self,
        _store: &FleetStore,
        _req: &UpgradeRequest<'_>,
        _stream: &mut dyn ExtensionStream,
    ) -> bool {
        false
    }
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug)]
pub struct HttpResponse {
    status: u16,
    content_type: &'static str,
    extra_headers: Vec<(&'static str, &'static str)>,
    body: Vec<u8>,
    /// When set, the response body is streamed from this open file (exactly `len` bytes).
    stream: Option<(std::fs::File, u64)>,
}

impl HttpResponse {
    pub fn json<T: Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            extra_headers: vec![("Cache-Control", "no-store")],
            body,
            stream: None,
        }
    }

    pub fn error(status: u16, message: impl Into<String>) -> Self {
        let mut resp = Self::json(status, &serde_json::json!({ "error": message.into() }));
        if status == 401 {
            resp.extra_headers
                .push(("WWW-Authenticate", "Bearer realm=\"kiri-fleetd\""));
        }
        resp
    }

    pub fn text(status: u16, content_type: &'static str, text: String) -> Self {
        Self {
            status,
            content_type,
            extra_headers: vec![("Cache-Control", "no-store")],
            body: text.into_bytes(),
            stream: None,
        }
    }

    /// A streamed `200 OK` file download with an exact `Content-Length`.
    fn file(file: std::fs::File, len: u64, content_type: &'static str) -> Self {
        Self {
            status: 200,
            content_type,
            extra_headers: vec![("Cache-Control", "no-store")],
            body: Vec::new(),
            stream: Some((file, len)),
        }
    }

    fn write_to<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        let reason = status_reason(self.status);
        let content_length = self
            .stream
            .as_ref()
            .map_or(self.body.len() as u64, |(_, len)| *len);
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {content_length}\r\nConnection: close\r\n",
            self.status, self.content_type,
        );
        for (k, v) in &self.extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        writer.write_all(head.as_bytes())?;
        writer.write_all(&self.body)?;
        if let Some((file, len)) = &self.stream {
            let mut reader = io::BufReader::with_capacity(STREAM_CHUNK_BYTES, file).take(*len);
            let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
            loop {
                let n = reader.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                writer.write_all(&chunk[..n])?;
            }
        }
        writer.flush()
    }
}

/// Runs the strict-TLS accept loop on `listener`, spawning one worker thread per connection.
pub fn serve_tls(listener: TcpListener, store: Arc<FleetStore>) {
    serve_tls_with_extension(listener, store, None);
}

/// Runs the strict-TLS accept loop with an optional external [`FleetExtension`].
pub fn serve_tls_with_extension(
    listener: TcpListener,
    store: Arc<FleetStore>,
    ext: Option<Arc<dyn FleetExtension>>,
) {
    for incoming in listener.incoming() {
        let Ok(tcp) = incoming else {
            continue;
        };
        let store = Arc::clone(&store);
        let ext = ext.clone();
        std::thread::spawn(move || {
            let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
            let remote_ip = tcp.peer_addr().ok().map(|a| a.ip().to_string());
            let Ok(conn) = ServerConnection::new(store.tls_server_config()) else {
                return;
            };
            let mut tls_stream = StreamOwned::new(conn, tcp);
            handle_stream_with_extension(&mut tls_stream, &store, remote_ip, ext.as_deref());
            tls_stream.conn.send_close_notify();
            let _ = tls_stream.conn.write_tls(&mut tls_stream.sock);
            let _ = tls_stream.sock.flush();
        });
    }
}

/// Runs an optional plain-HTTP accept loop (ONLY when the operator explicitly passes `--http-listen`).
pub fn serve_plain_http(listener: TcpListener, store: Arc<FleetStore>) {
    serve_plain_http_with_extension(listener, store, None);
}

/// Runs an optional plain-HTTP accept loop with an optional external [`FleetExtension`].
pub fn serve_plain_http_with_extension(
    listener: TcpListener,
    store: Arc<FleetStore>,
    ext: Option<Arc<dyn FleetExtension>>,
) {
    for incoming in listener.incoming() {
        let Ok(mut tcp) = incoming else {
            continue;
        };
        let store = Arc::clone(&store);
        let ext = ext.clone();
        std::thread::spawn(move || {
            let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
            let remote_ip = tcp.peer_addr().ok().map(|a| a.ip().to_string());
            handle_stream_with_extension(&mut tcp, &store, remote_ip, ext.as_deref());
        });
    }
}

/// Handles a single HTTP/1.1 request/response exchange on any `Read + Write` stream.
pub fn handle_connection<S: Read + Write>(
    stream: &mut S,
    store: &FleetStore,
    remote_ip: Option<String>,
) {
    handle_connection_with_extension(stream, store, remote_ip, None);
}

/// Handles a single HTTP/1.1 request/response or upgrade exchange on an [`ExtensionStream`].
pub fn handle_stream_with_extension<S: ExtensionStream>(
    stream: &mut S,
    store: &FleetStore,
    remote_ip: Option<String>,
    ext: Option<&dyn FleetExtension>,
) {
    let req = match read_request(stream) {
        Ok(Some(req)) => req,
        Ok(None) => return,
        Err((status, msg)) => {
            let _ = HttpResponse::error(status, msg).write_to(stream);
            return;
        }
    };
    if let Some(ext_impl) = ext
        && is_websocket_upgrade(&req)
        && let Some(api_path) = req.path.strip_prefix("/api/v1/")
    {
        let principal = authenticate_upgrade(store, &req);
        let up = UpgradeRequest {
            method: &req.method,
            path: api_path,
            query: &req.query,
            headers: &req.headers,
            principal: principal.as_ref(),
            remote_ip: remote_ip.as_deref(),
        };
        if ext_impl.handle_upgrade(store, &up, stream) {
            return;
        }
    }
    let response = dispatch(store, &req, remote_ip, ext);
    let _ = response.write_to(stream);
}

/// Handles a single HTTP/1.1 request/response exchange with an optional [`FleetExtension`].
pub fn handle_connection_with_extension<S: Read + Write>(
    stream: &mut S,
    store: &FleetStore,
    remote_ip: Option<String>,
    ext: Option<&dyn FleetExtension>,
) {
    let response = match read_request(stream) {
        Ok(Some(req)) => dispatch(store, &req, remote_ip, ext),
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

    let (path_s, query_s) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let path = path_s.to_string();
    let query = query_s.to_string();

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
        query,
        headers,
        body,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn dispatch(
    store: &FleetStore,
    req: &HttpRequest,
    remote_ip: Option<String>,
    ext: Option<&dyn FleetExtension>,
) -> HttpResponse {
    // Public console UI + health check
    if req.path == "/" || req.path == "/index.html" {
        if req.method != "GET" && req.method != "HEAD" {
            return HttpResponse::error(405, "method not allowed");
        }
        let controller_json =
            serde_json::to_string(store.controller_url()).unwrap_or_else(|_| "\"\"".into());
        let ca_fp_json =
            serde_json::to_string(store.ca_fingerprint()).unwrap_or_else(|_| "\"\"".into());
        let template = ext.and_then(|e| e.console_html()).unwrap_or(CONSOLE_HTML);
        let html = template
            .replace("__KIRI_CONTROLLER_URL__", &controller_json)
            .replace("__KIRI_CA_FINGERPRINT__", &ca_fp_json);
        let mut resp = HttpResponse::text(200, "text/html; charset=utf-8", html);
        resp.extra_headers.extend_from_slice(&[
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            (
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'",
            ),
        ]);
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

    // OS release artifacts (authenticated machine or operator/admin bearer token).
    if let Some(rest) = req.path.strip_prefix("/v1/releases/") {
        return dispatch_release(store, req, rest);
    }

    // Admin API (`/api/v1/*`): require a valid `Authorization: Bearer <admin-or-user-token>`
    if let Some(rest) = req.path.strip_prefix("/api/v1/") {
        let Some(principal) = authenticate(store, req) else {
            return HttpResponse::error(401, "unauthorized: valid Bearer API token required");
        };
        return dispatch_admin(store, req, rest, &principal, ext);
    }

    HttpResponse::error(404, "not found")
}

fn is_websocket_upgrade(req: &HttpRequest) -> bool {
    let has_ws_upgrade = req
        .headers
        .get("upgrade")
        .is_some_and(|v| v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("websocket")));
    let has_conn_upgrade = req
        .headers
        .get("connection")
        .is_some_and(|v| v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("upgrade")));
    has_ws_upgrade && has_conn_upgrade && req.body.is_empty()
}

fn ws_protocol_bearer_token(req: &HttpRequest) -> Option<&str> {
    let header = req.headers.get("sec-websocket-protocol")?;
    let mut prev_bearer_marker = false;
    for raw in header.split(',') {
        let part = raw.trim();
        if part.is_empty() {
            continue;
        }
        if prev_bearer_marker {
            return Some(part);
        }
        if part.eq_ignore_ascii_case("bearer") {
            prev_bearer_marker = true;
            continue;
        }
        if let Some((prefix, tok)) = part.split_once('.')
            && prefix.eq_ignore_ascii_case("bearer")
            && !tok.is_empty()
        {
            return Some(tok);
        }
    }
    None
}

fn bearer_token(req: &HttpRequest) -> Option<&str> {
    let auth = req.headers.get("authorization")?;
    let (scheme, token) = auth.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

/// Resolves the request's bearer token to the root admin or a Team RBAC user.
fn authenticate(store: &FleetStore, req: &HttpRequest) -> Option<Principal> {
    store.authenticate_bearer(bearer_token(req)?)
}

/// Resolves an optional principal for WebSocket upgrade requests from either
/// `Authorization: Bearer <token>` or a `Sec-WebSocket-Protocol` bearer token.
fn authenticate_upgrade(store: &FleetStore, req: &HttpRequest) -> Option<Principal> {
    let token = bearer_token(req).or_else(|| ws_protocol_bearer_token(req))?;
    store.authenticate_bearer(token)
}

fn forbidden(role: TeamRole, needed: &str) -> HttpResponse {
    HttpResponse::error(
        403,
        format!("forbidden: role '{}' cannot do this (requires {needed})", role.as_str()),
    )
}

/// Enforces Team RBAC for `/api/v1/*`: viewers read only, operators operate, admins manage users.
fn authorize(principal: &Principal, method: &str, segs: &[&str]) -> Result<(), HttpResponse> {
    let role = principal.role;
    if matches!(segs.first(), Some(&"whoami" | &"capabilities")) && method == "GET" {
        return Ok(());
    }
    if segs.first() == Some(&"users") || (method == "POST" && matches!(segs, ["clusters", _, "restore"])) {
        return if role == TeamRole::Admin {
            Ok(())
        } else {
            Err(forbidden(role, "admin"))
        };
    }
    let credential_export = method == "GET"
        && matches!(
            segs,
            ["machines", _, "kiri-config"] | ["clusters", _, "kubeconfig"]
        );
    if (method != "GET" || credential_export) && role < TeamRole::Operator {
        return Err(forbidden(role, "operator or admin"));
    }
    Ok(())
}

/// `/v1/releases/<tag>/<arch>/{bundle.tar.gz,manifest.json}`
fn dispatch_release(store: &FleetStore, req: &HttpRequest, rest: &str) -> HttpResponse {
    if req.method != "GET" {
        return HttpResponse::error(405, "method not allowed");
    }
    let machine_ok = || {
        let id = req
            .headers
            .get("x-kiri-machine-id")
            .or_else(|| req.headers.get("x-machine-id"))?;
        let token = bearer_token(req)?;
        store.verify_machine_credentials(id, token).then_some(())
    };
    let operator_ok = || {
        authenticate(store, req)
            .filter(|p| p.role >= TeamRole::Operator)
            .map(|_| ())
    };
    if operator_ok().is_none() && machine_ok().is_none() {
        return HttpResponse::error(
            401,
            "unauthorized: machine credentials or operator/admin Bearer token required",
        );
    }

    let segs: Vec<&str> = rest.split('/').collect();
    let [tag, arch, file] = segs.as_slice() else {
        return HttpResponse::error(404, "unknown release path");
    };
    // Strict allow-list: raw (not percent-decoded) components of `[a-zA-Z0-9._-]` only.
    if !is_safe_path_component(tag) || !is_safe_path_component(arch) {
        return HttpResponse::error(400, "invalid release tag or architecture");
    }
    match *file {
        "manifest.json" => match store.release_artifact(tag, arch) {
            Some(art) => HttpResponse::json(200, &art),
            None => HttpResponse::error(404, "release not found"),
        },
        "bundle.tar.gz" => {
            let Some(path) = store.release_bundle_file(tag, arch) else {
                return HttpResponse::error(404, "release not found");
            };
            let Ok(file) = std::fs::File::open(&path) else {
                return HttpResponse::error(404, "release not found");
            };
            let Ok(len) = file.metadata().map(|m| m.len()) else {
                return HttpResponse::error(500, "failed to stat release bundle");
            };
            HttpResponse::file(file, len, "application/gzip")
        }
        _ => HttpResponse::error(404, "unknown release path"),
    }
}

fn dispatch_admin(
    store: &FleetStore,
    req: &HttpRequest,
    rest: &str,
    principal: &Principal,
    ext: Option<&dyn FleetExtension>,
) -> HttpResponse {
    let segs: Vec<String> = rest
        .trim_end_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(percent_decode)
        .collect();
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let actor = principal.name.as_str();

    if let Err(resp) = authorize(principal, req.method.as_str(), &seg_refs) {
        return resp;
    }

    match (req.method.as_str(), seg_refs.as_slice()) {
        ("GET", ["whoami"]) => HttpResponse::json(
            200,
            &serde_json::json!({ "name": principal.name, "role": principal.role.as_str() }),
        ),
        ("GET", ["overview"]) => HttpResponse::json(200, &store.overview()),
        ("GET", ["releases"]) => HttpResponse::json(200, &store.list_releases()),

        // Team RBAC users (admin only)
        ("GET", ["users"]) => HttpResponse::json(200, &store.list_users()),
        ("POST", ["users"]) => {
            let body: CreateUserRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid user payload: {e}")),
            };
            match store.create_user(body, actor) {
                Ok(resp) => HttpResponse::json(201, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("DELETE", ["users", id]) => match store.revoke_user(id, actor) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("GET", ["audit"]) => HttpResponse::json(200, &store.list_audit()),

        // Observe & Runtime Security
        ("GET", ["observe", "overview"]) => match store.observe_overview() {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("GET", ["observe", "metrics"]) => {
            let params = parse_query_params(&req.query);
            let since = match query_u64(&params, "since") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let limit = match query_usize(&params, "limit", 500, 5_000) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match store.observe_metrics(query_opt(&params, "machine"), since, limit) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("GET", ["observe", "flows"]) => {
            let params = parse_query_params(&req.query);
            let since = match query_u64(&params, "since") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let limit = match query_usize(&params, "limit", 500, 5_000) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match store.observe_flows(
                query_opt(&params, "machine"),
                query_opt(&params, "proto"),
                query_opt(&params, "verdict"),
                query_opt(&params, "q"),
                since,
                limit,
            ) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("GET", ["observe", "gpus"]) => {
            let params = parse_query_params(&req.query);
            let since = match query_u64(&params, "since") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let limit = match query_usize(&params, "limit", 500, 5_000) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match store.observe_gpus(query_opt(&params, "machine"), since, limit) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("GET", ["observe", "alerts"]) => {
            let params = parse_query_params(&req.query);
            let limit = match query_usize(&params, "limit", 200, 5_000) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let unacked = query_bool(&params, "unacked");
            match store.observe_alerts(
                query_opt(&params, "machine"),
                query_opt(&params, "severity"),
                query_opt(&params, "rule"),
                unacked,
                limit,
            ) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("POST", ["observe", "alerts", id, "ack"]) => match store.ack_observe_alert(id, actor) {
            Ok(()) => HttpResponse::json(200, &serde_json::json!({ "ok": true, "id": id })),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("GET", ["observe", "audit"]) => {
            let params = parse_query_params(&req.query);
            let since = match query_u64(&params, "since") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let until = match query_u64(&params, "until") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let limit = match query_usize(&params, "limit", 200, 5_000) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match store.search_unified_audit(
                query_opt(&params, "q"),
                query_opt(&params, "source"),
                query_opt(&params, "severity"),
                query_opt(&params, "actor"),
                query_opt(&params, "action"),
                query_opt(&params, "machine"),
                since,
                until,
                limit,
            ) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }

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
        ("POST", ["machines", id, "config", "diff"]) => {
            let body: PushMachineConfigRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid config payload: {e}"));
                }
            };
            match store.diff_machine_config(id, &body.config_toml) {
                Ok((hostname, rev, diff)) => HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "machine_id": id,
                        "hostname": hostname,
                        "current_fleet_rev": rev,
                        "dry_run": true,
                        "diff": diff,
                    }),
                ),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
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
        ("POST", ["clusters", name, "join"]) => {
            let body: JoinClusterRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid join payload: {e}"));
                }
            };
            match store.join_cluster(name, body, actor) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("DELETE", ["clusters", name, "machines", machine_id]) => {
            match store.remove_from_cluster(name, machine_id, actor) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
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
        ("GET", ["capabilities"]) => {
            let caps = ext
                .map(FleetExtension::capabilities)
                .unwrap_or_else(FleetCapabilities::oss);
            HttpResponse::json(200, &caps)
        }
        ("GET", ["clusters", name, "kubeconfig"]) => match store.get_cluster_kubeconfig(name) {
            Ok(kc) => HttpResponse::text(200, "application/yaml; charset=utf-8", kc),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("GET", ["clusters", name, "backups"]) => match store.list_cluster_backups(name) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["clusters", name, "backup"]) => {
            let body: ClusterBackupRequest = if req.body.is_empty() {
                ClusterBackupRequest::default()
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::error(400, format!("invalid backup payload: {e}")),
                }
            };
            match store.trigger_cluster_backup(name, body, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("POST", ["clusters", name, "restore"]) => {
            let body: ClusterRestoreRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid restore payload: {e}")),
            };
            match store.trigger_cluster_restore(name, body, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }

        _ => {
            if let Some(ext) = ext {
                let ext_req = ExtensionRequest {
                    method: req.method.as_str(),
                    path: rest,
                    query: req.query.as_str(),
                    body: &req.body,
                    principal,
                };
                if let Some(resp) = ext.handle_admin_api(store, &ext_req) {
                    return resp;
                }
            }
            HttpResponse::error(404, "unknown API endpoint")
        }
    }
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_query(raw_k);
        if !key.is_empty() {
            out.insert(key, percent_decode_query(raw_v));
        }
    }
    out
}

fn percent_decode_query(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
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

fn query_opt<'a>(params: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn query_u64(params: &HashMap<String, String>, key: &str) -> Result<Option<u64>, HttpResponse> {
    let Some(raw) = query_opt(params, key) else {
        return Ok(None);
    };
    raw.parse::<u64>()
        .map(Some)
        .map_err(|_| HttpResponse::error(400, format!("invalid integer query parameter '{key}'")))
}

fn query_usize(
    params: &HashMap<String, String>,
    key: &str,
    default: usize,
    max: usize,
) -> Result<usize, HttpResponse> {
    let Some(raw) = query_opt(params, key) else {
        return Ok(default);
    };
    let parsed = raw
        .parse::<usize>()
        .map_err(|_| HttpResponse::error(400, format!("invalid integer query parameter '{key}'")))?;
    Ok(parsed.clamp(1, max))
}

fn query_bool(params: &HashMap<String, String>, key: &str) -> bool {
    query_opt(params, key)
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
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
        402 => "Payment Required",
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
            Self::start_with_releases(tag, None)
        }

        fn start_with_releases(tag: &str, releases_dir: Option<PathBuf>) -> Self {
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
                releases_dir,
                database_url: None,
                oidc: None,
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
        tls_request_full(addr, ca_fp, method, path, auth_header, &[], body).map(|(s, _, b)| (s, b))
    }

    /// Like `tls_request` but sends extra headers and also returns the raw response head.
    fn tls_request_full(
        addr: SocketAddr,
        ca_fp: &str,
        method: &str,
        path: &str,
        auth_header: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<(u16, String, String), String> {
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
        let extra: String = extra_headers.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_hdr}{extra}{content_hdr}Connection: close\r\n\r\n"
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
        let (head, resp_body) = resp
            .split_once("\r\n\r\n")
            .map(|(h, b)| (h.to_string(), b.to_string()))
            .unwrap_or_default();
        Ok((status, head, resp_body))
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
            etcd_snapshots: Vec::new(),
            completed_etcd_action_id: None,
            etcd_action_error: None,
            observe: None,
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
            ("GET", "/api/v1/observe/overview"),
            ("GET", "/api/v1/observe/metrics"),
            ("GET", "/api/v1/observe/flows"),
            ("GET", "/api/v1/observe/gpus"),
            ("GET", "/api/v1/observe/alerts"),
            ("POST", "/api/v1/observe/alerts/alrt-1/ack"),
            ("GET", "/api/v1/observe/audit"),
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
                runtime_engine: None,
            ha_enabled: false,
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
                runtime_engine: None,
            ha_enabled: false,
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

    #[test]
    fn team_rbac_viewer_operator_admin_enforced_over_tls() {
        let srv = TestTlsServer::start("rbac");
        let (a, fp) = (srv.addr, srv.ca_fp.as_str());
        let admin = srv.admin_token.as_str();

        let mut keys = BTreeMap::new();
        for role in ["viewer", "operator", "admin"] {
            let (st, body) = tls_json(
                a,
                fp,
                "POST",
                "/api/v1/users",
                Some(admin),
                Some(&serde_json::json!({ "name": format!("u-{role}"), "email": "", "role": role })),
            )
            .unwrap();
            assert_eq!(st, 201, "{body}");
            let created: kiri_node_proto::fleet::CreateUserResponse = serde_json::from_str(&body).unwrap();
            assert!(created.token.starts_with("kfu_"));
            keys.insert(role, created.token);
        }
        let get = |path: &str, tok: &str| tls_get(a, fp, path, Some(tok)).unwrap().0;
        let post = |path: &str, tok: &str| {
            tls_json(a, fp, "POST", path, Some(tok), Some(&serde_json::json!({}))).unwrap().0
        };

        // whoami reflects the role for every key (and the root token).
        let (st, body) = tls_get(a, fp, "/api/v1/whoami", Some(&keys["viewer"])).unwrap();
        assert_eq!(st, 200);
        let who: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!((who["name"].as_str(), who["role"].as_str()), (Some("u-viewer"), Some("viewer")));
        let (_, body) = tls_get(a, fp, "/api/v1/whoami", Some(admin)).unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["role"], "admin");

        // Viewer: read-only; credential exports and all mutations are 403.
        let v = keys["viewer"].as_str();
        assert_eq!(get("/api/v1/overview", v), 200);
        assert_eq!(get("/api/v1/machines", v), 200);
        assert_eq!(get("/api/v1/releases", v), 200);
        assert_eq!(get("/api/v1/machines/km-x/kiri-config", v), 403);
        assert_eq!(get("/api/v1/clusters/prod/kubeconfig", v), 403);
        assert_eq!(get("/api/v1/users", v), 403);
        assert_eq!(post("/api/v1/tokens", v), 403);
        assert_eq!(post("/api/v1/machines/km-x/approve", v), 403);
        assert_eq!(
            tls_json::<()>(a, fp, "DELETE", "/api/v1/tokens/tok_x", Some(v), None).unwrap().0,
            403
        );

        // Operator: may operate (404 = authorized but target missing) yet never manage users.
        let o = keys["operator"].as_str();
        assert_eq!(post("/api/v1/tokens", o), 201);
        assert_eq!(get("/api/v1/machines/km-x/kiri-config", o), 404);
        assert_eq!(get("/api/v1/clusters/prod/kubeconfig", o), 404);
        assert_eq!(get("/api/v1/users", o), 403);
        assert_eq!(post("/api/v1/users", o), 403);
        assert_eq!(
            tls_json::<()>(a, fp, "DELETE", "/api/v1/users/usr_x", Some(o), None).unwrap().0,
            403
        );

        // Admin user: full access including user management.
        let ad = keys["admin"].as_str();
        assert_eq!(get("/api/v1/users", ad), 200);
        assert_eq!(post("/api/v1/tokens", ad), 201);

        // Revoking a user kills the key immediately; unknown keys are 401.
        let (_, body) = tls_get(a, fp, "/api/v1/users", Some(admin)).unwrap();
        let users: Vec<kiri_node_proto::fleet::TeamUserSummary> = serde_json::from_str(&body).unwrap();
        assert_eq!(users.len(), 3);
        let viewer_id = users.iter().find(|u| u.role == "viewer").unwrap().id.clone();
        assert!(!body.contains(v), "plaintext keys must never be listed");
        let (st, _) = tls_json::<()>(a, fp, "DELETE", &format!("/api/v1/users/{viewer_id}"), Some(ad), None).unwrap();
        assert_eq!(st, 200);
        assert_eq!(get("/api/v1/overview", v), 401);
        assert_eq!(get("/api/v1/overview", "kfu_unknown"), 401);
        let actions: Vec<String> = srv.store.list_audit().into_iter().map(|e| e.action).collect();
        assert!(actions.contains(&"USER_CREATE".to_string()) && actions.contains(&"USER_REVOKE".to_string()));
    }

    #[test]
    fn release_bundle_streams_with_exact_length_and_rejects_traversal() {
        let rel = std::env::temp_dir().join(format!("kiri-fleetd-http-rel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&rel);
        // ~3 MiB of ASCII so it spans many 64 KiB chunks (read_to_string needs valid UTF-8).
        let bundle: Vec<u8> = (0..3 * 1024 * 1024).map(|i| b'a' + (i % 26) as u8).collect();
        let sha = kiri_node_proto::fleet::sha256_hex(&bundle);
        let dir = rel.join("0.2.1").join("x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("bundle.tar.gz"), &bundle).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            format!(r#"{{"image":"Kiri Linux 0.2.1","arch":"x86_64","sha256":"{sha}","size_bytes":{}}}"#, bundle.len()),
        )
        .unwrap();

        let srv = TestTlsServer::start_with_releases("rel", Some(rel.clone()));
        let (a, fp) = (srv.addr, srv.ca_fp.as_str());
        let admin = format!("Bearer {}", srv.admin_token);

        let (st, head, body) = tls_request_full(
            a, fp, "GET", "/v1/releases/0.2.1/x86_64/bundle.tar.gz", Some(&admin), &[], None,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(head.contains(&format!("Content-Length: {}", bundle.len())), "{head}");
        assert!(head.contains("Content-Type: application/gzip"), "{head}");
        assert_eq!(body.len(), bundle.len());
        assert_eq!(kiri_node_proto::fleet::sha256_hex(body.as_bytes()), sha);

        // arch alias resolves to the same release directory.
        let (st, _, _) = tls_request_full(
            a, fp, "GET", "/v1/releases/0.2.1/amd64/bundle.tar.gz", Some(&admin), &[], None,
        )
        .unwrap();
        assert_eq!(st, 200);

        let (st, body) = tls_request(a, fp, "GET", "/v1/releases/0.2.1/x86_64/manifest.json", Some(&admin), None).unwrap();
        assert_eq!(st, 200);
        let art: kiri_node_proto::fleet::ReleaseArtifact = serde_json::from_str(&body).unwrap();
        assert_eq!(art.sha256, sha);
        assert_eq!(art.bundle_path, "/v1/releases/0.2.1/x86_64/bundle.tar.gz");

        // GET /api/v1/releases lists the staged release.
        let (st, body) = tls_get(a, fp, "/api/v1/releases", Some(&srv.admin_token)).unwrap();
        assert_eq!(st, 200);
        let list: Vec<kiri_node_proto::fleet::ReleaseArtifact> = serde_json::from_str(&body).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].size_bytes, bundle.len() as u64);

        // Strict path validation and missing releases.
        for bad in [
            "/v1/releases/..%2f..%2fetc/x86_64/bundle.tar.gz",
            "/v1/releases/../x86_64/bundle.tar.gz",
            "/v1/releases/0.2.1/x86_64%00/bundle.tar.gz",
            "/v1/releases/0.2.1/%2e%2e/bundle.tar.gz",
        ] {
            let (st, _) = tls_request(a, fp, "GET", bad, Some(&admin), None).unwrap();
            assert!(st == 400 || st == 404, "{bad} -> {st}");
        }
        let (st, _) = tls_request(a, fp, "GET", "/v1/releases/9.9.9/x86_64/bundle.tar.gz", Some(&admin), None).unwrap();
        assert_eq!(st, 404);

        // Auth: none -> 401, viewer -> 401, unknown machine -> 401.
        let (st, _) = tls_request(a, fp, "GET", "/v1/releases/0.2.1/x86_64/bundle.tar.gz", None, None).unwrap();
        assert_eq!(st, 401);
        let viewer = srv
            .store
            .create_user(
                kiri_node_proto::fleet::CreateUserRequest { name: "v".into(), email: String::new(), role: "viewer".into() },
                "admin",
            )
            .unwrap();
        let (st, _) = tls_get(a, fp, "/v1/releases/0.2.1/x86_64/manifest.json", Some(&viewer.token)).unwrap();
        assert_eq!(st, 401);
        let (st, _, _) = tls_request_full(
            a, fp, "GET", "/v1/releases/0.2.1/x86_64/manifest.json", Some("Bearer nope"),
            &[("X-Kiri-Machine-Id", "km-ghost")], None,
        )
        .unwrap();
        assert_eq!(st, 401);

        // A joined machine authenticates with its own machine token.
        let tok = srv
            .store
            .create_token(
                CreateTokenRequest { label: "rel".into(), labels: BTreeMap::new(), ttl_secs: 600, max_uses: 1, auto_approve: true },
                "admin",
            )
            .unwrap();
        let joined = srv
            .store
            .join_machine(sample_join_req("km-rel", "rel-node", "pubR", &tok.token, "192.168.77.30"), None)
            .unwrap();
        let mauth = format!("Bearer {}", joined.machine_token);
        let (st, _, _) = tls_request_full(
            a, fp, "GET", "/v1/releases/0.2.1/x86_64/manifest.json", Some(&mauth),
            &[("X-Kiri-Machine-Id", "km-rel")], None,
        )
        .unwrap();
        assert_eq!(st, 200);
        let _ = std::fs::remove_dir_all(&rel);
    }

    #[test]
    fn capabilities_defaults_to_oss_and_extension_hook_overrides() {
        // Default OSS server reports edition="oss" and empty modules.
        let srv = TestTlsServer::start("caps-oss");
        let (st, body) = tls_get(srv.addr, &srv.ca_fp, "/api/v1/capabilities", Some(&srv.admin_token)).unwrap();
        assert_eq!(st, 200);
        let caps: FleetCapabilities = serde_json::from_str(&body).unwrap();
        assert_eq!(caps.edition, "oss");
        assert!(caps.modules.is_empty());
        assert!(caps.license_status.is_none());

        // Custom FleetExtension mounts custom UI, capabilities, and /api/v1/example/* routes.
        struct DummyExt;
        impl FleetExtension for DummyExt {
            fn capabilities(&self) -> FleetCapabilities {
                FleetCapabilities {
                    edition: "example".into(),
                    version: "0.2.0".into(),
                    modules: vec!["hypervisor".into(), "gpu".into()],
                    license_status: Some("active".into()),
                }
            }
            fn console_html(&self) -> Option<&str> {
                Some("<html>CUSTOM_CONSOLE __KIRI_CONTROLLER_URL__</html>")
            }
            fn handle_admin_api(
                &self,
                _store: &FleetStore,
                req: &ExtensionRequest<'_>,
            ) -> Option<HttpResponse> {
                if req.method == "GET" && req.path == "example/ping" {
                    return Some(HttpResponse::json(
                        200,
                        &serde_json::json!({ "ok": true, "actor": req.principal.name }),
                    ));
                }
                None
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let store = Arc::clone(&srv.store);
        let ext: Arc<dyn FleetExtension> = Arc::new(DummyExt);
        std::thread::spawn(move || serve_tls_with_extension(listener, store, Some(ext)));

        let (st, head, html) = tls_request_full(addr, &srv.ca_fp, "GET", "/", None, &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(html.contains("CUSTOM_CONSOLE"));
        assert!(head.contains("X-Frame-Options: DENY"), "{head}");
        assert!(head.contains("X-Content-Type-Options: nosniff"), "{head}");
        assert!(head.contains("Referrer-Policy: no-referrer"), "{head}");
        assert!(
            head.contains("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'"),
            "{head}"
        );

        let (st, body) = tls_get(addr, &srv.ca_fp, "/api/v1/capabilities", Some(&srv.admin_token)).unwrap();
        assert_eq!(st, 200);
        let ext_caps: FleetCapabilities = serde_json::from_str(&body).unwrap();
        assert_eq!(ext_caps.edition, "example");
        assert_eq!(ext_caps.modules, vec!["hypervisor", "gpu"]);

        let (st, body) = tls_get(addr, &srv.ca_fp, "/api/v1/example/ping", Some(&srv.admin_token)).unwrap();
        assert_eq!(st, 200);
        assert!(body.contains("\"ok\":true"));
    }

    impl ExtensionStream for TrickleStream {
        fn set_read_timeout(&mut self, _dur: Option<Duration>) {}
        fn set_write_timeout(&mut self, _dur: Option<Duration>) {}
    }

    #[test]
    fn websocket_upgrade_requires_connection_upgrade_empty_body_and_passes_auth_context() {
        let srv = TestTlsServer::start("ws-upgrade");

        struct UpgradeProbeExt;
        impl FleetExtension for UpgradeProbeExt {
            fn capabilities(&self) -> FleetCapabilities {
                FleetCapabilities::oss()
            }
            fn handle_upgrade(
                &self,
                _store: &FleetStore,
                req: &UpgradeRequest<'_>,
                stream: &mut dyn ExtensionStream,
            ) -> bool {
                let actor = req.principal.map(|p| p.name.as_str()).unwrap_or("none");
                let ip = req.remote_ip.unwrap_or("none");
                let body = format!("upgraded:{}:{actor}:{ip}", req.path);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                true
            }
        }

        let ext = UpgradeProbeExt;

        // 1. Missing Connection: Upgrade must NOT trigger handle_upgrade (falls through to 401).
        let raw_no_conn = b"GET /api/v1/example/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n".to_vec();
        let mut s1 = TrickleStream::new(raw_no_conn, 64);
        handle_stream_with_extension(&mut s1, &srv.store, Some("10.0.0.1".into()), Some(&ext));
        let out1 = String::from_utf8(s1.output).unwrap();
        assert!(out1.starts_with("HTTP/1.1 401 "), "{out1}");

        // 2. Non-empty request body must NOT trigger handle_upgrade.
        let raw_with_body = format!(
            "GET /api/v1/example/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nAuthorization: Bearer {}\r\nContent-Length: 4\r\n\r\nbody",
            srv.admin_token
        )
        .into_bytes();
        let mut s2 = TrickleStream::new(raw_with_body, 64);
        handle_stream_with_extension(&mut s2, &srv.store, Some("10.0.0.2".into()), Some(&ext));
        let out2 = String::from_utf8(s2.output).unwrap();
        assert!(out2.starts_with("HTTP/1.1 404 "), "{out2}");

        // 3. Valid upgrade with Authorization: Bearer passes principal and remote_ip.
        let raw_bearer = format!(
            "GET /api/v1/example/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nAuthorization: Bearer {}\r\n\r\n",
            srv.admin_token
        )
        .into_bytes();
        let mut s3 = TrickleStream::new(raw_bearer, 64);
        handle_stream_with_extension(&mut s3, &srv.store, Some("10.0.0.3".into()), Some(&ext));
        let out3 = String::from_utf8(s3.output).unwrap();
        assert!(out3.contains("upgraded:example/ws:admin:10.0.0.3"), "{out3}");

        // 4. Valid upgrade with Sec-WebSocket-Protocol bearer token passes principal.
        let raw_proto = format!(
            "GET /api/v1/example/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: bearer.{}\r\n\r\n",
            srv.admin_token
        )
        .into_bytes();
        let mut s4 = TrickleStream::new(raw_proto, 64);
        handle_stream_with_extension(&mut s4, &srv.store, Some("10.0.0.4".into()), Some(&ext));
        let out4 = String::from_utf8(s4.output).unwrap();
        assert!(out4.contains("upgraded:example/ws:admin:10.0.0.4"), "{out4}");

        // 5. Valid upgrade without bearer token passes principal=None so extensions can inspect it.
        let raw_anon = b"GET /api/v1/example/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
        let mut s5 = TrickleStream::new(raw_anon, 64);
        handle_stream_with_extension(&mut s5, &srv.store, Some("10.0.0.5".into()), Some(&ext));
        let out5 = String::from_utf8(s5.output).unwrap();
        assert!(out5.contains("upgraded:example/ws:none:10.0.0.5"), "{out5}");
    }

    #[test]
    fn observe_tls_e2e_ingest_endpoints_audit_and_rbac() {
        use kiri_node_proto::observe::{
            AlertSeverity, FlowDirection, FlowVerdict, GpuTelemetrySample, HostMetricSample,
            NetworkFlow, ObserveAlertsResponse, ObserveFlowsResponse, ObserveGpusResponse,
            ObserveMetricsResponse, ObserveOverviewResponse, ObserveSnapshot, RuntimeSecurityAlert,
            SecurityAction, UnifiedAuditSearchResponse,
        };

        let srv = TestTlsServer::start("observe-e2e");
        let (a, fp) = (srv.addr, srv.ca_fp.as_str());
        let admin = srv.admin_token.as_str();

        // 1. Create Viewer and Operator team users to verify RBAC on observe routes.
        let (st, body) = tls_json(
            a,
            fp,
            "POST",
            "/api/v1/users",
            Some(admin),
            Some(&CreateUserRequest {
                name: "obs-viewer".into(),
                email: "viewer@kiri.local".into(),
                role: "viewer".into(),
            }),
        )
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let viewer: kiri_node_proto::fleet::CreateUserResponse =
            serde_json::from_str(&body).unwrap();

        let (st, body) = tls_json(
            a,
            fp,
            "POST",
            "/api/v1/users",
            Some(admin),
            Some(&CreateUserRequest {
                name: "obs-operator".into(),
                email: "operator@kiri.local".into(),
                role: "operator".into(),
            }),
        )
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let operator: kiri_node_proto::fleet::CreateUserResponse =
            serde_json::from_str(&body).unwrap();

        // 2. Create auto-approve join token and join a machine.
        let (st, body) = tls_json(
            a,
            fp,
            "POST",
            "/api/v1/tokens",
            Some(admin),
            Some(&CreateTokenRequest {
                label: "obs-join".into(),
                labels: BTreeMap::new(),
                ttl_secs: 600,
                max_uses: 2,
                auto_approve: true,
            }),
        )
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let tok: CreateTokenResponse = serde_json::from_str(&body).unwrap();

        let (st, body) = tls_json(
            a,
            fp,
            "POST",
            "/v1/machines/join",
            None,
            Some(&sample_join_req(
                "km-obs-1",
                "gpu-node-01",
                "pubKeyObs1",
                &tok.token,
                "192.168.77.88",
            )),
        )
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let joined: MachineJoinResponse = serde_json::from_str(&body).unwrap();

        // 3. Sync machine with ObserveSnapshot containing eBPF flows, GPU metrics, and blocked critical alert.
        let mut sync_req = sample_sync_req(
            "km-obs-1",
            &joined.machine_token,
            "gpu-node-01",
            "Kiri Linux 0.2.0",
            0,
            false,
            None,
        );
        sync_req.observe = Some(ObserveSnapshot {
            collected_epoch_secs: 1_750_000_100,
            ebpf_active: true,
            collector_mode: "ebpf-cgroup-skb+proc-net".into(),
            security_mode: "enforce".into(),
            host_metrics: HostMetricSample {
                epoch_secs: 1_750_000_100,
                load_1m: 1.5,
                load_5m: 1.2,
                load_15m: 0.9,
                mem_total_kib: 64_000_000,
                mem_used_kib: 24_000_000,
                mem_available_kib: 40_000_000,
                rx_bytes: 500_000,
                tx_bytes: 250_000,
                active_flows: 2,
                dropped_packets: 9,
                running_containers: 4,
                uptime_secs: 7200,
            },
            network_flows: vec![
                NetworkFlow {
                    src_ip: "100.88.0.10".into(),
                    src_port: 54321,
                    dst_ip: "100.88.0.20".into(),
                    dst_port: 6443,
                    proto: "tcp".into(),
                    direction: FlowDirection::Egress,
                    packets: 100,
                    bytes: 64_000,
                    dropped_packets: 0,
                    pid: 1400,
                    process_name: "k3s-agent".into(),
                    container_id: None,
                    verdict: FlowVerdict::Allow,
                    last_seen_epoch_secs: 1_750_000_100,
                },
                NetworkFlow {
                    src_ip: "100.88.0.10".into(),
                    src_port: 54322,
                    dst_ip: "100.88.0.20".into(),
                    dst_port: 6443,
                    proto: "tcp".into(),
                    direction: FlowDirection::Egress,
                    packets: 50,
                    bytes: 36_000,
                    dropped_packets: 9,
                    pid: 1400,
                    process_name: "k3s-agent".into(),
                    container_id: None,
                    verdict: FlowVerdict::Drop,
                    last_seen_epoch_secs: 1_750_000_105,
                },
            ],
            gpu_metrics: vec![GpuTelemetrySample {
                bdf: "0000:82:00.0".into(),
                vendor: "NVIDIA".into(),
                model: "H100 SXM5".into(),
                driver: "nvidia".into(),
                temp_celsius: Some(68.0),
                power_watts: Some(420.0),
                power_limit_watts: Some(700.0),
                vram_used_mib: Some(49_152),
                vram_total_mib: Some(81_920),
                utilization_pct: Some(92),
                fan_pct: Some(65),
            }],
            security_alerts: vec![RuntimeSecurityAlert {
                id: "alrt-crit-001".into(),
                epoch_secs: 1_750_000_102,
                machine_id: String::new(),
                hostname: String::new(),
                rule_id: "KIRI-SEC-001".into(),
                severity: AlertSeverity::Critical,
                action: SecurityAction::Blocked,
                syscall: "init_module".into(),
                pid: 9999,
                ppid: 1,
                uid: 0,
                comm: "insmod".into(),
                exe: "/sbin/insmod".into(),
                cmdline: "insmod evil.ko".into(),
                container_id: Some("ctr-rogue".into()),
                target_path: Some("/tmp/evil.ko".into()),
                detail: "Blocked unsigned kernel module load".into(),
                acknowledged: false,
            }],
            sec_enforced_blocks: 1,
        });

        let (st, body) = tls_json(a, fp, "POST", "/v1/machines/sync", None, Some(&sync_req)).unwrap();
        assert_eq!(st, 200, "sync observe snapshot: {body}");

        // 4. Verify all GET observe endpoints as Viewer (read-only allowed).
        let vtok = viewer.token.as_str();

        // 4a. GET /api/v1/observe/overview
        let (st, body) = tls_get(a, fp, "/api/v1/observe/overview", Some(vtok)).unwrap();
        assert_eq!(st, 200, "observe overview: {body}");
        let ov: ObserveOverviewResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(ov.total_machines, 1);
        assert_eq!(ov.ebpf_active_machines, 1);
        assert_eq!(ov.enforcing_machines, 1);
        assert_eq!(ov.active_flows, 2);
        assert_eq!(ov.dropped_packets, 9);
        assert_eq!(ov.total_gpus, 1);
        assert!((ov.total_gpu_power_watts - 420.0).abs() < 0.01);
        assert!((ov.avg_gpu_temp_celsius.unwrap() - 68.0).abs() < 0.01);
        assert_eq!(ov.total_vram_used_mib, 49_152);
        assert_eq!(ov.total_vram_total_mib, 81_920);
        assert_eq!(ov.open_alerts, 1);
        assert_eq!(ov.critical_alerts, 1);
        assert_eq!(ov.total_blocked_anomalies, 1);
        assert!(ov.total_audit_entries >= 4);

        // 4b. GET /api/v1/observe/metrics
        let (st, body) = tls_get(
            a,
            fp,
            "/api/v1/observe/metrics?machine=km-obs-1&since=1750000000&limit=10",
            Some(vtok),
        )
        .unwrap();
        assert_eq!(st, 200, "observe metrics: {body}");
        let metrics: ObserveMetricsResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(metrics.points.len(), 1);
        assert_eq!(metrics.points[0].hostname, "gpu-node-01");
        assert!(metrics.points[0].ebpf_active);
        assert_eq!(metrics.points[0].sample.mem_used_kib, 24_000_000);

        // 4c. GET /api/v1/observe/flows
        let (st, body) = tls_get(
            a,
            fp,
            "/api/v1/observe/flows?machine=km-obs-1&proto=tcp&q=k3s-agent",
            Some(vtok),
        )
        .unwrap();
        assert_eq!(st, 200, "observe flows: {body}");
        let flows: ObserveFlowsResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(flows.flows.len(), 2);
        assert_eq!(flows.edges.len(), 1);
        assert_eq!(flows.edges[0].packets, 150);
        assert_eq!(flows.edges[0].bytes, 100_000);
        assert_eq!(flows.edges[0].dropped_packets, 9);
        assert_eq!(flows.edges[0].verdict, FlowVerdict::Drop);
        assert_eq!(flows.total_dropped, 9);

        // 4d. GET /api/v1/observe/gpus
        let (st, body) = tls_get(a, fp, "/api/v1/observe/gpus?machine=gpu-node-01", Some(vtok)).unwrap();
        assert_eq!(st, 200, "observe gpus: {body}");
        let gpus: ObserveGpusResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(gpus.gpus.len(), 1);
        assert_eq!(gpus.history.len(), 1);
        assert_eq!(gpus.gpus[0].gpu.model, "H100 SXM5");

        // 4e. GET /api/v1/observe/alerts
        let (st, body) = tls_get(
            a,
            fp,
            "/api/v1/observe/alerts?severity=critical&rule=KIRI-SEC-001&unacked=true",
            Some(vtok),
        )
        .unwrap();
        assert_eq!(st, 200, "observe alerts: {body}");
        let alerts: ObserveAlertsResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(alerts.alerts.len(), 1);
        assert_eq!(alerts.alerts[0].id, "alrt-crit-001");
        assert_eq!(alerts.alerts[0].machine_id, "km-obs-1");
        assert_eq!(alerts.total_open, 1);
        assert_eq!(alerts.total_blocked, 1);

        // 5. RBAC on POST /api/v1/observe/alerts/{id}/ack: Viewer -> 403, Operator -> 404 (missing) / 200 (real).
        let (st, _) = tls_json::<serde_json::Value>(
            a,
            fp,
            "POST",
            "/api/v1/observe/alerts/alrt-crit-001/ack",
            Some(vtok),
            None,
        )
        .unwrap();
        assert_eq!(st, 403, "viewer must be forbidden from acking alerts");

        let otok = operator.token.as_str();
        let (st, _) = tls_json::<serde_json::Value>(
            a,
            fp,
            "POST",
            "/api/v1/observe/alerts/does-not-exist/ack",
            Some(otok),
            None,
        )
        .unwrap();
        assert_eq!(st, 404, "unknown alert ID must return 404");

        let (st, body) = tls_json::<serde_json::Value>(
            a,
            fp,
            "POST",
            "/api/v1/observe/alerts/alrt-crit-001/ack",
            Some(otok),
            None,
        )
        .unwrap();
        assert_eq!(st, 200, "operator ack alert: {body}");
        let ack_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(ack_json["ok"], true);
        assert_eq!(ack_json["id"], "alrt-crit-001");

        // Confirm alert is now acknowledged and open count dropped to 0.
        let (st, body) = tls_get(a, fp, "/api/v1/observe/alerts?unacked=true", Some(vtok)).unwrap();
        assert_eq!(st, 200);
        let unacked_after: ObserveAlertsResponse = serde_json::from_str(&body).unwrap();
        assert!(unacked_after.alerts.is_empty());
        assert_eq!(unacked_after.total_open, 0);

        // 6. GET /api/v1/observe/audit returns BOTH Fleet control-plane and Security alert entries.
        let (st, body) = tls_get(a, fp, "/api/v1/observe/audit?limit=50", Some(vtok)).unwrap();
        assert_eq!(st, 200, "observe unified audit: {body}");
        let audit: UnifiedAuditSearchResponse = serde_json::from_str(&body).unwrap();
        assert!(audit.entries.iter().any(|e| e.source == "security" && e.id == "alrt-crit-001"));
        assert!(
            audit
                .entries
                .iter()
                .any(|e| e.source == "fleet" && e.action == "observe.alert.ack" && e.actor == "obs-operator")
        );
        assert!(audit.entries.iter().any(|e| e.source == "fleet" && e.action == "JOIN"));

        // Verify URL-decoded query string (`+` and `%20`) + source/severity filters on unified audit.
        let (st, body) = tls_get(
            a,
            fp,
            "/api/v1/observe/audit?source=security&severity=critical&q=unsigned+kernel%20module",
            Some(vtok),
        )
        .unwrap();
        assert_eq!(st, 200, "filtered unified audit: {body}");
        let filtered_audit: UnifiedAuditSearchResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(filtered_audit.total_matched, 1);
        assert_eq!(filtered_audit.entries[0].id, "alrt-crit-001");
    }
}
