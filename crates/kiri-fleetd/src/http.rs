//! Minimal, zero-dependency HTTP/1.1 server for `kiri-fleetd` over rustls TLS
//! (and optional plain local preview listener).

use crate::console_api::{
    BootProfileRequest, CloneVmRequest, CreateEtcdSnapshotRequest, CreateVmBackupRequest, CreateVmRequest,
    CreateVmSnapshotRequest,
    IngestMachineLogsRequest, MachineActionRequest, MachineTelemetryIngest,
    PutMachineConfigRequest, RestoreEtcdSnapshotRequest, UpdateVmRequest, VmActionRequest,
};
use crate::commands::{SyncCommandResults, SyncResponseWithCommands};
use crate::{netboot, vm_console};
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
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Chunk size used when streaming OS release bundles (never buffered whole in memory).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

const CONSOLE_HTML: &str = include_str!("../assets/fleet-console.html");

const CONSOLE_CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'";

include!(concat!(env!("OUT_DIR"), "/embedded_web.rs"));

/// Runtime HTTP/HTTPS server configuration for `kiri-fleetd`.
#[derive(Debug, Clone, Default)]
pub struct HttpServerConfig {
    /// Optional directory containing a built static web bundle (e.g. `web/dist`).
    /// When set, overrides compile-time embedded web assets.
    pub web_dir: Option<PathBuf>,
}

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

/// Unauthenticated `/api/v1/*` request context passed to an external [`FleetExtension`]
/// before bearer/cookie authentication (e.g. first-boot setup claim or session login).
#[derive(Debug)]
pub struct PublicExtensionRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HashMap<String, String>,
    pub body: &'a [u8],
    pub remote_ip: Option<&'a str>,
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

    /// Optional handler for unauthenticated `/api/v1/*` routes (e.g. first-boot setup claim
    /// or cookie session login) invoked before bearer/cookie authentication.
    fn handle_public_api(
        &self,
        _store: &FleetStore,
        _req: &PublicExtensionRequest<'_>,
    ) -> Option<HttpResponse> {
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
pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Vec<u8>,
}

#[derive(Debug)]
pub struct HttpResponse {
    status: u16,
    content_type: &'static str,
    extra_headers: Vec<(String, String)>,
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
            extra_headers: vec![("Cache-Control".into(), "no-store".into())],
            body,
            stream: None,
        }
    }

    pub fn error(status: u16, message: impl Into<String>) -> Self {
        let mut resp = Self::json(status, &serde_json::json!({ "error": message.into() }));
        if status == 401 {
            resp.extra_headers
                .push(("WWW-Authenticate".into(), "Bearer realm=\"kiri-fleetd\"".into()));
        }
        resp
    }

    pub fn text(status: u16, content_type: &'static str, text: String) -> Self {
        Self {
            status,
            content_type,
            extra_headers: vec![("Cache-Control".into(), "no-store".into())],
            body: text.into_bytes(),
            stream: None,
        }
    }

    /// Appends a response header (rejecting any CR/LF characters to prevent header injection).
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        let value = value.into();
        if !name.contains(['\r', '\n']) && !value.contains(['\r', '\n']) {
            self.extra_headers.push((name, value));
        }
        self
    }

    /// Returns the HTTP status code of this response.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Returns the first header value matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns the response body bytes.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// A streamed `200 OK` file download with an exact `Content-Length`.
    fn file(file: std::fs::File, len: u64, content_type: &'static str) -> Self {
        Self {
            status: 200,
            content_type,
            extra_headers: vec![("Cache-Control".into(), "no-store".into())],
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
    serve_tls_with_config(listener, store, None, HttpServerConfig::default());
}

/// Runs the strict-TLS accept loop with an optional external [`FleetExtension`].
pub fn serve_tls_with_extension(
    listener: TcpListener,
    store: Arc<FleetStore>,
    ext: Option<Arc<dyn FleetExtension>>,
) {
    serve_tls_with_config(listener, store, ext, HttpServerConfig::default());
}

/// Runs the strict-TLS accept loop with an optional [`FleetExtension`] and [`HttpServerConfig`].
pub fn serve_tls_with_config(
    listener: TcpListener,
    store: Arc<FleetStore>,
    ext: Option<Arc<dyn FleetExtension>>,
    config: HttpServerConfig,
) {
    let config = Arc::new(config);
    for incoming in listener.incoming() {
        let Ok(tcp) = incoming else {
            continue;
        };
        let store = Arc::clone(&store);
        let ext = ext.clone();
        let config = Arc::clone(&config);
        std::thread::spawn(move || {
            let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
            let remote_ip = tcp.peer_addr().ok().map(|a| a.ip().to_string());
            let Ok(conn) = ServerConnection::new(store.tls_server_config()) else {
                return;
            };
            let mut tls_stream = StreamOwned::new(conn, tcp);
            handle_stream_with_config(&mut tls_stream, &store, remote_ip, ext.as_deref(), &config);
            tls_stream.conn.send_close_notify();
            let _ = tls_stream.conn.write_tls(&mut tls_stream.sock);
            let _ = tls_stream.sock.flush();
        });
    }
}

/// Runs an optional plain-HTTP accept loop (ONLY when the operator explicitly passes `--http-listen`).
pub fn serve_plain_http(listener: TcpListener, store: Arc<FleetStore>) {
    serve_plain_http_with_config(listener, store, None, HttpServerConfig::default());
}

/// Runs an optional plain-HTTP accept loop with an optional external [`FleetExtension`].
pub fn serve_plain_http_with_extension(
    listener: TcpListener,
    store: Arc<FleetStore>,
    ext: Option<Arc<dyn FleetExtension>>,
) {
    serve_plain_http_with_config(listener, store, ext, HttpServerConfig::default());
}

/// Runs an optional plain-HTTP accept loop with an optional [`FleetExtension`] and [`HttpServerConfig`].
pub fn serve_plain_http_with_config(
    listener: TcpListener,
    store: Arc<FleetStore>,
    ext: Option<Arc<dyn FleetExtension>>,
    config: HttpServerConfig,
) {
    let config = Arc::new(config);
    for incoming in listener.incoming() {
        let Ok(mut tcp) = incoming else {
            continue;
        };
        let store = Arc::clone(&store);
        let ext = ext.clone();
        let config = Arc::clone(&config);
        std::thread::spawn(move || {
            let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
            let remote_ip = tcp.peer_addr().ok().map(|a| a.ip().to_string());
            handle_stream_with_config(&mut tcp, &store, remote_ip, ext.as_deref(), &config);
        });
    }
}

/// Handles a single HTTP/1.1 request/response exchange on any `Read + Write` stream.
pub fn handle_connection<S: Read + Write>(
    stream: &mut S,
    store: &FleetStore,
    remote_ip: Option<String>,
) {
    handle_connection_with_config(stream, store, remote_ip, None, &HttpServerConfig::default());
}

/// Handles a single HTTP/1.1 request/response or upgrade exchange on an [`ExtensionStream`].
pub fn handle_stream_with_extension<S: ExtensionStream>(
    stream: &mut S,
    store: &FleetStore,
    remote_ip: Option<String>,
    ext: Option<&dyn FleetExtension>,
) {
    handle_stream_with_config(stream, store, remote_ip, ext, &HttpServerConfig::default());
}

/// Handles a single HTTP/1.1 request/response or upgrade exchange with an optional
/// [`FleetExtension`] and [`HttpServerConfig`].
pub fn handle_stream_with_config<S: ExtensionStream>(
    stream: &mut S,
    store: &FleetStore,
    remote_ip: Option<String>,
    ext: Option<&dyn FleetExtension>,
    config: &HttpServerConfig,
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
    let response = dispatch(store, &req, remote_ip, ext, config);
    let _ = response.write_to(stream);
}

/// Handles a single HTTP/1.1 request/response exchange with an optional [`FleetExtension`].
pub fn handle_connection_with_extension<S: Read + Write>(
    stream: &mut S,
    store: &FleetStore,
    remote_ip: Option<String>,
    ext: Option<&dyn FleetExtension>,
) {
    handle_connection_with_config(stream, store, remote_ip, ext, &HttpServerConfig::default());
}

/// Handles a single HTTP/1.1 request/response exchange with an optional [`FleetExtension`]
/// and [`HttpServerConfig`].
pub fn handle_connection_with_config<S: Read + Write>(
    stream: &mut S,
    store: &FleetStore,
    remote_ip: Option<String>,
    ext: Option<&dyn FleetExtension>,
    config: &HttpServerConfig,
) {
    let response = match read_request(stream) {
        Ok(Some(req)) => dispatch(store, &req, remote_ip, ext, config),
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
    config: &HttpServerConfig,
) -> HttpResponse {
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
        let machine_id = body.machine_id.clone();
        let uptime_secs = body.status.telemetry.uptime_secs;
        let sync = match store.sync_machine(body, remote_ip) {
            Ok(resp) => resp,
            Err((status, msg)) => return HttpResponse::error(status, msg),
        };
        // An approved 200 acknowledges every submitted result. Reject malformed reports
        // and persistence failures so the agent retains its command log for retry.
        let SyncCommandResults {
            command_results: results,
            vm_states,
        } = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error(400, format!("invalid command results: {e}")),
        };
        let pending_commands = if !sync.approved || sync.revoked {
            Vec::new()
        } else {
            let pending = match store.sync_commands(&machine_id, results, uptime_secs) {
                Ok(pending) => pending,
                Err((status, msg)) => return HttpResponse::error(status, msg),
            };
            if let Err(e) = store.reconcile_vm_states(&machine_id, &vm_states) {
                return HttpResponse::error(500, format!("failed to persist VM states: {e}"));
            }
            pending
        };
        return HttpResponse::json(200, &SyncResponseWithCommands { sync, pending_commands });
    }

    // Kernel and initramfs of the staged release, at the paths of the netboot listener.
    // Public like that listener: machines have no identity yet, and the files hold no secrets.
    if let Some((arch, file)) = netboot::boot_asset_for_path(&req.path) {
        if req.method != "GET" && req.method != "HEAD" {
            return HttpResponse::error(405, "method not allowed");
        }
        return match store.boot_asset(arch, file) {
            Ok(bytes) => HttpResponse {
                status: 200,
                content_type: "application/octet-stream",
                extra_headers: vec![("Cache-Control".into(), "no-store".into())],
                body: if req.method == "HEAD" { Vec::new() } else { bytes },
                stream: None,
            },
            Err(e) => HttpResponse::error(404, e),
        };
    }

    // Opened from a link with a single-use ticket, so there is no bearer token to check.
    if let Some(vm_id) = req.path.strip_prefix("/console/").filter(|id| !id.is_empty() && !id.contains('/')) {
        // Only GET uses a ticket up: link previews often send HEAD first.
        if req.method != "GET" {
            return HttpResponse::error(405, "method not allowed").with_header("Allow", "GET");
        }
        let params = parse_query_params(&req.query);
        let viewer = std::env::var("KIRI_VIEWER_URL").ok();
        return vm_console::respond(
            store,
            &percent_decode(vm_id),
            query_opt(&params, "ticket").unwrap_or_default(),
            viewer.as_deref(),
        );
    }

    // Machine-authenticated Kiri Stacks worker sync.
    if req.path == "/v1/stacks/worker/sync" {
        return crate::stacks_http::dispatch_stacks_worker_sync(store, req, bearer_token(req));
    }

    // OS release artifacts (authenticated machine or operator/admin bearer token).
    if let Some(rest) = req.path.strip_prefix("/v1/releases/") {
        return dispatch_release(store, req, rest);
    }

    // Admin API (`/api/v1/*`): allow extension public routes (e.g. first-boot setup claim),
    // otherwise require a valid `Authorization: Bearer <token>` or `kiri_session` cookie.
    if let Some(rest) = req.path.strip_prefix("/api/v1/") {
        if let Some(ext) = ext {
            let pub_req = PublicExtensionRequest {
                method: req.method.as_str(),
                path: rest,
                query: req.query.as_str(),
                headers: &req.headers,
                body: &req.body,
                remote_ip: remote_ip.as_deref(),
            };
            if let Some(resp) = ext.handle_public_api(store, &pub_req) {
                return resp;
            }
        }
        let principal = authenticate(store, req).or_else(|| authenticate_machine_ingest(store, req, rest));
        let Some(principal) = principal else {
            return HttpResponse::error(401, "unauthorized: valid Bearer API token required");
        };
        return dispatch_admin(store, req, rest, &principal, ext);
    }

    dispatch_web(store, req, ext, config)
}

fn dispatch_web(
    store: &FleetStore,
    req: &HttpRequest,
    ext: Option<&dyn FleetExtension>,
    config: &HttpServerConfig,
) -> HttpResponse {
    let is_root = req.path == "/" || req.path == "/index.html";
    if req.method != "GET" && req.method != "HEAD" {
        return if is_root {
            HttpResponse::error(405, "method not allowed")
        } else {
            HttpResponse::error(404, "not found")
        };
    }

    let is_head = req.method == "HEAD";

    // Preserve FleetExtension console_html() overrides when --web-dir is not set.
    if config.web_dir.is_none()
        && let Some(template) = ext.and_then(|e| e.console_html())
    {
        return if is_root {
            console_html_response(store, template, is_head)
        } else {
            HttpResponse::error(404, "not found")
        };
    }

    // 1. Runtime --web-dir <path> static bundle (with strict canonical path confinement).
    if let Some(web_dir) = config.web_dir.as_deref() {
        return serve_web_dir(store, &req.path, is_head, web_dir);
    }

    // 2. Compile-time embedded web/dist/ bundle (when built and non-empty).
    if let Some(resp) = serve_embedded_web(store, &req.path, is_head, EMBEDDED_WEB_FILES) {
        return resp;
    }

    // 3. Fallback to legacy single-file CONSOLE_HTML.
    if is_root {
        return console_html_response(store, CONSOLE_HTML, is_head);
    }

    HttpResponse::error(404, "not found")
}

fn console_html_response(store: &FleetStore, template: &str, is_head: bool) -> HttpResponse {
    let controller_json =
        serde_json::to_string(store.controller_url()).unwrap_or_else(|_| "\"\"".into());
    let ca_fp_json =
        serde_json::to_string(store.ca_fingerprint()).unwrap_or_else(|_| "\"\"".into());
    let html = template
        .replace("__KIRI_CONTROLLER_URL__", &controller_json)
        .replace("__KIRI_CA_FINGERPRINT__", &ca_fp_json);
    let mut resp = HttpResponse::text(200, "text/html; charset=utf-8", html);
    resp.extra_headers.extend([
        ("X-Frame-Options".into(), "DENY".into()),
        ("X-Content-Type-Options".into(), "nosniff".into()),
        ("Referrer-Policy".into(), "no-referrer".into()),
        ("Content-Security-Policy".into(), CONSOLE_CSP.into()),
    ]);
    if is_head {
        resp.body.clear();
    }
    resp
}

fn normalize_static_rel_path(raw_path: &str) -> Result<String, ()> {
    if !raw_path.starts_with('/') || raw_path.contains('\0') || raw_path.contains('\\') {
        return Err(());
    }
    let decoded = percent_decode(raw_path);
    if !decoded.starts_with('/') || decoded.contains('\0') || decoded.contains('\\') {
        return Err(());
    }
    let stripped = &decoded[1..];
    if stripped.is_empty() {
        return Ok(String::new());
    }
    let trimmed = stripped.strip_suffix('/').unwrap_or(stripped);
    if trimmed.is_empty() {
        return Err(());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(());
        }
        let mut comps = Path::new(seg).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => parts.push(seg),
            _ => return Err(()),
        }
    }
    Ok(parts.join("/"))
}

fn is_reserved_server_prefix(rel_path: &str) -> bool {
    let first = rel_path.split('/').next().unwrap_or("");
    matches!(first, "api" | "netboot" | "console" | "v1")
}

fn is_assets_path(rel_path: &str) -> bool {
    rel_path == "assets" || rel_path.starts_with("assets/")
}

fn static_content_type(rel_path: &str) -> &'static str {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("png") => "image/png",
        Some("json") => "application/json",
        Some("ico") => "image/x-icon",
        Some("webp") => "image/webp",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

fn static_cache_control(rel_path: &str) -> &'static str {
    if rel_path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    }
}

fn serve_web_dir(store: &FleetStore, raw_path: &str, is_head: bool, web_dir: &Path) -> HttpResponse {
    let Ok(rel_path) = normalize_static_rel_path(raw_path) else {
        return HttpResponse::error(404, "not found");
    };
    if is_reserved_server_prefix(&rel_path) {
        return HttpResponse::error(404, "not found");
    }
    let Ok(canon_root) = std::fs::canonicalize(web_dir) else {
        return HttpResponse::error(404, "not found");
    };
    if !canon_root.is_dir() {
        return HttpResponse::error(404, "not found");
    }

    if rel_path.is_empty() || rel_path == "index.html" {
        return serve_web_dir_index(store, &canon_root, is_head);
    }

    let candidate = canon_root.join(&rel_path);
    if std::fs::symlink_metadata(&candidate).is_ok() {
        let Ok(canon_file) = std::fs::canonicalize(&candidate) else {
            return HttpResponse::error(404, "not found");
        };
        if !canon_file.starts_with(&canon_root) {
            return HttpResponse::error(404, "not found");
        }
        if canon_file.is_file() {
            let content_type = static_content_type(&rel_path);
            if content_type == "text/html; charset=utf-8" {
                let Ok(html) = std::fs::read_to_string(&canon_file) else {
                    return HttpResponse::error(404, "not found");
                };
                return console_html_response(store, &html, is_head);
            }
            return serve_static_file(
                &canon_file,
                content_type,
                static_cache_control(&rel_path),
                is_head,
            );
        }
        if is_assets_path(&rel_path) {
            return HttpResponse::error(404, "not found");
        }
    } else if is_assets_path(&rel_path) {
        return HttpResponse::error(404, "not found");
    }

    serve_web_dir_index(store, &canon_root, is_head)
}

fn serve_web_dir_index(store: &FleetStore, canon_root: &Path, is_head: bool) -> HttpResponse {
    let index_path = canon_root.join("index.html");
    let Ok(canon_index) = std::fs::canonicalize(&index_path) else {
        return HttpResponse::error(404, "not found");
    };
    if !canon_index.starts_with(canon_root) || !canon_index.is_file() {
        return HttpResponse::error(404, "not found");
    }
    let Ok(html) = std::fs::read_to_string(&canon_index) else {
        return HttpResponse::error(404, "not found");
    };
    console_html_response(store, &html, is_head)
}

fn serve_static_file(
    path: &Path,
    content_type: &'static str,
    cache_control: &'static str,
    is_head: bool,
) -> HttpResponse {
    let Ok(file) = std::fs::File::open(path) else {
        return HttpResponse::error(404, "not found");
    };
    let Ok(meta) = file.metadata() else {
        return HttpResponse::error(500, "failed to stat static asset");
    };
    if !meta.is_file() {
        return HttpResponse::error(404, "not found");
    }
    HttpResponse {
        status: 200,
        content_type,
        extra_headers: vec![
            ("Cache-Control".into(), cache_control.into()),
            ("X-Content-Type-Options".into(), "nosniff".into()),
        ],
        body: Vec::new(),
        stream: if is_head { None } else { Some((file, meta.len())) },
    }
}

fn serve_embedded_web(
    store: &FleetStore,
    raw_path: &str,
    is_head: bool,
    files: &[(&str, &[u8])],
) -> Option<HttpResponse> {
    if files.is_empty() {
        return None;
    }
    let Ok(rel_path) = normalize_static_rel_path(raw_path) else {
        return Some(HttpResponse::error(404, "not found"));
    };
    if is_reserved_server_prefix(&rel_path) {
        return Some(HttpResponse::error(404, "not found"));
    }

    let lookup = |name: &str| files.iter().find(|(p, _)| *p == name).map(|(_, b)| *b);

    if rel_path.is_empty() || rel_path == "index.html" {
        return Some(
            match lookup("index.html").and_then(|b| std::str::from_utf8(b).ok()) {
                Some(html) => console_html_response(store, html, is_head),
                None => HttpResponse::error(404, "not found"),
            },
        );
    }

    if let Some(bytes) = lookup(&rel_path) {
        let content_type = static_content_type(&rel_path);
        if content_type == "text/html; charset=utf-8" {
            return Some(match std::str::from_utf8(bytes) {
                Ok(html) => console_html_response(store, html, is_head),
                Err(_) => HttpResponse::error(500, "embedded HTML is not valid UTF-8"),
            });
        }
        return Some(HttpResponse {
            status: 200,
            content_type,
            extra_headers: vec![
                ("Cache-Control".into(), static_cache_control(&rel_path).into()),
                ("X-Content-Type-Options".into(), "nosniff".into()),
            ],
            body: if is_head { Vec::new() } else { bytes.to_vec() },
            stream: None,
        });
    }

    if is_assets_path(&rel_path) {
        return Some(HttpResponse::error(404, "not found"));
    }

    Some(
        match lookup("index.html").and_then(|b| std::str::from_utf8(b).ok()) {
            Some(html) => console_html_response(store, html, is_head),
            None => HttpResponse::error(404, "not found"),
        },
    )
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

fn cookie_token<'a>(req: &'a HttpRequest, name: &str) -> Option<&'a str> {
    let raw = req.headers.get("cookie")?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == name
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

/// Resolves the request's bearer token or `kiri_session` cookie to the root admin or a Team RBAC user.
fn authenticate(store: &FleetStore, req: &HttpRequest) -> Option<Principal> {
    let token = bearer_token(req).or_else(|| cookie_token(req, "kiri_session"))?;
    store.authenticate_bearer(token)
}

/// Allows enrolled machine agents to push telemetry or logs directly to their own
/// `/api/v1/machines/{id}/telemetry` or `/api/v1/machines/{id}/logs` endpoint.
fn authenticate_machine_ingest(
    store: &FleetStore,
    req: &HttpRequest,
    rest: &str,
) -> Option<Principal> {
    if req.method != "POST" {
        return None;
    }
    let segs: Vec<String> = rest
        .trim_end_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(percent_decode)
        .collect();
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let ["machines", target_id, endpoint] = seg_refs.as_slice() else {
        return None;
    };
    if *endpoint != "telemetry" && *endpoint != "logs" {
        return None;
    }
    let hdr_id = req
        .headers
        .get("x-kiri-machine-id")
        .or_else(|| req.headers.get("x-machine-id"))?;
    if hdr_id != target_id {
        return None;
    }
    let token = bearer_token(req)?;
    if store.verify_machine_credentials(hdr_id, token) {
        Some(Principal {
            name: format!("agent:{hdr_id}"),
            role: TeamRole::Operator,
        })
    } else {
        None
    }
}

/// Resolves an optional principal for WebSocket upgrade requests from either
/// `Authorization: Bearer <token>`, a `Sec-WebSocket-Protocol` bearer token,
/// or a `kiri_session` cookie.
fn authenticate_upgrade(store: &FleetStore, req: &HttpRequest) -> Option<Principal> {
    let token = bearer_token(req)
        .or_else(|| ws_protocol_bearer_token(req))
        .or_else(|| cookie_token(req, "kiri_session"))?;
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
    if segs.first() == Some(&"users")
        || (method == "POST"
            && matches!(
                segs,
                ["clusters", _, "restore"] | ["clusters", _, "etcd", "restore"]
            ))
    {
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

    if let Some(resp) = crate::stacks_http::dispatch_stacks_admin(store, req, &seg_refs, principal)
    {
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
        ("GET", ["machines", id, "telemetry"]) => match store.get_machine_telemetry(id) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["machines", id, "telemetry"]) => {
            let body: MachineTelemetryIngest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid telemetry payload: {e}"));
                }
            };
            match store.ingest_machine_telemetry(id, body) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("POST", ["machines", id, "actions"]) => {
            let body: MachineActionRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid machine action payload: {e}"));
                }
            };
            match store.execute_machine_action(id, body, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("GET", ["machines", id, "config"]) => match store.get_machine_declarative_config(id) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("PUT", ["machines", id, "config"]) => {
            let body: PutMachineConfigRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid config payload: {e}"));
                }
            };
            match store.put_machine_declarative_config(id, body, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("POST", ["machines", id, "config", "diff"]) => {
            let raw_val: serde_json::Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid config payload: {e}"));
                }
            };
            if let Some(yaml) = raw_val
                .get("configYaml")
                .or_else(|| raw_val.get("config_yaml"))
                .and_then(serde_json::Value::as_str)
            {
                match store.diff_machine_declarative_config(id, yaml) {
                    Ok(resp) => HttpResponse::json(200, &resp),
                    Err((s, m)) => HttpResponse::error(s, m),
                }
            } else {
                let body: PushMachineConfigRequest = match serde_json::from_value(raw_val) {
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
        ("GET", ["machines", id, "logs"]) => {
            let params = parse_query_params(&req.query);
            let unit = query_opt(&params, "unit");
            let limit = match query_usize(&params, "limit", 200, 2_000) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let lines = match store.query_machine_logs(id, unit, limit) {
                Ok(v) => v,
                Err((s, m)) => return HttpResponse::error(s, m),
            };
            match store.get_machine_logs(id) {
                Ok(streams) => HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "machine_id": id,
                        "machineId": id,
                        "streams": streams,
                        "lines": lines,
                    }),
                ),
                Err((404, _)) if !lines.is_empty() => HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "machine_id": id,
                        "machineId": id,
                        "streams": {},
                        "lines": lines,
                    }),
                ),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("POST", ["machines", id, "logs"]) => {
            let body: IngestMachineLogsRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid logs payload: {e}")),
            };
            match store.ingest_machine_logs(id, body) {
                Ok(entries) => HttpResponse::json(
                    201,
                    &serde_json::json!({
                        "machineId": id,
                        "inserted": entries.len(),
                        "entries": entries,
                    }),
                ),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("GET", ["machines", id, "logs", "stream"]) => {
            let params = parse_query_params(&req.query);
            let unit = query_opt(&params, "unit");
            let limit = match query_usize(&params, "limit", 100, 1_000) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match store.format_machine_logs_sse(id, unit, limit) {
                Ok(sse) => HttpResponse::text(200, "text/event-stream; charset=utf-8", sse)
                    .with_header("X-Accel-Buffering", "no"),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }

        // Container registry search proxy (for the Fleet Console image picker)
        ("GET", ["registries", "search"]) => {
            let params = parse_query_params(&req.query);
            let q = query_opt(&params, "q").unwrap_or("");
            HttpResponse::json(200, &crate::console_api::search_docker_hub(q))
        }

        // Hypervisor VMs, snapshots, and Kiri Viewer console tickets
        ("GET", ["vms"]) => match store.list_vms() {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["vms"]) => {
            let body: CreateVmRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid VM payload: {e}")),
            };
            match store.create_vm(body, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("GET", ["vms", id]) => match store.get_vm(id) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("PATCH", ["vms", id]) => {
            let body: UpdateVmRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid VM payload: {e}")),
            };
            match store.update_vm(id, body, actor) {
                Ok((resp, queued)) => HttpResponse::json(if queued { 202 } else { 200 }, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("POST", ["vms", id, "clone"]) => {
            let body: CloneVmRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid clone payload: {e}")),
            };
            match store.clone_vm(id, body, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("GET", ["vms", id, "backups"]) => match store.list_vm_backups(id) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["vms", id, "backups"]) => {
            let body = if req.body.is_empty() {
                CreateVmBackupRequest::default()
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::error(400, format!("invalid backup payload: {e}")),
                }
            };
            match store.create_vm_backup(id, body, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("POST", ["vms", id, "backups", backup_id, "restore"]) => {
            match store.restore_vm_backup(id, backup_id, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("DELETE", ["vms", id, "backups", backup_id]) => match store.delete_vm_backup(id, backup_id, actor) {
            Ok(resp) => HttpResponse::json(202, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("DELETE", ["vms", id]) => match store.delete_vm(id, actor) {
            Ok(resp) => HttpResponse::json(if resp.status == "deleted" { 200 } else { 202 }, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["vms", id, "actions"]) => {
            let body: VmActionRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid VM action payload: {e}"));
                }
            };
            match store.execute_vm_action(id, body, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("GET", ["vms", id, "snapshots"]) => match store.list_vm_snapshots(id) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["vms", id, "snapshots"]) => {
            let body: CreateVmSnapshotRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid snapshot payload: {e}"));
                }
            };
            match store.create_vm_snapshot(id, body, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("DELETE", ["vms", id, "snapshots", snap_id]) => {
            match store.delete_vm_snapshot(id, snap_id, actor) {
                Ok(resp) => HttpResponse::json(if resp.status == "deleted" { 200 } else { 202 }, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("POST", ["vms", id, "console-ticket"]) => {
            match store.issue_vm_console_ticket(id, actor) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }

        // mTLS certificate inventory & rotation
        ("GET", ["certificates"]) => match store.list_certificates() {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["certificates", id, "rotate"]) => match store.rotate_certificate(id, actor) {
            Ok(resp) => HttpResponse::json(if resp.status == "active" { 200 } else { 202 }, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },

        // ISO / PXE boot profile builder
        ("POST", ["enrollment", "boot-profile"]) => {
            let body: BootProfileRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid boot profile payload: {e}"));
                }
            };
            match store.build_boot_profile(body) {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }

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
        ("GET", ["clusters", id, "etcd", "snapshots"]) => match store.list_etcd_snapshots(id) {
            Ok(resp) => HttpResponse::json(200, &resp),
            Err((s, m)) => HttpResponse::error(s, m),
        },
        ("POST", ["clusters", id, "etcd", "snapshots"]) => {
            let body: CreateEtcdSnapshotRequest = if req.body.is_empty() {
                CreateEtcdSnapshotRequest::default()
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return HttpResponse::error(
                            400,
                            format!("invalid etcd snapshot payload: {e}"),
                        );
                    }
                }
            };
            match store.create_etcd_snapshot(id, body, actor) {
                Ok(resp) => HttpResponse::json(202, &resp),
                Err((s, m)) => HttpResponse::error(s, m),
            }
        }
        ("POST", ["clusters", id, "etcd", "restore"]) => {
            let body: RestoreEtcdSnapshotRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid etcd restore payload: {e}"));
                }
            };
            match store.restore_etcd_snapshot(id, body, actor) {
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

pub(crate) fn parse_query_params(query: &str) -> HashMap<String, String> {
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
        202 => "Accepted",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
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
            head.contains(&format!("Content-Security-Policy: {CONSOLE_CSP}")),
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

    use crate::commands::{CommandKind, NODE_API_PORT, QUEUE_TTL_SECS, RUN_TTL_SECS};
    use kiri_node_proto::{Request, Response, read_frame, write_frame};
    use serde_json::{Value, json};
    use std::time::Instant;

    impl TestTlsServer {
        fn api(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
            let payload = (!body.is_null()).then_some(&body);
            let path = format!("/api/v1/{path}");
            let (st, text) =
                tls_json(self.addr, &self.ca_fp, method, &path, Some(&self.admin_token), payload).unwrap();
            (st, serde_json::from_str(&text).unwrap_or(Value::String(text)))
        }

        fn get(&self, path: &str) -> Value {
            let (st, v) = self.api("GET", path, Value::Null);
            assert_eq!(st, 200, "GET {path}: {v}");
            v
        }

        /// Enrolls a machine whose node API is on 127.0.0.1.
        fn join(&self, id: &str, auto_approve: bool) -> MachineJoinResponse {
            let (st, tok) = self.api("POST", "tokens", json!({ "label": id, "auto_approve": auto_approve }));
            assert_eq!(st, 201);
            let req = sample_join_req(id, id, &format!("wg_{id}"), tok["token"].as_str().unwrap(), "127.0.0.1");
            let (st, body) =
                tls_json(self.addr, &self.ca_fp, "POST", "/v1/machines/join", None, Some(&req)).unwrap();
            assert_eq!(st, 200, "join: {body}");
            serde_json::from_str(&body).unwrap()
        }

        /// One agent check-in, with `extra` fields on top of what today's agent sends.
        fn sync(&self, id: &str, machine_token: &str, uptime: u64, extra: Value) -> Value {
            let mut req = sample_sync_req(id, machine_token, id, "Kiri Linux 0.3.0", 0, false, None);
            req.lan_ip = Some("127.0.0.1".into());
            req.status.telemetry.uptime_secs = uptime;
            let mut req = serde_json::to_value(&req).unwrap();
            for (k, v) in extra.as_object().into_iter().flatten() {
                req[k] = v.clone();
            }
            let (st, body) =
                tls_json(self.addr, &self.ca_fp, "POST", "/v1/machines/sync", None, Some(&req)).unwrap();
            assert_eq!(st, 200, "sync: {body}");
            // The answer must stay readable for agents that know nothing of commands.
            serde_json::from_str::<MachineSyncResponse>(&body).unwrap();
            serde_json::from_str(&body).unwrap()
        }

        /// Acknowledges the only pending command of this check-in as `status`, and returns it.
        fn ack(&self, id: &str, machine_token: &str, status: &str, extra: Value) -> Value {
            let resp = self.sync(id, machine_token, 500, Value::Null);
            let pending = resp["pending_commands"].as_array().cloned().unwrap_or_default();
            assert_eq!(pending.len(), 1, "{resp}");
            let mut result = json!({ "id": pending[0]["id"], "status": status });
            for (k, v) in extra.as_object().into_iter().flatten() {
                result[k] = v.clone();
            }
            self.sync(id, machine_token, 500, json!({ "command_results": [result] }));
            pending[0].clone()
        }

        /// Moves the clock of every open command back.
        fn age_commands(&self, secs: u64) {
            for c in self.store.lock_state().commands.iter_mut() {
                c.created_at -= secs;
                c.started_at = c.started_at.map(|t| t - secs);
            }
        }
    }

    fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
        let start = Instant::now();
        while !ready() {
            assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A node API with the certificate the machine got when it joined, like `kiri-initd` serves.
    /// Returns its port and the requests it received.
    fn fake_node_api(joined: &MachineJoinResponse) -> (u16, Arc<std::sync::Mutex<Vec<Request>>>) {
        let config = tls::server_config_from_pem(
            &joined.ca_cert_pem,
            &joined.node_cert_pem,
            &joined.node_key_pem,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let conn = ServerConnection::new(config.clone()).unwrap();
                let mut tls_stream = StreamOwned::new(conn, tcp);
                let Ok(req) = read_frame::<_, Request>(&mut tls_stream) else { continue };
                assert_eq!(
                    tls_stream.conn.peer_certificates().and_then(tls::extract_client_role),
                    Some(ClientRole::Admin)
                );
                let resp = match &req {
                    Request::Reboot => Response::Rebooting,
                    Request::Rollback => {
                        Response::RolledBack { active_slot: Slot::B, image: "Kiri Linux 0.2.9".into() }
                    }
                    Request::RotateCerts { .. } => Response::CertsRotated,
                    _ => Response::Error { message: "not in this test".into() },
                };
                log.lock().unwrap().push(req);
                let _ = write_frame(&mut tls_stream, &resp);
            }
        });
        (port, seen)
    }

    #[test]
    fn node_actions_stay_queued_until_the_agent_confirms() {
        let srv = TestTlsServer::start("node-actions");
        let joined = srv.join("km-act", true);
        let tok = joined.machine_token.as_str();

        // Agent telemetry still works with the machine's own token.
        let payload = serde_json::to_vec(&json!({
            "cpuPct": 42.5, "memUsedMb": 4096, "memTotalMb": 16384, "slotActive": "A",
            "tpmStatus": "measured", "nics": [{ "name": "eth0" }]
        }))
        .unwrap();
        let (st, _, body) = tls_request_full(
            srv.addr, &srv.ca_fp, "POST", "/api/v1/machines/km-act/telemetry",
            Some(&format!("Bearer {tok}")), &[("X-Kiri-Machine-Id", "km-act")], Some(&payload),
        )
        .unwrap();
        assert_eq!(st, 200, "{body}");

        let act = |action: &str| srv.api("POST", "machines/km-act/actions", json!({ "action": action }));
        let telemetry = || srv.get("machines/km-act/telemetry");

        let (st, queued) = act("cordon");
        assert_eq!(st, 202, "{queued}");
        assert_eq!(queued["status"], "queued");
        assert_eq!(queued["cordoned"], false, "nothing changes before the node confirms");
        assert_eq!(act("cordon").0, 409, "the same action is not queued twice");
        assert_eq!(act("self-destruct").0, 400);
        assert_eq!(srv.api("POST", "machines/km-none/actions", json!({ "action": "cordon" })).0, 404);

        // Sent on every check-in until acknowledged.
        for _ in 0..2 {
            let resp = srv.sync("km-act", tok, 500, Value::Null);
            assert_eq!(resp["pending_commands"][0]["id"], queued["id"]);
            assert_eq!(resp["pending_commands"][0]["action"], "cordon");
        }
        let t = telemetry();
        assert_eq!(t["cordoned"], false);
        assert_eq!(t["actions"][0]["status"], "queued");

        // Another machine cannot confirm it.
        let other = srv.join("km-other", true);
        srv.sync("km-other", &other.machine_token, 5, json!({
            "command_results": [{ "id": queued["id"], "status": "completed" }]
        }));
        assert_eq!(telemetry()["actions"][0]["status"], "queued");

        srv.ack("km-act", tok, "completed", Value::Null);
        let t = telemetry();
        assert_eq!(t["cordoned"], true);
        assert_eq!(t["actions"][0]["status"], "completed");
        assert_eq!(t["tpmStatus"], "measured");
        assert!(srv.sync("km-act", tok, 500, Value::Null).get("pending_commands").is_none());

        // A failure is shown with its reason and changes nothing.
        act("uncordon");
        srv.ack("km-act", tok, "failed", json!({ "detail": "kubectl: connection refused" }));
        let t = telemetry();
        assert_eq!(t["cordoned"], true);
        assert_eq!(t["actions"][0]["status"], "failed");
        assert_eq!(t["actions"][0]["detail"], "kubectl: connection refused");

        // An agent that never answers: the command expires and is not sent any more.
        for action in ["drain", "poweroff"] {
            assert_eq!(act(action).0, 202);
        }
        srv.sync("km-act", tok, 500, Value::Null);
        srv.age_commands(QUEUE_TTL_SECS);
        let t = telemetry();
        assert_eq!(t["actions"][0]["status"], "expired");
        assert!(t["actions"][0]["detail"].as_str().unwrap().contains("may not support"), "{t}");
        assert!(srv.sync("km-act", tok, 500, Value::Null).get("pending_commands").is_none());

        // Machines that are not in the fleet yet, or not any more, get no commands.
        srv.join("km-wait", false);
        assert_eq!(srv.api("POST", "machines/km-wait/actions", json!({ "action": "reboot" })).0, 409);
    }

    #[test]
    fn reboot_rollback_and_cert_renewal_reach_the_node_api() {
        let srv = TestTlsServer::start("node-api");
        let joined = srv.join("km-api", true);
        let tok = joined.machine_token.as_str();
        assert_eq!(srv.store.node_api_port.load(Ordering::Relaxed), NODE_API_PORT);
        let status = || srv.get("machines/km-api/telemetry")["actions"][0]["status"].as_str().unwrap().to_string();
        let act = |action: &str| {
            let (st, v) = srv.api("POST", "machines/km-api/actions", json!({ "action": action }));
            assert_eq!((st, v["status"].as_str()), (202, Some("queued")), "{v}");
        };

        // Nobody listens yet: still queued, with the reason.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        srv.store.node_api_port.store(closed, Ordering::Relaxed);
        // Keep the mesh address of this test from being dialled for real.
        srv.store.lock_state().machines.get_mut("km-api").unwrap().machine.lan_ip = Some("127.0.0.1".into());
        act("rollback");
        let resp = srv.sync("km-api", tok, 500, Value::Null);
        assert!(resp.get("pending_commands").is_none(), "not offered over check-in as well: {resp}");
        wait_for("a delivery attempt", || {
            let t = srv.get("machines/km-api/telemetry");
            t["actions"][0]["detail"].as_str().unwrap().contains("Could not reach")
        });
        assert_eq!(status(), "queued");

        let (port, seen) = fake_node_api(&joined);
        srv.store.node_api_port.store(port, Ordering::Relaxed);
        wait_for("the rollback", || {
            srv.sync("km-api", tok, 500, Value::Null);
            status() == "completed"
        });
        assert!(matches!(seen.lock().unwrap()[..], [Request::Rollback]));

        // Accepted is not done: a reboot completes when the node comes back with a fresh uptime.
        act("reboot");
        srv.sync("km-api", tok, 500, Value::Null);
        wait_for("the reboot", || status() == "running");
        srv.sync("km-api", tok, 530, Value::Null);
        assert_eq!(status(), "running");
        srv.age_commands(60);
        srv.sync("km-api", tok, 20, Value::Null);
        assert_eq!(status(), "completed");

        // A node that accepts a reboot and never returns is not reported as done.
        act("reboot");
        srv.sync("km-api", tok, 500, Value::Null);
        wait_for("the second reboot", || status() == "running");
        srv.age_commands(RUN_TTL_SECS);
        assert_eq!(status(), "expired");

        // Certificate renewal: the listed certificate changes only once the node installed the new one.
        let cert = || {
            let all = srv.get("certificates");
            all.as_array().unwrap().iter().find(|c| c["id"] == "cert-node-km-api").unwrap().clone()
        };
        let before = cert();
        assert_eq!(before["fingerprintSha256"], tls::ca_fingerprint_sha256(&joined.node_cert_pem).unwrap());
        assert_eq!(before["status"], "active");
        let (st, queued) = srv.api("POST", "certificates/cert-node-km-api/rotate", Value::Null);
        assert_eq!(st, 202, "{queued}");
        assert_eq!(queued["status"], "renewal_queued");
        assert_eq!(queued["fingerprintSha256"], before["fingerprintSha256"]);
        assert_eq!(srv.api("POST", "certificates/cert-node-km-api/rotate", Value::Null).0, 409);
        srv.sync("km-api", tok, 500, Value::Null);
        wait_for("the renewal", || cert()["status"] == "active");
        let after = cert();
        assert_ne!(after["fingerprintSha256"], before["fingerprintSha256"]);
        assert!(after["rotatedAt"].as_u64().is_some());
        let seen = seen.lock().unwrap();
        let Some(Request::RotateCerts { node_cert_pem, node_key_pem, ca_cert_pem }) = seen.last() else {
            panic!("expected a certificate, got {:?}", seen.last());
        };
        assert_eq!(after["fingerprintSha256"], tls::ca_fingerprint_sha256(node_cert_pem).unwrap());
        // Signed by the fleet CA and usable by the node.
        tls::server_config_from_pem(ca_cert_pem.as_deref().unwrap(), node_cert_pem, node_key_pem).unwrap();
        assert_eq!(srv.store.commands_for("km-api", CommandKind::CertRenew).len(), 1);
    }

    #[test]
    fn retries_certificate_result_without_resending_the_request() {
        let srv = TestTlsServer::start("cert-result-retry");
        let id = "km-cert";
        let joined = srv.join(id, true);
        let (port, seen) = fake_node_api(&joined);
        srv.store.node_api_port.store(port, Ordering::Relaxed);
        assert_eq!(srv.api("POST", "certificates/cert-node-km-cert/rotate", Value::Null).0, 202);
        let db = srv.store.db();
        db.with_sqlite(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER fail_result BEFORE UPDATE ON fleet_snapshot
                 WHEN EXISTS (SELECT 1 FROM audit_events WHERE action = 'COMMAND_RESULT')
                 BEGIN SELECT RAISE(ABORT, 'forced completion failure'); END;",
            ).map_err(|e| e.to_string())
        }).unwrap();
        srv.sync(id, &joined.machine_token, 500, Value::Null);
        wait_for("certificate delivery", || !seen.lock().unwrap().is_empty());
        // SQLite counts even rolled-back audit inserts. Wait for a failed save after delivery.
        let changes = || db.with_sqlite(|conn| Ok(conn.total_changes())).unwrap();
        let before = changes();
        wait_for("a failed completion write", || changes() > before);
        let status = || srv.store.commands_for(id, CommandKind::CertRenew)[0].status.as_str();
        assert_eq!(status(), "running");
        db.with_sqlite(|conn| conn.execute_batch("DROP TRIGGER fail_result").map_err(|e| e.to_string())).unwrap();
        wait_for("certificate result persistence", || status() == "completed");
        let seen = seen.lock().unwrap();
        let [Request::RotateCerts { node_cert_pem, .. }] = seen.as_slice() else {
            panic!("expected exactly one rotation");
        };
        assert!(srv.store.lock_state().machines[id].node_cert_pem.as_ref() == Some(node_cert_pem));
        assert_eq!(db.recent_audit(20).unwrap().iter().filter(|a| a.action == "COMMAND_RESULT").count(), 1);
    }

    #[test]
    fn queued_commands_survive_a_restart() {
        let srv = TestTlsServer::start("cmd-restart");
        srv.join("km-r", true);
        assert_eq!(srv.api("POST", "machines/km-r/actions", json!({ "action": "drain" })).0, 202);
        let again = FleetStore::open(FleetStoreConfig {
            data_dir: srv.dir.clone(),
            fleet_name: "TLS Test Fleet".into(),
            controller_url: format!("https://{}", srv.addr),
            extra_sans: vec!["127.0.0.1".into()],
            admin_token_override: Some(srv.admin_token.clone()),
            releases_dir: None,
            database_url: None,
            oidc: None,
        })
        .unwrap();
        let pending = again.store.sync_commands("km-r", Vec::new(), 100).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].action, "drain");
    }

    #[test]
    fn vm_commands_are_queued_for_the_host_and_settled_by_it() {
        let srv = TestTlsServer::start("vms");
        let host = srv.join("km-hv", true);
        let tok = host.machine_token.as_str();
        let vm_req = |extra: Value| {
            let mut v = json!({
                "name": "gpu-vm-01", "machineId": "km-hv", "guestOs": "ubuntu-24.04",
                "vcpus": 8, "memoryMb": 16384, "diskGb": 120
            });
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            v
        };
        for (bad, want) in [
            (json!({ "vcpus": 0 }), 400),
            (json!({ "memoryMb": 128 }), 400),
            (json!({ "diskGb": 2 }), 400),
            (json!({ "ipAddress": "nope" }), 400),
            (json!({ "machineId": "" }), 400),
            (json!({ "machineId": "km-none" }), 404),
        ] {
            assert_eq!(srv.api("POST", "vms", vm_req(bad.clone())).0, want, "{bad}");
        }
        assert_eq!(srv.get("vms"), json!([]), "a rejected VM leaves nothing behind");

        // A status sent by the client is not believed.
        let (st, vm) = srv.api("POST", "vms", vm_req(json!({ "status": "running" })));
        assert_eq!(st, 202, "{vm}");
        assert_eq!(vm["status"], "queued");
        let id = vm["id"].as_str().unwrap().to_string();
        let status = || srv.get(&format!("vms/{id}"))["status"].as_str().unwrap().to_string();
        let act = |action: &str| srv.api("POST", &format!("vms/{id}/actions"), json!({ "action": action }));
        assert_eq!(act("start").0, 409, "it does not exist yet");

        let sent = srv.ack("km-hv", tok, "completed", json!({ "ip_address": "10.88.1.25" }));
        assert_eq!((&sent["kind"], &sent["action"]), (&json!("vm"), &json!("create")));
        assert_eq!(sent["vm"]["vm_id"], id.as_str());
        assert_eq!(sent["vm"]["memory_mb"], 16384);
        assert_eq!(status(), "running");
        assert_eq!(srv.get(&format!("vms/{id}"))["ipAddress"], "10.88.1.25");

        for (action, during, after) in
            [("stop", "stopping", "stopped"), ("start", "starting", "running"), ("reboot", "rebooting", "running")]
        {
            let (st, v) = act(action);
            assert_eq!((st, v["status"].as_str()), (202, Some(during)), "{v}");
            assert_eq!(status(), during, "not done until the host says so");
            assert_eq!(act("stop").0, 409);
            assert_eq!(srv.ack("km-hv", tok, "completed", Value::Null)["action"], action);
            assert_eq!(status(), after);
        }

        // A refused stop leaves the VM running, with the reason.
        act("stop");
        srv.ack("km-hv", tok, "failed", json!({ "detail": "guest ignored ACPI" }));
        let v = srv.get(&format!("vms/{id}"));
        assert_eq!((&v["status"], &v["statusDetail"]), (&json!("running"), &json!("guest ignored ACPI")));

        // Snapshots: the size comes from the host, never from the request.
        let snaps = || srv.get(&format!("vms/{id}/snapshots"));
        let (st, snap) =
            srv.api("POST", &format!("vms/{id}/snapshots"), json!({ "name": "pre-upgrade", "sizeMb": 2048 }));
        assert_eq!(st, 202, "{snap}");
        assert_eq!((&snap["status"], &snap["sizeMb"]), (&json!("queued"), &Value::Null));
        srv.ack("km-hv", tok, "completed", json!({ "size_mb": 731 }));
        assert_eq!((&snaps()[0]["status"], &snaps()[0]["sizeMb"]), (&json!("ready"), &json!(731)));
        assert_eq!(status(), "running");
        let snap_path = format!("vms/{id}/snapshots/{}", snap["id"].as_str().unwrap());
        assert_eq!(srv.api("DELETE", &snap_path, Value::Null).0, 202);
        assert_eq!(snaps()[0]["status"], "deleting");
        srv.ack("km-hv", tok, "completed", Value::Null);
        assert_eq!(snaps(), json!([]));

        // The record goes away when the host has deleted the VM, not before.
        let (st, v) = srv.api("DELETE", &format!("vms/{id}"), Value::Null);
        assert_eq!((st, v["status"].as_str()), (202, Some("deleting")));
        assert_eq!(status(), "deleting");
        srv.ack("km-hv", tok, "completed", Value::Null);
        assert_eq!(srv.api("GET", &format!("vms/{id}"), Value::Null).0, 404);

        // A host that never creates the VM: failed, and the record can be removed at once.
        let (_, vm) = srv.api("POST", "vms", vm_req(json!({})));
        srv.age_commands(QUEUE_TTL_SECS);
        let path = format!("vms/{}", vm["id"].as_str().unwrap());
        assert_eq!(srv.get(&path)["status"], "failed");
        assert_eq!(srv.api("DELETE", &path, Value::Null).0, 200);
        assert_eq!(srv.api("GET", &path, Value::Null).0, 404);
    }

    /// Creates a VM that its host has confirmed, and returns its ID.
    fn confirmed_vm(srv: &TestTlsServer, tok: &str, extra: Value) -> String {
        let mut req =
            json!({ "name": "vm", "machineId": "km-hv", "vcpus": 2, "memoryMb": 2048, "diskGb": 20 });
        for (k, v) in extra.as_object().unwrap() {
            req[k] = v.clone();
        }
        let (st, vm) = srv.api("POST", "vms", req);
        assert_eq!(st, 202, "{vm}");
        srv.ack("km-hv", tok, "completed", Value::Null);
        vm["id"].as_str().unwrap().to_string()
    }

    #[test]
    fn vm_images_cloud_init_and_hardware_reach_the_host() {
        let srv = TestTlsServer::start("vm-hardware");
        let host = srv.join("km-hv", true);
        let tok = host.machine_token.as_str();
        let base = json!({ "name": "vm", "machineId": "km-hv", "vcpus": 2, "memoryMb": 2048, "diskGb": 20 });
        for bad in [
            json!({ "imageUrl": "file:///etc/shadow" }),
            json!({ "imageUrl": "https://user:pw@example.com/x.img" }),
            json!({ "isoUrl": "ftp://example.com/x.iso" }),
            json!({ "isoUrl": "https:///x.iso" }),
            json!({ "sshPublicKey": "not a key" }),
            json!({ "sshPublicKey": "ssh-ed25519 AAAA\nruncmd: [reboot]" }),
            json!({ "cloudInitUserData": "x".repeat(32 * 1024 + 1) }),
            json!({ "networkBridge": "vmbr0,script=/tmp/x" }),
            json!({ "networkBridge": "a-name-too-long-for-linux" }),
            json!({ "gpuPciBdf": "01:00.0" }),
            json!({ "gpuPciBdf": "0000:01:20.0" }),
            json!({ "gpuPciBdf": "0000:01:00.8" }),
        ] {
            let mut req = base.clone();
            for (k, v) in bad.as_object().unwrap() {
                req[k] = v.clone();
            }
            let (st, v) = srv.api("POST", "vms", req);
            assert_eq!(st, 400, "{bad}: {v}");
        }
        assert_eq!(srv.get("vms"), json!([]));

        let mut req = base.clone();
        for (k, v) in json!({
            "imageUrl": "https://cloud.example/debian-12.qcow2", "isoUrl": "http://10.0.0.1/tools.iso",
            "sshPublicKey": " ssh-ed25519 AAAAC3Nza me@laptop ", "cloudInitUserData": "password: hunter2\n",
            "networkBridge": "vmbr0", "uefi": true, "gpuPciBdf": "0000:0A:00.0", "ipAddress": "10.0.0.5/27"
        })
        .as_object()
        .unwrap()
        {
            req[k] = v.clone();
        }
        let (st, vm) = srv.api("POST", "vms", req);
        assert_eq!(st, 202, "{vm}");
        let path = format!("vms/{}", vm["id"].as_str().unwrap());
        assert_eq!(vm["hasCloudInitUserData"], true);
        assert!(!srv.get("vms").to_string().contains("hunter2"), "viewers can read this");
        let sent = srv.ack("km-hv", tok, "completed", Value::Null);
        for (field, want) in [
            ("image_url", json!("https://cloud.example/debian-12.qcow2")),
            ("iso_url", json!("http://10.0.0.1/tools.iso")),
            ("ssh_public_key", json!("ssh-ed25519 AAAAC3Nza me@laptop")),
            ("cloud_init_user_data", json!("password: hunter2\n")),
            ("network_bridge", json!("vmbr0")),
            ("ip_address", json!("10.0.0.5/27")),
            ("uefi", json!(true)),
            ("gpu_pci_bdf", json!("0000:0a:00.0")),
        ] {
            assert_eq!(sent["vm"][field], want, "{field}");
        }
        let settled = srv.store.commands_for("km-hv", CommandKind::Vm).remove(0);
        assert_eq!(settled.vm.unwrap().cloud_init_user_data, None, "not kept in the history");

        // Hardware changes: checked first, and shown only when the host confirmed them.
        let patch = |body: Value| srv.api("PATCH", &path, body);
        for bad in [
            json!({ "diskGb": 19 }),
            json!({ "vcpus": 0 }),
            json!({ "memoryMb": 1 }),
            json!({ "isoUrl": "nope" }),
            json!({ "gpuPciBdf": "x" }),
        ] {
            assert_eq!(patch(bad.clone()).0, 400, "{bad}");
        }
        assert_eq!(srv.api("PATCH", "vms/vm_none", json!({ "vcpus": 4 })).0, 404);
        assert_eq!(patch(json!({ "vcpus": 2 })).0, 200, "nothing to change");
        assert_eq!(patch(json!({ "isTemplate": true })).0, 409, "it is running");
        let change = json!({ "vcpus": 4, "diskGb": 40, "isoUrl": null, "gpuPciBdf": "" });
        let (st, v) = patch(change.clone());
        assert_eq!((st, &v["status"], &v["vcpus"]), (202, &json!("resizing"), &json!(2)), "{v}");
        assert_eq!(patch(json!({ "vcpus": 8 })).0, 409);
        srv.ack("km-hv", tok, "failed", json!({ "detail": "no space" }));
        let v = srv.get(&path);
        assert_eq!((&v["status"], &v["diskGb"]), (&json!("running"), &json!(20)));
        assert_eq!(v["statusDetail"], "no space");

        assert_eq!(patch(change).0, 202);
        let sent = srv.ack("km-hv", tok, "completed", json!({ "detail": "Used after the next reboot." }));
        assert_eq!((&sent["action"], &sent["vm"]["disk_gb"]), (&json!("resize"), &json!(40)));
        assert!(sent["vm"].get("cloud_init_user_data").is_none(), "only create needs it");
        let v = srv.get(&path);
        assert_eq!((&v["status"], &v["vcpus"], &v["diskGb"]), (&json!("running"), &json!(4), &json!(40)));
        assert_eq!((&v["isoUrl"], &v["gpuPciBdf"]), (&Value::Null, &Value::Null));
        assert_eq!((&v["networkBridge"], &v["memoryMb"]), (&json!("vmbr0"), &json!(2048)), "left as they were");
        assert_eq!(v["statusDetail"], "Used after the next reboot.");
    }

    #[test]
    fn templates_are_cloned_and_cannot_go_while_in_use() {
        let srv = TestTlsServer::start("vm-clone");
        let host = srv.join("km-hv", true);
        let tok = host.machine_token.as_str();
        let status = |id: &str| srv.get(&format!("vms/{id}"))["status"].as_str().unwrap().to_string();
        let act = |id: &str, a: &str| srv.api("POST", &format!("vms/{id}/actions"), json!({ "action": a }));
        let clone = |id: &str, body: Value| srv.api("POST", &format!("vms/{id}/clone"), body);

        let template = confirmed_vm(&srv, tok, json!({ "isTemplate": true, "ipAddress": "10.0.0.9" }));
        assert_eq!(status(&template), "stopped", "a template is never running");
        assert_eq!(act(&template, "start").0, 409);
        assert_eq!(clone(&template, json!({ "name": " " })).0, 400);
        assert_eq!(clone("vm_none", json!({ "name": "x" })).0, 404);

        // Two clones of one template at once, but no change to the template meanwhile.
        let (st, linked) = clone(&template, json!({ "name": "linked" }));
        assert_eq!((st, &linked["status"]), (202, &json!("queued")), "{linked}");
        assert_eq!((&linked["templateId"], &linked["isTemplate"]), (&json!(template), &json!(false)));
        assert_eq!(linked["ipAddress"], "");
        let (st, full) = clone(&template, json!({ "name": "full", "fullClone": true }));
        assert_eq!((st, &full["templateId"]), (202, &Value::Null), "{full}");
        assert_eq!(srv.api("PATCH", &format!("vms/{template}"), json!({ "vcpus": 4 })).0, 409);
        assert_eq!(status(&template), "stopped");

        let sent = srv.sync("km-hv", tok, 9, Value::Null)["pending_commands"].clone();
        assert_eq!(sent.as_array().unwrap().len(), 2, "{sent}");
        assert_eq!((&sent[0]["action"], &sent[0]["vm"]["vm_id"]), (&json!("clone"), &linked["id"]));
        assert_eq!(sent[0]["vm"]["source_vm_id"], json!(template));
        assert!(sent[0]["vm"].get("full_clone").is_none());
        assert_eq!(sent[1]["vm"]["full_clone"], true);
        let results = [&sent[0], &sent[1]].map(|c| json!({ "id": c["id"], "status": "completed" }));
        srv.sync("km-hv", tok, 9, json!({ "command_results": results }));
        let linked = linked["id"].as_str().unwrap();
        assert_eq!(status(linked), "stopped");

        // The linked clone needs the template's disk.
        for (st, v) in [
            srv.api("DELETE", &format!("vms/{template}"), Value::Null),
            srv.api("PATCH", &format!("vms/{template}"), json!({ "isTemplate": false })),
        ] {
            assert_eq!(st, 409);
            assert!(v["error"].as_str().unwrap().contains("linked clones"), "{v}");
        }

        // Other VMs: full clones only, and only while they are off.
        assert_eq!(clone(linked, json!({ "name": "x", "fullClone": false })).0, 400);
        act(linked, "start");
        srv.ack("km-hv", tok, "completed", Value::Null);
        assert_eq!(clone(linked, json!({ "name": "x" })).0, 409);
        act(linked, "stop");
        srv.ack("km-hv", tok, "completed", Value::Null);
        assert_eq!(clone(linked, json!({ "name": "x" })).0, 202);
        let sent = srv.ack("km-hv", tok, "failed", json!({ "detail": "disk full" }));
        assert_eq!(sent["vm"]["full_clone"], true);
        let failed = sent["vm"]["vm_id"].as_str().unwrap();
        assert_eq!(status(failed), "failed");
        assert_eq!(srv.api("DELETE", &format!("vms/{failed}"), Value::Null).0, 200);

        for id in [linked, &template] {
            assert_eq!(srv.api("DELETE", &format!("vms/{id}"), Value::Null).0, 202);
            srv.ack("km-hv", tok, "completed", Value::Null);
        }
        assert_eq!(srv.get("vms").as_array().unwrap().len(), 1);
    }

    #[test]
    fn vm_backups_are_what_the_host_reports() {
        let srv = TestTlsServer::start("vm-backup");
        let host = srv.join("km-hv", true);
        let tok = host.machine_token.as_str();
        let id = confirmed_vm(&srv, tok, json!({}));
        let path = format!("vms/{id}/backups");
        let list = || srv.get(&path);
        assert_eq!(list(), json!([]));
        assert_eq!(srv.api("POST", "vms/vm_none/backups", json!({})).0, 404);

        let (st, made) = srv.api("POST", &path, json!({ "name": "nightly", "sizeMb": 5, "sha256": "aa" }));
        assert_eq!(st, 202, "{made}");
        assert_eq!((&made["status"], &made["machineId"]), (&json!("queued"), &json!("km-hv")));
        assert_eq!((&made["sizeMb"], &made["sha256"]), (&Value::Null, &Value::Null), "not from the request");
        let one = format!("{path}/{}", made["id"].as_str().unwrap());
        assert_eq!(srv.api("POST", &format!("{one}/restore"), Value::Null).0, 409, "not there yet");
        assert_eq!(srv.api("DELETE", &one, Value::Null).0, 409);
        let sha = "ab".repeat(32);
        let sent = srv.ack("km-hv", tok, "completed", json!({ "size_mb": 731, "sha256": sha, "detail": "ok" }));
        assert_eq!((&sent["action"], &sent["vm"]["backup_id"]), (&json!("backup"), &made["id"]));
        let b = list()[0].clone();
        assert_eq!((&b["status"], &b["sizeMb"], &b["sha256"]), (&json!("ready"), &json!(731), &json!(sha)));
        assert_eq!(srv.get(&format!("vms/{id}"))["status"], "running");

        // Restoring takes the snapshots along and leaves the VM off.
        srv.api("POST", &format!("vms/{id}/snapshots"), json!({ "name": "s" }));
        srv.ack("km-hv", tok, "completed", Value::Null);
        let (st, v) = srv.api("POST", &format!("{one}/restore"), Value::Null);
        assert_eq!((st, &v["status"]), (202, &json!("restoring")), "{v}");
        let sent = srv.ack("km-hv", tok, "failed", json!({ "detail": "damaged" }));
        assert_eq!((&sent["action"], &sent["vm"]["backup_sha256"]), (&json!("backup-restore"), &json!(sha)));
        assert_eq!(srv.get(&format!("vms/{id}"))["status"], "running");
        assert_eq!(srv.get(&format!("vms/{id}/snapshots")).as_array().unwrap().len(), 1);
        srv.api("POST", &format!("{one}/restore"), Value::Null);
        srv.ack("km-hv", tok, "completed", Value::Null);
        assert_eq!(srv.get(&format!("vms/{id}"))["status"], "stopped");
        assert_eq!(srv.get(&format!("vms/{id}/snapshots")), json!([]));
        assert_eq!(list()[0]["status"], "ready");

        // A checksum that is none is not shown as one, and a failure says why.
        srv.api("POST", &path, Value::Null);
        srv.ack("km-hv", tok, "completed", json!({ "sha256": "<script>" }));
        assert_eq!((&list()[0]["name"], &list()[0]["sha256"]), (&json!("backup"), &Value::Null));
        srv.api("POST", &path, json!({ "name": "third" }));
        srv.ack("km-hv", tok, "failed", json!({ "detail": "disk full" }));
        assert_eq!((&list()[0]["status"], &list()[0]["detail"]), (&json!("failed"), &json!("disk full")));

        // Backups are never deleted by the way.
        let (st, v) = srv.api("DELETE", &format!("vms/{id}"), Value::Null);
        assert_eq!(st, 409, "{v}");
        for b in list().as_array().unwrap() {
            let (st, v) = srv.api("DELETE", &format!("{path}/{}", b["id"].as_str().unwrap()), Value::Null);
            assert_eq!((st, &v["status"]), (202, &json!("deleting")), "{v}");
            assert_eq!(srv.ack("km-hv", tok, "completed", Value::Null)["action"], "backup-delete");
        }
        assert_eq!(list(), json!([]));
        assert_eq!(srv.api("DELETE", &one, Value::Null).0, 404);
        assert_eq!(srv.api("DELETE", &format!("vms/{id}"), Value::Null).0, 202);
    }

    #[test]
    fn vm_status_follows_what_the_host_sees() {
        let srv = TestTlsServer::start("vm-states");
        let host = srv.join("km-hv", true);
        let other = srv.join("km-other", true);
        let tok = host.machine_token.as_str();
        let id = confirmed_vm(&srv, tok, json!({}));
        let status = || srv.get(&format!("vms/{id}"))["status"].as_str().unwrap().to_string();
        let states = |running: bool| json!({ "vm_states": [{ "vm_id": id, "running": running }] });

        srv.sync("km-hv", tok, 9, Value::Null);
        assert_eq!(status(), "running", "an agent that does not report changes nothing");
        srv.sync("km-other", &other.machine_token, 9, states(false));
        assert_eq!(status(), "running", "it is not that machine's VM");
        srv.sync("km-hv", tok, 9, states(false));
        assert_eq!(status(), "stopped", "the guest shut down on its own");
        assert_eq!(srv.get(&format!("vms/{id}"))["statusDetail"], "It is no longer running on its host.");
        srv.sync("km-hv", tok, 9, states(true));
        assert_eq!(status(), "running");

        // An open command decides, until its result is in.
        srv.api("POST", &format!("vms/{id}/actions"), json!({ "action": "stop" }));
        srv.sync("km-hv", tok, 9, states(false));
        assert_eq!(status(), "stopping");
        srv.ack("km-hv", tok, "completed", Value::Null);
        srv.api("POST", &format!("vms/{id}/snapshots"), json!({ "name": "s" }));
        srv.sync("km-hv", tok, 9, states(true));
        assert_eq!(status(), "stopped");
        srv.ack("km-hv", tok, "completed", Value::Null);
        srv.sync("km-hv", tok, 9, states(true));
        assert_eq!(status(), "running");
    }

    #[test]
    fn viewers_cannot_change_vms() {
        let srv = TestTlsServer::start("vm-rbac");
        let host = srv.join("km-hv", true);
        let id = confirmed_vm(&srv, &host.machine_token, json!({ "isTemplate": true }));
        let key = |role: &str| {
            let (_, user) = srv.api("POST", "users", json!({ "name": role, "email": "", "role": role }));
            user["token"].as_str().unwrap().to_string()
        };
        let (viewer, operator) = (key("viewer"), key("operator"));
        let call = |tok: &str, method: &str, path: &str, body: Value| {
            let path = format!("/api/v1/vms/{id}{path}");
            tls_json(srv.addr, &srv.ca_fp, method, &path, Some(tok), Some(&body)).unwrap().0
        };
        for (method, path) in [
            ("PATCH", ""),
            ("POST", "/clone"),
            ("POST", "/backups"),
            ("POST", "/backups/bak_1/restore"),
            ("DELETE", "/backups/bak_1"),
        ] {
            assert_eq!(call(&viewer, method, path, json!({ "name": "x" })), 403, "{method} {path}");
        }
        assert_eq!(call(&viewer, "GET", "/backups", Value::Null), 200);
        assert_eq!(call(&operator, "POST", "/clone", json!({ "name": "x" })), 202);
    }

    #[test]
    fn console_ticket_opens_the_page_once() {
        let srv = TestTlsServer::start("console");
        let host = srv.join("km-hv", true);
        let mut ids = Vec::new();
        for name in ["<b>vm</b>", "vm-2"] {
            let (st, vm) = srv.api("POST", "vms", json!({ "name": name, "machineId": "km-hv", "guestOs": "debian-12", "vcpus": 2, "memoryMb": 2048, "diskGb": 20 }));
            assert_eq!(st, 202, "{vm}");
            ids.push(vm["id"].as_str().unwrap().to_string());
        }
        srv.sync("km-hv", &host.machine_token, 9, json!({
            "logs": { "hypervisor": [format!("{} started </script>", ids[0]), "unrelated line"] }
        }));
        let ticket = |id: &str| {
            let (st, t) = srv.api("POST", &format!("vms/{id}/console-ticket"), Value::Null);
            assert_eq!(st, 200, "{t}");
            t
        };
        // No bearer token: the ticket is the only credential.
        let open = |method: &str, url: &str| {
            tls_request_full(srv.addr, &srv.ca_fp, method, url, None, &[], None).unwrap()
        };

        let t = ticket(&ids[0]);
        let url = t["url"].as_str().unwrap();
        assert_eq!(open("HEAD", url).0, 405, "a link preview does not use the ticket up");
        // A ticket for one VM opens no other, and trying does not use it up.
        let wrong_vm = format!("/console/{}?ticket={}", ids[1], t["ticket"].as_str().unwrap());
        assert_eq!(open("GET", &wrong_vm).0, 401);

        let (st, head, page) = open("GET", url);
        assert_eq!(st, 200, "{page}");
        assert!(head.contains("Content-Type: text/html"), "{head}");
        assert!(head.contains("Referrer-Policy: no-referrer") && head.contains("Cache-Control: no-store"), "{head}");
        assert!(page.contains("&lt;b&gt;vm&lt;/b&gt;") && !page.contains("<b>vm</b>"));
        assert!(page.contains("started &lt;/script&gt;") && !page.contains("unrelated line"));
        assert!(page.contains("No live screen on this controller"));
        assert!(!page.contains(t["ticket"].as_str().unwrap()));
        for left in ["__NONCE__", "__TITLE__", "__BODY__", "\u{2014}"] {
            assert!(!page.contains(left), "{left}");
        }

        let (st, _, page) = open("GET", url);
        assert_eq!(st, 401, "a replayed ticket is refused");
        assert!(page.contains("This console link does not work"));
        assert_eq!(open("GET", &format!("/console/{}", ids[0])).0, 401);
        assert_eq!(open("GET", &format!("/console/{}?ticket=kvt_made_up", ids[0])).0, 401);
        assert_eq!(open("GET", "/console/nope?ticket=kvt_made_up").0, 401);

        // Expired.
        let t = ticket(&ids[0]);
        srv.store
            .db()
            .with_sqlite(|c| {
                c.execute("UPDATE vm_console_tickets SET expires_at = 1", []).map_err(|e| e.to_string())
            })
            .unwrap();
        assert_eq!(open("GET", t["url"].as_str().unwrap()).0, 401);

        // With a viewer configured the browser is sent there, without our ticket.
        let t = ticket(&ids[1]);
        let secret = t["ticket"].as_str().unwrap();
        let resp = vm_console::respond(&srv.store, &ids[1], secret, Some("https://viewer.example/"));
        assert_eq!(resp.status(), 303);
        assert_eq!(resp.header("Location").unwrap(), format!("https://viewer.example/?vm={}", ids[1]));
        assert_eq!(vm_console::respond(&srv.store, &ids[1], secret, Some("https://viewer.example")).status(), 401);
        // Anything but a web address is ignored.
        let t = ticket(&ids[1]);
        let resp = vm_console::respond(&srv.store, &ids[1], t["ticket"].as_str().unwrap(), Some("javascript:alert(1)"));
        assert_eq!(resp.status(), 200);

        // Of many simultaneous uses exactly one succeeds.
        let t = ticket(&ids[1]);
        let secret = t["ticket"].as_str().unwrap();
        let ok = std::thread::scope(|s| {
            let tries: Vec<_> =
                (0..8).map(|_| s.spawn(|| srv.store.redeem_console_ticket(&ids[1], secret).is_ok())).collect();
            tries.into_iter().map(|t| t.join().unwrap()).filter(|ok| *ok).count()
        });
        assert_eq!(ok, 1);
    }

    #[test]
    fn certificates_are_the_real_ones_and_the_root_ca_cannot_be_rotated() {
        let srv = TestTlsServer::start("certs");
        srv.join("km-cert", true);
        let certs = srv.get("certificates");
        let find = |id: &str| certs.as_array().unwrap().iter().find(|c| c["id"] == id).cloned().unwrap();

        let ca = find("cert-ca-root");
        assert_eq!(ca["fingerprintSha256"], srv.ca_fp.as_str());
        assert_eq!(ca["notBefore"], 0);
        assert_eq!(ca["notAfter"], 4_070_908_800_u64, "2099-01-01, from the certificate");
        assert_eq!(ca["rotatable"], false);
        let (st, err) = srv.api("POST", "certificates/cert-ca-root/rotate", Value::Null);
        assert_eq!(st, 400);
        assert!(err["error"].as_str().unwrap().contains("cannot be rotated"), "{err}");
        assert_eq!(srv.get("certificates")[0], ca);
        assert_eq!(srv.api("POST", "certificates/cert-none/rotate", Value::Null).0, 404);

        // The certificate the server presents, read from a real handshake.
        let presented = || {
            let config = tls::client_config_pinned_ca_fingerprint(&srv.ca_fp).unwrap();
            let name = tls::server_name_from_addr("127.0.0.1").unwrap();
            let mut conn = rustls::ClientConnection::new(config, name).unwrap();
            let mut tcp = TcpStream::connect(srv.addr).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).unwrap();
            }
            kiri_node_proto::fleet::sha256_hex(conn.peer_certificates().unwrap()[0].as_ref())
        };
        let cp = find("cert-cp-server");
        assert_eq!(cp["fingerprintSha256"], presented());
        let (st, rotated) = srv.api("POST", "certificates/cert-cp-server/rotate", Value::Null);
        assert_eq!(st, 200, "{rotated}");
        assert_ne!(rotated["fingerprintSha256"], cp["fingerprintSha256"]);
        assert_eq!(rotated["fingerprintSha256"], presented(), "new connections get the new certificate");
        assert!(rotated["rotatedAt"].as_u64().is_some());
        assert!(srv.get("audit").to_string().contains("CERT_ROTATE"));
    }

    #[test]
    fn machine_logs_ingest_query_and_sse_stream_e2e_over_tls() {
        let srv = TestTlsServer::start("logs-sse");
        let a = srv.addr;
        let fp = srv.ca_fp.as_str();
        let tok = srv.admin_token.as_str();

        // Push structured logs across multiple units.
        let (st, body) = tls_json(
            a,
            fp,
            "POST",
            "/api/v1/machines/km-log-1/logs",
            Some(tok),
            Some(&serde_json::json!({
                "entries": [
                    { "unit": "kiri-agent", "level": "info", "message": "sync complete rev=4" },
                    { "unit": "kubelet", "level": "warn", "message": "pod eviction threshold near" },
                    { "unit": "dmesg", "level": "info", "message": "eth0: link up 10Gbps" }
                ]
            })),
        )
        .unwrap();
        assert_eq!(st, 201, "ingest logs: {body}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["inserted"], 3);

        // Query filtered by unit & limit.
        let (st, body) = tls_get(
            a,
            fp,
            "/api/v1/machines/km-log-1/logs?unit=kubelet&limit=10",
            Some(tok),
        )
        .unwrap();
        assert_eq!(st, 200, "query logs: {body}");
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        let lines = parsed["lines"].as_array().unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["unit"], "kubelet");
        assert_eq!(lines[0]["message"], "pod eviction threshold near");

        // SSE stream returns text/event-stream with log frames.
        let (st, head, sse_body) = tls_request_full(
            a,
            fp,
            "GET",
            "/api/v1/machines/km-log-1/logs/stream?unit=kiri-agent",
            Some(&format!("Bearer {tok}")),
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200, "sse stream: {sse_body}");
        assert!(head.contains("Content-Type: text/event-stream"), "{head}");
        assert!(sse_body.contains("event: log\n"), "{sse_body}");
        assert!(sse_body.contains("sync complete rev=4"), "{sse_body}");
    }

    #[test]
    fn command_inventory_failure_is_retryable_over_sync() {
        let srv = TestTlsServer::start("cmd-rollback");
        let id = "km-retry";
        let joined = srv.join(id, true);
        let token = &joined.machine_token;
        let (st, queued) = srv.api("POST", "machines/km-retry/actions", json!({"action": "cordon"}));
        assert_eq!(st, 202);
        srv.sync(id, token, 500, Value::Null);
        let sql = |text: &str| {
            srv.store
                .db()
                .with_sqlite(|conn| conn.execute_batch(text).map_err(|e| e.to_string()))
                .unwrap()
        };
        sql(
            "CREATE TRIGGER fail_inventory BEFORE INSERT ON machine_telemetry WHEN NEW.cordoned = 1
             BEGIN SELECT RAISE(ABORT, 'forced inventory failure'); END;",
        );
        let mut req = serde_json::to_value(sample_sync_req(id, token, id, "Kiri Linux 0.3.0", 0, false, None)).unwrap();
        req["command_results"] = json!([{"id": queued["id"], "status": "completed"}]);
        let submit = || tls_json(srv.addr, &srv.ca_fp, "POST", "/v1/machines/sync", None, Some(&req)).unwrap();
        let (st, body) = submit();
        assert_eq!(st, 500);
        assert!(body.contains("forced inventory failure"));
        let telemetry = || srv.get("machines/km-retry/telemetry");
        assert_eq!(telemetry()["actions"][0]["status"], "queued");
        assert_eq!(telemetry()["cordoned"], false);
        sql("DROP TRIGGER fail_inventory;
             CREATE TRIGGER fail_snapshot BEFORE UPDATE ON fleet_snapshot
             WHEN (SELECT cordoned FROM machine_telemetry WHERE machine_id = 'km-retry') = 1
             BEGIN SELECT RAISE(ABORT, 'forced snapshot failure'); END;");
        assert_eq!(submit().0, 500);
        assert_eq!(telemetry()["actions"][0]["status"], "queued");
        assert_eq!(telemetry()["cordoned"], false);
        sql("DROP TRIGGER fail_snapshot");
        assert_eq!(submit().0, 200);
        assert_eq!(telemetry()["actions"][0]["status"], "completed");
        assert_eq!(telemetry()["cordoned"], true);
    }

    #[test]
    fn failure_to_insert_revision_does_not_queue_config() {
        let srv = TestTlsServer::start("cfg-rollback");
        let joined = srv.join("km-rev", true);
        srv.store
            .db()
            .with_sqlite(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER fail_revision BEFORE INSERT ON machine_config_revisions
             BEGIN SELECT RAISE(ABORT, 'forced revision failure'); END;",
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        let cfg = "schema: kiri.node/v1\nnode:\n  hostname: example\n  image: example\n";
        let (st, _) = srv.api("PUT", "machines/km-rev/config", json!({"configYaml": cfg}));
        assert_eq!(st, 500);
        let response = srv.sync("km-rev", &joined.machine_token, 5, Value::Null);
        assert_eq!(response["desired_config_rev"], 0);
        assert!(response["desired_config"].is_null());
        assert_eq!(srv.get("machines/km-rev/config")["revision"], 0);
    }

    #[test]
    fn config_history_redacts_legacy_rows_for_viewers_and_admins() {
        let srv = TestTlsServer::start("cfg-viewer");
        let joined = srv.join("km-history", true);
        let viewer = srv
            .store
            .create_user(
                kiri_node_proto::fleet::CreateUserRequest {
                    name: "config-reader".into(),
                    email: String::new(),
                    role: "viewer".into(),
                },
                "admin",
            )
            .unwrap();
        let secret = format!("test-cred-{}", std::process::id());
        let cfg = format!(
            r#"schema = "kiri.node/v1"
[node]
hostname = "alpha-1"
image = "alpha:1"
[fleet]
join_token = "{secret}"
[workloads.containers.web]
image = "web:1"
[workloads.containers.web.env]
API_SECRET = "{secret}"
[[workloads.registries]]
host = "ghcr.io"
username = "puller"
password = "{secret}"
# {secret}
"#
        );
        let put = |text: &str| {
            srv.api("PUT", "machines/km-history/config", json!({"configYaml": text}))
                .0
        };
        assert_eq!(put(&cfg), 202);
        let shown = srv.get("machines/km-history/config")["configYaml"]
            .as_str()
            .unwrap()
            .to_string();
        let dry_run = |text: &str| {
            let (status, body) = srv.api("POST", "machines/km-history/config/diff", json!({ "configYaml": text }));
            assert_eq!(status, 200);
            assert!(!body.to_string().contains(&secret));
            body["valid"].as_bool().unwrap()
        };
        assert!(dry_run(&shown));
        assert!(!dry_run(&shown.replace("puller", "other")));
        assert_eq!(put(&shown.replace("puller", "other")), 400);
        assert_eq!(put(&shown), 202);
        let sync = srv.sync("km-history", &joined.machine_token, 5, Value::Null);
        let workloads = &sync["desired_config"]["workloads"];
        assert!(workloads["registries"][0]["password"] == secret);
        assert!(workloads["containers"]["web"]["env"]["API_SECRET"] == secret);
        let yaml = format!(
            "schema: kiri.node/v1\nnode:\n  hostname: legacy\n  image: legacy\nfleet:\n  join_token: {secret}\n"
        );
        srv.store
            .db()
            .with_sqlite(|conn| {
                let stored: String = conn
                    .query_row("SELECT config_yaml FROM machine_config_revisions LIMIT 1", [], |r| {
                        r.get(0)
                    })
                    .map_err(|e| e.to_string())?;
                assert!(!stored.contains(&secret));
                conn.execute(
                    "UPDATE machine_config_revisions SET config_yaml = CASE revision WHEN 1 THEN ?1 ELSE ?2 END",
                    rusqlite::params![yaml, cfg],
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        for token in [&viewer.token, &srv.admin_token] {
            let (status, body) =
                tls_get(srv.addr, &srv.ca_fp, "/api/v1/machines/km-history/config", Some(token)).unwrap();
            assert_eq!(status, 200);
            assert!(!body.contains(&secret));
            let config: Value = serde_json::from_str(&body).unwrap();
            assert!(config["configYaml"].as_str().unwrap().contains("<redacted>"));
            let revisions = config["revisions"].as_array().unwrap();
            assert_eq!(revisions.len(), 2);
            assert!(
                revisions
                    .iter()
                    .all(|rev| rev["configYaml"].as_str().unwrap().contains("<redacted>"))
            );
        }
    }

    #[test]
    fn saved_config_is_delivered_to_the_node() {
        let srv = TestTlsServer::start("decl-cfg");
        let joined = srv.join("km-cfg", true);
        let put = |id: &str, text: &str| srv.api("PUT", &format!("machines/{id}/config"), json!({ "configYaml": text }));
        let get = || srv.get("machines/km-cfg/config");
        assert_eq!(get()["delivery"], "none");

        let rev1 = "schema: kiri.node/v1\nnode:\n  hostname: baremetal-01\n  image: Kiri Linux 0.3.0\n";
        let (st, v) = put("km-cfg", rev1);
        assert_eq!(st, 202, "{v}");
        assert_eq!((&v["revision"], &v["status"]), (&json!(1), &json!("queued")));
        let rev = v["fleetRev"].as_u64().unwrap();
        assert_eq!(v["warnings"], json!([]));
        assert_eq!(get()["delivery"], "queued");

        // It really arrives on the next check-in, and is applied once the node says so.
        let resp = srv.sync("km-cfg", &joined.machine_token, 5, Value::Null);
        assert_eq!(resp["desired_config_rev"], rev);
        assert_eq!(resp["desired_config"]["node"]["hostname"], "baremetal-01");
        assert_eq!(get()["delivery"], "queued");
        srv.sync("km-cfg", &joined.machine_token, 5, json!({ "applied_fleet_rev": rev }));
        assert_eq!(get()["delivery"], "applied");

        let rev2 = rev1.replace("0.3.0", "0.4.0");
        let diff = |text: &str| {
            let (st, v) = srv.api("POST", "machines/km-cfg/config/diff", json!({ "configYaml": text }));
            assert_eq!(st, 200, "{v}");
            v
        };
        let d = diff(&rev2);
        assert_eq!(d["valid"], true);
        let lines = d["diffLines"].as_array().unwrap();
        assert!(lines.iter().any(|l| l["kind"] == "del" && l["line"] == "image = \"Kiri Linux 0.3.0\""));
        assert!(lines.iter().any(|l| l["kind"] == "add" && l["line"] == "image = \"Kiri Linux 0.4.0\""));
        for bad in ["   ", "schema: kiri.node/v1\nnode: [", "[node\nhostname = 1", "schema: other/v9\nnode:\n  hostname: x\n"] {
            assert_eq!(diff(bad)["valid"], false, "{bad:?}");
            assert_eq!(put("km-cfg", bad).0, 400, "{bad:?}");
        }
        // Settings the node would drop are pointed out.
        let d = diff(&format!("{rev1}turbo: true\n"));
        assert!(d["warnings"][0].as_str().unwrap().contains("'turbo'"), "{d}");

        assert_eq!(put("km-cfg", &rev2).0, 202);
        let c = get();
        assert_eq!(c["revision"], 2);
        let shown = kiri_node_config::NodeConfig::parse_toml(c["configYaml"].as_str().unwrap()).unwrap();
        assert_eq!(shown.node.image, "Kiri Linux 0.4.0");
        assert_eq!(c["revisions"].as_array().unwrap().len(), 2);

        // A config pushed another way since then is what the editor opens, not the stale text.
        let toml = "schema = \"kiri.node/v1\"\n\n[node]\nhostname = \"baremetal-02\"\nimage = \"Kiri Linux 0.4.0\"\n\n[fleet]\njoin_token = \"kjt_secret\"\n";
        assert_eq!(srv.api("POST", "machines/km-cfg/config", json!({ "config_toml": toml })).0, 200);
        let shown = get()["configYaml"].as_str().unwrap().to_string();
        assert!(shown.contains("baremetal-02") && !shown.contains("kjt_secret"));
        // Saving the text with the secret hidden keeps the secret.
        assert_eq!(put("km-cfg", &shown).0, 202);
        let resp = srv.sync("km-cfg", &joined.machine_token, 5, Value::Null);
        assert_eq!(resp["desired_config"]["fleet"]["join_token"], "kjt_secret");

        assert_eq!(put("km-none", rev1).0, 404);
    }

    #[test]
    fn boot_profile_uses_paths_this_controller_serves() {
        let rel = std::env::temp_dir().join(format!("kiri-fleetd-http-boot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&rel);
        for arch in ["x86_64", "arm64"] {
            let dir = rel.join("0.3.0").join(arch);
            std::fs::create_dir_all(&dir).unwrap();
            let gz = flate2::write::GzEncoder::new(
                std::fs::File::create(dir.join("bundle.tar.gz")).unwrap(),
                flate2::Compression::fast(),
            );
            let mut tar = tar::Builder::new(gz);
            for name in ["vmlinuz", "initramfs.cpio.gz"] {
                let data = format!("{arch} {name}");
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tar.append_data(&mut hdr, name, data.as_bytes()).unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap();
            std::fs::write(
                dir.join("manifest.json"),
                format!(r#"{{"image":"Kiri Linux 0.3.0","arch":"{arch}","sha256":"0","size_bytes":1}}"#),
            )
            .unwrap();
        }
        let srv = TestTlsServer::start_with_releases("boot", Some(rel.clone()));
        let build = |body: Value| srv.api("POST", "enrollment/boot-profile", body);

        for (asked, arch) in [("amd64", "x86_64"), ("x86_64", "x86_64"), ("arm64", "arm64"), ("aarch64", "arm64")] {
            let (st, bp) = build(json!({ "token": "kjt_live_999", "hostname": "rack-a-01", "arch": asked }));
            assert_eq!(st, 200, "{bp}");
            let script = bp["ipxeScript"].as_str().unwrap();
            assert!(script.starts_with("#!ipxe\n"));
            let base = script.lines().find_map(|l| l.strip_prefix("set base ")).unwrap();
            assert_eq!(base, format!("https://{}/netboot/{arch}", srv.addr));
            // Follow the script the way iPXE does.
            for (verb, file) in [("kernel ", "vmlinuz"), ("initrd ", "initramfs.cpio.gz")] {
                let line = script.lines().find_map(|l| l.strip_prefix(verb)).unwrap();
                let url = line.split(' ').next().unwrap().replace("${base}", base);
                let path = url.strip_prefix(&format!("https://{}", srv.addr)).unwrap();
                assert_eq!(path, format!("/netboot/{arch}/{file}"));
                assert_eq!(netboot::boot_asset_for_path(path), Some((arch, file)));
                let (st, body) = tls_get(srv.addr, &srv.ca_fp, path, None).unwrap();
                assert_eq!((st, body), (200, format!("{arch} {file}")));
            }
            let cmdline = bp["kernelCmdline"].as_str().unwrap();
            assert!(script.contains(cmdline));
            for arg in ["kiri.join=kjt_live_999", "kiri.hostname=rack-a-01", &format!("kiri.ca_fp={}", srv.ca_fp)] {
                assert!(cmdline.split(' ').any(|a| a == arg), "{arg} in {cmdline}");
            }
            let user_data: toml::Value = toml::from_str(bp["userDataToml"].as_str().unwrap()).unwrap();
            assert_eq!(user_data["fleet"]["join_token"].as_str(), Some("kjt_live_999"));
        }
        assert_eq!(tls_get(srv.addr, &srv.ca_fp, "/netboot/amd64/vmlinuz", None).unwrap().0, 404);
        assert_eq!(tls_get(srv.addr, &srv.ca_fp, "/netboot/x86_64/../secret", None).unwrap().0, 404);

        // Settings the first boot cannot take are named instead of being written as if they worked.
        let (st, bp) = build(json!({
            "token": "kjt_1", "staticIp": "10.20.0.15/24", "vlanId": 120, "installDisk": "/dev/nvme0n1"
        }));
        assert_eq!(st, 200);
        let cmdline = bp["kernelCmdline"].as_str().unwrap();
        assert!(cmdline.contains("kiri.install=/dev/nvme0n1"));
        assert!(!cmdline.contains("vlan") && !cmdline.contains("10.20"));
        let warnings = bp["warnings"].to_string();
        assert!(warnings.contains("DHCP") && warnings.contains("kiri.install_url"), "{warnings}");

        // Nothing can add its own kernel arguments or iPXE lines.
        for bad in [
            json!({ "token": "" }),
            json!({ "token": "a b" }),
            json!({ "token": "a\nchain http://evil" }),
            json!({ "token": "a${net0/mac}" }),
            json!({ "token": "ok", "hostname": "x init=/bin/sh" }),
            json!({ "token": "ok", "installDisk": "nvme0n1" }),
            json!({ "token": "ok", "arch": "riscv64" }),
            json!({ "token": "ok", "vlanId": 5000 }),
        ] {
            assert_eq!(build(bad.clone()).0, 400, "{bad}");
        }

        // With the netboot listener on, machines load over plain HTTP from there.
        let status = netboot::spawn_netboot(netboot::NetbootConfig {
            http_listen: "127.0.0.1:0".into(),
            advertise_ip: std::net::Ipv4Addr::LOCALHOST,
            http_port: 0,
            fleet_url: srv.store.controller_url().into(),
            ca_fingerprint: srv.ca_fp.clone(),
            default_join_token: None,
            releases_dir: Some(rel.clone()),
            tftp_dir: None,
            enable_pxe_udp: false,
        })
        .unwrap();
        let (_, bp) = build(json!({ "token": "kjt_2", "arch": "amd64" }));
        let base = bp["netbootBase"].as_str().unwrap();
        assert!(base.starts_with("http://127.0.0.1:"), "{base} {status:?}");
        let mut tcp = TcpStream::connect(base.strip_prefix("http://").unwrap()).unwrap();
        tcp.write_all(b"GET /netboot/x86_64/vmlinuz HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut got = String::new();
        tcp.read_to_string(&mut got).unwrap();
        assert!(got.starts_with("HTTP/1.1 200") && got.ends_with("x86_64 vmlinuz"), "{got}");
        let _ = std::fs::remove_dir_all(&rel);
    }

    #[test]
    fn etcd_snapshot_and_restore_run_on_the_control_plane() {
        let srv = TestTlsServer::start("etcd");
        let joined = srv.join("km-cp", true);
        let tok = joined.machine_token.as_str();
        let (st, v) = srv.api("POST", "clusters", json!({ "name": "prod-eu", "control_plane": ["km-cp"] }));
        assert_eq!(st, 201, "{v}");
        let create = |body: Value| srv.api("POST", "clusters/prod-eu/etcd/snapshots", body);
        let restore = |id: &str| srv.api("POST", "clusters/prod-eu/etcd/restore", json!({ "snapshotId": id }));
        let list = || srv.get("clusters/prod-eu/etcd/snapshots");
        let sync = |extra: Value| srv.sync("km-cp", tok, 500, extra);
        assert_eq!(list(), json!([]), "no made-up snapshots");

        assert_eq!(create(json!({ "s3Uri": "s3://bucket/x.db" })).0, 400);
        assert_eq!(srv.api("POST", "clusters/none/etcd/snapshots", json!({})).0, 404);

        let (st, snap) = create(json!({ "name": "nightly" }));
        assert_eq!(st, 202, "{snap}");
        assert_eq!(snap["status"], "queued");
        assert_eq!((&snap["sizeBytes"], &snap["sha256"]), (&Value::Null, &Value::Null));
        assert_eq!(create(json!({ "name": "second" })).0, 409, "one action at a time");

        // It is the same queue as `POST /clusters/{name}/backup`, delivered on check-in.
        let action = sync(Value::Null)["pending_etcd_action"].clone();
        assert!(action.to_string().contains(snap["id"].as_str().unwrap()), "{action}");
        assert_eq!(list()[0]["status"], "queued");
        let reported = json!([{
            "name": "nightly-km-cp-1", "size_bytes": 7_340_032, "sha256": "ab12", "modified_epoch_secs": 1_790_000_000
        }]);
        sync(json!({ "completed_etcd_action_id": snap["id"], "etcd_snapshots": reported }));
        let l = list();
        assert_eq!(l.as_array().unwrap().len(), 1, "{l}");
        assert_eq!((&l[0]["status"], &l[0]["sizeBytes"], &l[0]["sha256"]), (&json!("available"), &json!(7_340_032), &json!("ab12")));

        assert_eq!(restore("etcdsnap_missing").0, 404);
        let (st, r) = restore("nightly-km-cp-1");
        assert_eq!(st, 202, "{r}");
        assert_eq!(r["status"], "restore_queued");
        assert_eq!(list()[0]["status"], "restore_queued");
        assert_eq!(restore("nightly-km-cp-1").0, 409);
        assert!(sync(Value::Null)["pending_etcd_action"].to_string().contains("nightly-km-cp-1"));
        sync(json!({ "completed_etcd_action_id": r["requestId"], "etcd_action_error": "k3s did not start" }));
        assert_eq!((&list()[0]["status"], &list()[0]["detail"]), (&json!("restore_failed"), &json!("k3s did not start")));
    }

    fn tls_request_bytes(
        addr: SocketAddr,
        ca_fp: &str,
        method: &str,
        path: &str,
        auth_header: Option<&str>,
    ) -> Result<(u16, String, Vec<u8>), String> {
        let cli_cfg = tls::client_config_pinned_ca_fingerprint(ca_fp).map_err(|e| e.to_string())?;
        let sni = tls::server_name_from_addr(&addr.to_string()).map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
        let conn = rustls::ClientConnection::new(cli_cfg, sni).map_err(|e| e.to_string())?;
        let mut stream = StreamOwned::new(conn, tcp);
        let auth_hdr = auth_header
            .map(|h| format!("Authorization: {h}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_hdr}Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "missing HTTP header terminator".to_string())?;
        let head = String::from_utf8_lossy(&raw[..split]).into_owned();
        let body = raw[split + 4..].to_vec();
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("bad HTTP response head: {head}"))?;
        Ok((status, head, body))
    }

    #[test]
    fn web_dir_serves_static_assets_spa_fallback_and_rejects_traversal() {
        let srv = TestTlsServer::start("web-dir");
        let web_dir = srv.dir.join("web-dist");
        let assets_dir = web_dir.join("assets");
        std::fs::create_dir_all(&assets_dir).unwrap();

        let outside_secret = srv.dir.join("outside-secret.txt");
        std::fs::write(&outside_secret, b"top-secret").unwrap();

        let index_html = "<!doctype html><html><head><title>Vite Console</title><script>window.__URL=__KIRI_CONTROLLER_URL__;</script></head><body><div id=\"root\"></div></body></html>";
        std::fs::write(web_dir.join("index.html"), index_html).unwrap();
        std::fs::write(assets_dir.join("app.js"), "console.log('kiri-vite');").unwrap();
        std::fs::write(assets_dir.join("app.css"), "body{margin:0}").unwrap();
        let woff2_bytes: &[u8] = b"wOF2\x00\x01\x00\x00\xff\xfe\x00\x42";
        std::fs::write(assets_dir.join("instrument-sans.woff2"), woff2_bytes).unwrap();
        std::fs::write(web_dir.join("manifest.json"), r#"{"name":"Kiri"}"#).unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_secret, assets_dir.join("escape.js")).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let store = Arc::clone(&srv.store);
        let cfg = HttpServerConfig {
            web_dir: Some(web_dir.clone()),
        };
        std::thread::spawn(move || serve_tls_with_config(listener, store, None, cfg));

        // 1. Root serves index.html with no-store, CSP allowing self + data fonts/images, and injected URL.
        let (st, head, body) = tls_request_bytes(addr, &srv.ca_fp, "GET", "/", None).unwrap();
        assert_eq!(st, 200);
        assert!(head.contains("Content-Type: text/html; charset=utf-8"), "{head}");
        assert!(head.contains("Cache-Control: no-store"), "{head}");
        assert!(head.contains("font-src 'self' data:"), "{head}");
        assert!(head.contains("img-src 'self' data:"), "{head}");
        assert!(head.contains("style-src 'self' 'unsafe-inline'"), "{head}");
        assert!(head.contains("connect-src 'self'"), "{head}");
        let html = String::from_utf8(body).unwrap();
        assert!(html.contains("Vite Console"), "{html}");
        assert!(html.contains(srv.store.controller_url()), "{html}");

        // 2. /assets/app.js serves JS with immutable cache header.
        let (st, head, body) =
            tls_request_bytes(addr, &srv.ca_fp, "GET", "/assets/app.js", None).unwrap();
        assert_eq!(st, 200);
        assert!(head.contains("Content-Type: application/javascript; charset=utf-8"), "{head}");
        assert!(head.contains("Cache-Control: public, max-age=31536000, immutable"), "{head}");
        assert!(head.contains("X-Content-Type-Options: nosniff"), "{head}");
        assert_eq!(body, b"console.log('kiri-vite');");

        // 3. /assets/instrument-sans.woff2 serves raw binary font with font/woff2 MIME + immutable cache.
        let (st, head, body) = tls_request_bytes(
            addr,
            &srv.ca_fp,
            "GET",
            "/assets/instrument-sans.woff2",
            None,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(head.contains("Content-Type: font/woff2"), "{head}");
        assert!(head.contains("Cache-Control: public, max-age=31536000, immutable"), "{head}");
        assert_eq!(body, woff2_bytes);

        // 4. HEAD /assets/app.js returns headers with empty body.
        let (st, head, body) =
            tls_request_bytes(addr, &srv.ca_fp, "HEAD", "/assets/app.js", None).unwrap();
        assert_eq!(st, 200);
        assert!(head.contains("Content-Type: application/javascript; charset=utf-8"), "{head}");
        assert!(body.is_empty());

        // 5. SPA route falls back to index.html with no-store.
        let (st, head, body) =
            tls_request_bytes(addr, &srv.ca_fp, "GET", "/machines/km-01", None).unwrap();
        assert_eq!(st, 200);
        assert!(head.contains("Content-Type: text/html; charset=utf-8"), "{head}");
        assert!(head.contains("Cache-Control: no-store"), "{head}");
        assert!(String::from_utf8(body).unwrap().contains("Vite Console"));

        // 6. Path traversal and escaping symlinks return 404 (never index.html or secret bytes).
        for bad in [
            "/../etc/passwd",
            "/%2e%2e/etc/passwd",
            "/assets/../../outside-secret.txt",
            "/assets/..%2f..%2foutside-secret.txt",
            "/assets/%5c..%5coutside-secret.txt",
            "/../outside-secret.txt",
            "//etc/passwd",
        ] {
            let (st, _, body) = tls_request_bytes(addr, &srv.ca_fp, "GET", bad, None).unwrap();
            assert_eq!(st, 404, "traversal path {bad} must return 404");
            assert!(!body.windows(10).any(|w| w == b"top-secret"), "{bad}");
        }
        #[cfg(unix)]
        {
            let (st, _, body) =
                tls_request_bytes(addr, &srv.ca_fp, "GET", "/assets/escape.js", None).unwrap();
            assert_eq!(st, 404, "escaping symlink must return 404");
            assert!(!body.windows(10).any(|w| w == b"top-secret"));
        }

        // 7. Missing /assets/* returns 404 (not index.html).
        let (st, head, body) =
            tls_request_bytes(addr, &srv.ca_fp, "GET", "/assets/missing.js", None).unwrap();
        assert_eq!(st, 404);
        assert!(!head.contains("text/html"), "{head}");
        assert!(!String::from_utf8_lossy(&body).contains("Vite Console"));

        // 8. Reserved prefixes (/api/*, /netboot/*, /console/*, /v1/*) never fall back to index.html.
        let auth = format!("Bearer {}", srv.admin_token);
        let (st, _, body) = tls_request_bytes(
            addr,
            &srv.ca_fp,
            "GET",
            "/api/v1/does-not-exist",
            Some(&auth),
        )
        .unwrap();
        assert_eq!(st, 404);
        assert!(!String::from_utf8_lossy(&body).contains("Vite Console"));

        for reserved in [
            "/api/does-not-exist",
            "/netboot/does-not-exist",
            "/console/vm-1/extra",
            "/v1/does-not-exist",
        ] {
            let (st, _, body) =
                tls_request_bytes(addr, &srv.ca_fp, "GET", reserved, None).unwrap();
            assert_eq!(st, 404, "reserved path {reserved} must return 404");
            assert!(!String::from_utf8_lossy(&body).contains("Vite Console"));
        }
    }

    #[test]
    fn embedded_web_serving_and_mime_table() {
        let srv = TestTlsServer::start("embedded-web");

        // Empty embedded table returns None so dispatch falls back to CONSOLE_HTML.
        assert!(serve_embedded_web(&srv.store, "/", false, &[]).is_none());

        let files: &[(&str, &[u8])] = &[
            ("index.html", b"<!doctype html><html>Embedded __KIRI_CONTROLLER_URL__</html>"),
            ("assets/index-123.js", b"export const x = 1;"),
            ("assets/index-123.css", b"body{color:#fff}"),
            ("assets/font.woff2", b"wOF2binary"),
            ("favicon.ico", b"ico"),
        ];

        let root = serve_embedded_web(&srv.store, "/", false, files).unwrap();
        assert_eq!(root.status(), 200);
        assert_eq!(root.header("Cache-Control"), Some("no-store"));
        assert!(String::from_utf8_lossy(root.body()).contains(srv.store.controller_url()));

        let js = serve_embedded_web(&srv.store, "/assets/index-123.js", false, files).unwrap();
        assert_eq!(js.status(), 200);
        assert_eq!(js.content_type, "application/javascript; charset=utf-8");
        assert_eq!(
            js.header("Cache-Control"),
            Some("public, max-age=31536000, immutable")
        );

        let font = serve_embedded_web(&srv.store, "/assets/font.woff2", false, files).unwrap();
        assert_eq!(font.status(), 200);
        assert_eq!(font.content_type, "font/woff2");
        assert_eq!(font.body(), b"wOF2binary");

        let spa = serve_embedded_web(&srv.store, "/clusters/prod", false, files).unwrap();
        assert_eq!(spa.status(), 200);
        assert_eq!(spa.header("Cache-Control"), Some("no-store"));
        assert!(String::from_utf8_lossy(spa.body()).contains("Embedded"));

        let missing_asset =
            serve_embedded_web(&srv.store, "/assets/missing.js", false, files).unwrap();
        assert_eq!(missing_asset.status(), 404);

        let traversal = serve_embedded_web(&srv.store, "/../etc/passwd", false, files).unwrap();
        assert_eq!(traversal.status(), 404);

        for reserved in ["/api/v1/foo", "/netboot/foo", "/console/foo", "/v1/foo"] {
            let resp = serve_embedded_web(&srv.store, reserved, false, files).unwrap();
            assert_eq!(resp.status(), 404, "{reserved}");
        }

        // Verify all required MIME mappings.
        for (path, expected) in [
            ("index.html", "text/html; charset=utf-8"),
            ("assets/app.js", "application/javascript; charset=utf-8"),
            ("assets/app.mjs", "application/javascript; charset=utf-8"),
            ("assets/app.css", "text/css; charset=utf-8"),
            ("assets/logo.svg", "image/svg+xml"),
            ("assets/f.woff2", "font/woff2"),
            ("assets/f.woff", "font/woff"),
            ("assets/f.ttf", "font/ttf"),
            ("assets/p.png", "image/png"),
            ("manifest.json", "application/json"),
            ("favicon.ico", "image/x-icon"),
        ] {
            assert_eq!(static_content_type(path), expected, "{path}");
        }
    }
}
