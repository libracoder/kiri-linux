//! `kiri-edge`: a small HTTP/1.1 reverse proxy that serves the route table published by
//! `kiri-fleetd`.
//!
//! Routes are looked up by lowercase `Host` (without port) and then by longest path prefix, and
//! each request goes to the next backend in turn. Requests are parsed strictly and rebuilt for the
//! backend, so a request whose length is ambiguous is refused instead of forwarded. Every
//! connection carries one request: both sides are told `Connection: close`.
//!
//! The whole table is swapped at once. Requests already running keep the backends they started
//! with, and [`EdgeProxy::acked_generation`] only names a generation once it is live on a bound
//! listener, because the control plane stops old tasks as soon as it sees that acknowledgement.
//!
//! This proxy speaks plain HTTP. It does not terminate TLS or forward `Upgrade` requests.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use kiri_stacks_proto::{PublishedRoute, validate_host};
use serde::{Deserialize, Serialize};

/// Stack size of a connection thread. Buffers live on the heap.
const CONNECTION_STACK_BYTES: usize = 256 * 1024;
const COPY_BUF_BYTES: usize = 16 * 1024;
/// Longest accepted chunk-size line, and the most trailer bytes read after a chunked body.
const MAX_CHUNK_LINE_BYTES: usize = 1024;
const MAX_TRAILER_BYTES: usize = 8 * 1024;
/// Backends tried for one request before giving up.
const MAX_CONNECT_ATTEMPTS: usize = 3;
/// Informational (1xx) answers skipped while waiting for the final one.
const MAX_INTERIM_RESPONSES: usize = 8;
/// Read poll slice used by the upload loop so early backend responses stop it without shutting
/// down the client's read half.
const UPLOAD_CANCEL_POLL: Duration = Duration::from_millis(25);
const PROXY_V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// Route snapshot as `kiri-fleetd` publishes it (`PublishedRouteTable` on the wire).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedRouteTable {
    pub generation: u64,
    pub acked_generation: u64,
    pub routes: Vec<PublishedRoute>,
}

/// One route of the proxy: a host, a path prefix and the healthy backends behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRoute {
    pub host: String,
    /// Matches whole path segments: `/api` covers `/api` and `/api/x`, not `/apix`.
    pub path_prefix: String,
    pub backends: Vec<SocketAddr>,
    /// Send a PROXY protocol v2 header to the backend before the request.
    pub proxy_protocol: bool,
}

/// Bounds that keep slow or hostile clients and dead backends from holding threads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeLimits {
    pub max_connections: usize,
    pub max_connections_per_client: usize,
    pub max_head_bytes: usize,
    pub max_headers: usize,
    pub max_body_bytes: u64,
    /// Time a client has to send its complete request head.
    pub head_timeout: Duration,
    /// Time a client has to send its complete request body.
    pub body_timeout: Duration,
    pub connect_timeout: Duration,
    /// Longest silence tolerated on an established connection.
    pub io_timeout: Duration,
    /// Allow routing to loopback backends (`127.0.0.0/8`, `::1`). Disabled in production so a
    /// compromised worker or route cannot SSRF host-local services on an edge node.
    pub allow_loopback_backends: bool,
}

impl Default for EdgeLimits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_connections_per_client: 256,
            max_head_bytes: 32 * 1024,
            max_headers: 100,
            max_body_bytes: 100 * 1024 * 1024,
            head_timeout: Duration::from_secs(10),
            body_timeout: Duration::from_secs(300),
            connect_timeout: Duration::from_secs(3),
            io_timeout: Duration::from_secs(60),
            allow_loopback_backends: false,
        }
    }
}

#[derive(Debug)]
struct RouteEntry {
    path_prefix: String,
    backends: Vec<SocketAddr>,
    proxy_protocol: bool,
    next: AtomicUsize,
}

impl RouteEntry {
    /// Backends in the order this request should try them.
    fn rotation(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let len = self.backends.len();
        (0..len.min(MAX_CONNECT_ATTEMPTS))
            .map(move |i| self.backends[(start.wrapping_add(i)) % len])
    }
}

/// The live routes together with the generation they came from, always replaced as one value.
#[derive(Debug, Default)]
struct RouteTableState {
    applied_generation: Option<u64>,
    /// Longest path prefix first within each host.
    hosts: HashMap<String, Vec<Arc<RouteEntry>>>,
}

#[derive(Debug, Default)]
struct ActiveConnections {
    total: usize,
    per_client: HashMap<IpAddr, usize>,
}

#[derive(Debug)]
struct Inner {
    table: Arc<RwLock<RouteTableState>>,
    limits: EdgeLimits,
    serving: AtomicBool,
    stopping: AtomicBool,
    active: Mutex<ActiveConnections>,
}

/// A running `kiri-edge` listener. Dropping it stops accepting connections.
#[derive(Debug)]
pub struct EdgeProxy {
    inner: Arc<Inner>,
    local_addr: SocketAddr,
}

impl EdgeProxy {
    /// Binds `bind_addr` and starts serving with an empty route table.
    pub fn start(bind_addr: SocketAddr) -> io::Result<Self> {
        Self::start_with_limits(bind_addr, EdgeLimits::default())
    }

    pub fn start_with_limits(bind_addr: SocketAddr, limits: EdgeLimits) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        let local_addr = listener.local_addr()?;
        let inner = Arc::new(Inner {
            table: Arc::default(),
            limits,
            serving: AtomicBool::new(true),
            stopping: AtomicBool::new(false),
            active: Mutex::default(),
        });
        let accept_inner = Arc::clone(&inner);
        std::thread::Builder::new()
            .name("kiri-edge".into())
            .spawn(move || accept_loop(&listener, &accept_inner))?;
        Ok(Self { inner, local_addr })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// True while the listener is bound and accepting.
    pub fn is_serving(&self) -> bool {
        self.inner.serving.load(Ordering::SeqCst)
    }

    /// Validates `table` and makes it live in one step. On error the current routes stay.
    ///
    /// The generation may go down: after a control plane restore the older table is the
    /// authoritative one. Fencing against stale managers happens before this call.
    pub fn apply_route_table(&self, table: &PublishedRouteTable) -> Result<(), String> {
        let allow_loopback = self.inner.limits.allow_loopback_backends;
        let routes = table
            .routes
            .iter()
            .map(|r| edge_route_from_published(r, allow_loopback))
            .collect::<Result<Vec<_>, _>>()?;
        self.apply_routes(table.generation, routes)
    }

    /// [`Self::apply_route_table`] for routes that carry a path prefix.
    pub fn apply_routes(&self, generation: u64, routes: Vec<EdgeRoute>) -> Result<(), String> {
        let allow_loopback = self.inner.limits.allow_loopback_backends;
        let sanitized = routes
            .into_iter()
            .map(|mut r| {
                r.backends.retain(|addr| {
                    addr.port() != 0
                        && kiri_stacks_proto::parse_backend_ip(
                            &addr.ip().to_string(),
                            allow_loopback,
                        )
                        .is_some()
                });
                r
            })
            .collect();
        let hosts = index_routes(sanitized)?;
        let next = RouteTableState {
            applied_generation: Some(generation),
            hosts,
        };
        // Routes and generation change under one write lock, so nobody sees one without the other.
        *self
            .inner
            .table
            .write()
            .unwrap_or_else(PoisonError::into_inner) = next;
        Ok(())
    }

    /// Generation of the table in use, whether or not the listener is up.
    pub fn applied_generation(&self) -> Option<u64> {
        self.inner
            .table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .applied_generation
    }

    /// Generation that is live on a serving listener, or `None` if there is nothing to acknowledge.
    pub fn acked_generation(&self) -> Option<u64> {
        if !self.is_serving() {
            return None;
        }
        self.applied_generation()
    }

    /// Drops every route, for example when the machine is revoked. Requests get 404 afterwards.
    pub fn clear_routes(&self) {
        *self
            .inner
            .table
            .write()
            .unwrap_or_else(PoisonError::into_inner) = RouteTableState::default();
    }

    /// Stops accepting and waits up to `grace` for running requests. True if all of them finished.
    pub fn shutdown(&self, grace: Duration) -> bool {
        self.stop_accepting();
        let deadline = Instant::now() + grace;
        loop {
            let idle = self.active_connections() == 0;
            if idle && !self.is_serving() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn active_connections(&self) -> usize {
        self.inner
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total
    }

    fn stop_accepting(&self) {
        if self.inner.stopping.swap(true, Ordering::SeqCst) {
            return;
        }
        // The accept call only returns for a connection, so make one.
        let mut wake = self.local_addr;
        if wake.ip().is_unspecified() {
            wake.set_ip(match wake.ip() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            });
        }
        let _ = TcpStream::connect_timeout(&wake, Duration::from_secs(1));
    }
}

impl Drop for EdgeProxy {
    fn drop(&mut self) {
        self.stop_accepting();
    }
}

fn edge_route_from_published(
    route: &PublishedRoute,
    allow_loopback: bool,
) -> Result<EdgeRoute, String> {
    let label = format!("route {}/{}", route.stack, route.service);
    validate_host(&route.domain.host).map_err(|e| format!("{label}: {e}"))?;
    // Drop invalid or disallowed individual backends rather than rejecting the whole table, so
    // one bad worker cannot freeze routing for unrelated healthy stacks.
    let mut backends = Vec::with_capacity(route.backends.len());
    for b in &route.backends {
        if b.port == 0 {
            eprintln!("kiri-edge: {label}: dropped backend with port 0");
            continue;
        }
        let Some(ip) = kiri_stacks_proto::parse_backend_ip(&b.address, allow_loopback) else {
            eprintln!(
                "kiri-edge: {label}: dropped unusable or disallowed backend address {:?}",
                b.address
            );
            continue;
        };
        backends.push(SocketAddr::new(ip, b.port));
    }
    Ok(EdgeRoute {
        host: route.domain.host.clone(),
        path_prefix: "/".into(),
        backends,
        proxy_protocol: route.domain.proxy_protocol,
    })
}

fn index_routes(routes: Vec<EdgeRoute>) -> Result<HashMap<String, Vec<Arc<RouteEntry>>>, String> {
    let mut by_host: BTreeMap<String, BTreeMap<String, RouteEntry>> = BTreeMap::new();
    for route in routes {
        let host = normalize_host(&route.host)
            .ok_or_else(|| format!("route host {:?} is invalid", route.host))?;
        let prefix = normalize_prefix(&route.path_prefix)
            .ok_or_else(|| format!("route path prefix {:?} is invalid", route.path_prefix))?;
        let entry = RouteEntry {
            path_prefix: prefix.clone(),
            backends: route.backends,
            proxy_protocol: route.proxy_protocol,
            next: AtomicUsize::new(0),
        };
        let paths = by_host.entry(host.clone()).or_default();
        if paths.insert(prefix.clone(), entry).is_some() {
            return Err(format!("two routes claim {host}{prefix}"));
        }
    }
    Ok(by_host
        .into_iter()
        .map(|(host, paths)| {
            let mut entries: Vec<_> = paths.into_values().map(Arc::new).collect();
            entries.sort_by_key(|e| std::cmp::Reverse(e.path_prefix.len()));
            (host, entries)
        })
        .collect())
}

/// Lowercase host without its port and trailing dot. `None` if it cannot be a host.
fn normalize_host(raw: &str) -> Option<String> {
    let host = if raw.starts_with('[') {
        let (addr, rest) = raw.split_once(']')?;
        if !(rest.is_empty() || rest.strip_prefix(':').is_some_and(is_port)) {
            return None;
        }
        &raw[..=addr.len()]
    } else {
        match raw.split_once(':') {
            Some((host, port)) if is_port(port) => host,
            Some(_) => return None,
            None => raw,
        }
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    let valid = !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'[' | b']' | b':')
        });
    valid.then(|| host.to_ascii_lowercase())
}

fn is_port(raw: &str) -> bool {
    // RFC 9110 allows an empty port after the colon.
    raw.len() <= 5 && raw.bytes().all(|b| b.is_ascii_digit())
}

/// `/api/` becomes `/api`, the empty prefix becomes `/`.
fn normalize_prefix(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return Some("/".into());
    }
    if !raw.starts_with('/')
        || raw
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'?' | b'#'))
    {
        return None;
    }
    let trimmed = raw.trim_end_matches('/');
    Some(if trimmed.is_empty() { "/" } else { trimmed }.to_owned())
}

fn prefix_matches(prefix: &str, path: &str) -> bool {
    prefix == "/"
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

// -------------------------------------------------------------------------
// Accepting
// -------------------------------------------------------------------------

fn accept_loop(listener: &TcpListener, inner: &Arc<Inner>) {
    /// Clears `serving` however the loop ends, so a dead listener never acknowledges a table.
    struct ServingGuard<'a>(&'a Inner);
    impl Drop for ServingGuard<'_> {
        fn drop(&mut self) {
            self.0.serving.store(false, Ordering::SeqCst);
        }
    }
    let _serving = ServingGuard(inner);

    loop {
        let accepted = listener.accept();
        if inner.stopping.load(Ordering::SeqCst) {
            return;
        }
        let (stream, peer) = match accepted {
            Ok(conn) => conn,
            Err(_) => {
                // Out of descriptors, or the client is already gone. Do not spin on it.
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
        };
        let Some(slot) = ConnectionSlot::acquire(inner, peer.ip()) else {
            // Answered here without reading the request; the write goes to an empty socket buffer.
            let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
            let _ = (&stream).write_all(&plain_response(503, true));
            continue;
        };
        let spawned = std::thread::Builder::new()
            .name("kiri-edge-conn".into())
            .stack_size(CONNECTION_STACK_BYTES)
            .spawn(move || {
                serve_connection(&slot.inner, &stream, peer);
                // Close before the slot is given back, so the count never undercounts sockets.
                drop(stream);
                drop(slot);
            });
        if spawned.is_err() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

struct ConnectionSlot {
    inner: Arc<Inner>,
    client: IpAddr,
}

impl ConnectionSlot {
    fn acquire(inner: &Arc<Inner>, client: IpAddr) -> Option<Self> {
        let mut active = inner.active.lock().unwrap_or_else(PoisonError::into_inner);
        let from_client = active.per_client.get(&client).copied().unwrap_or(0);
        if active.total >= inner.limits.max_connections
            || from_client >= inner.limits.max_connections_per_client
        {
            return None;
        }
        active.total += 1;
        active.per_client.insert(client, from_client + 1);
        Some(Self {
            inner: Arc::clone(inner),
            client,
        })
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        let mut active = self
            .inner
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        active.total -= 1;
        if let Some(n) = active.per_client.get_mut(&self.client) {
            *n -= 1;
            if *n == 0 {
                active.per_client.remove(&self.client);
            }
        }
    }
}

// -------------------------------------------------------------------------
// Serving one request
// -------------------------------------------------------------------------

/// Why a request did not get a complete proxied answer.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    /// Nothing was sent to the client yet: answer with this status.
    Status(u16),
    /// The answer has started or the client is gone: only closing is left.
    Abort,
}

fn lingering_close(stream: &TcpStream) {
    // RFC 9112 section 9.6: closing with unread input resets the connection and can discard the
    // answer we just wrote, so half-close write and drain briefly first.
    let _ = stream.shutdown(Shutdown::Write);
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut last_wait = None;
    let mut sink = vec![0u8; COPY_BUF_BYTES];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let wait = remaining.min(Duration::from_millis(200));
        if last_wait != Some(wait) {
            let _ = stream.set_read_timeout(Some(wait));
            last_wait = Some(wait);
        }
        match (&*stream).read(&mut sink) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

fn serve_connection(inner: &Inner, stream: &TcpStream, peer: SocketAddr) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(inner.limits.io_timeout));
    let mut client = Conn::new(stream, inner.limits.io_timeout);
    let mut head_only = false;
    let mut drain_client = false;
    match proxy_request(inner, &mut client, peer, &mut head_only, &mut drain_client) {
        Ok(()) => {
            if drain_client {
                lingering_close(stream);
            }
        }
        Err(Failure::Status(code)) => {
            if (&*stream)
                .write_all(&plain_response(code, !head_only))
                .is_err()
            {
                return;
            }
            lingering_close(stream);
        }
        Err(Failure::Abort) => {}
    }
}

fn proxy_request(
    inner: &Inner,
    client: &mut Conn<'_>,
    peer: SocketAddr,
    head_only: &mut bool,
    drain_client: &mut bool,
) -> Result<(), Failure> {
    let limits = &inner.limits;
    client.deadline = Some(Instant::now() + limits.head_timeout);
    let raw = client
        .read_head(limits.max_head_bytes)
        .map_err(|e| match e {
            HeadError::TooLarge => Failure::Status(431),
            HeadError::TimedOut => Failure::Status(408),
            HeadError::Closed => Failure::Abort,
        })?;
    let req = RequestHead::parse(&raw, limits)?;
    *head_only = req.method == "HEAD";

    let route = {
        let table = inner.table.read().unwrap_or_else(PoisonError::into_inner);
        let path = req.target.split('?').next().unwrap_or("/");
        table
            .hosts
            .get(&req.host)
            .and_then(|routes| routes.iter().find(|r| prefix_matches(&r.path_prefix, path)))
            .cloned()
            .ok_or(Failure::Status(404))?
    };
    if route.backends.is_empty() {
        return Err(Failure::Status(503));
    }

    let upstream = route
        .rotation()
        .find_map(|addr| TcpStream::connect_timeout(&addr, limits.connect_timeout).ok())
        .ok_or(Failure::Status(502))?;
    let _ = upstream.set_nodelay(true);
    let _ = upstream.set_write_timeout(Some(limits.io_timeout));

    let mut head = Vec::with_capacity(raw.len() + 256);
    if route.proxy_protocol {
        let local = client.stream.local_addr().map_err(|_| Failure::Abort)?;
        head.extend_from_slice(&proxy_v2_header(peer, local));
    }
    req.write_upstream(&mut head, peer.ip());
    (&upstream)
        .write_all(&head)
        .map_err(|_| Failure::Status(502))?;

    if req.framing == Framing::None {
        let mut backend = Conn::new(&upstream, limits.io_timeout);
        let resp = read_response_head(&mut backend, limits, *head_only)?;
        let dechunk = resp.framing == Framing::Chunked && req.http10;
        let mut head = Vec::with_capacity(1024);
        resp.write_downstream(&mut head, dechunk);
        let mut out = client.stream;
        out.write_all(&head).map_err(|_| Failure::Abort)?;
        let rechunk = resp.framing == Framing::Chunked && !dechunk;
        return copy_body(&mut backend, &mut out, resp.framing, rechunk, None, None)
            .map_err(|_| Failure::Abort);
    }

    if req.expect_continue {
        (&mut &*client.stream)
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .map_err(|_| Failure::Abort)?;
    }

    // Stream request body and upstream response concurrently so streaming/echo backends do not
    // deadlock TCP buffers when responses begin before a large upload finishes.
    let upstream_reader = upstream.try_clone().map_err(|_| Failure::Status(502))?;
    let client_writer = client.stream.try_clone().map_err(|_| Failure::Abort)?;
    let _ = client_writer.set_write_timeout(Some(limits.io_timeout));
    let response_written = AtomicBool::new(false);
    let upload_done = AtomicBool::new(false);
    let reader_done = AtomicBool::new(false);
    let writer_failed_first = AtomicBool::new(false);
    let req_http10 = req.http10;
    let is_head_only = *head_only;
    let chunked = req.framing == Framing::Chunked;
    let req_framing = req.framing;

    let (write_res, read_res) = std::thread::scope(|s| {
        let reader = match std::thread::Builder::new()
            .name("kiri-edge-resp".into())
            .stack_size(CONNECTION_STACK_BYTES)
            .spawn_scoped(s, || -> Result<(), Failure> {
                struct ReaderExit<'a> {
                    reader_done: &'a AtomicBool,
                    upstream_reader: &'a TcpStream,
                }
                impl Drop for ReaderExit<'_> {
                    fn drop(&mut self) {
                        self.reader_done.store(true, Ordering::SeqCst);
                        // Unblock any stalled upstream write immediately. Keep the client read
                        // half open so lingering_close can drain active uploads without RST.
                        let _ = self.upstream_reader.shutdown(Shutdown::Both);
                    }
                }
                let _exit = ReaderExit {
                    reader_done: &reader_done,
                    upstream_reader: &upstream_reader,
                };

                let mut backend = Conn::new(&upstream_reader, limits.io_timeout);
                let resp =
                    read_response_head_duplex(&mut backend, limits, is_head_only, &upload_done)?;
                let dechunk = resp.framing == Framing::Chunked && req_http10;
                let mut head = Vec::with_capacity(1024);
                resp.write_downstream(&mut head, dechunk);
                response_written.store(true, Ordering::SeqCst);
                let mut out = &client_writer;
                out.write_all(&head).map_err(|_| Failure::Abort)?;
                let rechunk = resp.framing == Framing::Chunked && !dechunk;
                copy_body(&mut backend, &mut out, resp.framing, rechunk, None, None)
                    .map_err(|_| Failure::Abort)?;
                // Deliver EOF to the client immediately while keeping the read half open for
                // lingering_close if the upload is still in flight.
                let _ = client_writer.shutdown(Shutdown::Write);
                Ok(())
            }) {
            Ok(handle) => handle,
            Err(_) => return (Ok(()), Err(Failure::Status(503))),
        };

        client.deadline = Some(Instant::now() + limits.body_timeout);
        let w = copy_body(
            client,
            &mut &upstream,
            req_framing,
            chunked,
            Some(limits.max_body_bytes),
            Some(&reader_done),
        );
        upload_done.store(true, Ordering::SeqCst);
        match w {
            Ok(()) | Err(CopyError::Write) => {}
            Err(_) => {
                if !reader_done.load(Ordering::SeqCst) {
                    writer_failed_first.store(true, Ordering::SeqCst);
                    // Unblock the reader immediately when the client upload fails or violates limits.
                    let _ = upstream.shutdown(Shutdown::Both);
                }
            }
        }
        let r = reader.join().unwrap_or(Err(Failure::Abort));
        (w, r)
    });

    if !response_written.load(Ordering::SeqCst) && writer_failed_first.load(Ordering::SeqCst) {
        match write_res {
            Err(CopyError::TooLarge) => return Err(Failure::Status(413)),
            Err(CopyError::Malformed) => return Err(Failure::Status(400)),
            Err(CopyError::TimedOut) => return Err(Failure::Status(408)),
            Err(CopyError::Read) => return Err(Failure::Abort),
            Ok(()) | Err(CopyError::Write) => {}
        }
    }
    if write_res.is_err() {
        *drain_client = true;
    }
    read_res
}

fn read_response_head(
    backend: &mut Conn<'_>,
    limits: &EdgeLimits,
    head_only: bool,
) -> Result<ResponseHead, Failure> {
    let done = AtomicBool::new(true);
    read_response_head_duplex(backend, limits, head_only, &done)
}

fn read_response_head_duplex(
    backend: &mut Conn<'_>,
    limits: &EdgeLimits,
    head_only: bool,
    upload_done: &AtomicBool,
) -> Result<ResponseHead, Failure> {
    for _ in 0..MAX_INTERIM_RESPONSES {
        let raw = backend
            .read_head_duplex(limits.max_head_bytes, upload_done, limits.io_timeout)
            .map_err(|e| match e {
                HeadError::TimedOut => Failure::Status(504),
                HeadError::TooLarge | HeadError::Closed => Failure::Status(502),
            })?;
        let resp =
            ResponseHead::parse(&raw, limits.max_headers, head_only).ok_or(Failure::Status(502))?;
        match resp.status {
            // No upgrade was offered, so the backend may not switch protocols.
            101 => return Err(Failure::Status(502)),
            100..=199 => {}
            _ => return Ok(resp),
        }
    }
    Err(Failure::Status(502))
}

fn plain_response(code: u16, with_body: bool) -> Vec<u8> {
    let reason = match code {
        400 => "Bad Request",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Content Too Large",
        417 => "Expectation Failed",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    };
    let body = format!("{code} {reason}\n");
    let mut out = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if with_body {
        out.push_str(&body);
    }
    out.into_bytes()
}

/// PROXY protocol v2 header for a TCP connection from `src` to `dst`.
fn proxy_v2_header(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut out = PROXY_V2_SIGNATURE.to_vec();
    out.push(0x21); // version 2, command PROXY
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            out.extend_from_slice(&[0x11, 0, 12]);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        (s, d) => {
            let v6 = |ip| match ip {
                IpAddr::V4(v4) => Ipv4Addr::to_ipv6_mapped(&v4),
                IpAddr::V6(v6) => v6,
            };
            out.extend_from_slice(&[0x21, 0, 36]);
            out.extend_from_slice(&v6(s).octets());
            out.extend_from_slice(&v6(d).octets());
        }
    }
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out
}

// -------------------------------------------------------------------------
// HTTP/1.1 messages
// -------------------------------------------------------------------------

/// How the end of a body is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
    /// Responses only: the backend closes the connection.
    UntilClose,
}

#[derive(Debug)]
struct Header {
    name: String,
    value: Vec<u8>,
}

impl Header {
    fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// Case-insensitive comparison that also folds ASCII `_` to `-`, preventing header-smuggling
    /// via CGI/WSGI/Go underscore equivalents like `X_Forwarded_For`.
    fn is_normalized(&self, expected: &str) -> bool {
        self.name.len() == expected.len()
            && self.name.bytes().zip(expected.bytes()).all(|(a, b)| {
                let a = if a == b'_' {
                    b'-'
                } else {
                    a.to_ascii_lowercase()
                };
                let b = if b == b'_' {
                    b'-'
                } else {
                    b.to_ascii_lowercase()
                };
                a == b
            })
    }

    fn text(&self) -> Option<&str> {
        std::str::from_utf8(&self.value).ok()
    }
}

fn is_token(raw: &[u8]) -> bool {
    !raw.is_empty()
        && raw
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

/// Splits a head (without its final empty line) into the start line and headers. Bare CR or LF,
/// NUL, ASCII control characters, folded lines and spaces before the colon are refused, since
/// servers disagree on them.
fn split_head(raw: &[u8], max_headers: usize) -> Option<(&[u8], Vec<Header>)> {
    let mut lines = Vec::new();
    let mut rest = raw;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        lines.push(&rest[..pos]);
        rest = &rest[pos + 2..];
    }
    lines.push(rest);
    if lines
        .iter()
        .any(|l| l.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)))
    {
        return None;
    }
    let (start, fields) = lines.split_first()?;
    if start.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let headers = fields
        .iter()
        .map(|line| {
            let colon = line.iter().position(|b| *b == b':')?;
            let (name, value) = (&line[..colon], &line[colon + 1..]);
            if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                return None;
            }
            Some(Header {
                name: is_token(name).then(|| String::from_utf8_lossy(name).into_owned())?,
                value: value.trim_ascii().to_vec(),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    (headers.len() <= max_headers).then_some((start, headers))
}

/// The single agreed `Content-Length`, `Ok(None)` when absent, `Err` when unusable.
fn content_length(headers: &[Header]) -> Result<Option<u64>, ()> {
    let mut found = None;
    for h in headers.iter().filter(|h| h.is("content-length")) {
        let raw = h.text().ok_or(())?;
        if found.is_some() || raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        found = Some(raw.parse::<u64>().map_err(|_| ())?);
    }
    Ok(found)
}

/// `Some(true)` if the only transfer coding is `chunked`, `Some(false)` if there is none.
fn is_chunked(headers: &[Header]) -> Option<bool> {
    let mut codings = headers.iter().filter(|h| h.is("transfer-encoding"));
    match (codings.next(), codings.next()) {
        (None, _) => Some(false),
        (Some(h), None) if h.value.eq_ignore_ascii_case(b"chunked") => Some(true),
        _ => None,
    }
}

/// Headers that describe one connection, including the ones `Connection` names, plus the framing
/// headers this proxy writes itself.
fn is_connection_header(header: &Header, headers: &[Header]) -> bool {
    const FIXED: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
    ];
    FIXED.iter().any(|name| header.is_normalized(name))
        || headers
            .iter()
            .filter(|h| h.is("connection"))
            .filter_map(Header::text)
            .flat_map(|v| v.split(','))
            .any(|name| header.is_normalized(name.trim()))
}

fn push_header(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

fn push_framing(out: &mut Vec<u8>, framing: Framing) {
    match framing {
        Framing::Length(n) => push_header(out, "Content-Length", n.to_string().as_bytes()),
        Framing::Chunked => push_header(out, "Transfer-Encoding", b"chunked"),
        Framing::None | Framing::UntilClose => {}
    }
}

#[derive(Debug)]
struct RequestHead {
    method: String,
    target: String,
    http10: bool,
    /// Normalized, for the route lookup.
    host: String,
    /// As the client sent it, for the backend.
    raw_host: String,
    headers: Vec<Header>,
    framing: Framing,
    expect_continue: bool,
}

impl RequestHead {
    fn parse(raw: &[u8], limits: &EdgeLimits) -> Result<Self, Failure> {
        const BAD: Failure = Failure::Status(400);
        let (start, headers) = split_head(raw, usize::MAX).ok_or(BAD)?;
        if headers.len() > limits.max_headers {
            return Err(Failure::Status(431));
        }
        let start = std::str::from_utf8(start).map_err(|_| BAD)?;
        let mut parts = start.split(' ');
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(BAD);
        };
        let http10 = match version {
            "HTTP/1.1" => false,
            "HTTP/1.0" => true,
            v if v.starts_with("HTTP/") => return Err(Failure::Status(505)),
            _ => return Err(BAD),
        };
        if !is_token(method.as_bytes())
            || method == "CONNECT"
            || !target.starts_with('/')
            || !target
                .bytes()
                .all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
        {
            return Err(BAD);
        }

        let mut hosts = headers.iter().filter(|h| h.is("host"));
        let (Some(host), None) = (hosts.next(), hosts.next()) else {
            return Err(BAD);
        };
        let raw_host = host.text().ok_or(BAD)?.to_owned();
        let host = normalize_host(&raw_host).ok_or(BAD)?;

        let length = content_length(&headers).map_err(|()| BAD)?;
        let framing = match (is_chunked(&headers), length) {
            (None, _) => return Err(Failure::Status(501)),
            // Both at once is the classic request smuggling shape.
            (Some(true), Some(_)) => return Err(BAD),
            (Some(true), None) if http10 => return Err(BAD),
            (Some(true), None) => Framing::Chunked,
            (Some(false), Some(n)) if n > limits.max_body_bytes => {
                return Err(Failure::Status(413));
            }
            (Some(false), Some(n)) => Framing::Length(n),
            (Some(false), None) => Framing::None,
        };

        let mut expect_continue = false;
        for h in headers.iter().filter(|h| h.is("expect")) {
            if !h.value.eq_ignore_ascii_case(b"100-continue") {
                return Err(Failure::Status(417));
            }
            expect_continue = !http10;
        }

        Ok(Self {
            method: method.to_owned(),
            target: target.to_owned(),
            http10,
            host,
            raw_host,
            headers,
            framing,
            expect_continue,
        })
    }

    /// Rebuilds the request for the backend. Forwarding headers from the client are replaced, so
    /// a backend can trust the ones it receives.
    fn write_upstream(&self, out: &mut Vec<u8>, client: IpAddr) {
        const REPLACED: &[&str] = &[
            "host",
            "expect",
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-real-ip",
            "proxy",
        ];
        out.extend_from_slice(format!("{} {} HTTP/1.1\r\n", self.method, self.target).as_bytes());
        push_header(out, "Host", self.raw_host.as_bytes());
        for h in &self.headers {
            if !is_connection_header(h, &self.headers)
                && !REPLACED.iter().any(|name| h.is_normalized(name))
            {
                push_header(out, &h.name, &h.value);
            }
        }
        push_header(out, "X-Forwarded-For", client.to_string().as_bytes());
        push_header(out, "X-Forwarded-Host", self.raw_host.as_bytes());
        push_header(out, "X-Forwarded-Proto", b"http");
        push_framing(out, self.framing);
        out.extend_from_slice(b"Connection: close\r\n\r\n");
    }
}

#[derive(Debug)]
struct ResponseHead {
    status: u16,
    reason: Vec<u8>,
    headers: Vec<Header>,
    framing: Framing,
    length: Option<u64>,
}

impl ResponseHead {
    fn parse(raw: &[u8], max_headers: usize, head_only: bool) -> Option<Self> {
        let (start, headers) = split_head(raw, max_headers)?;
        let rest = start
            .strip_prefix(b"HTTP/1.1 ")
            .or_else(|| start.strip_prefix(b"HTTP/1.0 "))?;
        let (code, reason) = rest.split_at_checked(3)?;
        if !code.iter().all(u8::is_ascii_digit) || !(reason.is_empty() || reason[0] == b' ') {
            return None;
        }
        let status: u16 = std::str::from_utf8(code).ok()?.parse().ok()?;
        if !(100..=599).contains(&status) {
            return None;
        }
        let chunked = is_chunked(&headers)?;
        let length = content_length(&headers).ok()?;
        let framing = if head_only || status < 200 || matches!(status, 204 | 304) {
            Framing::None
        } else if chunked {
            Framing::Chunked
        } else {
            length.map_or(Framing::UntilClose, Framing::Length)
        };
        Some(Self {
            status,
            reason: reason.trim_ascii().to_vec(),
            headers,
            framing,
            length: length.filter(|_| !chunked),
        })
    }

    fn write_downstream(&self, out: &mut Vec<u8>, dechunk: bool) {
        out.extend_from_slice(format!("HTTP/1.1 {} ", self.status).as_bytes());
        out.extend_from_slice(&self.reason);
        out.extend_from_slice(b"\r\n");
        for h in &self.headers {
            if !is_connection_header(h, &self.headers) {
                push_header(out, &h.name, &h.value);
            }
        }
        match (self.framing, self.length) {
            // The length of an answer to HEAD describes the body GET would have had.
            (Framing::None, Some(n)) if !matches!(self.status, 100..=199 | 204) => {
                push_framing(out, Framing::Length(n));
            }
            (Framing::Chunked, _) if dechunk => {}
            (framing, _) => push_framing(out, framing),
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
    }
}

// -------------------------------------------------------------------------
// Reading and copying
// -------------------------------------------------------------------------

#[derive(Debug)]
enum HeadError {
    TooLarge,
    TimedOut,
    Closed,
}

#[derive(Debug, PartialEq, Eq)]
enum CopyError {
    Read,
    TimedOut,
    Write,
    TooLarge,
    Malformed,
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

impl From<io::Error> for CopyError {
    fn from(e: io::Error) -> Self {
        if is_timeout(&e) {
            Self::TimedOut
        } else {
            Self::Read
        }
    }
}

/// Buffered reads from a socket with a limit on silence and an optional overall deadline. The
/// deadline is what stops a client that sends one byte at a time.
#[derive(Debug)]
struct Conn<'a> {
    stream: &'a TcpStream,
    idle: Duration,
    deadline: Option<Instant>,
    last_read_timeout: Option<Duration>,
    buf: Vec<u8>,
    pos: usize,
}

impl<'a> Conn<'a> {
    fn new(stream: &'a TcpStream, idle: Duration) -> Self {
        Self {
            stream,
            idle,
            deadline: None,
            last_read_timeout: None,
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// Reads more input into the buffer. Returns false at the end of the stream.
    fn fill(&mut self) -> io::Result<bool> {
        self.fill_cancelable(None)
    }

    fn fill_cancelable(&mut self, cancel: Option<&AtomicBool>) -> io::Result<bool> {
        let idle_deadline = Instant::now() + self.idle;
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "cancelled",
                ));
            }
            let now = Instant::now();
            let mut limit = idle_deadline.saturating_duration_since(now);
            if let Some(deadline) = self.deadline {
                limit = limit.min(deadline.saturating_duration_since(now));
            }
            if limit.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let wait = if cancel.is_some() {
                limit.min(UPLOAD_CANCEL_POLL)
            } else {
                limit
            };
            if self.last_read_timeout != Some(wait) {
                self.stream.set_read_timeout(Some(wait))?;
                self.last_read_timeout = Some(wait);
            }
            let old = self.buf.len();
            self.buf.resize(old + COPY_BUF_BYTES, 0);
            let mut stream = self.stream;
            let read = loop {
                match stream.read(&mut self.buf[old..]) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    other => break other,
                }
            };
            match read {
                Ok(n) => {
                    self.buf.truncate(old + n);
                    return Ok(n > 0);
                }
                Err(e) if is_timeout(&e) && cancel.is_some() => {
                    self.buf.truncate(old);
                    continue;
                }
                Err(e) => {
                    self.buf.truncate(old);
                    return Err(e);
                }
            }
        }
    }

    /// Reads up to and including the empty line; returns the head without it.
    fn read_head(&mut self, max: usize) -> Result<Vec<u8>, HeadError> {
        let done = AtomicBool::new(true);
        let idle = self.idle;
        self.read_head_duplex(max, &done, idle)
    }

    /// Reads response headers while a request upload may still be streaming. Does not start the
    /// post-upload `post_upload_idle` timer until `upload_done` flips true.
    fn read_head_duplex(
        &mut self,
        max: usize,
        upload_done: &AtomicBool,
        post_upload_idle: Duration,
    ) -> Result<Vec<u8>, HeadError> {
        let mut scanned = 0usize;
        let mut post_upload_started = upload_done.load(Ordering::SeqCst);
        let poll_wait = post_upload_idle.min(Duration::from_millis(100));
        if post_upload_started {
            self.idle = post_upload_idle;
        } else {
            self.idle = poll_wait;
        }
        let res = loop {
            let data = self.buffered();
            let from = scanned.saturating_sub(3);
            if let Some(end) = data[from..].windows(4).position(|w| w == b"\r\n\r\n") {
                let end = from + end;
                if end > max {
                    break Err(HeadError::TooLarge);
                }
                let head = data[..end].to_vec();
                self.pos += end + 4;
                break Ok(head);
            }
            if data.len() > max {
                break Err(HeadError::TooLarge);
            }
            scanned = data.len();
            if !post_upload_started && upload_done.load(Ordering::SeqCst) {
                post_upload_started = true;
                self.idle = post_upload_idle;
            }
            match self.fill() {
                Ok(true) => {}
                Ok(false) => break Err(HeadError::Closed),
                Err(e) if is_timeout(&e) => {
                    if !post_upload_started {
                        if upload_done.load(Ordering::SeqCst) {
                            post_upload_started = true;
                            self.idle = post_upload_idle;
                        }
                        continue;
                    }
                    break Err(HeadError::TimedOut);
                }
                Err(_) => break Err(HeadError::Closed),
            }
        };
        self.idle = post_upload_idle;
        res
    }

    /// Reads one CRLF line of at most `max` bytes, without its CRLF.
    fn read_line(&mut self, max: usize, cancel: Option<&AtomicBool>) -> Result<Vec<u8>, CopyError> {
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
                return Err(CopyError::Read);
            }
            let data = self.buffered();
            if let Some(end) = data.iter().position(|b| *b == b'\n') {
                if end == 0 || data[end - 1] != b'\r' || end > max {
                    return Err(CopyError::Malformed);
                }
                let line = data[..end - 1].to_vec();
                self.pos += end + 1;
                return Ok(line);
            }
            if data.len() > max {
                return Err(CopyError::Malformed);
            }
            if !self.fill_cancelable(cancel)? {
                return Err(CopyError::Read);
            }
        }
    }
}

/// Copies one message body, writing it as chunks when `rechunk` is set.
fn copy_body(
    from: &mut Conn<'_>,
    to: &mut impl Write,
    framing: Framing,
    rechunk: bool,
    max: Option<u64>,
    cancel: Option<&AtomicBool>,
) -> Result<(), CopyError> {
    match framing {
        Framing::None => Ok(()),
        Framing::Length(n) => copy_exact(from, to, n, false, cancel),
        Framing::UntilClose => loop {
            if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
                return Err(CopyError::Read);
            }
            let data = from.buffered();
            to.write_all(data).map_err(|_| CopyError::Write)?;
            from.pos = from.buf.len();
            if !from.fill_cancelable(cancel)? {
                return Ok(());
            }
        },
        Framing::Chunked => {
            let mut total = 0u64;
            loop {
                let line = from.read_line(MAX_CHUNK_LINE_BYTES, cancel)?;
                let size = parse_chunk_size(&line).ok_or(CopyError::Malformed)?;
                if size == 0 {
                    break;
                }
                total = total.checked_add(size).ok_or(CopyError::TooLarge)?;
                if max.is_some_and(|max| total > max) {
                    return Err(CopyError::TooLarge);
                }
                copy_exact(from, to, size, rechunk, cancel)?;
                if !from.read_line(2, cancel)?.is_empty() {
                    return Err(CopyError::Malformed);
                }
            }
            // Trailers are read to find the end of the body, and dropped.
            let mut trailer_bytes = 0usize;
            loop {
                let line = from.read_line(MAX_TRAILER_BYTES, cancel)?;
                if line.is_empty() {
                    break;
                }
                trailer_bytes += line.len();
                if trailer_bytes > MAX_TRAILER_BYTES {
                    return Err(CopyError::Malformed);
                }
            }
            if rechunk {
                to.write_all(b"0\r\n\r\n").map_err(|_| CopyError::Write)?;
            }
            Ok(())
        }
    }
}

fn copy_exact(
    from: &mut Conn<'_>,
    to: &mut impl Write,
    mut left: u64,
    rechunk: bool,
    cancel: Option<&AtomicBool>,
) -> Result<(), CopyError> {
    while left > 0 {
        if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
            return Err(CopyError::Read);
        }
        if from.buffered().is_empty() && !from.fill_cancelable(cancel)? {
            return Err(CopyError::Read);
        }
        let data = from.buffered();
        let take = usize::try_from(left).map_or(data.len(), |l| l.min(data.len()));
        let data = &data[..take];
        let written = if rechunk {
            to.write_all(format!("{take:x}\r\n").as_bytes())
                .and_then(|()| to.write_all(data))
                .and_then(|()| to.write_all(b"\r\n"))
        } else {
            to.write_all(data)
        };
        written.map_err(|_| CopyError::Write)?;
        from.pos += take;
        left -= take as u64;
    }
    Ok(())
}

fn parse_chunk_size(line: &[u8]) -> Option<u64> {
    let digits = line.split(|b| *b == b';').next()?.trim_ascii_end();
    if digits.is_empty() || digits.len() > 15 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_stacks_proto::{DomainSpec, RouteBackend, TlsMode};
    use std::sync::mpsc;

    const LOCAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    /// Real HTTP backend. Answers every request with `name`, and hands the raw request to `seen`.
    struct Backend {
        addr: SocketAddr,
        seen: mpsc::Receiver<Vec<u8>>,
    }

    fn backend_with(answer: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> Backend {
        let listener = TcpListener::bind(LOCAL).unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, seen) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
                // Everything the proxy sends arrives before it waits for the answer.
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf) {
                    raw.extend_from_slice(&buf[..n]);
                    let bodyless = raw.starts_with(b"GET") || raw.starts_with(b"HEAD");
                    if n == 0 || (bodyless && raw.ends_with(b"\r\n\r\n")) {
                        break;
                    }
                }
                let _ = stream.write_all(&answer(&raw));
                let _ = tx.send(raw);
            }
        });
        Backend { addr, seen }
    }

    fn backend(name: &'static str) -> Backend {
        backend_with(move |_| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{name}",
                name.len()
            )
            .into_bytes()
        })
    }

    fn raw_exchange(proxy: &EdgeProxy, request: &[u8]) -> String {
        let mut s = TcpStream::connect(proxy.local_addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // The proxy may refuse before it has read everything.
        let _ = s.write_all(request);
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    fn get(proxy: &EdgeProxy, host: &str, path: &str) -> (u16, String) {
        let resp = raw_exchange(
            proxy,
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        );
        (status(&resp), body(&resp).to_owned())
    }

    fn status(resp: &str) -> u16 {
        resp.get(9..12)
            .and_then(|c| c.parse().ok())
            .unwrap_or_else(|| panic!("no status in {resp:?}"))
    }

    fn body(resp: &str) -> &str {
        resp.split_once("\r\n\r\n").map_or("", |(_, b)| b)
    }

    fn route(host: &str, prefix: &str, backends: &[SocketAddr]) -> EdgeRoute {
        EdgeRoute {
            host: host.into(),
            path_prefix: prefix.into(),
            backends: backends.to_vec(),
            proxy_protocol: false,
        }
    }

    fn published(generation: u64, host: &str, backends: &[SocketAddr]) -> PublishedRouteTable {
        PublishedRouteTable {
            generation,
            acked_generation: 0,
            routes: vec![PublishedRoute {
                stack: "shop".into(),
                service: "web".into(),
                domain: DomainSpec {
                    host: host.into(),
                    port: 80,
                    tls: TlsMode::Off,
                    proxy_protocol: false,
                },
                backends: backends
                    .iter()
                    .map(|a| RouteBackend {
                        task_id: "t".into(),
                        machine_id: "m".into(),
                        address: a.ip().to_string(),
                        port: a.port(),
                    })
                    .collect(),
            }],
        }
    }

    fn proxy() -> EdgeProxy {
        EdgeProxy::start_with_limits(
            LOCAL,
            EdgeLimits {
                allow_loopback_backends: true,
                ..EdgeLimits::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn routes_by_host_and_longest_path_prefix() {
        let (root, api, v2, other) = (backend("root"), backend("api"), backend("v2"), backend("o"));
        let p = proxy();
        p.apply_routes(
            1,
            vec![
                route("Shop.Example.com", "/", &[root.addr]),
                route("shop.example.com", "/api/", &[api.addr]),
                route("shop.example.com", "/api/v2", &[v2.addr]),
                route("other.example.com", "", &[other.addr]),
            ],
        )
        .unwrap();

        for (host, path, want) in [
            ("shop.example.com", "/", "root"),
            ("SHOP.example.COM:8080", "/index", "root"),
            ("shop.example.com.", "/apix", "root"),
            ("shop.example.com", "/api", "api"),
            ("shop.example.com", "/api?x=/api/v2", "api"),
            ("shop.example.com", "/api/v2/items", "v2"),
            ("other.example.com", "/api/v2", "o"),
        ] {
            assert_eq!(get(&p, host, path), (200, want.to_owned()), "{host} {path}");
        }
        assert_eq!(get(&p, "nobody.example.com", "/").0, 404);
    }

    #[test]
    fn balances_round_robin_and_skips_a_dead_backend() {
        let (a, b) = (backend("a"), backend("b"));
        let p = proxy();
        p.apply_route_table(&published(1, "lb.example.com", &[a.addr, b.addr]))
            .unwrap();
        let hits: String = (0..6).map(|_| get(&p, "lb.example.com", "/").1).collect();
        assert_eq!(hits, "ababab");

        // Nothing listens on port 1, so connections are refused.
        let dead = SocketAddr::new(LOCAL.ip(), 1);
        p.apply_route_table(&published(2, "lb.example.com", &[dead, b.addr]))
            .unwrap();
        for _ in 0..4 {
            assert_eq!(get(&p, "lb.example.com", "/"), (200, "b".to_owned()));
        }
        p.apply_route_table(&published(3, "lb.example.com", &[dead]))
            .unwrap();
        assert_eq!(get(&p, "lb.example.com", "/").0, 502);
    }

    #[test]
    fn cutover_under_load_loses_no_request_and_then_advances_the_ack() {
        let (v1, v2) = (backend("v1"), backend("v2"));
        let p = Arc::new(proxy());
        assert_eq!(p.acked_generation(), None, "nothing applied yet");
        p.apply_route_table(&published(7, "app.example.com", &[v1.addr]))
            .unwrap();
        assert_eq!(p.acked_generation(), Some(7));

        let clients: Vec<_> = (0..4)
            .map(|_| {
                let p = Arc::clone(&p);
                std::thread::spawn(move || {
                    let mut last = String::new();
                    for _ in 0..40 {
                        let (code, body) = get(&p, "app.example.com", "/");
                        assert_eq!(code, 200);
                        assert!(
                            !(last == "v2" && body == "v1"),
                            "traffic went back to the old revision"
                        );
                        last = body;
                    }
                    last
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(15));
        p.apply_route_table(&published(8, "app.example.com", &[v2.addr]))
            .unwrap();
        assert_eq!(p.acked_generation(), Some(8));
        assert_eq!(get(&p, "app.example.com", "/").1, "v2");
        for c in clients {
            assert_eq!(c.join().unwrap(), "v2");
        }
    }

    #[test]
    fn invalid_table_keeps_the_old_routes_and_generation() {
        let a = backend("a");
        let p = proxy();
        p.apply_route_table(&published(1, "app.example.com", &[a.addr]))
            .unwrap();
        let mut twice = published(2, "app.example.com", &[a.addr]);
        twice.routes.push(twice.routes[0].clone());
        assert!(p.apply_route_table(&twice).is_err());
        assert!(
            p.apply_route_table(&published(2, "bad host", &[a.addr]))
                .is_err()
        );
        assert_eq!(p.acked_generation(), Some(1));
        assert_eq!(get(&p, "app.example.com", "/"), (200, "a".to_owned()));
    }

    #[test]
    fn default_limits_block_ssrf_and_isolate_bad_backends_from_healthy_routes() {
        let a = backend("healthy");
        let prod = EdgeProxy::start(LOCAL).unwrap();
        let ssrf_addrs = [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "255.255.255.255",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
            "::ffff:224.0.0.1",
            "metadata.internal",
        ];
        let table = PublishedRouteTable {
            generation: 1,
            acked_generation: 0,
            routes: vec![PublishedRoute {
                stack: "bad".into(),
                service: "web".into(),
                domain: DomainSpec {
                    host: "ssrf.example.com".into(),
                    port: a.addr.port(),
                    tls: TlsMode::Off,
                    proxy_protocol: false,
                },
                backends: ssrf_addrs
                    .iter()
                    .map(|addr| RouteBackend {
                        task_id: "t".into(),
                        machine_id: "m".into(),
                        address: (*addr).into(),
                        port: a.addr.port(),
                    })
                    .collect(),
            }],
        };
        // Table still applies cleanly (no fleet-wide freeze), and every unsafe backend is dropped.
        prod.apply_route_table(&table).unwrap();
        assert_eq!(prod.acked_generation(), Some(1));
        assert_eq!(get(&prod, "ssrf.example.com", "/").0, 503);

        // With loopback enabled for testing, a bad backend in one stack never blocks another stack.
        let p = proxy();
        let mut mixed = published(2, "healthy.example.com", &[a.addr]);
        mixed.routes.push(PublishedRoute {
            stack: "broken".into(),
            service: "web".into(),
            domain: DomainSpec {
                host: "broken.example.com".into(),
                port: 80,
                tls: TlsMode::Off,
                proxy_protocol: false,
            },
            backends: vec![RouteBackend {
                task_id: "t-bad".into(),
                machine_id: "m-bad".into(),
                address: "evil.invalid".into(),
                port: 80,
            }],
        });
        p.apply_route_table(&mixed).unwrap();
        assert_eq!(p.acked_generation(), Some(2));
        assert_eq!(
            get(&p, "healthy.example.com", "/"),
            (200, "healthy".to_owned())
        );
        assert_eq!(get(&p, "broken.example.com", "/").0, 503);
    }

    #[test]
    fn full_duplex_large_echo_does_not_deadlock() {
        // Streaming echo backend that starts writing its 200 response as soon as headers arrive.
        let listener = TcpListener::bind(LOCAL).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let Ok((mut s, _)) = listener.accept() else {
                return;
            };
            let mut head = Vec::new();
            let mut buf = [0u8; 4096];
            let body_start = loop {
                let Ok(n) = s.read(&mut buf) else { return };
                if n == 0 {
                    return;
                }
                head.extend_from_slice(&buf[..n]);
                if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let header_str = String::from_utf8_lossy(&head[..body_start]);
            let len: usize = header_str
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse().ok())
                .unwrap();
            let _ = s.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
            let mut echoed = head.len() - body_start;
            let _ = s.write_all(&head[body_start..]);
            while echoed < len {
                let Ok(n) = s.read(&mut buf) else { break };
                if n == 0 {
                    break;
                }
                echoed += n;
                if s.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });

        let p = proxy();
        p.apply_route_table(&published(1, "echo.example.com", &[addr]))
            .unwrap();
        let payload = vec![b'x'; 8 * 1024 * 1024];
        let mut client = TcpStream::connect(p.local_addr()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut reader = client.try_clone().unwrap();
        let total = payload.len();
        let writer = std::thread::spawn(move || {
            let req = format!(
                "POST /echo HTTP/1.1\r\nHost: echo.example.com\r\nContent-Length: {total}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).unwrap();
            client.write_all(&payload).unwrap();
        });
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        writer.join().unwrap();
        let sep = out
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("response headers");
        let resp_head = String::from_utf8_lossy(&out[..sep]);
        assert!(resp_head.starts_with("HTTP/1.1 200 OK"), "{resp_head}");
        assert_eq!(out.len() - (sep + 4), total);
    }

    #[test]
    fn slow_upload_exceeding_io_timeout_and_early_backend_close_or_401_behave_cleanly() {
        // 1. Slow upload taking 700ms with io_timeout=250ms, body_timeout=5s must return 200 OK.
        let reader_backend = TcpListener::bind(LOCAL).unwrap();
        let reader_addr = reader_backend.local_addr().unwrap();
        std::thread::spawn(move || {
            let Ok((mut s, _)) = reader_backend.accept() else {
                return;
            };
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            let (sep, cl) = loop {
                let Ok(n) = s.read(&mut buf) else { return };
                if n == 0 {
                    return;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..pos]);
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap();
                    break (pos + 4, len);
                }
            };
            while raw.len() - sep < cl {
                let Ok(n) = s.read(&mut buf) else { return };
                if n == 0 {
                    return;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });

        // 2. Backend that immediately drops the connection during an incomplete upload -> fast 502.
        let drop_backend = TcpListener::bind(LOCAL).unwrap();
        let drop_addr = drop_backend.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((s, _)) = drop_backend.accept() {
                drop(s);
            }
        });

        // 3. Backend that immediately sends 401 + closes during an incomplete upload -> fast 401.
        let auth_backend = TcpListener::bind(LOCAL).unwrap();
        let auth_addr = auth_backend.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = auth_backend.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny",
                );
                // RFC 9112 lingering close so unread request bytes do not trigger TCP RST.
                let _ = s.shutdown(Shutdown::Write);
                let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                let _ = s.read(&mut buf);
            }
        });

        let p = EdgeProxy::start_with_limits(
            LOCAL,
            EdgeLimits {
                io_timeout: Duration::from_millis(250),
                body_timeout: Duration::from_secs(5),
                allow_loopback_backends: true,
                ..EdgeLimits::default()
            },
        )
        .unwrap();
        p.apply_routes(
            1,
            vec![
                route("slow.example.com", "/", &[reader_addr]),
                route("drop.example.com", "/", &[drop_addr]),
                route("auth.example.com", "/", &[auth_addr]),
            ],
        )
        .unwrap();

        // Slow upload (7 chunks x 100ms = 700ms > io_timeout 250ms).
        {
            let mut c = TcpStream::connect(p.local_addr()).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            c.write_all(
                b"POST /up HTTP/1.1\r\nHost: slow.example.com\r\nContent-Length: 70\r\n\r\n",
            )
            .unwrap();
            for _ in 0..7 {
                std::thread::sleep(Duration::from_millis(100));
                c.write_all(&[b'a'; 10]).unwrap();
            }
            let mut out = Vec::new();
            c.read_to_end(&mut out).unwrap();
            let text = String::from_utf8_lossy(&out);
            assert_eq!((status(&text), body(&text)), (200, "ok"));
        }

        // Early disconnect during incomplete upload must return 502 promptly without stalling.
        {
            let started = Instant::now();
            let mut c = TcpStream::connect(p.local_addr()).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            c.write_all(
                b"POST /up HTTP/1.1\r\nHost: drop.example.com\r\nContent-Length: 100000\r\n\r\npart",
            )
            .unwrap();
            let mut out = Vec::new();
            c.read_to_end(&mut out).unwrap();
            let text = String::from_utf8_lossy(&out);
            assert_eq!(status(&text), 502, "{text:?}");
            assert!(
                started.elapsed() < Duration::from_millis(1000),
                "502 stalled for {:?}",
                started.elapsed()
            );
        }

        // Early 401 during incomplete upload must return 401 promptly without stalling or 408.
        {
            let started = Instant::now();
            let mut c = TcpStream::connect(p.local_addr()).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            c.write_all(
                b"POST /up HTTP/1.1\r\nHost: auth.example.com\r\nContent-Length: 100000\r\n\r\npart",
            )
            .unwrap();
            let mut out = Vec::new();
            c.read_to_end(&mut out).unwrap();
            let text = String::from_utf8_lossy(&out);
            assert_eq!((status(&text), body(&text)), (401, "deny"));
            assert!(
                started.elapsed() < Duration::from_millis(1000),
                "401 stalled for {:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn early_response_or_drop_during_large_upload_drains_cleanly() {
        let drop_backend = TcpListener::bind(LOCAL).unwrap();
        let drop_addr = drop_backend.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in drop_backend.incoming().flatten() {
                drop(s);
            }
        });

        let auth_backend = TcpListener::bind(LOCAL).unwrap();
        let auth_addr = auth_backend.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in auth_backend.incoming() {
                let Ok(mut s) = conn else { continue };
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny",
                );
                let _ = s.shutdown(Shutdown::Write);
                let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                let _ = s.read(&mut buf);
            }
        });

        let p = proxy();
        p.apply_routes(
            1,
            vec![
                route("drop-big.example.com", "/", &[drop_addr]),
                route("auth-big.example.com", "/", &[auth_addr]),
            ],
        )
        .unwrap();

        let payload = vec![b'z'; 5 * 1024 * 1024];

        for iter in 0..5 {
            let mut c = TcpStream::connect(p.local_addr()).unwrap();
            c.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let head = format!(
                "POST /up HTTP/1.1\r\nHost: drop-big.example.com\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            c.write_all(head.as_bytes()).unwrap();
            c.write_all(&payload)
                .unwrap_or_else(|e| panic!("drop iter {iter} write_all failed: {e}"));
            let mut out = Vec::new();
            c.read_to_end(&mut out)
                .unwrap_or_else(|e| panic!("drop iter {iter} read_to_end failed: {e}"));
            let text = String::from_utf8_lossy(&out);
            assert_eq!(status(&text), 502, "drop iter {iter}: {text:?}");
        }

        for iter in 0..5 {
            let mut c = TcpStream::connect(p.local_addr()).unwrap();
            c.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let head = format!(
                "POST /up HTTP/1.1\r\nHost: auth-big.example.com\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            c.write_all(head.as_bytes()).unwrap();
            c.write_all(&payload)
                .unwrap_or_else(|e| panic!("auth iter {iter} write_all failed: {e}"));
            let mut out = Vec::new();
            c.read_to_end(&mut out)
                .unwrap_or_else(|e| panic!("auth iter {iter} read_to_end failed: {e}"));
            let text = String::from_utf8_lossy(&out);
            assert_eq!(
                (status(&text), body(&text)),
                (401, "deny"),
                "auth iter {iter}: {text:?}"
            );
        }
    }

    #[test]
    fn answers_503_without_backends_and_404_after_clearing() {
        let p = proxy();
        p.apply_route_table(&published(1, "app.example.com", &[]))
            .unwrap();
        assert_eq!(get(&p, "app.example.com", "/").0, 503);
        p.clear_routes();
        assert_eq!(get(&p, "app.example.com", "/").0, 404);
        assert_eq!(p.acked_generation(), None);
    }

    #[test]
    fn refuses_malformed_ambiguous_and_oversized_requests() {
        let a = backend("a");
        let p = EdgeProxy::start_with_limits(
            LOCAL,
            EdgeLimits {
                max_head_bytes: 2048,
                max_headers: 10,
                max_body_bytes: 1000,
                allow_loopback_backends: true,
                ..EdgeLimits::default()
            },
        )
        .unwrap();
        p.apply_route_table(&published(1, "a.example.com", &[a.addr]))
            .unwrap();

        let h = "Host: a.example.com\r\n";
        let many = "X-A: 1\r\n".repeat(20);
        let cases: Vec<(u16, String)> = vec![
            (400, "nonsense\r\n\r\n".into()),
            (400, "GET / HTTP/1.1\r\n\r\n".into()),
            (400, format!("GET / HTTP/1.1\r\n{h}{h}\r\n")),
            (400, "GET / HTTP/1.1\r\nHost: a b\r\n\r\n".into()),
            (400, format!("GET /a b HTTP/1.1\r\n{h}\r\n")),
            (400, format!("GET http://x/ HTTP/1.1\r\n{h}\r\n")),
            (400, format!("CONNECT /x HTTP/1.1\r\n{h}\r\n")),
            (400, format!("GET / HTTP/1.1\r\n{h}Bad : 1\r\n\r\n")),
            (400, format!("GET / HTTP/1.1\r\n{h}A: 1\r\n folded\r\n\r\n")),
            (400, format!("GET / HTTP/1.1\r\n{h}A: 1\nB: 2\r\n\r\n")),
            (400, format!("GET / HTTP/1.1\r\n{h}A: 1\x0b2\r\n\r\n")),
            (400, format!("GET / HTTP/1.1\r\n{h}A: 1\x7f2\r\n\r\n")),
            (
                400,
                format!("POST / HTTP/1.1\r\n{h}Content-Length: 3\r\nContent-Length: 3\r\n\r\nabc"),
            ),
            (
                400,
                format!("POST / HTTP/1.1\r\n{h}Content-Length: +3\r\n\r\nabc"),
            ),
            (
                400,
                format!(
                    "POST / HTTP/1.1\r\n{h}Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                ),
            ),
            (
                501,
                format!("POST / HTTP/1.1\r\n{h}Transfer-Encoding: gzip, chunked\r\n\r\n"),
            ),
            (
                400,
                format!("POST / HTTP/1.1\r\n{h}Transfer-Encoding: chunked\r\n\r\n+1\r\na\r\n"),
            ),
            (
                413,
                format!("POST / HTTP/1.1\r\n{h}Content-Length: 1001\r\n\r\n"),
            ),
            (
                413,
                format!("POST / HTTP/1.1\r\n{h}Transfer-Encoding: chunked\r\n\r\nffff\r\n"),
            ),
            (431, format!("GET / HTTP/1.1\r\n{h}{many}\r\n")),
            (
                431,
                format!("GET / HTTP/1.1\r\n{h}X-Big: {}\r\n\r\n", "a".repeat(4096)),
            ),
            (505, format!("GET / HTTP/2.0\r\n{h}\r\n")),
        ];
        for (want, request) in cases {
            let resp = raw_exchange(&p, request.as_bytes());
            assert_eq!(status(&resp), want, "{request:?} got {resp:?}");
        }
        assert_eq!(get(&p, "a.example.com", "/").0, 200, "still serving");
    }

    #[test]
    fn rebuilds_requests_and_drops_spoofed_and_connection_headers() {
        let a = backend("ok");
        let p = proxy();
        p.apply_route_table(&published(1, "a.example.com", &[a.addr]))
            .unwrap();
        let resp = raw_exchange(
            &p,
            b"POST /submit?q=1 HTTP/1.1\r\nHost: a.example.com:80\r\nX-Forwarded-For: 6.6.6.6\r\nX_Forwarded_For: 7.7.7.7\r\nX_Real_IP: 8.8.8.8\r\nConnection: close, X-Hop\r\nX-Hop: 1\r\nProxy: evil\r\nX-Keep: yes\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nTrailer: x\r\n\r\n",
        );
        assert_eq!((status(&resp), body(&resp)), (200, "ok"));
        assert!(resp.contains("Connection: close\r\n"));
        let seen = String::from_utf8(a.seen.recv().unwrap()).unwrap();
        assert!(seen.starts_with("POST /submit?q=1 HTTP/1.1\r\nHost: a.example.com:80\r\n"));
        assert!(seen.contains("X-Keep: yes\r\n"));
        assert!(seen.contains("X-Forwarded-For: 127.0.0.1\r\n"));
        assert!(seen.ends_with("\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"));
        for gone in [
            "6.6.6.6", "7.7.7.7", "8.8.8.8", "X-Hop", "evil", "ext=1", "Trailer",
        ] {
            assert!(!seen.contains(gone), "{gone} reached the backend: {seen}");
        }
    }

    #[test]
    fn relays_chunked_close_delimited_and_head_responses() {
        let chunked = backend_with(|_| {
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n".to_vec()
        });
        let closing = backend_with(|_| b"HTTP/1.0 200 OK\r\n\r\nuntil the end".to_vec());
        let head = backend_with(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n".to_vec());
        let garbage = backend_with(|_| b"not http\r\n\r\n".to_vec());
        let p = proxy();
        p.apply_routes(
            1,
            vec![
                route("a.example.com", "/chunked", &[chunked.addr]),
                route("a.example.com", "/closing", &[closing.addr]),
                route("a.example.com", "/head", &[head.addr]),
                route("a.example.com", "/garbage", &[garbage.addr]),
            ],
        )
        .unwrap();
        assert_eq!(
            get(&p, "a.example.com", "/chunked").1,
            "3\r\nabc\r\n0\r\n\r\n"
        );
        let old = raw_exchange(&p, b"GET /chunked HTTP/1.0\r\nHost: a.example.com\r\n\r\n");
        assert_eq!(body(&old), "abc", "HTTP/1.0 clients cannot read chunks");
        assert_eq!(get(&p, "a.example.com", "/closing").1, "until the end");
        let resp = raw_exchange(&p, b"HEAD /head HTTP/1.1\r\nHost: a.example.com\r\n\r\n");
        assert!(resp.contains("Content-Length: 42\r\n") && body(&resp).is_empty());
        assert_eq!(get(&p, "a.example.com", "/garbage").0, 502);
    }

    #[test]
    fn slow_clients_and_silent_backends_cannot_hold_the_proxy() {
        // Accepts and never answers.
        let silent = TcpListener::bind(LOCAL).unwrap();
        let a = backend("a");
        let p = EdgeProxy::start_with_limits(
            LOCAL,
            EdgeLimits {
                max_connections: 2,
                head_timeout: Duration::from_millis(400),
                io_timeout: Duration::from_millis(300),
                allow_loopback_backends: true,
                ..EdgeLimits::default()
            },
        )
        .unwrap();
        p.apply_routes(
            1,
            vec![
                route("a.example.com", "/", &[a.addr]),
                route("a.example.com", "/silent", &[silent.local_addr().unwrap()]),
            ],
        )
        .unwrap();
        assert_eq!(get(&p, "a.example.com", "/silent").0, 504);

        // Two connections drip one byte at a time, which resets any per-read timeout.
        let started = Instant::now();
        let drips: Vec<_> = (0..2)
            .map(|_| {
                let mut s = TcpStream::connect(p.local_addr()).unwrap();
                std::thread::spawn(move || {
                    while s.write_all(b"G").is_ok() && started.elapsed() < Duration::from_secs(5) {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                })
            })
            .collect();
        while p.active_connections() < 2 {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(get(&p, "a.example.com", "/").0, 503, "over the limit");
        while p.active_connections() > 0 {
            assert!(started.elapsed() < Duration::from_secs(4), "slots leaked");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(get(&p, "a.example.com", "/").0, 200);
        for d in drips {
            d.join().unwrap();
        }
    }

    #[test]
    fn shutdown_finishes_running_requests_and_withdraws_the_ack() {
        let slow = backend_with(|_| {
            std::thread::sleep(Duration::from_millis(300));
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nslow".to_vec()
        });
        let p = Arc::new(proxy());
        p.apply_route_table(&published(3, "a.example.com", &[slow.addr]))
            .unwrap();
        let running = {
            let p = Arc::clone(&p);
            std::thread::spawn(move || get(&p, "a.example.com", "/"))
        };
        while p.active_connections() == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(p.shutdown(Duration::from_secs(5)));
        assert_eq!(running.join().unwrap(), (200, "slow".to_owned()));
        assert_eq!(p.acked_generation(), None);
        assert_eq!(p.applied_generation(), Some(3));
        assert!(TcpStream::connect(p.local_addr()).is_err());
    }

    #[test]
    fn proxy_protocol_header_describes_the_client() {
        let a = backend("a");
        let p = proxy();
        let mut table = published(1, "a.example.com", &[a.addr]);
        table.routes[0].domain.proxy_protocol = true;
        p.apply_route_table(&table).unwrap();
        // The backend stub waits for a method it knows, so it reads until its timeout here.
        assert_eq!(get(&p, "a.example.com", "/").0, 200);
        let seen = a.seen.recv().unwrap();
        assert!(seen.starts_with(PROXY_V2_SIGNATURE));
        assert_eq!(&seen[12..16], &[0x21, 0x11, 0, 12]);
        assert_eq!(&seen[16..24], &[127, 0, 0, 1, 127, 0, 0, 1]);
        assert_eq!(&seen[26..28], &p.local_addr().port().to_be_bytes());
        assert!(seen[28..].starts_with(b"GET / HTTP/1.1\r\n"));
    }
}
