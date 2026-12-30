//! Pure-Rust synchronous PostgreSQL wire protocol v3 client for optional
//! `kiri-fleetd` HA persistence (`--database-url postgres://...`).
//!
//! Supports:
//! - `postgres://` and `postgresql://` connection URLs with percent-decoding
//! - TLS negotiation (`SSLRequest`) via `rustls` (`sslmode=disable|prefer|require|verify-full`,
//!   plus optional `sslrootcert=<pem-path>`)
//! - `trust`, `cleartext`, `md5`, and `SCRAM-SHA-256` (RFC 5802/7677) authentication
//! - Simple Query (`Q`) for DDL/transactions and parameterized Extended Query
//!   (`Parse`/`Bind`/`Execute`/`Sync`) for SQL-injection-safe writes and reads
//! - Transparent single-retry reconnect on idle connection drops outside a transaction

use ring::digest::{self, SHA256};
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::fmt;
use std::io::{BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const PG_PROTOCOL_V3: u32 = 196_608; // (3 << 16) | 0
const PG_SSL_REQUEST_CODE: u32 = 80_877_103; // (1234 << 16) | 5679
const MAX_PG_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// TLS negotiation policy parsed from `sslmode=...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
    Disable,
    Prefer,
    Require,
    VerifyFull,
}

/// Parsed PostgreSQL connection parameters with password redaction in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct PgConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<String>,
    pub database: String,
    pub ssl_mode: SslMode,
    pub ssl_root_cert: Option<PathBuf>,
    pub connect_timeout: Duration,
}

impl fmt::Debug for PgConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("database", &self.database)
            .field("ssl_mode", &self.ssl_mode)
            .field("ssl_root_cert", &self.ssl_root_cert)
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl PgConfig {
    /// Parses a `postgres://` or `postgresql://` connection URL.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("postgres://")
            .or_else(|| trimmed.strip_prefix("postgresql://"))
            .ok_or_else(|| "database URL must start with postgres:// or postgresql://".to_string())?;

        let (before_query, query) = match rest.split_once('?') {
            Some((a, b)) => (a, Some(b)),
            None => (rest, None),
        };
        let (authority, path_part) = match before_query.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (before_query, None),
        };

        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };

        let (user, password) = match userinfo {
            Some(ui) => match ui.split_once(':') {
                Some((u, p)) => (percent_decode(u)?, Some(percent_decode(p)?)),
                None => (percent_decode(ui)?, None),
            },
            None => ("postgres".to_string(), None),
        };
        let user = if user.is_empty() {
            "postgres".to_string()
        } else {
            user
        };

        let (host, port) = parse_host_port(hostport)?;
        let database = match path_part {
            Some(p) if !p.is_empty() => percent_decode(p)?,
            _ => user.clone(),
        };

        let mut ssl_mode = SslMode::Prefer;
        let mut ssl_root_cert = None;
        let mut connect_timeout = Duration::from_secs(10);

        if let Some(qs) = query {
            for pair in qs.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                let key = percent_decode(k)?;
                let val = percent_decode(v)?;
                match key.as_str() {
                    "sslmode" => {
                        ssl_mode = match val.as_str() {
                            "disable" => SslMode::Disable,
                            "prefer" | "allow" => SslMode::Prefer,
                            "require" => SslMode::Require,
                            "verify-ca" | "verify-full" => SslMode::VerifyFull,
                            other => {
                                return Err(format!(
                                    "unsupported postgres sslmode '{other}' (expected disable|prefer|require|verify-full)"
                                ));
                            }
                        };
                    }
                    "sslrootcert" if !val.is_empty() => {
                        ssl_root_cert = Some(PathBuf::from(val));
                    }
                    "connect_timeout" if !val.is_empty() => {
                        let secs: u64 = val
                            .parse()
                            .map_err(|_| format!("invalid connect_timeout '{val}'"))?;
                        connect_timeout = Duration::from_secs(secs.max(1));
                    }
                    _ => {}
                }
            }
        }

        Ok(Self {
            host,
            port,
            user,
            password,
            database,
            ssl_mode,
            ssl_root_cert,
            connect_timeout,
        })
    }

    /// Returns a display-safe URL with any password replaced by `***`.
    pub fn redacted_url(&self) -> String {
        let auth = if self.password.is_some() {
            format!("{}:***@", self.user)
        } else {
            format!("{}@", self.user)
        };
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("postgres://{auth}{host}:{}/{}", self.port, self.database)
    }
}

fn parse_host_port(hostport: &str) -> Result<(String, u16), String> {
    if hostport.is_empty() {
        return Ok(("127.0.0.1".to_string(), 5432));
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "unterminated IPv6 host in postgres URL".to_string())?;
        if host.is_empty() {
            return Err("empty IPv6 host in postgres URL".to_string());
        }
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid postgres port '{p}'"))?
        } else if after.is_empty() {
            5432
        } else {
            return Err(format!("unexpected trailing host characters '{after}'"));
        };
        return Ok((host.to_string(), port));
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) => {
            let host = if h.is_empty() { "127.0.0.1" } else { h };
            let port = p
                .parse::<u16>()
                .map_err(|_| format!("invalid postgres port '{p}'"))?;
            Ok((percent_decode(host)?, port))
        }
        None => Ok((percent_decode(hostport)?, 5432)),
    }
}

fn percent_decode(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("invalid percent-encoding in '{s}'"));
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or_else(|| format!("invalid percent-encoding in '{s}'"))?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or_else(|| format!("invalid percent-encoding in '{s}'"))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| format!("non-UTF-8 percent-encoded string in '{s}'"))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

enum PgStream {
    Plain(BufReader<TcpStream>),
    Tls(Box<BufReader<StreamOwned<ClientConnection, TcpStream>>>),
}

impl PgStream {
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            PgStream::Plain(r) => r.get_mut().write_all(buf),
            PgStream::Tls(r) => r.get_mut().write_all(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            PgStream::Plain(r) => r.get_mut().flush(),
            PgStream::Tls(r) => r.get_mut().flush(),
        }
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        match self {
            PgStream::Plain(r) => r.read_exact(buf),
            PgStream::Tls(r) => r.read_exact(buf),
        }
    }
}

/// Synchronous PostgreSQL v3 wire connection.
pub struct PgClient {
    config: PgConfig,
    stream: PgStream,
    in_tx: bool,
}

impl fmt::Debug for PgClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgClient")
            .field("url", &self.config.redacted_url())
            .field("in_tx", &self.in_tx)
            .finish()
    }
}

impl PgClient {
    /// Connects and authenticates to the PostgreSQL server described by `config`.
    pub fn connect(config: PgConfig) -> Result<Self, String> {
        let stream = open_and_auth(&config)?;
        Ok(Self {
            config,
            stream,
            in_tx: false,
        })
    }

    /// Returns a redacted display URL (password masked).
    pub fn redacted_url(&self) -> String {
        self.config.redacted_url()
    }

    /// Re-establishes the TCP/TLS connection and re-authenticates.
    fn reconnect(&mut self) -> Result<(), String> {
        self.stream = open_and_auth(&self.config)?;
        self.in_tx = false;
        Ok(())
    }

    /// Runs one or more semicolon-separated SQL statements via the Simple Query protocol.
    pub fn execute_batch(&mut self, sql: &str) -> Result<(), String> {
        match self.execute_batch_once(sql) {
            Ok(()) => Ok(()),
            Err(e) if !self.in_tx && is_transport_error(&e) => {
                self.reconnect()?;
                self.execute_batch_once(sql)
            }
            Err(e) => Err(e),
        }
    }

    fn execute_batch_once(&mut self, sql: &str) -> Result<(), String> {
        send_typed_message(&mut self.stream, b'Q', |buf| {
            buf.extend_from_slice(sql.as_bytes());
            buf.push(0);
        })?;
        let mut first_err: Option<String> = None;
        loop {
            let (tag, payload) = read_backend_message(&mut self.stream)?;
            match tag {
                b'Z' => {
                    if let Some(status) = payload.first() {
                        self.in_tx = *status == b'T' || *status == b'E';
                    }
                    break;
                }
                b'E' => {
                    if first_err.is_none() {
                        first_err = Some(parse_pg_error(&payload));
                    }
                }
                b'C' | b'T' | b'D' | b'I' | b'N' | b'S' | b'K' => {}
                _ => {}
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    /// Executes a parameterized SQL query (`$1..$N`) and returns all rows as text columns (`None` = SQL `NULL`).
    pub fn query(
        &mut self,
        sql: &str,
        params: &[Option<&str>],
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        match self.query_once(sql, params) {
            Ok(rows) => Ok(rows),
            Err(e) if !self.in_tx && is_transport_error(&e) => {
                self.reconnect()?;
                self.query_once(sql, params)
            }
            Err(e) => Err(e),
        }
    }

    /// Executes a parameterized SQL write (`$1..$N`) and discards any returned rows.
    pub fn execute(&mut self, sql: &str, params: &[Option<&str>]) -> Result<(), String> {
        let _ = self.query(sql, params)?;
        Ok(())
    }

    fn query_once(
        &mut self,
        sql: &str,
        params: &[Option<&str>],
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        if params.len() > u16::MAX as usize {
            return Err("too many SQL parameters".to_string());
        }
        // Pipeline: Parse (unnamed stmt) + Bind (unnamed portal) + Execute + Sync.
        let mut wire = Vec::with_capacity(sql.len() + 64);

        // Parse ('P')
        push_typed_message(&mut wire, b'P', |buf| {
            buf.push(0); // unnamed prepared statement
            buf.extend_from_slice(sql.as_bytes());
            buf.push(0);
            buf.extend_from_slice(&0u16.to_be_bytes()); // let server infer parameter OIDs
        });

        // Bind ('B')
        push_typed_message(&mut wire, b'B', |buf| {
            buf.push(0); // unnamed destination portal
            buf.push(0); // unnamed source prepared statement
            buf.extend_from_slice(&0u16.to_be_bytes()); // all parameter formats = text (0)
            buf.extend_from_slice(&(params.len() as u16).to_be_bytes());
            for p in params {
                match p {
                    Some(v) => {
                        let bytes = v.as_bytes();
                        buf.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
                        buf.extend_from_slice(bytes);
                    }
                    None => {
                        buf.extend_from_slice(&(-1i32).to_be_bytes());
                    }
                }
            }
            buf.extend_from_slice(&0u16.to_be_bytes()); // all result columns = text (0)
        });

        // Execute ('E')
        push_typed_message(&mut wire, b'E', |buf| {
            buf.push(0); // unnamed portal
            buf.extend_from_slice(&0i32.to_be_bytes()); // unlimited rows
        });

        // Sync ('S')
        push_typed_message(&mut wire, b'S', |_| {});

        self.stream
            .write_all(&wire)
            .map_err(|e| format!("postgres write error: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("postgres flush error: {e}"))?;

        let mut rows = Vec::new();
        let mut first_err: Option<String> = None;

        loop {
            let (tag, payload) = read_backend_message(&mut self.stream)?;
            match tag {
                b'D' => {
                    rows.push(parse_data_row(&payload)?);
                }
                b'Z' => {
                    if let Some(status) = payload.first() {
                        self.in_tx = *status == b'T' || *status == b'E';
                    }
                    break;
                }
                b'E' => {
                    if first_err.is_none() {
                        first_err = Some(parse_pg_error(&payload));
                    }
                }
                b'1' | b'2' | b'C' | b'T' | b'n' | b'I' | b'N' | b'S' | b'K' => {}
                _ => {}
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(rows)
    }

    /// Runs `f` inside a `BEGIN ... COMMIT` transaction, issuing `ROLLBACK` on error.
    pub fn transaction<T, F>(&mut self, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut Self) -> Result<T, String>,
    {
        self.execute_batch("BEGIN")?;
        match f(self) {
            Ok(v) => {
                self.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(err) => {
                let _ = self.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }
}

fn is_transport_error(msg: &str) -> bool {
    msg.starts_with("postgres read error:")
        || msg.starts_with("postgres write error:")
        || msg.starts_with("postgres flush error:")
}

fn open_and_auth(config: &PgConfig) -> Result<PgStream, String> {
    let addr_spec = format!("{}:{}", config.host, config.port);
    let mut addrs = addr_spec
        .to_socket_addrs()
        .map_err(|e| format!("resolve postgres host '{addr_spec}': {e}"))?;
    let first_addr = addrs
        .next()
        .ok_or_else(|| format!("no addresses resolved for postgres host '{addr_spec}'"))?;
    let mut last_err = None;
    let mut tcp = None;
    for addr in std::iter::once(first_addr).chain(addrs) {
        match TcpStream::connect_timeout(&addr, config.connect_timeout) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        format!(
            "connect postgres '{}': {}",
            config.redacted_url(),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "connection failed".to_string())
        )
    })?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));

    let mut stream = negotiate_tls(tcp, config)?;

    // Send StartupMessage (untyped: length + protocol v3 + key\0val\0... + \0).
    let mut startup_body = Vec::with_capacity(128);
    startup_body.extend_from_slice(&PG_PROTOCOL_V3.to_be_bytes());
    for (k, v) in [
        ("user", config.user.as_str()),
        ("database", config.database.as_str()),
        ("application_name", "kiri-fleetd"),
        ("client_encoding", "UTF8"),
    ] {
        startup_body.extend_from_slice(k.as_bytes());
        startup_body.push(0);
        startup_body.extend_from_slice(v.as_bytes());
        startup_body.push(0);
    }
    startup_body.push(0);
    let len = (startup_body.len() + 4) as u32;
    let mut packet = Vec::with_capacity(len as usize);
    packet.extend_from_slice(&len.to_be_bytes());
    packet.extend_from_slice(&startup_body);
    stream
        .write_all(&packet)
        .map_err(|e| format!("postgres startup write error: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("postgres startup flush error: {e}"))?;

    let mut scram_state: Option<ScramState> = None;

    loop {
        let (tag, payload) = read_backend_message(&mut stream)?;
        match tag {
            b'R' => {
                if payload.len() < 4 {
                    return Err("truncated PostgreSQL Authentication message".to_string());
                }
                let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let rest = &payload[4..];
                match code {
                    0 => {
                        // AuthenticationOk
                    }
                    3 => {
                        // AuthenticationCleartextPassword
                        let pw = config.password.as_deref().ok_or_else(|| {
                            "postgres server requested password authentication, but no password was provided in --database-url".to_string()
                        })?;
                        send_typed_message(&mut stream, b'p', |buf| {
                            buf.extend_from_slice(pw.as_bytes());
                            buf.push(0);
                        })?;
                    }
                    5 => {
                        // AuthenticationMD5Password
                        if rest.len() < 4 {
                            return Err("truncated PostgreSQL MD5 salt".to_string());
                        }
                        let pw = config.password.as_deref().ok_or_else(|| {
                            "postgres server requested md5 authentication, but no password was provided in --database-url".to_string()
                        })?;
                        let hash = pg_md5_password(&config.user, pw, [rest[0], rest[1], rest[2], rest[3]]);
                        send_typed_message(&mut stream, b'p', |buf| {
                            buf.extend_from_slice(hash.as_bytes());
                            buf.push(0);
                        })?;
                    }
                    10 => {
                        // AuthenticationSASL
                        let mechs = parse_cstring_list(rest);
                        if !mechs.iter().any(|m| m == "SCRAM-SHA-256") {
                            return Err(format!(
                                "postgres server offered unsupported SASL mechanisms: {}",
                                mechs.join(", ")
                            ));
                        }
                        let pw = config.password.as_deref().ok_or_else(|| {
                            "postgres server requested SCRAM-SHA-256 authentication, but no password was provided in --database-url".to_string()
                        })?;
                        let state = ScramState::new(pw)?;
                        let first_msg = state.client_first_message();
                        send_typed_message(&mut stream, b'p', |buf| {
                            buf.extend_from_slice(b"SCRAM-SHA-256\0");
                            buf.extend_from_slice(&(first_msg.len() as i32).to_be_bytes());
                            buf.extend_from_slice(first_msg.as_bytes());
                        })?;
                        scram_state = Some(state);
                    }
                    11 => {
                        // AuthenticationSASLContinue
                        let server_first = std::str::from_utf8(rest)
                            .map_err(|_| "non-UTF-8 SCRAM server-first message".to_string())?;
                        let state = scram_state
                            .as_mut()
                            .ok_or_else(|| "unexpected AuthenticationSASLContinue".to_string())?;
                        let client_final = state.process_server_first(server_first)?;
                        send_typed_message(&mut stream, b'p', |buf| {
                            buf.extend_from_slice(client_final.as_bytes());
                        })?;
                    }
                    12 => {
                        // AuthenticationSASLFinal
                        let server_final = std::str::from_utf8(rest)
                            .map_err(|_| "non-UTF-8 SCRAM server-final message".to_string())?;
                        let state = scram_state
                            .as_ref()
                            .ok_or_else(|| "unexpected AuthenticationSASLFinal".to_string())?;
                        state.verify_server_final(server_final)?;
                    }
                    other => {
                        return Err(format!(
                            "unsupported PostgreSQL authentication type {other}"
                        ));
                    }
                }
            }
            b'E' => {
                return Err(parse_pg_error(&payload));
            }
            b'Z' => {
                return Ok(stream);
            }
            b'S' | b'K' | b'N' => {}
            _ => {}
        }
    }
}

fn negotiate_tls(mut tcp: TcpStream, config: &PgConfig) -> Result<PgStream, String> {
    if config.ssl_mode == SslMode::Disable {
        return Ok(PgStream::Plain(BufReader::new(tcp)));
    }
    let mut ssl_req = [0u8; 8];
    ssl_req[..4].copy_from_slice(&8u32.to_be_bytes());
    ssl_req[4..8].copy_from_slice(&PG_SSL_REQUEST_CODE.to_be_bytes());
    tcp.write_all(&ssl_req)
        .map_err(|e| format!("postgres SSLRequest write error: {e}"))?;
    tcp.flush()
        .map_err(|e| format!("postgres SSLRequest flush error: {e}"))?;

    let mut resp = [0u8; 1];
    tcp.read_exact(&mut resp)
        .map_err(|e| format!("postgres SSLRequest response error: {e}"))?;

    match resp[0] {
        b'S' => {
            let tls_cfg = build_pg_tls_config(config)?;
            let server_name = ServerName::try_from(config.host.clone())
                .map_err(|_| format!("invalid TLS server name '{}'", config.host))?;
            let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
                .map_err(|e| format!("init postgres TLS client: {e}"))?;
            let mut owned = StreamOwned::new(conn, tcp);
            owned
                .flush()
                .map_err(|e| format!("postgres TLS handshake failed: {e}"))?;
            Ok(PgStream::Tls(Box::new(BufReader::new(owned))))
        }
        b'N' => {
            if config.ssl_mode == SslMode::Prefer {
                Ok(PgStream::Plain(BufReader::new(tcp)))
            } else {
                Err(format!(
                    "postgres server '{}' refused TLS, but sslmode={:?} requires TLS",
                    config.redacted_url(),
                    config.ssl_mode
                ))
            }
        }
        other => Err(format!(
            "unexpected postgres SSLRequest reply byte 0x{other:02x}"
        )),
    }
}

fn build_pg_tls_config(config: &PgConfig) -> Result<ClientConfig, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca_path) = &config.ssl_root_cert {
        let pem = std::fs::read(ca_path)
            .map_err(|e| format!("read postgres sslrootcert {}: {e}", ca_path.display()))?;
        let mut cursor = std::io::Cursor::new(&pem);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse postgres sslrootcert {}: {e}", ca_path.display()))?;
        if certs.is_empty() {
            return Err(format!(
                "no certificates found in postgres sslrootcert {}",
                ca_path.display()
            ));
        }
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| format!("add postgres sslrootcert {}: {e}", ca_path.display()))?;
        }
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("configure rustls versions: {e}"))?;

    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

fn push_typed_message<F>(out: &mut Vec<u8>, tag: u8, write_body: F)
where
    F: FnOnce(&mut Vec<u8>),
{
    let start = out.len();
    out.push(tag);
    out.extend_from_slice(&0u32.to_be_bytes());
    write_body(out);
    let body_len = (out.len() - start - 1) as u32;
    out[start + 1..start + 5].copy_from_slice(&body_len.to_be_bytes());
}

fn send_typed_message<F>(stream: &mut PgStream, tag: u8, write_body: F) -> Result<(), String>
where
    F: FnOnce(&mut Vec<u8>),
{
    let mut buf = Vec::with_capacity(64);
    push_typed_message(&mut buf, tag, write_body);
    stream
        .write_all(&buf)
        .map_err(|e| format!("postgres write error: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("postgres flush error: {e}"))
}

fn read_backend_message(stream: &mut PgStream) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("postgres read error: {e}"))?;
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len < 4 {
        return Err(format!("invalid postgres message length {len}"));
    }
    let payload_len = len - 4;
    if payload_len > MAX_PG_MESSAGE_BYTES {
        return Err(format!("postgres message too large ({payload_len} bytes)"));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream
            .read_exact(&mut payload)
            .map_err(|e| format!("postgres read error: {e}"))?;
    }
    Ok((tag, payload))
}

fn parse_data_row(payload: &[u8]) -> Result<Vec<Option<String>>, String> {
    if payload.len() < 2 {
        return Err("truncated PostgreSQL DataRow".to_string());
    }
    let cols = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut pos = 2;
    let mut row = Vec::with_capacity(cols);
    for _ in 0..cols {
        if pos + 4 > payload.len() {
            return Err("truncated PostgreSQL DataRow column length".to_string());
        }
        let col_len = i32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;
        if col_len < 0 {
            row.push(None);
        } else {
            let n = col_len as usize;
            if pos + n > payload.len() {
                return Err("truncated PostgreSQL DataRow column bytes".to_string());
            }
            let val = std::str::from_utf8(&payload[pos..pos + n])
                .map_err(|_| "non-UTF-8 text column in PostgreSQL DataRow".to_string())?;
            row.push(Some(val.to_string()));
            pos += n;
        }
    }
    Ok(row)
}

fn parse_pg_error(payload: &[u8]) -> String {
    let mut severity = None;
    let mut code = None;
    let mut message = None;
    let mut detail = None;
    let mut pos = 0;
    while pos < payload.len() {
        let field = payload[pos];
        pos += 1;
        if field == 0 {
            break;
        }
        let end = payload[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|i| pos + i)
            .unwrap_or(payload.len());
        let val = String::from_utf8_lossy(&payload[pos..end]).into_owned();
        pos = (end + 1).min(payload.len());
        match field {
            b'S' => severity = Some(val),
            b'C' => code = Some(val),
            b'M' => message = Some(val),
            b'D' => detail = Some(val),
            _ => {}
        }
    }
    let mut out = format!(
        "postgres {}: {}",
        severity.unwrap_or_else(|| "ERROR".to_string()),
        message.unwrap_or_else(|| "unknown error".to_string())
    );
    if let Some(c) = code {
        out.push_str(&format!(" (SQLSTATE {c})"));
    }
    if let Some(d) = detail {
        out.push_str(&format!(": {d}"));
    }
    out
}

fn parse_cstring_list(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < buf.len() {
        let end = buf[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|i| start + i)
            .unwrap_or(buf.len());
        if end == start {
            break;
        }
        out.push(String::from_utf8_lossy(&buf[start..end]).into_owned());
        start = end + 1;
    }
    out
}

// ---------------------------------------------------------------------------
// SCRAM-SHA-256 (RFC 5802 / RFC 7677) using ring
// ---------------------------------------------------------------------------

struct ScramState {
    password: String,
    client_nonce: String,
    client_first_bare: String,
    expected_server_sig: Option<Vec<u8>>,
}

impl ScramState {
    fn new(password: &str) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 18];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| "failed to generate SCRAM nonce".to_string())?;
        let client_nonce = base64_encode(&nonce_bytes);
        let client_first_bare = format!("n=,r={client_nonce}");
        Ok(Self {
            password: password.to_string(),
            client_nonce,
            client_first_bare,
            expected_server_sig: None,
        })
    }

    fn client_first_message(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    fn process_server_first(&mut self, server_first: &str) -> Result<String, String> {
        let mut server_nonce = None;
        let mut salt_b64 = None;
        let mut iterations = None;

        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                server_nonce = Some(v);
            } else if let Some(v) = part.strip_prefix("s=") {
                salt_b64 = Some(v);
            } else if let Some(v) = part.strip_prefix("i=") {
                iterations = Some(
                    v.parse::<u32>()
                        .map_err(|_| format!("invalid SCRAM iteration count '{v}'"))?,
                );
            }
        }

        let r = server_nonce.ok_or_else(|| "SCRAM server-first missing nonce".to_string())?;
        if !r.starts_with(&self.client_nonce) {
            return Err("SCRAM server nonce does not extend client nonce".to_string());
        }
        let salt = base64_decode(
            salt_b64.ok_or_else(|| "SCRAM server-first missing salt".to_string())?,
        )?;
        let iter = iterations
            .and_then(NonZeroU32::new)
            .ok_or_else(|| "SCRAM server-first missing/zero iteration count".to_string())?;

        let mut salted_password = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iter,
            &salt,
            self.password.as_bytes(),
            &mut salted_password,
        );

        let client_key = hmac_sha256(&salted_password, b"Client Key");
        let stored_key = digest::digest(&SHA256, &client_key);
        let server_key = hmac_sha256(&salted_password, b"Server Key");

        // c = base64("n,,") = "biws"
        let client_final_without_proof = format!("c=biws,r={r}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, client_final_without_proof
        );

        let client_sig = hmac_sha256(stored_key.as_ref(), auth_message.as_bytes());
        let mut client_proof = [0u8; 32];
        for i in 0..32 {
            client_proof[i] = client_key[i] ^ client_sig[i];
        }
        let server_sig = hmac_sha256(&server_key, auth_message.as_bytes());
        self.expected_server_sig = Some(server_sig.to_vec());

        Ok(format!(
            "{client_final_without_proof},p={}",
            base64_encode(&client_proof)
        ))
    }

    fn verify_server_final(&self, server_final: &str) -> Result<(), String> {
        if let Some(err) = server_final.strip_prefix("e=") {
            return Err(format!("SCRAM authentication rejected by server: {err}"));
        }
        let v_b64 = server_final
            .split(',')
            .find_map(|p| p.strip_prefix("v="))
            .ok_or_else(|| "SCRAM server-final missing verifier".to_string())?;
        let got = base64_decode(v_b64)?;
        let expected = self
            .expected_server_sig
            .as_deref()
            .ok_or_else(|| "SCRAM state missing expected server signature".to_string())?;
        if got.len() != expected.len()
            || got
                .iter()
                .zip(expected.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                != 0
        {
            return Err("SCRAM server signature verification failed".to_string());
        }
        Ok(())
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for i in 0..4 {
            if chunk[i] == b'=' {
                pad += 1;
                vals[i] = 0;
            } else {
                vals[i] = match chunk[i] {
                    b'A'..=b'Z' => chunk[i] - b'A',
                    b'a'..=b'z' => chunk[i] - b'a' + 26,
                    b'0'..=b'9' => chunk[i] - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err("invalid base64 character".to_string()),
                };
            }
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | (vals[3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Minimal RFC 1321 MD5 for legacy PostgreSQL `md5` auth compatibility
// ---------------------------------------------------------------------------

fn pg_md5_password(user: &str, password: &str, salt: [u8; 4]) -> String {
    let mut inner = Vec::with_capacity(password.len() + user.len());
    inner.extend_from_slice(password.as_bytes());
    inner.extend_from_slice(user.as_bytes());
    let inner_hex = md5_hex(&inner);

    let mut outer = Vec::with_capacity(inner_hex.len() + 4);
    outer.extend_from_slice(inner_hex.as_bytes());
    outer.extend_from_slice(&salt);
    format!("md5{}", md5_hex(&outer))
}

fn md5_hex(input: &[u8]) -> String {
    let digest = md5_bytes(input);
    let mut s = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn md5_bytes(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let (blocks, _) = msg.as_chunks::<64>();
    for block in blocks {
        let mut m = [0u32; 16];
        let (words, _) = block.as_chunks::<4>();
        for (i, w) in words.iter().enumerate() {
            m[i] = u32::from_le_bytes(*w);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parse_postgres_urls_and_redact_password() {
        let cfg = PgConfig::parse(
            "postgresql://kiri_user:s3cr%40t@db.internal:5433/kiri_fleet?sslmode=require&connect_timeout=5",
        )
        .expect("parse url");
        assert_eq!(cfg.user, "kiri_user");
        assert_eq!(cfg.password.as_deref(), Some("s3cr@t"));
        assert_eq!(cfg.host, "db.internal");
        assert_eq!(cfg.port, 5433);
        assert_eq!(cfg.database, "kiri_fleet");
        assert_eq!(cfg.ssl_mode, SslMode::Require);
        assert_eq!(cfg.connect_timeout, Duration::from_secs(5));
        assert_eq!(
            cfg.redacted_url(),
            "postgres://kiri_user:***@db.internal:5433/kiri_fleet"
        );
        assert!(!format!("{cfg:?}").contains("s3cr@t"));

        let ipv6 = PgConfig::parse("postgres://ops@[::1]/fleet?sslmode=disable").expect("ipv6");
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 5432);
        assert_eq!(ipv6.database, "fleet");
        assert_eq!(ipv6.ssl_mode, SslMode::Disable);
        assert_eq!(ipv6.redacted_url(), "postgres://ops@[::1]:5432/fleet");
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        let rng = SystemRandom::new();
        let salt: [u8; 4] = ring::rand::generate(&rng).unwrap().expose();
        let pw_bytes: [u8; 8] = ring::rand::generate(&rng).unwrap().expose();
        let test_pw: String = pw_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let expected = format!(
            "md5{}",
            md5_hex(&[md5_hex(format!("{test_pw}postgres").as_bytes()).as_bytes(), &salt].concat())
        );
        assert_eq!(pg_md5_password("postgres", &test_pw, salt), expected);
    }

    fn write_msg(sock: &mut TcpStream, tag: u8, body: &[u8]) {
        let len = (body.len() + 4) as u32;
        sock.write_all(&[tag]).unwrap();
        sock.write_all(&len.to_be_bytes()).unwrap();
        sock.write_all(body).unwrap();
    }

    #[test]
    fn wire_client_scram_sha256_and_extended_query_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            // Read StartupMessage
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let startup_len = u32::from_be_bytes(len_buf) as usize;
            let mut startup = vec![0u8; startup_len - 4];
            sock.read_exact(&mut startup).unwrap();

            // Challenge with AuthenticationSASL (SCRAM-SHA-256)
            let mut sasl = Vec::new();
            sasl.extend_from_slice(&10u32.to_be_bytes());
            sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
            write_msg(&mut sock, b'R', &sasl);

            // Read SASLInitialResponse ('p')
            let mut hdr = [0u8; 5];
            sock.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], b'p');
            let plen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
            let mut pbody = vec![0u8; plen];
            sock.read_exact(&mut pbody).unwrap();
            let nul = pbody.iter().position(|&b| b == 0).unwrap();
            assert_eq!(&pbody[..nul], b"SCRAM-SHA-256");
            let cfirst = std::str::from_utf8(&pbody[nul + 5..]).unwrap();
            let client_first_bare = cfirst.strip_prefix("n,,").unwrap();
            let cnonce = client_first_bare.strip_prefix("n=,r=").unwrap();

            let salt = b"kiri-scram-salt!";
            let iter = 4096u32;
            let server_nonce = format!("{cnonce}SERVERNONCE");
            let server_first = format!("r={server_nonce},s={},i={iter}", base64_encode(salt));
            let mut cont = Vec::new();
            cont.extend_from_slice(&11u32.to_be_bytes());
            cont.extend_from_slice(server_first.as_bytes());
            write_msg(&mut sock, b'R', &cont);

            // Read client-final ('p')
            sock.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], b'p');
            let plen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
            let mut cfinal_buf = vec![0u8; plen];
            sock.read_exact(&mut cfinal_buf).unwrap();
            let cfinal = std::str::from_utf8(&cfinal_buf).unwrap();
            let cfinal_no_proof = cfinal.split(",p=").next().unwrap();

            // Compute expected server signature for password "fleet-secret"
            let mut salted = [0u8; 32];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                NonZeroU32::new(iter).unwrap(),
                salt,
                b"fleet-secret",
                &mut salted,
            );
            let server_key = hmac_sha256(&salted, b"Server Key");
            let auth_msg = format!("{client_first_bare},{server_first},{cfinal_no_proof}");
            let server_sig = hmac_sha256(&server_key, auth_msg.as_bytes());

            let mut sfinal = Vec::new();
            sfinal.extend_from_slice(&12u32.to_be_bytes());
            sfinal.extend_from_slice(format!("v={}", base64_encode(&server_sig)).as_bytes());
            write_msg(&mut sock, b'R', &sfinal);
            write_msg(&mut sock, b'R', &0u32.to_be_bytes());
            write_msg(&mut sock, b'Z', b"I");

            // Read Parse + Bind + Execute + Sync
            let mut got_param = String::new();
            for expected_tag in *b"PBES" {
                sock.read_exact(&mut hdr).unwrap();
                assert_eq!(hdr[0], expected_tag);
                let l = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
                let mut b = vec![0u8; l];
                if l > 0 {
                    sock.read_exact(&mut b).unwrap();
                }
                if expected_tag == b'B' {
                    // Bind: portal\0 stmt\0 fmt_cnt(2) param_cnt(2) p1_len(4) p1_bytes ...
                    let p1_len = i32::from_be_bytes([b[6], b[7], b[8], b[9]]) as usize;
                    got_param = String::from_utf8(b[10..10 + p1_len].to_vec()).unwrap();
                }
            }
            assert_eq!(got_param, "hello-pg");

            write_msg(&mut sock, b'1', &[]);
            write_msg(&mut sock, b'2', &[]);
            // DataRow with 2 columns: "hello-pg" and NULL
            let mut row = Vec::new();
            row.extend_from_slice(&2u16.to_be_bytes());
            row.extend_from_slice(&(got_param.len() as i32).to_be_bytes());
            row.extend_from_slice(got_param.as_bytes());
            row.extend_from_slice(&(-1i32).to_be_bytes());
            write_msg(&mut sock, b'D', &row);
            write_msg(&mut sock, b'C', b"SELECT 1\0");
            write_msg(&mut sock, b'Z', b"I");
        });

        let url = format!(
            "postgres://kiri:fleet-secret@127.0.0.1:{}/fleet?sslmode=disable",
            addr.port()
        );
        let cfg = PgConfig::parse(&url).unwrap();
        let mut client = PgClient::connect(cfg).expect("connect mock pg");
        let rows = client
            .query("SELECT $1, $2", &[Some("hello-pg"), None])
            .expect("query");
        assert_eq!(
            rows,
            vec![vec![Some("hello-pg".to_string()), None]]
        );
        server.join().unwrap();
    }
}
