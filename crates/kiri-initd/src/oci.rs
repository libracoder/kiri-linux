//! Pure-Rust OCI Registry v2 image puller and layer unpacker (no dockerd, no containerd).
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use flate2::read::GzDecoder;
use kiri_node_config::{RegistryConfig, normalize_registry_host, registry_url_allowed};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Largest manifest or config blob we will buffer in memory.
const MAX_METADATA_BYTES: u64 = 4 * 1024 * 1024;

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard RFC 4648 Base64 encoder (with `=` padding) for HTTP Basic authentication.
#[allow(dead_code)]
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn extract_url_host(url: &str) -> String {
    let without_scheme = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or(url.trim());
    let host_port = without_scheme.split('/').next().unwrap_or("");
    normalize_registry_host(host_port)
}

/// Credentials used for HTTP Basic auth (AWS ECR, private registries) and Bearer token exchange
/// (Docker Hub, GHCR, Harbor, ACR).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryAuth {
    pub username: String,
    pub password: String,
    allow_insecure_http: bool,
}

impl RegistryAuth {
    #[allow(dead_code)]
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            allow_insecure_http: false,
        }
    }

    /// Returns the `Authorization` header value: `Basic <base64(username:password)>`.
    pub fn basic_header(&self) -> String {
        let pair = format!("{}:{}", self.username, self.password);
        format!("Basic {}", encode_base64(pair.as_bytes()))
    }
}

fn auth_from_config(cfg: &RegistryConfig) -> Option<RegistryAuth> {
    let password = cfg.password.as_deref().filter(|p| !p.is_empty())?;
    let username = match cfg.username.as_deref().filter(|u| !u.is_empty()) {
        Some(u) => u.to_string(),
        None => match cfg.kind.trim().to_ascii_lowercase().as_str() {
            "ecr" => "AWS".to_string(),
            "ghcr" => "x-access-token".to_string(),
            _ => String::new(),
        },
    };
    Some(RegistryAuth {
        username,
        password: password.to_string(),
        allow_insecure_http: cfg.allow_insecure_http,
    })
}

/// One candidate registry base endpoint (either a pull-through mirror or the upstream registry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryEndpoint {
    pub base_url: String,
    pub auth: Option<RegistryAuth>,
    pub is_mirror: bool,
}

impl RegistryEndpoint {
    fn effective_repo<'a>(&self, repository: &'a str) -> std::borrow::Cow<'a, str> {
        // AWS Public ECR mirrors Docker Hub images under `/v2/docker/<repo>`.
        let base_lc = self.base_url.trim_end_matches('/').to_ascii_lowercase();
        if self.is_mirror
            && (base_lc == "https://public.ecr.aws" || base_lc == "http://public.ecr.aws")
            && !repository.starts_with("docker/")
        {
            return std::borrow::Cow::Owned(format!("docker/{repository}"));
        }
        std::borrow::Cow::Borrowed(repository)
    }

    pub fn manifest_url(&self, repository: &str, reference: &str) -> String {
        let repo = self.effective_repo(repository);
        format!("{}/v2/{repo}/manifests/{reference}", self.base_url.trim_end_matches('/'))
    }

    pub fn blob_url(&self, repository: &str, digest: &str) -> String {
        let repo = self.effective_repo(repository);
        format!("{}/v2/{repo}/blobs/{digest}", self.base_url.trim_end_matches('/'))
    }
}

/// Resolved pull policy for a specific OCI registry host: ordered mirrors, upstream auth, and
/// full endpoint fallback list (mirrors first, upstream last).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryPolicy {
    pub mirrors: Vec<String>,
    pub auth: Option<RegistryAuth>,
    pub endpoints: Vec<RegistryEndpoint>,
}

impl RegistryPolicy {
    pub fn resolve(registry_host: &str, registries: &[RegistryConfig]) -> Self {
        let target = normalize_registry_host(registry_host);
        let exact: Vec<&RegistryConfig> = registries
            .iter()
            .filter(|r| r.host.trim() != "*" && normalize_registry_host(&r.host) == target)
            .collect();
        let wildcards: Vec<&RegistryConfig> = registries.iter().filter(|r| r.host.trim() == "*").collect();

        // Lookup credentials explicitly configured for a mirror's own host.
        let lookup_host_auth = |host: &str| -> Option<RegistryAuth> {
            registries
                .iter()
                .filter(|r| r.host.trim() != "*" && normalize_registry_host(&r.host) == host)
                .find_map(auth_from_config)
        };

        let mut mirrors = Vec::new();
        let mut endpoints = Vec::new();
        let mut seen_urls = BTreeSet::new();

        for entry in exact.iter().chain(wildcards.iter()) {
            let entry_is_mirror = entry.host.trim() == "*" || entry.kind.trim().eq_ignore_ascii_case("mirror");
            let entry_mirror_auth = if entry_is_mirror { auth_from_config(entry) } else { None };
            for raw_mirror in &entry.mirrors {
                let base_url = raw_mirror.trim().trim_end_matches('/').to_string();
                if !registry_url_allowed(&base_url, entry.allow_insecure_http) || !seen_urls.insert(base_url.clone()) {
                    continue;
                }
                let mirror_host = extract_url_host(&base_url);
                let mirror_auth = entry_mirror_auth
                    .clone()
                    .or_else(|| lookup_host_auth(&mirror_host))
                    .filter(|auth| registry_url_allowed(&base_url, auth.allow_insecure_http));
                mirrors.push(base_url.clone());
                endpoints.push(RegistryEndpoint {
                    base_url,
                    auth: mirror_auth,
                    is_mirror: true,
                });
            }
        }

        let upstream_auth = exact
            .iter()
            .filter(|r| !r.kind.trim().eq_ignore_ascii_case("mirror") || r.mirrors.is_empty())
            .find_map(|r| auth_from_config(r));

        let upstream_base = format!("https://{target}");
        if seen_urls.insert(upstream_base.clone()) {
            endpoints.push(RegistryEndpoint {
                base_url: upstream_base,
                auth: upstream_auth.clone(),
                is_mirror: false,
            });
        }

        Self {
            mirrors,
            auth: upstream_auth,
            endpoints,
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_digest_string(bytes: &[u8]) -> String {
    format!("sha256:{}", hex_lower(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref()))
}

/// Accepts only `sha256:<64 lowercase hex>`. Other algorithms are refused rather than trusted.
fn check_sha256_format(digest: &str) -> Result<(), String> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(format!("unsupported digest '{digest}': only sha256:<hex> digests are verified"));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!("malformed sha256 digest '{digest}'"));
    }
    Ok(())
}

/// Compares an expected `sha256:<hex>` digest with the digest computed from the stream.
fn check_digest_matches(expected: &str, actual: &str) -> Result<(), String> {
    check_sha256_format(expected)?;
    if expected == actual {
        Ok(())
    } else {
        Err(format!("digest mismatch: expected {expected}, computed {actual}"))
    }
}

/// Checks that `bytes` hash to `expected` (a `sha256:<hex>` digest).
pub fn verify_digest(expected: &str, bytes: &[u8]) -> Result<(), String> {
    check_digest_matches(expected, &sha256_digest_string(bytes))
}

/// Streams bytes through SHA-256 as a caller reads them, so a blob's digest is known once it has
/// been consumed. Every byte that passes through `read` is hashed, including bytes a decoder buffers.
pub struct HashingReader<R: Read> {
    inner: R,
    ctx: ring::digest::Context,
}

impl<R: Read> std::fmt::Debug for HashingReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashingReader").field("bytes_hashed", &"<streaming>").finish_non_exhaustive()
    }
}

impl<R: Read> HashingReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, ctx: ring::digest::Context::new(&ring::digest::SHA256) }
    }

    /// Consumes the reader and returns the `sha256:<hex>` digest of everything read so far.
    pub fn into_digest(self) -> String {
        format!("sha256:{}", hex_lower(self.ctx.finish().as_ref()))
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.ctx.update(&buf[..n]);
        Ok(n)
    }
}

/// Reads a response body into memory, refusing anything larger than `limit` bytes.
fn fetch_bytes(
    agent: &ureq::Agent,
    url: &str,
    accept: Option<&str>,
    auth: Option<&RegistryAuth>,
    auth_header: &mut Option<String>,
    limit: u64,
) -> Result<Vec<u8>, String> {
    let resp = registry_get(agent, url, accept, auth, auth_header)?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {url}: {e}"))?;
    if buf.len() as u64 > limit {
        return Err(format!("{url}: response exceeds {limit} bytes"));
    }
    Ok(buf)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImageRuntimeConfig {
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub working_dir: String,
}

#[derive(Debug, Clone)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub reference: String,
}

impl ImageRef {
    pub fn parse(raw: &str) -> Self {
        let (name_part, reference) = if let Some((n, d)) = raw.split_once('@') {
            (n, d.to_string())
        } else if let Some((n, t)) = raw.rsplit_once(':') {
            if !t.contains('/') {
                (n, t.to_string())
            } else {
                (raw, "latest".to_string())
            }
        } else {
            (raw, "latest".to_string())
        };

        let (registry, repository) = match name_part.split_once('/') {
            Some((first, rest)) if first.contains('.') || first.contains(':') || first == "localhost" => {
                let norm = normalize_registry_host(first);
                if norm == "registry-1.docker.io" && !rest.contains('/') {
                    (norm, format!("library/{rest}"))
                } else {
                    (norm, rest.to_string())
                }
            }
            Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
            None => ("registry-1.docker.io".to_string(), format!("library/{name_part}")),
        };

        Self { registry, repository, reference }
    }

    pub fn cache_key(&self) -> String {
        format!("{}_{}_{}", self.registry, self.repository, self.reference)
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' })
            .collect()
    }
}

fn oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AuthChallenge {
    Bearer {
        realm: String,
        service: Option<String>,
        scope: Option<String>,
    },
    Basic {
        realm: Option<String>,
    },
}

fn parse_auth_params(params: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = params.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            continue;
        }
        let key = params[key_start..i].trim().to_ascii_lowercase();
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1; // skip opening '"'
            let mut val = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    val.push(bytes[i] as char);
                    i += 1;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    val.push(bytes[i] as char);
                    i += 1;
                }
            }
            val
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            params[val_start..i].trim().to_string()
        };
        if !key.is_empty() {
            out.push((key, value));
        }
    }
    out
}

fn parse_auth_challenge(header: &str) -> Option<AuthChallenge> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (scheme, rest) = match trimmed.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    };
    if scheme.eq_ignore_ascii_case("bearer") {
        let mut realm = None;
        let mut service = None;
        let mut scope = None;
        for (k, v) in parse_auth_params(rest) {
            match k.as_str() {
                "realm" => realm = Some(v),
                "service" => service = Some(v),
                "scope" => scope = Some(v),
                _ => {}
            }
        }
        Some(AuthChallenge::Bearer { realm: realm?, service, scope })
    } else if scheme.eq_ignore_ascii_case("basic") {
        let mut realm = None;
        for (k, v) in parse_auth_params(rest) {
            if k == "realm" {
                realm = Some(v);
            }
        }
        Some(AuthChallenge::Basic { realm })
    } else {
        None
    }
}

/// Only Docker Hub has a separate trusted token issuer. Sharing a DNS suffix
/// with the registry does not establish ownership of a token service.
fn trusted_realm_host(endpoint: &str, realm: &str) -> bool {
    endpoint == realm
        || (matches!(endpoint, "registry-1.docker.io" | "docker.io" | "index.docker.io") && realm == "auth.docker.io")
}

fn validate_token_realm(
    agent: &ureq::Agent,
    endpoint: &str,
    realm: &str,
    auth: Option<&RegistryAuth>,
) -> Result<(), String> {
    if !registry_url_allowed(realm, auth.is_some_and(|a| a.allow_insecure_http)) {
        return Err("registry supplied an invalid or insecure token realm".into());
    }
    let parsed = |url: &str| {
        agent
            .get(url)
            .request_url()
            .map_err(|_| "invalid registry URL".to_string())
    };
    let realm = parsed(realm)?;
    if auth.is_some() && !trusted_realm_host(parsed(endpoint)?.host(), realm.host()) {
        return Err("registry requested credentials for an untrusted token realm".into());
    }
    Ok(())
}

fn fetch_bearer_token(
    agent: &ureq::Agent,
    realm: &str,
    service: Option<&str>,
    scope: Option<&str>,
    auth: Option<&RegistryAuth>,
) -> Result<String, String> {
    let mut req = agent.get(realm);
    if let Some(s) = service {
        req = req.query("service", s);
    }
    if let Some(sc) = scope {
        req = req.query("scope", sc);
    }
    if let Some(creds) = auth {
        req = req.set("Authorization", &creds.basic_header());
    }
    let resp = req.call().map_err(|e| format!("token request failed: {e}"))?;
    let body: Value = resp.into_json().map_err(|e| format!("invalid token JSON: {e}"))?;
    body.get("token")
        .or_else(|| body.get("access_token"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "no token in registry auth response".to_string())
}

fn registry_get(
    agent: &ureq::Agent,
    url: &str,
    accept: Option<&str>,
    auth: Option<&RegistryAuth>,
    auth_header: &mut Option<String>,
) -> Result<ureq::Response, String> {
    if (auth.is_some() || auth_header.is_some())
        && !registry_url_allowed(url, auth.is_some_and(|a| a.allow_insecure_http))
    {
        return Err("refusing registry authentication over insecure HTTP".into());
    }
    let mut req = agent.get(url);
    if let Some(a) = accept {
        req = req.set("Accept", a);
    }
    if let Some(hdr) = auth_header.as_deref() {
        req = req.set("Authorization", hdr);
    }
    match req.call() {
        Ok(r) => Ok(r),
        Err(ureq::Error::Status(401, resp)) => {
            let www = resp.header("www-authenticate").unwrap_or("").to_string();
            let new_header = match parse_auth_challenge(&www) {
                Some(AuthChallenge::Bearer { realm, service, scope }) => {
                    validate_token_realm(agent, url, &realm, auth)?;
                    let new_tok = fetch_bearer_token(agent, &realm, service.as_deref(), scope.as_deref(), auth)?;
                    format!("Bearer {new_tok}")
                }
                Some(AuthChallenge::Basic { .. }) => {
                    let Some(creds) = auth else {
                        return Err(format!(
                            "GET {url} requires Basic authentication, but no credentials are configured"
                        ));
                    };
                    let basic = creds.basic_header();
                    if auth_header.as_deref() == Some(basic.as_str()) {
                        return Err(format!("GET {url} failed: Basic authentication rejected (401)"));
                    }
                    basic
                }
                None => return Err(format!("unsupported WWW-Authenticate: {www}")),
            };
            *auth_header = Some(new_header.clone());
            let mut retry = agent.get(url).set("Authorization", &new_header);
            if let Some(a) = accept {
                retry = retry.set("Accept", a);
            }
            retry.call().map_err(|e| format!("GET {url} failed after auth: {e}"))
        }
        Err(e) => Err(format!("GET {url} failed: {e}")),
    }
}

/// Ensures `image_raw` is pulled and unpacked under `store_root/images/<key>/`, returning `(rootfs_path, ImageRuntimeConfig)`.
#[allow(dead_code)]
pub fn ensure_image(store_root: &Path, image_raw: &str) -> Result<(PathBuf, ImageRuntimeConfig), String> {
    ensure_image_with_registries(store_root, image_raw, &[])
}

/// Ensures `image_raw` is pulled and unpacked under `store_root/images/<key>/`, applying
/// configured registry mirrors (pull-through caches) and authentication credentials.
pub fn ensure_image_with_registries(
    store_root: &Path,
    image_raw: &str,
    registries: &[RegistryConfig],
) -> Result<(PathBuf, ImageRuntimeConfig), String> {
    let img = ImageRef::parse(image_raw);
    let img_dir = store_root.join("images").join(img.cache_key());
    let rootfs = img_dir.join("rootfs");
    let cfg_file = img_dir.join("config.json");

    // Two pulls of one image would unpack into the same temporary directory.
    let pull_lock = image_pull_lock(&img_dir);
    let _pulling = pull_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

    if rootfs.is_dir() && cfg_file.is_file() {
        let raw = fs::read_to_string(&cfg_file).map_err(|e| format!("read cached config: {e}"))?;
        let cfg: ImageRuntimeConfig = serde_json::from_str(&raw).map_err(|e| format!("parse cached config: {e}"))?;
        return Ok((rootfs, cfg));
    }

    let policy = RegistryPolicy::resolve(&img.registry, registries);
    eprintln!(
        "oci: pulling {image_raw} (arch=linux/{}, mirrors={})...",
        oci_arch(),
        policy.mirrors.len()
    );
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(15))
        .timeout_read(std::time::Duration::from_secs(60))
        .build();

    let tmp_rootfs = img_dir.join("rootfs.tmp");
    let runtime_cfg = pull_from_endpoints(&agent, &policy.endpoints, &img, &tmp_rootfs)?;

    let _ = fs::remove_dir_all(&rootfs);
    fs::rename(&tmp_rootfs, &rootfs).map_err(|e| format!("finalize rootfs: {e}"))?;
    fs::write(&cfg_file, serde_json::to_string_pretty(&runtime_cfg).unwrap()).map_err(|e| format!("write cached config: {e}"))?;
    eprintln!("oci: ready {image_raw} -> {}", rootfs.display());
    Ok((rootfs, runtime_cfg))
}

fn image_pull_lock(img_dir: &Path) -> std::sync::Arc<std::sync::Mutex<()>> {
    type Locks = std::collections::BTreeMap<PathBuf, std::sync::Arc<std::sync::Mutex<()>>>;
    static LOCKS: std::sync::Mutex<Locks> = std::sync::Mutex::new(Locks::new());
    let mut locks = LOCKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    std::sync::Arc::clone(locks.entry(img_dir.to_path_buf()).or_default())
}

fn pull_from_endpoints(
    agent: &ureq::Agent,
    endpoints: &[RegistryEndpoint],
    img: &ImageRef,
    tmp_rootfs: &Path,
) -> Result<ImageRuntimeConfig, String> {
    let mut last_err = String::from("no registry endpoints configured");
    for (idx, endpoint) in endpoints.iter().enumerate() {
        match pull_from_endpoint(agent, endpoint, img, tmp_rootfs) {
            Ok(cfg) => return Ok(cfg),
            Err(err) => {
                let _ = fs::remove_dir_all(tmp_rootfs);
                if idx + 1 < endpoints.len() {
                    let kind = if endpoint.is_mirror { "mirror" } else { "registry" };
                    eprintln!(
                        "oci: {kind} {} failed for {}/{}:{} ({err}); trying next endpoint...",
                        endpoint.base_url, img.registry, img.repository, img.reference
                    );
                }
                last_err = err;
            }
        }
    }
    Err(last_err)
}

fn pull_from_endpoint(
    agent: &ureq::Agent,
    endpoint: &RegistryEndpoint,
    img: &ImageRef,
    tmp_rootfs: &Path,
) -> Result<ImageRuntimeConfig, String> {
    let mut auth_header: Option<String> = None;
    let auth = endpoint.auth.as_ref();

    let accept_manifests = [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
    .join(", ");

    let manifest_url = endpoint.manifest_url(&img.repository, &img.reference);
    let manifest_bytes = fetch_bytes(
        agent,
        &manifest_url,
        Some(&accept_manifests),
        auth,
        &mut auth_header,
        MAX_METADATA_BYTES,
    )?;
    // Tags cannot contain ':', so a reference with ':' is a digest and the bytes must match it.
    if img.reference.contains(':') {
        verify_digest(&img.reference, &manifest_bytes).map_err(|e| format!("manifest {}: {e}", img.reference))?;
    }
    let mut manifest: Value = serde_json::from_slice(&manifest_bytes).map_err(|e| format!("parse manifest JSON: {e}"))?;

    // Resolve multi-arch manifest list / OCI index if present.
    if let Some(list) = manifest.get("manifests").and_then(|m| m.as_array()) {
        let want_arch = oci_arch();
        let chosen = list
            .iter()
            .find(|m| {
                m.pointer("/platform/os").and_then(|v| v.as_str()) == Some("linux")
                    && m.pointer("/platform/architecture").and_then(|v| v.as_str()) == Some(want_arch)
            })
            .or_else(|| list.first())
            .and_then(|m| m.get("digest"))
            .and_then(|d| d.as_str())
            .ok_or_else(|| format!("no matching linux/{want_arch} manifest in index"))?
            .to_string();
        let sub_url = endpoint.manifest_url(&img.repository, &chosen);
        let sub_bytes = fetch_bytes(
            agent,
            &sub_url,
            Some(&accept_manifests),
            auth,
            &mut auth_header,
            MAX_METADATA_BYTES,
        )?;
        verify_digest(&chosen, &sub_bytes).map_err(|e| format!("arch manifest {chosen}: {e}"))?;
        manifest = serde_json::from_slice(&sub_bytes).map_err(|e| format!("parse arch manifest JSON: {e}"))?;
    }

    // Fetch image config blob.
    let cfg_digest = manifest
        .pointer("/config/digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "manifest missing config.digest".to_string())?;
    let cfg_url = endpoint.blob_url(&img.repository, cfg_digest);
    let cfg_bytes = fetch_bytes(agent, &cfg_url, None, auth, &mut auth_header, MAX_METADATA_BYTES)?;
    verify_digest(cfg_digest, &cfg_bytes).map_err(|e| format!("image config {cfg_digest}: {e}"))?;
    let cfg_json: Value = serde_json::from_slice(&cfg_bytes).map_err(|e| format!("parse image config JSON: {e}"))?;

    let str_vec = |ptr: &str| -> Vec<String> {
        cfg_json
            .pointer(ptr)
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default()
    };
    let runtime_cfg = ImageRuntimeConfig {
        entrypoint: str_vec("/config/Entrypoint"),
        cmd: str_vec("/config/Cmd"),
        env: str_vec("/config/Env"),
        working_dir: cfg_json.pointer("/config/WorkingDir").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    };

    // Unpack layers into a temporary staging directory, then let the caller atomically rename.
    let _ = fs::remove_dir_all(tmp_rootfs);
    fs::create_dir_all(tmp_rootfs).map_err(|e| format!("create rootfs dir: {e}"))?;
    unpack_layers(agent, endpoint, &mut auth_header, img, &manifest, tmp_rootfs)?;
    Ok(runtime_cfg)
}

/// Streams each layer blob through SHA-256 and gzip into `dest`. A layer whose compressed bytes do
/// not hash to its manifest digest fails the whole pull, and the caller discards `dest`.
fn unpack_layers(
    agent: &ureq::Agent,
    endpoint: &RegistryEndpoint,
    auth_header: &mut Option<String>,
    img: &ImageRef,
    manifest: &Value,
    dest: &Path,
) -> Result<(), String> {
    let layers = manifest
        .get("layers")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "manifest missing layers".to_string())?;

    for (idx, layer) in layers.iter().enumerate() {
        let digest = layer.get("digest").and_then(|v| v.as_str()).ok_or_else(|| "layer missing digest".to_string())?;
        let media = layer.get("mediaType").and_then(|v| v.as_str()).unwrap_or("");
        eprintln!("oci: unpacking layer {}/{} ({digest})", idx + 1, layers.len());
        let blob_url = endpoint.blob_url(&img.repository, digest);
        let resp = registry_get(agent, &blob_url, None, endpoint.auth.as_ref(), auth_header)?;

        let gzip = media.contains("gzip") || media.ends_with("+gzip") || media.ends_with(".gzip") || media.contains("tar.gzip");
        if !gzip && media.contains("zstd") {
            return Err(format!("unsupported layer mediaType: {media}"));
        }

        let mut hashing = HashingReader::new(resp.into_reader());
        unpack_tar(GzDecoder::new(&mut hashing), dest).map_err(|e| format!("layer {digest}: {e}"))?;
        // Drain what the tar reader left unread (gzip trailer, padding) so the digest covers the whole blob.
        io::copy(&mut hashing, &mut io::sink()).map_err(|e| format!("layer {digest}: read trailing bytes: {e}"))?;
        check_digest_matches(digest, &hashing.into_digest()).map_err(|e| format!("layer {idx}: {e}"))?;
    }
    Ok(())
}

fn unpack_tar<R: Read>(reader: R, dest: &Path) -> Result<(), String> {
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(true);
    archive.set_unpack_xattrs(false);
    let entries = archive.entries().map_err(|e| format!("tar entries: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("tar entry: {e}"))?;
        let raw_path = entry.path().map_err(|e| format!("tar path: {e}"))?.into_owned();
        let mut rel = PathBuf::new();
        for comp in raw_path.components() {
            if let Component::Normal(p) = comp {
                rel.push(p);
            }
        }
        if rel.as_os_str().is_empty() {
            continue;
        }
        // Handle OCI whiteout files (.wh.<name> and .wh..wh..opq)
        if let Some(fname) = rel.file_name().and_then(|s| s.to_str()) {
            if fname == ".wh..wh..opq" {
                if let Some(parent) = rel.parent() {
                    let target_dir = dest.join(parent);
                    if let Ok(rd) = fs::read_dir(&target_dir) {
                        for item in rd.flatten() {
                            let _ = fs::remove_dir_all(item.path()).or_else(|_| fs::remove_file(item.path()));
                        }
                    }
                }
                continue;
            }
            if let Some(removed) = fname.strip_prefix(".wh.") {
                let target = dest.join(rel.parent().unwrap_or(Path::new(""))).join(removed);
                let _ = fs::remove_dir_all(&target).or_else(|_| fs::remove_file(&target));
                continue;
            }
        }
        let target = dest.join(&rel);
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        // Remove existing file/symlink before unpacking replacement layer entry.
        if target.symlink_metadata().is_ok() && !entry.header().entry_type().is_dir() {
            let _ = fs::remove_file(&target).or_else(|_| fs::remove_dir_all(&target));
        }
        if let Err(e) = entry.unpack_in(dest) {
            // Non-fatal on special device nodes inside unprivileged/initramfs contexts
            if !entry.header().entry_type().is_character_special() && !entry.header().entry_type().is_block_special() {
                return Err(format!("unpack {}: {e}", rel.display()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 of the three bytes `abc` (FIPS 180-2 test vector).
    const ABC_DIGEST: &str = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    /// SHA-256 of zero bytes.
    const EMPTY_DIGEST: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn verify_digest_accepts_matching_bytes() {
        assert!(verify_digest(ABC_DIGEST, b"abc").is_ok());
        assert!(verify_digest(EMPTY_DIGEST, b"").is_ok());
    }

    #[test]
    fn verify_digest_rejects_tampered_bytes() {
        let err = verify_digest(ABC_DIGEST, b"abd").unwrap_err();
        assert!(err.contains("digest mismatch"), "{err}");
        assert!(verify_digest(ABC_DIGEST, b"abc\0").is_err());
    }

    #[test]
    fn verify_digest_rejects_unsupported_and_malformed_digests() {
        assert!(verify_digest("sha512:00", b"abc").unwrap_err().contains("unsupported digest"));
        assert!(verify_digest("sha256:abc", b"abc").unwrap_err().contains("malformed"));
        let upper = ABC_DIGEST.to_uppercase().replace("SHA256", "sha256");
        assert!(verify_digest(&upper, b"abc").is_err());
    }

    #[test]
    fn hashing_reader_digests_the_stream_it_is_given() {
        let mut reader = HashingReader::new(&b"abc"[..]);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");
        assert_eq!(reader.into_digest(), ABC_DIGEST);
    }

    #[test]
    fn hashing_reader_detects_tampered_stream() {
        let mut reader = HashingReader::new(&b"abX"[..]);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        let computed = reader.into_digest();
        assert_ne!(computed, ABC_DIGEST);
        assert!(check_digest_matches(ABC_DIGEST, &computed).is_err());
    }

    #[test]
    fn hashing_reader_matches_across_small_reads() {
        let mut reader = HashingReader::new(&b"abc"[..]);
        let mut one = [0u8; 1];
        let mut out = Vec::new();
        while reader.read(&mut one).unwrap() == 1 {
            out.push(one[0]);
        }
        assert_eq!(out, b"abc");
        assert_eq!(reader.into_digest(), ABC_DIGEST);
    }

    #[test]
    fn parses_docker_hub_and_ghcr_refs() {
        let a = ImageRef::parse("busybox:latest");
        assert_eq!(a.registry, "registry-1.docker.io");
        assert_eq!(a.repository, "library/busybox");
        assert_eq!(a.reference, "latest");

        let b = ImageRef::parse("ghcr.io/kiri/proxy:0.4.0");
        assert_eq!(b.registry, "ghcr.io");
        assert_eq!(b.repository, "kiri/proxy");
        assert_eq!(b.reference, "0.4.0");

        let c = ImageRef::parse("docker.io/alpine:3.20");
        assert_eq!(c.registry, "registry-1.docker.io");
        assert_eq!(c.repository, "library/alpine");
        assert_eq!(c.reference, "3.20");
    }

    #[test]
    fn host_matching_normalizes_docker_hub_and_wildcard() {
        let pid = std::process::id();
        let hub_cred = format!("hub-cred-{pid}");
        let ecr_cred = format!("ecr-cred-{pid}");
        let cache_cred = format!("cache-cred-{pid}");
        let configs = vec![
            RegistryConfig {
                host: "docker.io".into(),
                kind: "dockerhub".into(),
                mirrors: vec!["https://mirror.gcr.io/".into()],
                username: Some("hubuser".into()),
                password: Some(hub_cred.clone()),
                allow_insecure_http: false,
                ecr_region: None,
            },
            RegistryConfig {
                host: "123456789012.dkr.ecr.eu-central-1.amazonaws.com".into(),
                kind: "ecr".into(),
                mirrors: vec![],
                username: None,
                password: Some(ecr_cred.clone()),
                allow_insecure_http: false,
                ecr_region: Some("eu-central-1".into()),
            },
            RegistryConfig {
                host: "*".into(),
                kind: "mirror".into(),
                mirrors: vec!["https://cache.internal:5000".into()],
                username: Some("cacheuser".into()),
                password: Some(cache_cred.clone()),
                allow_insecure_http: false,
                ecr_region: None,
            },
        ];

        // registry-1.docker.io matches config written for docker.io, plus wildcard mirror fallback.
        let hub = RegistryPolicy::resolve("registry-1.docker.io", &configs);
        assert_eq!(hub.mirrors, vec!["https://mirror.gcr.io", "https://cache.internal:5000"]);
        assert_eq!(hub.auth, Some(RegistryAuth::new("hubuser", &hub_cred)));
        assert_eq!(hub.endpoints.len(), 3);
        assert_eq!(hub.endpoints[0].base_url, "https://mirror.gcr.io");
        assert!(hub.endpoints[0].is_mirror);
        // Docker Hub credentials must NOT leak to public mirror.gcr.io.
        assert_eq!(hub.endpoints[0].auth, None);
        // Private wildcard mirror gets its own mirror credentials.
        assert_eq!(hub.endpoints[1].base_url, "https://cache.internal:5000");
        assert_eq!(hub.endpoints[1].auth, Some(RegistryAuth::new("cacheuser", &cache_cred)));
        // Upstream registry-1.docker.io gets Docker Hub credentials.
        assert_eq!(hub.endpoints[2].base_url, "https://registry-1.docker.io");
        assert!(!hub.endpoints[2].is_mirror);
        assert_eq!(hub.endpoints[2].auth, Some(RegistryAuth::new("hubuser", &hub_cred)));

        // Reverse direction: querying "docker.io" resolves to registry-1.docker.io upstream.
        let hub_alias = RegistryPolicy::resolve("docker.io", &configs);
        assert_eq!(hub_alias.endpoints.last().unwrap().base_url, "https://registry-1.docker.io");

        // AWS ECR defaults username to "AWS" when omitted.
        let ecr = RegistryPolicy::resolve("123456789012.dkr.ecr.eu-central-1.amazonaws.com", &configs);
        assert_eq!(ecr.auth, Some(RegistryAuth::new("AWS", &ecr_cred)));
    }

    #[test]
    fn wildcard_credentials_are_scoped_to_explicit_secure_mirrors() {
        let mut cfg = RegistryConfig {
            host: "*".into(),
            password: Some(format!("test-cred-{}", std::process::id())),
            ..Default::default()
        };
        for host in ["ghcr.io", "evil.example.com"] {
            let policy = RegistryPolicy::resolve(host, std::slice::from_ref(&cfg));
            assert!(policy.auth.is_none() && policy.endpoints[0].auth.is_none());
        }
        cfg.mirrors = vec!["https://cache.example".into(), "http://insecure.example".into()];
        let resolve = |cfg: &RegistryConfig| RegistryPolicy::resolve("ghcr.io", std::slice::from_ref(cfg));
        let secure = resolve(&cfg);
        assert_eq!(secure.mirrors, ["https://cache.example"]);
        assert!(secure.endpoints[0].auth.is_some() && secure.endpoints[1].auth.is_none());
        cfg.allow_insecure_http = true;
        let opted_in = resolve(&cfg);
        assert!(opted_in.endpoints[1].auth.is_some() && opted_in.endpoints[2].auth.is_none());
    }

    #[test]
    fn credentials_require_trusted_https_token_realms() {
        let agent = ureq::Agent::new();
        let auth = RegistryAuth::new("user", format!("test-cred-{}", std::process::id()));
        let check = |host: &str, realm: &str| {
            validate_token_realm(&agent, &format!("https://{host}/v2/"), realm, Some(&auth)).is_ok()
        };
        for host in ["registry-1.docker.io", "docker.io", "index.docker.io"] {
            assert!(check(host, "https://auth.docker.io/token"));
            assert!(!check(host, "https://other.docker.io/token"));
        }
        for host in ["registry-1.docker.io", "ghcr.io", "quay.io", "gcr.io", "registry.example.org"] {
            assert!(check(host, &format!("https://{host}/token")));
            assert!(!check(host, &format!("https://evil.{host}/token")));
        }
        for host in [
            "123456789012.dkr.ecr.eu-central-1.amazonaws.com",
            "123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn",
        ] {
            assert!(check(host, &format!("https://{host}/token")));
            assert!(!check(host, "https://evil.amazonaws.com/token"));
            assert!(!check(host, "https://other.s3.amazonaws.com/token"));
            assert!(!check(host, "https://evil.amazonaws.com.cn/token"));
        }
        assert!(!check("registry.example.org", "https://auth.example.org/token"));
        assert!(!check("ghcr.io", "https://auth.github.com/token"));
        assert!(!check("ghcr.io", "https://evil.example.com/token"));
        assert!(!check("ghcr.io", "https://github.com.evil.org/token"));
        assert!(!check("ghcr.io", "https://ghcr.io@evil.org/token"));
        assert!(!check("ghcr.io", "http://ghcr.io/token"));
        let mut cached = Some(auth.basic_header());
        let err = registry_get(&agent, "http://cache.example/v2/", None, Some(&auth), &mut cached).unwrap_err();
        assert!(err.contains("insecure HTTP"));
    }

    #[test]
    fn mirror_url_construction_for_manifests_and_blobs() {
        let ep = RegistryEndpoint {
            base_url: "https://mirror.gcr.io/".into(),
            auth: None,
            is_mirror: true,
        };
        let img = ImageRef::parse("nginx:1.27");
        assert_eq!(
            ep.manifest_url(&img.repository, &img.reference),
            "https://mirror.gcr.io/v2/library/nginx/manifests/1.27"
        );
        assert_eq!(
            ep.blob_url(&img.repository, ABC_DIGEST),
            format!("https://mirror.gcr.io/v2/library/nginx/blobs/{ABC_DIGEST}")
        );
    }

    #[test]
    fn basic_auth_base64_encoding_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
        assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
        // RFC 7617 Basic auth encoding test vector.
        assert_eq!(encode_base64(b"Aladdin:open sesame"), "QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        assert_eq!(encode_base64(b"AWS:tok123"), "QVdTOnRvazEyMw==");

        let dyn_tok = format!("tok-{}", std::process::id());
        let ecr = RegistryAuth::new("AWS", &dyn_tok);
        assert_eq!(
            ecr.basic_header(),
            format!("Basic {}", encode_base64(format!("AWS:{dyn_tok}").as_bytes()))
        );
    }

    #[test]
    fn pull_from_endpoints_tries_mirror_first_then_falls_back_to_upstream() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        // Build a minimal valid gzipped tar layer with one file `/hello.txt`.
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let data = b"hello from upstream";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, "hello.txt", &data[..]).unwrap();
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        let layer_bytes = gz.finish().unwrap();
        let layer_digest = sha256_digest_string(&layer_bytes);

        let cfg_bytes = br#"{"config":{"Cmd":["/bin/sh"],"WorkingDir":"/app"}}"#.to_vec();
        let cfg_digest = sha256_digest_string(&cfg_bytes);

        let manifest_bytes = serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": cfg_digest },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest
            }]
        })
        .to_string()
        .into_bytes();

        // Mirror server returns 404 (cache miss).
        let mirror_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mirror_addr = mirror_listener.local_addr().unwrap();
        let mirror_hits = Arc::new(Mutex::new(Vec::<String>::new()));
        let mh = Arc::clone(&mirror_hits);
        let mirror_thread = std::thread::spawn(move || {
            let (mut stream, _) = mirror_listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            mh.lock().unwrap().push(req);
            stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
        });

        // Upstream server serves manifest, config blob, and layer blob.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let m_body = manifest_bytes.clone();
        let c_body = cfg_bytes.clone();
        let l_body = layer_bytes.clone();
        let c_dig = cfg_digest.clone();
        let l_dig = layer_digest.clone();
        let upstream_thread = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = upstream_listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let body: &[u8] = if first_line.contains("/manifests/") {
                    &m_body
                } else if first_line.contains(&c_dig) {
                    &c_body
                } else if first_line.contains(&l_dig) {
                    &l_body
                } else {
                    b""
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(hdr.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
            }
        });

        let endpoints = vec![
            RegistryEndpoint {
                base_url: format!("http://{mirror_addr}"),
                auth: None,
                is_mirror: true,
            },
            RegistryEndpoint {
                base_url: format!("http://{upstream_addr}"),
                auth: None,
                is_mirror: false,
            },
        ];
        let img = ImageRef::parse("busybox:latest");
        let tmp_dir = std::env::temp_dir().join(format!(
            "kiri-oci-mirror-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let agent = ureq::AgentBuilder::new().build();
        let cfg = pull_from_endpoints(&agent, &endpoints, &img, &tmp_dir)
            .expect("should fall back to upstream after mirror 404");
        assert_eq!(cfg.cmd, vec!["/bin/sh"]);
        assert_eq!(cfg.working_dir, "/app");
        assert_eq!(fs::read_to_string(tmp_dir.join("hello.txt")).unwrap(), "hello from upstream");

        let _ = fs::remove_dir_all(&tmp_dir);
        mirror_thread.join().unwrap();
        upstream_thread.join().unwrap();

        let hits = mirror_hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].starts_with("GET /v2/library/busybox/manifests/latest "), "{}", hits[0]);
    }

    #[test]
    fn untrusted_challenge_never_contacts_the_token_server() {
        use std::io::Write;
        use std::net::TcpListener;

        let registry = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = registry.local_addr().unwrap();
        let token_server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = token_server.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = registry.accept().unwrap();
            let mut buf = [0; 4096];
            assert!(stream.read(&mut buf).unwrap() > 0);
            write!(stream, "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://localhost:{port}/token\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(3))
            .build();
        let auth = RegistryAuth::new("user", format!("test-cred-{}", std::process::id()));
        let url = format!("http://{addr}/v2/");
        let err = registry_get(&agent, &url, None, Some(&auth), &mut None).unwrap_err();
        handle.join().unwrap();
        assert!(err.contains("untrusted token realm"));
        token_server.set_nonblocking(true).unwrap();
        assert_eq!(
            token_server.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn bearer_token_exchange_sends_basic_auth_and_retries_request() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test server");
        let addr = listener.local_addr().unwrap();
        let captured_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let cap = Arc::clone(&captured_requests);

        let handle = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).expect("read req");
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                cap.lock().unwrap().push(req.clone());

                let first_line = req.lines().next().unwrap_or("");
                let resp = if first_line.starts_with("GET /token") {
                    let body = r#"{"token":"ghcr_bearer_xyz"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req.to_ascii_lowercase().contains("authorization: bearer ghcr_bearer_xyz") {
                    let body = r#"{"schemaVersion":2}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"ghcr.io\",scope=\"repository:kiri/proxy:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                };
                stream.write_all(resp.as_bytes()).expect("write resp");
            }
        });

        let agent = ureq::AgentBuilder::new().build();
        let dyn_cred = format!("ghp-test-{}", std::process::id());
        let auth = RegistryAuth::new("octocat", dyn_cred);
        let expected_basic = auth.basic_header();
        let mut auth_header = None;
        let url = format!("http://{addr}/v2/kiri/proxy/manifests/latest");

        let body = fetch_bytes(&agent, &url, None, Some(&auth), &mut auth_header, MAX_METADATA_BYTES)
            .expect("bearer exchange should succeed");
        assert_eq!(body, br#"{"schemaVersion":2}"#);
        assert_eq!(auth_header.as_deref(), Some("Bearer ghcr_bearer_xyz"));

        handle.join().unwrap();
        let reqs = captured_requests.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        assert!(reqs[1].contains("GET /token?service=ghcr.io&scope=repository%3Akiri%2Fproxy%3Apull")
            || reqs[1].contains("GET /token?service=ghcr.io&scope=repository:kiri/proxy:pull"), "{}", reqs[1]);
        assert!(
            reqs[1].to_ascii_lowercase().contains(&format!("authorization: {}", expected_basic.to_ascii_lowercase())),
            "token request must carry Basic auth: {}",
            reqs[1]
        );
    }

    #[test]
    fn basic_auth_challenge_retries_with_basic_header_for_ecr() {
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test server");
        let addr = listener.local_addr().unwrap();
        let dyn_cred = format!("ecr-test-{}", std::process::id());
        let auth = RegistryAuth::new("AWS", dyn_cred);
        let expected_basic = auth.basic_header().to_ascii_lowercase();

        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).expect("read req");
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let resp = if req.to_ascii_lowercase().contains(&format!("authorization: {expected_basic}")) {
                    let body = r#"{"ok":true}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"https://123456789012.dkr.ecr.eu-central-1.amazonaws.com/\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                stream.write_all(resp.as_bytes()).expect("write resp");
            }
        });

        let agent = ureq::AgentBuilder::new().build();
        let mut auth_header = None;
        let url = format!("http://{addr}/v2/app/manifests/v1");
        let body = fetch_bytes(&agent, &url, None, Some(&auth), &mut auth_header, MAX_METADATA_BYTES)
            .expect("ECR Basic auth retry should succeed");
        assert_eq!(body, br#"{"ok":true}"#);
        assert_eq!(auth_header.as_deref(), Some(auth.basic_header().as_str()));

        handle.join().unwrap();
    }
}
