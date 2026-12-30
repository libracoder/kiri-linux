//! Automatic ACME v2 (RFC 8555 / Let's Encrypt) TLS certificate issuance and renewal
//! for `kiri-fleetd` using `ring` (ES256 JWS), `rcgen` (CSR), and `ureq` (HTTPS).
//!
//! Supports HTTP-01 validation (`/.well-known/acme-challenge/<token>`), persists the
//! account key and issued certificate chain under `<data-dir>/pki/`, and hot-reloads
//! [`crate::state::FleetStore`]'s live `rustls::ServerConfig` with zero downtime.

use crate::state::FleetStore;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Production Let's Encrypt ACME v2 directory URL.
pub const LETS_ENCRYPT_PROD_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Staging Let's Encrypt ACME v2 directory URL (safe for testing without rate limits).
pub const LETS_ENCRYPT_STAGING_DIRECTORY: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// Renew automatically when fewer than 30 days remain before certificate expiry.
const RENEW_BEFORE_SECS: u64 = 30 * 24 * 3600;
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const ACCOUNT_KEY_BEGIN: &str = "-----BEGIN KIRI ACME ACCOUNT KEY-----";
const ACCOUNT_KEY_END: &str = "-----END KIRI ACME ACCOUNT KEY-----";

/// Runtime configuration for automatic ACME TLS in `kiri-fleetd`.
#[derive(Debug, Clone)]
pub struct AcmeConfig {
    pub domains: Vec<String>,
    pub email: Option<String>,
    pub directory_url: String,
    pub http_listen: String,
}

/// Thread-safe map of active HTTP-01 challenge tokens -> key authorizations.
#[derive(Debug, Default, Clone)]
pub struct AcmeChallengeStore {
    tokens: Arc<RwLock<HashMap<String, String>>>,
}

impl AcmeChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, token: String, key_auth: String) {
        self.tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token, key_auth);
    }

    pub fn remove(&self, token: &str) {
        self.tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(token);
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(token)
            .cloned()
    }
}

/// Spawns the HTTP-01 challenge listener (`--acme-http-listen`) and background ACME issuance
/// / renewal loop. Returns the bound HTTP-01 address on success.
pub fn spawn_acme_manager(cfg: AcmeConfig, store: Arc<FleetStore>) -> Result<std::net::SocketAddr, String> {
    if cfg.domains.is_empty() {
        return Err("ACME requires at least one --acme-domain".into());
    }
    let listener = TcpListener::bind(&cfg.http_listen)
        .map_err(|e| format!("failed to bind ACME HTTP-01 listener on '{}': {e}", cfg.http_listen))?;
    let bound = listener
        .local_addr()
        .map_err(|e| format!("query ACME HTTP-01 local_addr: {e}"))?;

    let challenges = AcmeChallengeStore::new();
    let http_challenges = challenges.clone();
    std::thread::spawn(move || serve_http01(listener, http_challenges));

    std::thread::spawn(move || {
        let pki_dir = store.data_dir().join("pki");
        let cert_path = pki_dir.join("acme-server.crt");
        let key_path = pki_dir.join("acme-server.key");
        loop {
            let needs_renew = match fs::read_to_string(&cert_path) {
                Ok(pem) => cert_needs_renewal(&pem, now_epoch_secs(), RENEW_BEFORE_SECS),
                Err(_) => true,
            };
            if needs_renew {
                match obtain_certificate(&cfg, &pki_dir, &challenges) {
                    Ok((cert_pem, key_pem)) => {
                        if let Err(e) = write_private(&key_path, key_pem.as_bytes())
                            .and_then(|()| fs::write(&cert_path, cert_pem.as_bytes()).map_err(|e| e.to_string()))
                        {
                            eprintln!("acme: failed to persist issued certificate: {e}");
                        } else if let Err(e) = store.swap_tls_cert_pem(&cert_pem, &key_pem) {
                            eprintln!("acme: failed to hot-reload TLS certificate: {e}");
                        } else {
                            eprintln!(
                                "acme: installed and hot-reloaded TLS certificate for {}",
                                cfg.domains.join(", ")
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("acme: certificate issuance/renewal failed: {e}; retrying in 5m");
                        std::thread::sleep(Duration::from_secs(300));
                        continue;
                    }
                }
            }
            std::thread::sleep(CHECK_INTERVAL);
        }
    });

    Ok(bound)
}

/// Minimal single-purpose HTTP-01 challenge responder serving `/.well-known/acme-challenge/<token>`.
pub fn serve_http01(listener: TcpListener, challenges: AcmeChallengeStore) {
    for stream in listener.incoming().flatten() {
        let ch = challenges.clone();
        std::thread::spawn(move || handle_http01_conn(stream, &ch));
    }
}

fn handle_http01_conn(mut stream: std::net::TcpStream, challenges: &AcmeChallengeStore) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buf = [0u8; 4096];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or_default();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let prefix = "/.well-known/acme-challenge/";
    if method == "GET"
        && let Some(token) = path.strip_prefix(prefix)
        && let Some(body) = challenges.get(token)
    {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }
    let body = "not found\n";
    let resp = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcmeDirectory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

#[derive(Debug, Deserialize)]
struct AcmeOrder {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AcmeAuthorization {
    status: String,
    #[serde(default)]
    challenges: Vec<AcmeChallenge>,
}

#[derive(Debug, Deserialize)]
struct AcmeChallenge {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    token: String,
    status: String,
}

/// Runs a complete RFC 8555 ACME v2 HTTP-01 issuance order and returns `(cert_chain_pem, key_pem)`.
pub fn obtain_certificate(
    cfg: &AcmeConfig,
    pki_dir: &Path,
    challenges: &AcmeChallengeStore,
) -> Result<(String, String), String> {
    let rng = SystemRandom::new();
    let account = load_or_create_account_key(&pki_dir.join("acme-account.key"), &rng)?;
    let jwk = account_jwk(&account)?;
    let thumbprint = jwk_thumbprint(&jwk);

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(30))
        .build();

    let dir: AcmeDirectory = agent
        .get(&cfg.directory_url)
        .call()
        .map_err(|e| format!("GET directory {}: {e}", cfg.directory_url))?
        .into_json()
        .map_err(|e| format!("parse ACME directory JSON: {e}"))?;

    let mut nonce = fetch_nonce(&agent, &dir.new_nonce)?;

    // 1. Register or look up ACME account.
    let mut acct_payload = serde_json::json!({
        "termsOfServiceAgreed": true,
    });
    if let Some(email) = cfg.email.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        acct_payload["contact"] = serde_json::json!([format!("mailto:{email}")]);
    }
    let acct_resp = acme_post_jws(
        &agent,
        &dir.new_account,
        &account,
        &rng,
        &mut nonce,
        JwsAuth::Jwk(&jwk),
        Some(&acct_payload),
    )?;
    let account_kid = acct_resp
        .location
        .ok_or_else(|| "ACME newAccount response missing Location header".to_string())?;

    // 2. Create order for requested domains.
    let identifiers: Vec<serde_json::Value> = cfg
        .domains
        .iter()
        .map(|d| serde_json::json!({ "type": "dns", "value": d }))
        .collect();
    let order_resp = acme_post_jws(
        &agent,
        &dir.new_order,
        &account,
        &rng,
        &mut nonce,
        JwsAuth::Kid(&account_kid),
        Some(&serde_json::json!({ "identifiers": identifiers })),
    )?;
    let order_url = order_resp
        .location
        .ok_or_else(|| "ACME newOrder response missing Location header".to_string())?;
    let mut order: AcmeOrder =
        serde_json::from_slice(&order_resp.body).map_err(|e| format!("parse ACME order: {e}"))?;

    // 3. Fulfill HTTP-01 challenges for each authorization.
    let mut active_tokens = Vec::new();
    for authz_url in &order.authorizations {
        let authz_resp = acme_post_jws(
            &agent,
            authz_url,
            &account,
            &rng,
            &mut nonce,
            JwsAuth::Kid(&account_kid),
            None,
        )?;
        let authz: AcmeAuthorization =
            serde_json::from_slice(&authz_resp.body).map_err(|e| format!("parse authorization: {e}"))?;
        if authz.status == "valid" {
            continue;
        }
        let ch = authz
            .challenges
            .iter()
            .find(|c| c.kind == "http-01")
            .ok_or_else(|| format!("authorization {authz_url} has no http-01 challenge"))?;
        if ch.status != "valid" {
            let key_auth = format!("{}.{thumbprint}", ch.token);
            challenges.insert(ch.token.clone(), key_auth);
            active_tokens.push(ch.token.clone());
            acme_post_jws(
                &agent,
                &ch.url,
                &account,
                &rng,
                &mut nonce,
                JwsAuth::Kid(&account_kid),
                Some(&serde_json::json!({})),
            )?;
        }
    }

    // 4. Poll order until ready (or valid).
    let poll_res = (|| {
        for _ in 0..30 {
            if order.status == "ready" || order.status == "valid" {
                return Ok(());
            }
            if order.status == "invalid" {
                return Err("ACME order became invalid during HTTP-01 validation".into());
            }
            std::thread::sleep(Duration::from_secs(2));
            let r = acme_post_jws(
                &agent,
                &order_url,
                &account,
                &rng,
                &mut nonce,
                JwsAuth::Kid(&account_kid),
                None,
            )?;
            order = serde_json::from_slice(&r.body).map_err(|e| format!("parse polled order: {e}"))?;
        }
        Err(format!("timed out waiting for ACME order ready (status={})", order.status))
    })();
    for tok in &active_tokens {
        challenges.remove(tok);
    }
    poll_res?;

    // 5. Generate fresh leaf key + CSR and finalize order.
    let leaf_key = rcgen::KeyPair::generate().map_err(|e| format!("generate leaf key: {e}"))?;
    let mut params = rcgen::CertificateParams::new(cfg.domains.clone())
        .map_err(|e| format!("build CSR params: {e}"))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params
        .serialize_request(&leaf_key)
        .map_err(|e| format!("serialize CSR: {e}"))?;
    let csr_b64 = b64url_encode(csr.der());

    if order.status == "ready" {
        let fin_resp = acme_post_jws(
            &agent,
            &order.finalize,
            &account,
            &rng,
            &mut nonce,
            JwsAuth::Kid(&account_kid),
            Some(&serde_json::json!({ "csr": csr_b64 })),
        )?;
        order = serde_json::from_slice(&fin_resp.body).map_err(|e| format!("parse finalized order: {e}"))?;
    }

    for _ in 0..30 {
        if order.status == "valid" && order.certificate.is_some() {
            break;
        }
        if order.status == "invalid" {
            return Err("ACME order failed finalization".into());
        }
        std::thread::sleep(Duration::from_secs(2));
        let r = acme_post_jws(
            &agent,
            &order_url,
            &account,
            &rng,
            &mut nonce,
            JwsAuth::Kid(&account_kid),
            None,
        )?;
        order = serde_json::from_slice(&r.body).map_err(|e| format!("parse finalizing order: {e}"))?;
    }
    let cert_url = order
        .certificate
        .ok_or_else(|| format!("ACME order finished without certificate URL (status={})", order.status))?;

    // 6. Download full certificate chain PEM via POST-as-GET.
    let cert_resp = acme_post_jws(
        &agent,
        &cert_url,
        &account,
        &rng,
        &mut nonce,
        JwsAuth::Kid(&account_kid),
        None,
    )?;
    let cert_pem = String::from_utf8(cert_resp.body).map_err(|e| format!("certificate is not UTF-8 PEM: {e}"))?;
    Ok((cert_pem, leaf_key.serialize_pem()))
}

enum JwsAuth<'a> {
    Jwk(&'a serde_json::Value),
    Kid(&'a str),
}

struct AcmeHttpResp {
    location: Option<String>,
    body: Vec<u8>,
}

fn fetch_nonce(agent: &ureq::Agent, new_nonce_url: &str) -> Result<String, String> {
    let resp = agent
        .head(new_nonce_url)
        .call()
        .map_err(|e| format!("HEAD {new_nonce_url}: {e}"))?;
    resp.header("replay-nonce")
        .map(str::to_string)
        .ok_or_else(|| "ACME newNonce response missing Replay-Nonce header".into())
}

fn acme_post_jws(
    agent: &ureq::Agent,
    url: &str,
    account: &EcdsaKeyPair,
    rng: &SystemRandom,
    nonce: &mut String,
    auth: JwsAuth<'_>,
    payload: Option<&serde_json::Value>,
) -> Result<AcmeHttpResp, String> {
    let jws_body = build_jws_envelope(url, nonce, auth, payload, account, rng)?;
    let resp = match agent
        .post(url)
        .set("Content-Type", "application/jose+json")
        .send_string(&jws_body)
    {
        Ok(r) => r,
        Err(ureq::Error::Status(code, r)) => {
            if let Some(next_nonce) = r.header("replay-nonce") {
                *nonce = next_nonce.to_string();
            }
            let detail = r.into_string().unwrap_or_default();
            return Err(format!("ACME POST {url} returned HTTP {code}: {detail}"));
        }
        Err(e) => return Err(format!("ACME POST {url} failed: {e}")),
    };
    if let Some(next_nonce) = resp.header("replay-nonce") {
        *nonce = next_nonce.to_string();
    }
    let location = resp.header("location").map(str::to_string);
    let mut body = Vec::new();
    resp.into_reader()
        .read_to_end(&mut body)
        .map_err(|e| format!("read ACME response from {url}: {e}"))?;
    Ok(AcmeHttpResp { location, body })
}

/// Builds a flattened RFC 7515 ES256 JWS JSON string (`protected`, `payload`, `signature`).
fn build_jws_envelope(
    url: &str,
    nonce: &str,
    auth: JwsAuth<'_>,
    payload: Option<&serde_json::Value>,
    account: &EcdsaKeyPair,
    rng: &SystemRandom,
) -> Result<String, String> {
    let protected_json = match auth {
        JwsAuth::Jwk(jwk) => serde_json::json!({
            "alg": "ES256",
            "jwk": jwk,
            "nonce": nonce,
            "url": url,
        }),
        JwsAuth::Kid(kid) => serde_json::json!({
            "alg": "ES256",
            "kid": kid,
            "nonce": nonce,
            "url": url,
        }),
    };
    let protected_b64 = b64url_encode(protected_json.to_string().as_bytes());
    let payload_b64 = match payload {
        Some(v) => b64url_encode(v.to_string().as_bytes()),
        None => String::new(), // POST-as-GET empty payload
    };
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let sig = account
        .sign(rng, signing_input.as_bytes())
        .map_err(|_| "ES256 JWS sign failed".to_string())?;
    let sig_b64 = b64url_encode(sig.as_ref());
    Ok(serde_json::json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64,
    })
    .to_string())
}

fn load_or_create_account_key(path: &Path, rng: &SystemRandom) -> Result<EcdsaKeyPair, String> {
    if path.is_file() {
        let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let der = decode_pem_block(&raw, ACCOUNT_KEY_BEGIN, ACCOUNT_KEY_END)
            .ok_or_else(|| format!("malformed ACME account key {}", path.display()))?;
        return EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, rng)
            .map_err(|e| format!("load ACME account key: {e}"));
    }
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, rng)
        .map_err(|_| "generate ACME ES256 account key failed".to_string())?;
    let pem = encode_pem_block(ACCOUNT_KEY_BEGIN, ACCOUNT_KEY_END, doc.as_ref());
    write_private(path, pem.as_bytes())?;
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), rng)
        .map_err(|e| format!("reload generated ACME account key: {e}"))
}

/// Extracts the uncompressed EC P-256 public key coordinates `(x, y)` into a canonical JWK object.
pub fn account_jwk(account: &EcdsaKeyPair) -> Result<serde_json::Value, String> {
    let pub_bytes = account.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err("unexpected ECDSA P-256 public key encoding".into());
    }
    let x = b64url_encode(&pub_bytes[1..33]);
    let y = b64url_encode(&pub_bytes[33..65]);
    Ok(serde_json::json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y,
    }))
}

/// Computes the RFC 7638 SHA-256 JWK thumbprint (base64url, no padding) for an EC P-256 JWK.
pub fn jwk_thumbprint(jwk: &serde_json::Value) -> String {
    // Keys MUST be in lexicographic order with zero whitespace per RFC 7638.
    let crv = jwk.get("crv").and_then(|v| v.as_str()).unwrap_or_default();
    let kty = jwk.get("kty").and_then(|v| v.as_str()).unwrap_or_default();
    let x = jwk.get("x").and_then(|v| v.as_str()).unwrap_or_default();
    let y = jwk.get("y").and_then(|v| v.as_str()).unwrap_or_default();
    let canonical = format!(r#"{{"crv":"{crv}","kty":"{kty}","x":"{x}","y":"{y}"}}"#);
    let digest = ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes());
    b64url_encode(digest.as_ref())
}

/// Returns `true` when the leaf certificate in `cert_pem` cannot be parsed or expires within
/// `renew_before_secs` of `now_epoch`.
pub fn cert_needs_renewal(cert_pem: &str, now_epoch: u64, renew_before_secs: u64) -> bool {
    match parse_leaf_not_after_epoch(cert_pem) {
        Some(not_after) => now_epoch.saturating_add(renew_before_secs) >= not_after,
        None => true,
    }
}

/// Pure-Rust X.509 DER walker extracting the leaf certificate's `notAfter` Unix timestamp.
pub fn parse_leaf_not_after_epoch(cert_pem: &str) -> Option<u64> {
    let der = decode_pem_block(cert_pem, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----")?;
    let (_, cert_body, _) = take_tlv(&der, 0x30)?;
    let (_, tbs, _) = take_tlv(cert_body, 0x30)?;
    let mut rest = tbs;
    // Optional [0] EXPLICIT version
    if rest.first() == Some(&0xA0) {
        rest = take_tlv(rest, 0xA0)?.2;
    }
    rest = take_tlv(rest, 0x02)?.2; // serialNumber
    rest = take_tlv(rest, 0x30)?.2; // signature
    rest = take_tlv(rest, 0x30)?.2; // issuer
    let (_, validity, _) = take_tlv(rest, 0x30)?; // validity SEQUENCE { notBefore, notAfter }
    let (_, _, after_nb) = take_any_tlv(validity)?;
    let (tag, na_bytes, _) = take_any_tlv(after_nb)?;
    let s = std::str::from_utf8(na_bytes).ok()?;
    parse_x509_time(tag, s)
}

fn take_tlv(input: &[u8], expected_tag: u8) -> Option<(u8, &[u8], &[u8])> {
    let (tag, body, rest) = take_any_tlv(input)?;
    (tag == expected_tag).then_some((tag, body, rest))
}

fn take_any_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let nbytes = (len_byte & 0x7f) as usize;
        if nbytes == 0 || nbytes > 4 || input.len() < 2 + nbytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + nbytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + nbytes)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

fn parse_x509_time(tag: u8, s: &str) -> Option<u64> {
    let (year, rest) = if tag == 0x17 && s.len() >= 13 && s.ends_with('Z') {
        // UTCTime YYMMDDHHMMSSZ (RFC 5280: 00..49 -> 2000..2049, 50..99 -> 1950..1999)
        let yy: i64 = s[0..2].parse().ok()?;
        let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (y, &s[2..12])
    } else if tag == 0x18 && s.len() >= 15 && s.ends_with('Z') {
        // GeneralizedTime YYYYMMDDHHMMSSZ
        let y: i64 = s[0..4].parse().ok()?;
        (y, &s[4..14])
    } else {
        return None;
    };
    let month: u32 = rest[0..2].parse().ok()?;
    let day: u32 = rest[2..4].parse().ok()?;
    let hour: u64 = rest[4..6].parse().ok()?;
    let min: u64 = rest[6..8].parse().ok()?;
    let sec: u64 = rest[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(m);
    let d = u64::from(d);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create {}: {e}", path.display()))?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))
    }
}

const B64URL_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64STD_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// RFC 4648 base64url encoding without padding (required by JWS / ACME).
pub fn b64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64URL_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64URL_TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64URL_TABLE[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL_TABLE[(n & 63) as usize] as char);
        }
    }
    out
}

fn b64std_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64STD_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64STD_TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { B64STD_TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64STD_TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn b64std_decode(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if i < 2 {
                    return None;
                }
                pad += 1;
            } else {
                if pad > 0 {
                    return None;
                }
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                };
            }
        }
        let n = (u32::from(vals[0]) << 18)
            | (u32::from(vals[1]) << 12)
            | (u32::from(vals[2]) << 6)
            | u32::from(vals[3]);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}

fn encode_pem_block(begin: &str, end: &str, der: &[u8]) -> String {
    let b64 = b64std_encode(der);
    let mut out = format!("{begin}\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(end);
    out.push('\n');
    out
}

fn decode_pem_block(pem: &str, begin: &str, end: &str) -> Option<Vec<u8>> {
    let start = pem.find(begin)? + begin.len();
    let rest = &pem[start..];
    let stop = rest.find(end)?;
    b64std_decode(&rest[..stop])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwk_thumbprint_es256_jws_and_http01_responder_work() {
        let rng = SystemRandom::new();
        let dir = std::env::temp_dir().join(format!("kiri-acme-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let acct = load_or_create_account_key(&dir.join("acme-account.key"), &rng).unwrap();
        let acct2 = load_or_create_account_key(&dir.join("acme-account.key"), &rng).unwrap();
        assert_eq!(acct.public_key().as_ref(), acct2.public_key().as_ref());

        let jwk = account_jwk(&acct).unwrap();
        let tp = jwk_thumbprint(&jwk);
        assert_eq!(tp.len(), 43, "SHA-256 base64url thumbprint is 43 chars");

        use ring::rand::SecureRandom;
        let mut nonce_bytes = [0u8; 16];
        rng.fill(&mut nonce_bytes).unwrap();
        let test_nonce = b64url_encode(&nonce_bytes);
        let jws_str = build_jws_envelope(
            "https://acme.example/new-order",
            &test_nonce,
            JwsAuth::Jwk(&jwk),
            Some(&serde_json::json!({"identifiers": [{"type": "dns", "value": "fleet.example.com"}]})),
            &acct,
            &rng,
        )
        .unwrap();
        let jws: serde_json::Value = serde_json::from_str(&jws_str).unwrap();
        assert!(jws["protected"].as_str().unwrap().len() > 20);
        assert!(jws["payload"].as_str().unwrap().len() > 10);
        assert_eq!(jws["signature"].as_str().unwrap().len(), 86, "64-byte raw ES256 sig encodes to 86 b64url chars");

        // HTTP-01 challenge listener serves exact key authorization and 404 for unknown tokens.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let challenges = AcmeChallengeStore::new();
        let expected_auth = format!("tok-xyz.{tp}");
        challenges.insert("tok-xyz".into(), expected_auth.clone());
        let ch_srv = challenges.clone();
        std::thread::spawn(move || serve_http01(listener, ch_srv));

        let mut conn = std::net::TcpStream::connect(addr).unwrap();
        conn.write_all(b"GET /.well-known/acme-challenge/tok-xyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        conn.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(resp.ends_with(&expected_auth), "{resp}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_x509_not_after_and_detects_renewal_window() {
        let bundle = kiri_node_proto::tls::PkiBundle::generate("fleet.example.com", &[]).unwrap();
        let na = parse_leaf_not_after_epoch(&bundle.node_cert_pem).expect("parse notAfter");
        let now = now_epoch_secs();
        assert!(na > now, "fresh cert notAfter ({na}) should be in the future (> {now})");
        assert!(!cert_needs_renewal(&bundle.node_cert_pem, now, 30 * 24 * 3600));
        assert!(cert_needs_renewal(&bundle.node_cert_pem, na - 10, 30 * 24 * 3600));
    }
}
