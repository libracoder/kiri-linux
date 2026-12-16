//! Pure-Rust OIDC / JWKS SSO JWT verification for `kiri-fleetd`.
//!
//! Enables operators, CI pipelines (GitHub Actions, GitLab CI), and corporate IdPs
//! (Okta, Keycloak, Auth0, Google Workspace, Dex) to authenticate against `kiri-fleetd`
//! using short-lived OIDC Bearer JWTs mapped to Kiri Fleet Team RBAC roles
//! (`admin`, `operator`, `viewer`), alongside root (`kfa_`) and team (`kfu_`) keys.
//!
//! Supports `ES256` (P-256) and `RS256` (RSA 2048-8192) via `ring`, OIDC discovery
//! (`/.well-known/openid-configuration`), and automatic JWKS cache refresh on key rotation.

use crate::state::{Principal, TeamRole};
use ring::signature::{self, UnparsedPublicKey};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
const CLOCK_SKEW_SECS: u64 = 60;

/// Configuration for optional OIDC / SSO Bearer JWT authentication.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Expected `iss` claim (e.g. `https://token.actions.githubusercontent.com`).
    pub issuer: String,
    /// Expected `aud` claim (e.g. `kiri-fleet`).
    pub audience: String,
    /// Optional explicit JWKS endpoint; if `None`, discovered from `<issuer>/.well-known/openid-configuration`.
    pub jwks_uri: Option<String>,
    /// Claim containing role/group names (default: `"groups"`).
    pub role_claim: String,
    /// Group values that grant `TeamRole::Admin`.
    pub admin_groups: Vec<String>,
    /// Group values that grant `TeamRole::Operator`.
    pub operator_groups: Vec<String>,
    /// Group values that grant `TeamRole::Viewer`.
    pub viewer_groups: Vec<String>,
    /// Optional fallback role when a valid JWT has no matching group claim.
    pub default_role: Option<TeamRole>,
}

impl OidcConfig {
    pub fn new(issuer: String, audience: String) -> Self {
        Self {
            issuer,
            audience,
            jwks_uri: None,
            role_claim: "groups".to_string(),
            admin_groups: vec!["kiri-admin".to_string()],
            operator_groups: vec!["kiri-operator".to_string()],
            viewer_groups: vec!["kiri-viewer".to_string()],
            default_role: None,
        }
    }
}

#[derive(Debug, Clone)]
enum JwkKey {
    Es256 { raw_uncompressed_point: Vec<u8> },
    Rs256 { der_pkcs1_pubkey: Vec<u8> },
}

#[derive(Debug, Default)]
struct JwksCache {
    resolved_jwks_uri: Option<String>,
    fetched_at: Option<Instant>,
    keys_by_kid: HashMap<String, JwkKey>,
    unnamed_keys: Vec<JwkKey>,
}

/// Thread-safe OIDC JWT verifier with cached JWKS keys.
pub struct OidcVerifier {
    config: OidcConfig,
    cache: Mutex<JwksCache>,
}

impl std::fmt::Debug for OidcVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcVerifier")
            .field("issuer", &self.config.issuer)
            .field("audience", &self.config.audience)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DiscoveryDoc {
    jwks_uri: String,
}

#[derive(Debug, Deserialize)]
struct JwksDoc {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Deserialize)]
struct JwkEntry {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

impl OidcVerifier {
    /// Creates a verifier from `config` without requiring immediate network access;
    /// JWKS are fetched lazily on first JWT verification (and refreshed on rotation).
    pub fn new(config: OidcConfig) -> Self {
        let initial_uri = config.jwks_uri.clone();
        Self {
            config,
            cache: Mutex::new(JwksCache {
                resolved_jwks_uri: initial_uri,
                ..JwksCache::default()
            }),
        }
    }

    /// Preloads a raw JWKS JSON payload into the verifier cache (useful for air-gapped setups and tests).
    pub fn load_jwks_json(&self, jwks_json: &str) -> Result<usize, String> {
        let parsed = parse_jwks_json(jwks_json)?;
        let count = parsed.0.len() + parsed.1.len();
        let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        guard.keys_by_kid = parsed.0;
        guard.unnamed_keys = parsed.1;
        guard.fetched_at = Some(Instant::now());
        Ok(count)
    }

    /// Verifies a compact JWS (`header.payload.signature`) and maps it to a Kiri Fleet [`Principal`].
    pub fn verify_jwt(&self, token: &str) -> Result<Principal, String> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.verify_jwt_at(token, now_secs)
    }

    /// Verifies a compact JWS at an explicit UNIX timestamp (for deterministic tests).
    pub fn verify_jwt_at(&self, token: &str, now_secs: u64) -> Result<Principal, String> {
        let mut parts = token.split('.');
        let hdr_b64 = parts.next().ok_or_else(|| "malformed JWT".to_string())?;
        let pay_b64 = parts.next().ok_or_else(|| "malformed JWT".to_string())?;
        let sig_b64 = parts.next().ok_or_else(|| "malformed JWT".to_string())?;
        if parts.next().is_some() || hdr_b64.is_empty() || pay_b64.is_empty() || sig_b64.is_empty() {
            return Err("malformed JWT structure".to_string());
        }

        let hdr_bytes = b64url_decode(hdr_b64)?;
        let header: JwtHeader =
            serde_json::from_slice(&hdr_bytes).map_err(|e| format!("invalid JWT header: {e}"))?;
        if header.alg != "ES256" && header.alg != "RS256" {
            return Err(format!("unsupported JWT algorithm '{}'", header.alg));
        }

        let sig_bytes = b64url_decode(sig_b64)?;
        let signing_input = format!("{hdr_b64}.{pay_b64}");

        let key = self.resolve_key(header.kid.as_deref(), &header.alg)?;
        verify_signature(&key, &header.alg, signing_input.as_bytes(), &sig_bytes)?;

        let pay_bytes = b64url_decode(pay_b64)?;
        let claims: serde_json::Value =
            serde_json::from_slice(&pay_bytes).map_err(|e| format!("invalid JWT claims: {e}"))?;

        // Validate `iss`
        let iss = claims
            .get("iss")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "JWT missing iss claim".to_string())?;
        if iss.trim_end_matches('/') != self.config.issuer.trim_end_matches('/') {
            return Err(format!("JWT issuer mismatch: got '{iss}'"));
        }

        // Validate `aud` (string or array of strings)
        let aud_ok = match claims.get("aud") {
            Some(serde_json::Value::String(s)) => s == &self.config.audience,
            Some(serde_json::Value::Array(arr)) => arr
                .iter()
                .any(|v| v.as_str() == Some(self.config.audience.as_str())),
            _ => false,
        };
        if !aud_ok {
            return Err("JWT audience mismatch".to_string());
        }

        // Validate `exp` and optional `nbf`
        let exp = claims
            .get("exp")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "JWT missing exp claim".to_string())?;
        if now_secs > exp.saturating_add(CLOCK_SKEW_SECS) {
            return Err("JWT has expired".to_string());
        }
        if let Some(nbf) = claims.get("nbf").and_then(|v| v.as_u64())
            && now_secs.saturating_add(CLOCK_SKEW_SECS) < nbf
        {
            return Err("JWT not valid yet (nbf)".to_string());
        }

        // Extract identity name for audit log
        let actor = claims
            .get("email")
            .and_then(|v| v.as_str())
            .or_else(|| claims.get("preferred_username").and_then(|v| v.as_str()))
            .or_else(|| claims.get("sub").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "JWT missing email/preferred_username/sub claim".to_string())?;
        let name = format!("oidc:{actor}");

        // Map group/role claims to Kiri Fleet TeamRole (highest privilege wins)
        let claim_values = extract_claim_strings(&claims, &self.config.role_claim);
        let role = if claim_values
            .iter()
            .any(|g| self.config.admin_groups.iter().any(|a| a == g))
        {
            TeamRole::Admin
        } else if claim_values
            .iter()
            .any(|g| self.config.operator_groups.iter().any(|o| o == g))
        {
            TeamRole::Operator
        } else if claim_values
            .iter()
            .any(|g| self.config.viewer_groups.iter().any(|v| v == g))
        {
            TeamRole::Viewer
        } else if let Some(default_role) = self.config.default_role {
            default_role
        } else {
            return Err(format!(
                "JWT principal '{actor}' has no matching role in claim '{}'",
                self.config.role_claim
            ));
        };

        Ok(Principal { name, role })
    }

    fn resolve_key(&self, kid: Option<&str>, alg: &str) -> Result<JwkKey, String> {
        if let Some(found) = self.lookup_cached_key(kid, alg, false) {
            return Ok(found);
        }
        self.refresh_jwks()?;
        self.lookup_cached_key(kid, alg, true)
            .ok_or_else(|| format!("no matching JWK found for alg={alg} kid={kid:?}"))
    }

    fn lookup_cached_key(&self, kid: Option<&str>, alg: &str, allow_stale: bool) -> Option<JwkKey> {
        let guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = guard
            .fetched_at
            .is_some_and(|t| t.elapsed() < JWKS_CACHE_TTL);
        if !fresh && !allow_stale {
            return None;
        }
        if let Some(k) = kid
            && let Some(found) = guard.keys_by_kid.get(k)
            && key_matches_alg(found, alg)
        {
            return Some(found.clone());
        }
        if kid.is_none() {
            if let Some(found) = guard.unnamed_keys.iter().find(|k| key_matches_alg(k, alg)) {
                return Some(found.clone());
            }
            if guard.keys_by_kid.len() == 1
                && let Some(only) = guard.keys_by_kid.values().next()
                && key_matches_alg(only, alg)
            {
                return Some(only.clone());
            }
        }
        None
    }

    fn refresh_jwks(&self) -> Result<(), String> {
        let jwks_uri = {
            let guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            guard.resolved_jwks_uri.clone()
        };
        let uri = match jwks_uri {
            Some(u) => u,
            None => {
                let disc_url = format!(
                    "{}/.well-known/openid-configuration",
                    self.config.issuer.trim_end_matches('/')
                );
                let resp = ureq::get(&disc_url)
                    .timeout(Duration::from_secs(10))
                    .call()
                    .map_err(|e| format!("fetch OIDC discovery {disc_url}: {e}"))?;
                let doc: DiscoveryDoc = resp
                    .into_json()
                    .map_err(|e| format!("parse OIDC discovery {disc_url}: {e}"))?;
                let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                guard.resolved_jwks_uri = Some(doc.jwks_uri.clone());
                doc.jwks_uri
            }
        };

        let body = ureq::get(&uri)
            .timeout(Duration::from_secs(10))
            .call()
            .map_err(|e| format!("fetch OIDC JWKS {uri}: {e}"))?
            .into_string()
            .map_err(|e| format!("read OIDC JWKS {uri}: {e}"))?;
        let _ = self.load_jwks_json(&body)?;
        Ok(())
    }
}

fn key_matches_alg(key: &JwkKey, alg: &str) -> bool {
    matches!(
        (key, alg),
        (JwkKey::Es256 { .. }, "ES256") | (JwkKey::Rs256 { .. }, "RS256")
    )
}

fn verify_signature(
    key: &JwkKey,
    alg: &str,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    match (key, alg) {
        (JwkKey::Es256 { raw_uncompressed_point }, "ES256") => {
            let pk = UnparsedPublicKey::new(
                &signature::ECDSA_P256_SHA256_FIXED,
                raw_uncompressed_point,
            );
            pk.verify(signing_input, sig_bytes)
                .map_err(|_| "ES256 JWT signature verification failed".to_string())
        }
        (JwkKey::Rs256 { der_pkcs1_pubkey }, "RS256") => {
            let pk = UnparsedPublicKey::new(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                der_pkcs1_pubkey,
            );
            pk.verify(signing_input, sig_bytes)
                .map_err(|_| "RS256 JWT signature verification failed".to_string())
        }
        _ => Err(format!("JWK key type does not match JWT alg '{alg}'")),
    }
}

fn parse_jwks_json(raw: &str) -> Result<(HashMap<String, JwkKey>, Vec<JwkKey>), String> {
    let doc: JwksDoc = serde_json::from_str(raw).map_err(|e| format!("parse JWKS JSON: {e}"))?;
    let mut by_kid = HashMap::new();
    let mut unnamed = Vec::new();
    for entry in doc.keys {
        if entry.key_use.as_deref().is_some_and(|u| u != "sig") {
            continue;
        }
        let key = match entry.kty.as_str() {
            "EC" if entry.crv.as_deref() == Some("P-256") => {
                let (Some(x_b64), Some(y_b64)) = (entry.x.as_deref(), entry.y.as_deref()) else {
                    continue;
                };
                let (Ok(x), Ok(y)) = (b64url_decode(x_b64), b64url_decode(y_b64)) else {
                    continue;
                };
                if x.len() != 32 || y.len() != 32 {
                    continue;
                }
                let mut pt = Vec::with_capacity(65);
                pt.push(0x04);
                pt.extend_from_slice(&x);
                pt.extend_from_slice(&y);
                JwkKey::Es256 {
                    raw_uncompressed_point: pt,
                }
            }
            "RSA" => {
                let (Some(n_b64), Some(e_b64)) = (entry.n.as_deref(), entry.e.as_deref()) else {
                    continue;
                };
                let (Ok(n), Ok(e)) = (b64url_decode(n_b64), b64url_decode(e_b64)) else {
                    continue;
                };
                if n.is_empty() || e.is_empty() {
                    continue;
                }
                JwkKey::Rs256 {
                    der_pkcs1_pubkey: encode_rsa_pkcs1_der(&n, &e),
                }
            }
            _ => continue,
        };
        if let Some(kid) = entry.kid {
            by_kid.insert(kid, key);
        } else {
            unnamed.push(key);
        }
    }
    Ok((by_kid, unnamed))
}

fn encode_rsa_pkcs1_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(n.len() + e.len() + 16);
    push_der_integer(&mut inner, n);
    push_der_integer(&mut inner, e);
    let mut seq = Vec::with_capacity(inner.len() + 8);
    seq.push(0x30);
    push_der_len(&mut seq, inner.len());
    seq.extend_from_slice(&inner);
    seq
}

fn push_der_integer(out: &mut Vec<u8>, bytes: &[u8]) {
    let trimmed = bytes
        .iter()
        .position(|&b| b != 0)
        .map(|i| &bytes[i..])
        .unwrap_or(&[0]);
    let needs_pad = (trimmed[0] & 0x80) != 0;
    out.push(0x02);
    push_der_len(out, trimmed.len() + usize::from(needs_pad));
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn extract_claim_strings(claims: &serde_json::Value, claim_name: &str) -> Vec<String> {
    match claims.get(claim_name) {
        Some(serde_json::Value::String(s)) => s
            .split([',', ' '])
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(ToString::to_string)
            .collect(),
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn b64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut padded = input.replace('-', "+").replace('_', "/");
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    let bytes = padded.as_bytes();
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
                    _ => return Err("invalid base64url character".to_string()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    fn b64url_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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
            }
            2 => {
                let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
                out.push(TABLE[((n >> 18) & 63) as usize] as char);
                out.push(TABLE[((n >> 12) & 63) as usize] as char);
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            }
            _ => {}
        }
        out
    }

    fn sign_es256_jwt(kp: &EcdsaKeyPair, kid: &str, claims: &serde_json::Value) -> String {
        let rng = SystemRandom::new();
        let hdr = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
        let h = b64url_encode(hdr.to_string().as_bytes());
        let p = b64url_encode(claims.to_string().as_bytes());
        let input = format!("{h}.{p}");
        let sig = kp.sign(&rng, input.as_bytes()).unwrap();
        format!("{input}.{}", b64url_encode(sig.as_ref()))
    }

    #[test]
    fn es256_oidc_verifies_claims_roles_and_rejects_tampering() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "use": "sig",
                "kid": "k1",
                "x": b64url_encode(&pub_bytes[1..33]),
                "y": b64url_encode(&pub_bytes[33..65]),
            }]
        })
        .to_string();

        let cfg = OidcConfig::new(
            "https://idp.example.com".to_string(),
            "kiri-fleet".to_string(),
        );
        let verifier = OidcVerifier::new(cfg);
        assert_eq!(verifier.load_jwks_json(&jwks).unwrap(), 1);

        let now = 1_800_000_000u64;
        let tok = sign_es256_jwt(
            &kp,
            "k1",
            &serde_json::json!({
                "iss": "https://idp.example.com/",
                "aud": ["other", "kiri-fleet"],
                "sub": "usr-42",
                "email": "ada@example.com",
                "groups": ["kiri-viewer", "kiri-operator"],
                "exp": now + 600,
                "nbf": now - 10,
            }),
        );
        let principal = verifier.verify_jwt_at(&tok, now).expect("valid jwt");
        assert_eq!(principal.name, "oidc:ada@example.com");
        assert_eq!(principal.role, TeamRole::Operator);

        // Expired token rejected
        assert!(verifier.verify_jwt_at(&tok, now + 1000).is_err());

        // Wrong audience rejected
        let bad_aud = sign_es256_jwt(
            &kp,
            "k1",
            &serde_json::json!({
                "iss": "https://idp.example.com",
                "aud": "wrong-aud",
                "email": "ada@example.com",
                "groups": ["kiri-admin"],
                "exp": now + 600,
            }),
        );
        assert!(verifier.verify_jwt_at(&bad_aud, now).is_err());

        // Tampered payload rejected
        let mut parts: Vec<&str> = tok.split('.').collect();
        let fake_pay = b64url_encode(br#"{"iss":"https://idp.example.com","aud":"kiri-fleet","email":"evil@example.com","groups":["kiri-admin"],"exp":1900000000}"#);
        parts[1] = &fake_pay;
        assert!(verifier.verify_jwt_at(&parts.join("."), now).is_err());
    }
}
