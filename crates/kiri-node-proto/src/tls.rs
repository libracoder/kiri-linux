//! Cluster PKI generation, role-tagged client certificates, X.509 role extraction, hot-swappable
//! mutual TLS (`rustls`) configs for `kiri-initd`, and client config builders for `kiri-node`.

use crate::rbac::ClientRole;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, date_time_ymd};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::fs;
use std::io::{BufReader, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use thiserror::Error;

/// Subject OU prefix that carries a client certificate's role, e.g. `kiri-role:viewer`.
pub const ROLE_OU_PREFIX: &str = "kiri-role:";
/// Common name of certificates issued before role tags existed; treated as admin when untagged.
pub const LEGACY_OPERATOR_CN: &str = "kiri-operator";

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORG_UNIT_NAME: &[u8] = &[0x55, 0x04, 0x0b];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("PKI generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("TLS config error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("client verifier error: {0}")]
    Verifier(#[from] rustls::server::VerifierBuilderError),
    #[error("invalid PEM: {0}")]
    Pem(String),
    #[error("invalid certificate: {0}")]
    Certificate(String),
    #[error("invalid server name '{0}'")]
    ServerName(String),
}

/// Generated PEM bundle for a Kiri Linux cluster/node: the Cluster CA, the node server cert, and one
/// client cert per role. `client.crt` is the admin cert and is also what the legacy single-cert
/// callers load.
#[derive(Debug, Clone)]
pub struct PkiBundle {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub node_cert_pem: String,
    pub node_key_pem: String,
    /// Admin client cert (`kiri-role:admin`), written as `client.crt`.
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub viewer_cert_pem: String,
    pub viewer_key_pem: String,
    pub operator_cert_pem: String,
    pub operator_key_pem: String,
    pub break_glass_cert_pem: String,
    pub break_glass_key_pem: String,
}

impl PkiBundle {
    /// Generates a fresh Cluster CA, a node server cert with SANs, and one client cert per role.
    pub fn generate(node_name: &str, extra_sans: &[String]) -> Result<Self, TlsError> {
        // 1. Cluster Root CA (valid from epoch so early-boot nodes without RTC/NTP still pass mTLS)
        let ca_key = KeyPair::generate()?;
        let ca = Ca::new(ca_params("Kiri Linux Cluster CA").self_signed(&ca_key)?, ca_key)?;

        // 2. Node server certificate
        let node_key = KeyPair::generate()?;
        let node_cert = ca.sign(node_params(node_name, extra_sans), &node_key)?;

        // 3. Role client certificates. The admin cert keeps the legacy CN so existing tooling still matches it.
        let (client_cert_pem, client_key_pem) = issue_with_ca(&ca, "kiri-operator", ClientRole::Admin)?;
        let (viewer_cert_pem, viewer_key_pem) = issue_with_ca(&ca, "kiri-viewer", ClientRole::Viewer)?;
        let (operator_cert_pem, operator_key_pem) = issue_with_ca(&ca, "kiri-operator-role", ClientRole::Operator)?;
        let (break_glass_cert_pem, break_glass_key_pem) = issue_with_ca(&ca, "kiri-break-glass", ClientRole::BreakGlass)?;

        Ok(Self {
            ca_cert_pem: ca.cert.pem(),
            ca_key_pem: ca.key.serialize_pem(),
            node_cert_pem: node_cert.pem(),
            node_key_pem: node_key.serialize_pem(),
            client_cert_pem,
            client_key_pem,
            viewer_cert_pem,
            viewer_key_pem,
            operator_cert_pem,
            operator_key_pem,
            break_glass_cert_pem,
            break_glass_key_pem,
        })
    }

    /// Writes `ca.crt`, `ca.key`, `node.crt`, `node.key`, `client.crt`, `client.key` (admin), and
    /// `viewer.*`, `operator.*`, `break-glass.*` role certs to `dir`. Key files are created mode 0600 atomically.
    pub fn write_to_dir(&self, dir: &Path) -> Result<(), TlsError> {
        fs::create_dir_all(dir)?;
        write_atomic(&dir.join("ca.crt"), &self.ca_cert_pem, false)?;
        write_atomic(&dir.join("ca.key"), &self.ca_key_pem, true)?;
        write_atomic(&dir.join("node.crt"), &self.node_cert_pem, false)?;
        write_atomic(&dir.join("node.key"), &self.node_key_pem, true)?;
        write_atomic(&dir.join("client.crt"), &self.client_cert_pem, false)?;
        write_atomic(&dir.join("client.key"), &self.client_key_pem, true)?;
        write_atomic(&dir.join("viewer.crt"), &self.viewer_cert_pem, false)?;
        write_atomic(&dir.join("viewer.key"), &self.viewer_key_pem, true)?;
        write_atomic(&dir.join("operator.crt"), &self.operator_cert_pem, false)?;
        write_atomic(&dir.join("operator.key"), &self.operator_key_pem, true)?;
        write_atomic(&dir.join("break-glass.crt"), &self.break_glass_cert_pem, false)?;
        write_atomic(&dir.join("break-glass.key"), &self.break_glass_key_pem, true)?;
        Ok(())
    }
}

/// Writes `content` to a temporary sibling, then renames it over `path`, so readers see either the old
/// or the new file. Secret files are 0600 before the rename.
fn write_atomic(path: &Path, content: &str, secret: bool) -> Result<(), TlsError> {
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp: PathBuf = path.with_file_name(tmp_name);

    let result = write_then_rename(&tmp, path, content, secret);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_then_rename(tmp: &Path, path: &Path, content: &str, secret: bool) -> Result<(), TlsError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(tmp)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    drop(file);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        // `mode` only applies when the file is created; a leftover temp file may be wider.
        fs::set_permissions(tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(tmp, path)?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn ca_params(common_name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.not_before = date_time_ymd(1970, 1, 1);
    params.not_after = date_time_ymd(2099, 1, 1);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, common_name);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.use_authority_key_identifier_extension = true;
    params
}

fn node_params(node_name: &str, extra_sans: &[String]) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.not_before = date_time_ymd(1970, 1, 1);
    params.not_after = date_time_ymd(2099, 1, 1);
    params.distinguished_name.push(DnType::CommonName, node_name);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;

    let mut sans: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    if !node_name.is_empty() && !sans.iter().any(|s| s == node_name) {
        sans.push(node_name.to_string());
    }
    for s in extra_sans {
        if !s.is_empty() && !sans.iter().any(|x| x == s) {
            sans.push(s.clone());
        }
    }
    for s in &sans {
        if let Ok(ip) = s.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else if let Ok(dns) = s.clone().try_into() {
            params.subject_alt_names.push(SanType::DnsName(dns));
        }
    }
    params
}

fn client_params(common_name: &str, role: ClientRole) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.not_before = date_time_ymd(1970, 1, 1);
    params.not_after = date_time_ymd(2099, 1, 1);
    params.distinguished_name.push(DnType::CommonName, common_name);
    params.distinguished_name.push(DnType::OrganizationalUnitName, format!("{ROLE_OU_PREFIX}{}", role.as_str()));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.use_authority_key_identifier_extension = true;
    params
}

/// A Cluster CA that can sign leaf certificates. `subject_der` is the CA's own subject Name (full TLV),
/// which every issued certificate must carry as its issuer.
struct Ca {
    cert: Certificate,
    key: KeyPair,
    subject_der: Vec<u8>,
}

impl Ca {
    fn new(cert: Certificate, key: KeyPair) -> Result<Self, TlsError> {
        let fields = cert_fields(cert.der().as_ref())
            .ok_or_else(|| TlsError::Certificate("generated CA certificate is malformed".into()))?;
        let subject_der = fields.subject.to_vec();
        Ok(Self { cert, key, subject_der })
    }

    /// Loads an existing CA from PEM. The key must match the certificate's public key, and the subject
    /// must be reproducible from its common name, because rcgen re-signs the CA's name when issuing.
    fn from_pem(ca_cert_pem: &str, ca_key_pem: &str) -> Result<Self, TlsError> {
        let certs = parse_certs(ca_cert_pem)?;
        let fields = cert_fields(certs[0].as_ref())
            .ok_or_else(|| TlsError::Certificate("CA certificate is not a well-formed X.509 certificate".into()))?;
        let key = KeyPair::from_pem(ca_key_pem)?;
        if key.public_key_der() != fields.spki {
            return Err(TlsError::Certificate("CA key does not match the CA certificate".into()));
        }
        let subject = parse_name(fields.subject)
            .ok_or_else(|| TlsError::Certificate("CA subject name is malformed".into()))?;
        let [common_name] = subject.common_names.as_slice() else {
            return Err(TlsError::Certificate("CA subject must have exactly one common name".into()));
        };
        let cert = ca_params(common_name).self_signed(&key)?;
        Ok(Self { cert, key, subject_der: fields.subject.to_vec() })
    }

    /// Signs a leaf certificate and checks that its issuer Name is byte-identical to the CA's subject.
    fn sign(&self, params: CertificateParams, key: &KeyPair) -> Result<Certificate, TlsError> {
        let cert = params.signed_by(key, &self.cert, &self.key)?;
        let issuer = cert_fields(cert.der().as_ref()).map(|f| f.issuer);
        if issuer != Some(self.subject_der.as_slice()) {
            return Err(TlsError::Certificate("issued certificate does not carry the CA's subject name".into()));
        }
        Ok(cert)
    }
}

/// Signs a role client cert with `ca`, returning (cert PEM, key PEM).
fn issue_with_ca(ca: &Ca, common_name: &str, role: ClientRole) -> Result<(String, String), TlsError> {
    let key = KeyPair::generate()?;
    let cert = ca.sign(client_params(common_name, role), &key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Issues a client certificate for `common_name` tagged with `role` (`OU=kiri-role:<role>`), signed by
/// the Cluster CA given as PEM. Returns (cert PEM, key PEM).
pub fn issue_client_cert(ca_cert_pem: &str, ca_key_pem: &str, common_name: &str, role: ClientRole) -> Result<(String, String), TlsError> {
    let ca = Ca::from_pem(ca_cert_pem, ca_key_pem)?;
    issue_with_ca(&ca, common_name, role)
}

/// Issues a fresh node server certificate (ServerAuth, SANs from `node_name`, `extra_sans`, and loopback)
/// signed by the Cluster CA given as PEM. Used for online certificate rotation. Returns (cert PEM, key PEM).
pub fn issue_node_cert(ca_cert_pem: &str, ca_key_pem: &str, node_name: &str, extra_sans: &[String]) -> Result<(String, String), TlsError> {
    let ca = Ca::from_pem(ca_cert_pem, ca_key_pem)?;
    let key = KeyPair::generate()?;
    let cert = ca.sign(node_params(node_name, extra_sans), &key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

fn parse_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let mut reader = BufReader::new(pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(TlsError::Pem("no certificates found".into()));
    }
    Ok(certs)
}

fn parse_key(pem: &str) -> Result<PrivateKeyDer<'static>, TlsError> {
    let mut reader = BufReader::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)?.ok_or_else(|| TlsError::Pem("no private key found".into()))
}

fn root_store(ca_pem: &str) -> Result<RootCertStore, TlsError> {
    let mut store = RootCertStore::empty();
    for cert in parse_certs(ca_pem)? {
        store.add(cert)?;
    }
    Ok(store)
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Computes the lowercase hex SHA-256 fingerprint of the first certificate in `ca_pem`.
pub fn ca_fingerprint_sha256(ca_pem: &str) -> Result<String, TlsError> {
    let certs = parse_certs(ca_pem)?;
    Ok(crate::fleet::sha256_hex(certs[0].as_ref()))
}

/// Builds a server `ServerConfig` that presents `[server_cert, ca_cert]` without requiring client
/// certificates at the TLS layer (used by `kiri-fleetd` for CA-pinned bootstrap + token/admin APIs).
pub fn server_config_tls_only_from_pem(ca_pem: &str, server_cert_pem: &str, server_key_pem: &str) -> Result<Arc<ServerConfig>, TlsError> {
    let mut certs = parse_certs(server_cert_pem)?;
    certs.extend(parse_certs(ca_pem)?);
    let key = parse_key(server_key_pem)?;
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

/// Builds a server `ServerConfig` directly from a PEM certificate chain (e.g. an ACME / Let's Encrypt
/// fullchain) and its private key, without appending an extra local CA certificate.
pub fn server_config_tls_chain_from_pem(cert_chain_pem: &str, server_key_pem: &str) -> Result<Arc<ServerConfig>, TlsError> {
    let certs = parse_certs(cert_chain_pem)?;
    let key = parse_key(server_key_pem)?;
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct CaFingerprintVerifier {
    expected_fp_hex: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for CaFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let leaf_fp = crate::fleet::sha256_hex(end_entity.as_ref());
        if leaf_fp == self.expected_fp_hex {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        let Some(matched_ca) = intermediates
            .iter()
            .find(|c| crate::fleet::sha256_hex(c.as_ref()) == self.expected_fp_hex)
        else {
            return Err(rustls::Error::General(format!(
                "fleet TLS CA fingerprint mismatch (expected {})",
                self.expected_fp_hex
            )));
        };
        ensure_der_issued_by(end_entity.as_ref(), matched_ca.as_ref())
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Builds a TLS `ClientConfig` pinned strictly to a Fleet CA's SHA-256 fingerprint.
/// Verifies that the server presents that exact CA in its chain and that the leaf cert
/// is cryptographically signed by that CA, completely immune to rogue CAs or epoch-0 clocks.
pub fn client_config_pinned_ca_fingerprint(expected_ca_fp_hex: &str) -> Result<Arc<ClientConfig>, TlsError> {
    let normalized = expected_ca_fp_hex.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TlsError::Certificate("CA fingerprint must be a 64-character SHA-256 hex string".into()));
    }
    let prov = provider();
    let verifier = Arc::new(CaFingerprintVerifier {
        expected_fp_hex: normalized,
        provider: prov.clone(),
    });
    let cfg = ClientConfig::builder_with_provider(prov)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Builds a strict mTLS `ServerConfig` requiring client certificates signed by `ca_pem`.
pub fn server_config_from_pem(ca_pem: &str, node_cert_pem: &str, node_key_pem: &str) -> Result<Arc<ServerConfig>, TlsError> {
    let roots = Arc::new(root_store(ca_pem)?);
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider()).build()?;
    let certs = parse_certs(node_cert_pem)?;
    let key = parse_key(node_key_pem)?;
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

/// Loads `ca.crt`, `node.crt`, `node.key` from `dir` and builds a strict mTLS `ServerConfig`.
pub fn server_config_from_dir(dir: &Path) -> Result<Arc<ServerConfig>, TlsError> {
    let ca = fs::read_to_string(dir.join("ca.crt"))?;
    let cert = fs::read_to_string(dir.join("node.crt"))?;
    let key = fs::read_to_string(dir.join("node.key"))?;
    server_config_from_pem(&ca, &cert, &key)
}

/// Builds a strict mTLS `ClientConfig` verifying the server against `ca_pem` and presenting the client cert.
pub fn client_config_from_pem(ca_pem: &str, client_cert_pem: &str, client_key_pem: &str) -> Result<Arc<ClientConfig>, TlsError> {
    let roots = root_store(ca_pem)?;
    let certs = parse_certs(client_cert_pem)?;
    let key = parse_key(client_key_pem)?;
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

/// Loads `ca.crt`, `client.crt`, `client.key` from `dir` and builds a strict mTLS `ClientConfig` (admin identity).
pub fn client_config_from_dir(dir: &Path) -> Result<Arc<ClientConfig>, TlsError> {
    client_config_for_role(dir, None)
}

/// Builds a strict mTLS `ClientConfig` for a role from the files in `dir`. `None` and `Some(Admin)` load
/// `client.crt`/`client.key`; other roles load `<role>.crt`/`<role>.key` (`viewer`, `operator`, `break-glass`).
pub fn client_config_for_role(dir: &Path, role: Option<ClientRole>) -> Result<Arc<ClientConfig>, TlsError> {
    let stem = match role {
        None | Some(ClientRole::Admin) => "client",
        Some(other) => other.as_str(),
    };
    let ca = fs::read_to_string(dir.join("ca.crt"))?;
    let cert = fs::read_to_string(dir.join(format!("{stem}.crt")))?;
    let key = fs::read_to_string(dir.join(format!("{stem}.key")))?;
    client_config_from_pem(&ca, &cert, &key)
}

/// Parses a `host:port` address into a `rustls::pki_types::ServerName` for TLS SNI / IP verification.
pub fn server_name_from_addr(addr: &str) -> Result<ServerName<'static>, TlsError> {
    let host = if let Some(rest) = addr.strip_prefix('[') {
        rest.split(']').next().unwrap_or(addr)
    } else {
        addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr)
    };
    ServerName::try_from(host.to_string()).map_err(|_| TlsError::ServerName(host.to_string()))
}

/// Subject attributes this module reads: every common name and organizational unit of a Name.
#[derive(Debug, Default, PartialEq, Eq)]
struct Subject {
    common_names: Vec<String>,
    org_units: Vec<String>,
}

/// Returns the subject of the leaf (first) certificate, or `None` if it is not well-formed X.509.
fn leaf_subject(peer_certs: &[CertificateDer<'_>]) -> Option<Subject> {
    let fields = cert_fields(peer_certs.first()?.as_ref())?;
    parse_name(fields.subject)
}

/// Extracts the client's role from the leaf certificate's subject `OU=kiri-role:<role>`.
///
/// Strict: returns `None` unless exactly one subject OU carries the `kiri-role:` prefix and its suffix
/// names a known role. Matches only the parsed subject, never extensions or other fields.
/// Call only on a certificate chain the TLS verifier has accepted.
pub fn extract_client_role(peer_certs: &[CertificateDer<'_>]) -> Option<ClientRole> {
    let subject = leaf_subject(peer_certs)?;
    let mut tagged = subject.org_units.iter().filter_map(|ou| ou.strip_prefix(ROLE_OU_PREFIX));
    let role_name = tagged.next()?;
    if tagged.next().is_some() {
        return None;
    }
    ClientRole::parse(role_name)
}

/// Extracts the single subject common name of the leaf certificate, or `None` if there is not exactly one.
pub fn extract_client_cn(peer_certs: &[CertificateDer<'_>]) -> Option<String> {
    let subject = leaf_subject(peer_certs)?;
    match subject.common_names.as_slice() {
        [cn] => Some(cn.clone()),
        _ => None,
    }
}

/// Like [`extract_client_role`], but also accepts an untagged legacy certificate: if the leaf has no
/// `kiri-role:` OU at all and its common name is [`LEGACY_OPERATOR_CN`], the role is `Admin`.
///
/// A certificate that carries a `kiri-role:` OU never falls back, even when that tag is malformed.
pub fn extract_client_role_or_legacy(peer_certs: &[CertificateDer<'_>]) -> Option<ClientRole> {
    if let Some(role) = extract_client_role(peer_certs) {
        return Some(role);
    }
    let subject = leaf_subject(peer_certs)?;
    if subject.org_units.iter().any(|ou| ou.starts_with(ROLE_OU_PREFIX)) {
        return None;
    }
    match subject.common_names.as_slice() {
        [cn] if cn == LEGACY_OPERATOR_CN => Some(ClientRole::Admin),
        _ => None,
    }
}

/// Reads one DER element from the front of `input`. Returns (tag, contents, rest).
/// Strict: single-byte tags, definite lengths, and minimal length encoding only.
fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (len_bytes, rest) = rest.split_at(count);
        if len_bytes[0] == 0 {
            return None;
        }
        let len = len_bytes.iter().fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        if len < 0x80 {
            return None;
        }
        (len, rest)
    };
    if rest.len() < len {
        return None;
    }
    let (value, rest) = rest.split_at(len);
    Some((tag, value, rest))
}

/// Reads one element that must carry `tag`. Returns (full TLV, contents, rest).
fn take_tlv(input: &[u8], tag: u8) -> Option<(&[u8], &[u8], &[u8])> {
    let (found, value, rest) = read_tlv(input)?;
    if found != tag {
        return None;
    }
    let consumed = input.len() - rest.len();
    Some((&input[..consumed], value, rest))
}

/// The DER pieces of a certificate that this module needs, as full TLVs (tag and length included).
struct CertFields<'a> {
    tbs: &'a [u8],
    sig_alg_oid: &'a [u8],
    sig_bytes: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    spki: &'a [u8],
    pubkey_bytes: &'a [u8],
}

/// Walks `Certificate -> TBSCertificate` to the issuer, subject, SubjectPublicKeyInfo, and signature.
/// Skips the optional version and the fields before the issuer. Rejects trailing bytes at each level.
fn cert_fields(der: &[u8]) -> Option<CertFields<'_>> {
    let (_, cert_body, after_cert) = take_tlv(der, 0x30)?;
    if !after_cert.is_empty() {
        return None;
    }
    let (tbs, tbs_body, after_tbs) = take_tlv(cert_body, 0x30)?;
    // signatureAlgorithm and signatureValue must follow the TBS certificate.
    let (_, sig_alg_body, after_sig_alg) = take_tlv(after_tbs, 0x30)?;
    let (_, sig_alg_oid, _) = take_tlv(sig_alg_body, 0x06)?;
    let (_, sig_bitstring, after_sig_value) = take_tlv(after_sig_alg, 0x03)?;
    if !after_sig_value.is_empty() || sig_bitstring.first() != Some(&0) {
        return None;
    }
    let sig_bytes = &sig_bitstring[1..];

    let mut rest = tbs_body;
    if rest.first() == Some(&0xa0) {
        rest = take_tlv(rest, 0xa0)?.2;
    }
    rest = take_tlv(rest, 0x02)?.2; // serialNumber
    rest = take_tlv(rest, 0x30)?.2; // signature AlgorithmIdentifier
    let (issuer, _, after_issuer) = take_tlv(rest, 0x30)?;
    let after_validity = take_tlv(after_issuer, 0x30)?.2;
    let (subject, _, rest) = take_tlv(after_validity, 0x30)?;
    let (spki, spki_body, _) = take_tlv(rest, 0x30)?;
    let (_, _, after_pk_alg) = take_tlv(spki_body, 0x30)?;
    let (_, pk_bitstring, after_pk) = take_tlv(after_pk_alg, 0x03)?;
    if !after_pk.is_empty() || pk_bitstring.first() != Some(&0) {
        return None;
    }
    let pubkey_bytes = &pk_bitstring[1..];
    Some(CertFields {
        tbs,
        sig_alg_oid,
        sig_bytes,
        issuer,
        subject,
        spki,
        pubkey_bytes,
    })
}

/// Parses a Name (SEQUENCE OF RDN) and collects the common names and organizational units. Returns `None`
/// on any structural error, or when a common name or OU value is not a string type.
fn parse_name(name_tlv: &[u8]) -> Option<Subject> {
    let (_, mut rdns, after_name) = take_tlv(name_tlv, 0x30)?;
    if !after_name.is_empty() {
        return None;
    }
    let mut subject = Subject::default();
    while !rdns.is_empty() {
        let (_, mut attributes, after_rdn) = take_tlv(rdns, 0x31)?;
        rdns = after_rdn;
        while !attributes.is_empty() {
            let (_, atv, after_atv) = take_tlv(attributes, 0x30)?;
            attributes = after_atv;
            let (_, oid, after_oid) = take_tlv(atv, 0x06)?;
            let (tag, value, after_value) = read_tlv(after_oid)?;
            if !after_value.is_empty() {
                return None;
            }
            if oid == OID_COMMON_NAME {
                subject.common_names.push(string_value(tag, value)?);
            } else if oid == OID_ORG_UNIT_NAME {
                subject.org_units.push(string_value(tag, value)?);
            }
        }
    }
    Some(subject)
}

/// Decodes a DirectoryString value: UTF8String, PrintableString or IA5String.
fn string_value(tag: u8, value: &[u8]) -> Option<String> {
    match tag {
        0x0c | 0x13 | 0x16 => String::from_utf8(value.to_vec()).ok(),
        _ => None,
    }
}

fn ensure_der_issued_by(leaf_der: &[u8], ca_der: &[u8]) -> Result<(), TlsError> {
    let Some(leaf) = cert_fields(leaf_der) else {
        return Err(TlsError::Certificate("node certificate is malformed".into()));
    };
    let Some(ca_f) = cert_fields(ca_der) else {
        return Err(TlsError::Certificate("CA certificate is malformed".into()));
    };
    if leaf.issuer != ca_f.subject {
        return Err(TlsError::Certificate("node certificate was not issued by this CA".into()));
    }
    let alg: &'static dyn ring::signature::VerificationAlgorithm = match leaf.sig_alg_oid {
        OID_ED25519 => &ring::signature::ED25519,
        OID_ECDSA_SHA256 => &ring::signature::ECDSA_P256_SHA256_ASN1,
        _ => {
            return Err(TlsError::Certificate("unsupported node certificate signature algorithm".into()));
        }
    };
    let pubkey = ring::signature::UnparsedPublicKey::new(alg, ca_f.pubkey_bytes);
    pubkey
        .verify(leaf.tbs, leaf.sig_bytes)
        .map_err(|_| TlsError::Certificate("node certificate signature failed verification against CA".into()))?;
    Ok(())
}

/// Checks that the certificate's issuer Name equals the CA subject AND cryptographically verifies
/// the certificate signature against the CA public key (Ed25519 or ECDSA P-256 SHA-256).
fn ensure_issued_by(cert_pem: &str, ca_pem: &str) -> Result<(), TlsError> {
    let cert = parse_certs(cert_pem)?;
    let ca = parse_certs(ca_pem)?;
    ensure_der_issued_by(cert[0].as_ref(), ca[0].as_ref())
}

/// A live mTLS server config that can be hot-swapped without restarting the listener.
///
/// Each accepted connection calls [`LiveServerTls::current`] and gets the config in force at that moment;
/// connections already in progress keep the config they started with.
#[derive(Debug)]
pub struct LiveServerTls {
    current: Arc<RwLock<Arc<ServerConfig>>>,
}

impl LiveServerTls {
    fn new(config: Arc<ServerConfig>) -> Self {
        Self { current: Arc::new(RwLock::new(config)) }
    }

    /// Loads `ca.crt`, `node.crt`, `node.key` from `dir`.
    pub fn from_dir(dir: &Path) -> Result<Self, TlsError> {
        Ok(Self::new(server_config_from_dir(dir)?))
    }

    /// Builds the initial config from PEM inputs.
    pub fn from_pem(ca_pem: &str, node_cert_pem: &str, node_key_pem: &str) -> Result<Self, TlsError> {
        Ok(Self::new(server_config_from_pem(ca_pem, node_cert_pem, node_key_pem)?))
    }

    /// The config to use for a new connection.
    pub fn current(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Replaces the live config with one built from the given PEM inputs. The new config is fully built
    /// and checked before the swap, so a bad cert, key or CA returns an error and leaves the old config live.
    pub fn rotate_from_pem(&self, ca_pem: &str, node_cert_pem: &str, node_key_pem: &str) -> Result<(), TlsError> {
        ensure_issued_by(node_cert_pem, ca_pem)?;
        let config = server_config_from_pem(ca_pem, node_cert_pem, node_key_pem)?;
        self.swap(config);
        Ok(())
    }

    /// Validates the new material, writes it to `pki_dir` (`ca.crt` when `ca_pem` is given, then `node.crt`
    /// and `node.key` at 0600, each via a temp file and rename), and then swaps the live config.
    /// With `ca_pem` as `None`, the CA already in `pki_dir/ca.crt` is used.
    ///
    /// Nothing is written unless the new material validates. The three renames are not one transaction, so a
    /// crash between them can leave a mixed directory; the next start then fails closed in `from_dir`.
    pub fn persist_and_rotate(&self, pki_dir: &Path, ca_pem: Option<&str>, node_cert_pem: &str, node_key_pem: &str) -> Result<(), TlsError> {
        let ca = match ca_pem {
            Some(ca) => ca.to_owned(),
            None => fs::read_to_string(pki_dir.join("ca.crt"))?,
        };
        ensure_issued_by(node_cert_pem, &ca)?;
        let config = server_config_from_pem(&ca, node_cert_pem, node_key_pem)?;

        fs::create_dir_all(pki_dir)?;
        if let Some(ca) = ca_pem {
            write_atomic(&pki_dir.join("ca.crt"), ca, false)?;
        }
        write_atomic(&pki_dir.join("node.crt"), node_cert_pem, false)?;
        write_atomic(&pki_dir.join("node.key"), node_key_pem, true)?;
        self.swap(config);
        Ok(())
    }

    fn swap(&self, config: Arc<ServerConfig>) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = config;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A scratch directory under the system temp dir, removed on drop.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> Self {
            let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("kiri-tls-{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Outcome of one loopback mTLS handshake: what the server extracted from the client, and whether each side finished.
    struct Handshake {
        server: Result<(Option<ClientRole>, Option<String>), String>,
        client_ok: bool,
    }

    /// Runs one mTLS handshake over loopback and reports what the server saw.
    fn handshake(server_cfg: Arc<ServerConfig>, client_cfg: Arc<ClientConfig>) -> Handshake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || -> Result<(Option<ClientRole>, Option<String>), String> {
            let (mut tcp, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut conn = rustls::ServerConnection::new(server_cfg).map_err(|e| e.to_string())?;
            conn.complete_io(&mut tcp).map_err(|e| e.to_string())?;
            let certs = conn.peer_certificates().ok_or_else(|| "no client certificate".to_string())?;
            Ok((extract_client_role(certs), extract_client_cn(certs)))
        });

        let mut tcp = TcpStream::connect(addr).unwrap();
        let sni = server_name_from_addr(&addr.to_string()).unwrap();
        let mut conn = rustls::ClientConnection::new(client_cfg, sni).unwrap();
        let client_ok = conn.complete_io(&mut tcp).is_ok();
        let server = server.join().expect("server thread panicked");
        Handshake { server, client_ok }
    }

    fn server_cfg_for(pki: &PkiBundle) -> Arc<ServerConfig> {
        server_config_from_pem(&pki.ca_cert_pem, &pki.node_cert_pem, &pki.node_key_pem).unwrap()
    }

    #[test]
    fn mtls_handshake_extracts_each_role_and_cn() {
        let pki = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        let server = server_cfg_for(&pki);
        for role in ClientRole::ALL {
            let cn = format!("kiri-test-{}", role.as_str());
            let (cert, key) = issue_client_cert(&pki.ca_cert_pem, &pki.ca_key_pem, &cn, role).unwrap();
            let client = client_config_from_pem(&pki.ca_cert_pem, &cert, &key).unwrap();
            let result = handshake(Arc::clone(&server), client);
            assert!(result.client_ok, "client handshake failed for {role}");
            let (got_role, got_cn) = result.server.unwrap();
            assert_eq!(got_role, Some(role), "role for {role}");
            assert_eq!(got_cn.as_deref(), Some(cn.as_str()), "CN for {role}");
        }
    }

    #[test]
    fn bundle_role_certs_authenticate_with_their_role() {
        let dir = ScratchDir::new("bundle");
        let pki = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        pki.write_to_dir(&dir.0).unwrap();
        let server = server_config_from_dir(&dir.0).unwrap();

        let cases = [
            (None, ClientRole::Admin),
            (Some(ClientRole::Admin), ClientRole::Admin),
            (Some(ClientRole::Viewer), ClientRole::Viewer),
            (Some(ClientRole::Operator), ClientRole::Operator),
            (Some(ClientRole::BreakGlass), ClientRole::BreakGlass),
        ];
        for (requested, expected) in cases {
            let client = client_config_for_role(&dir.0, requested).unwrap();
            let result = handshake(Arc::clone(&server), client);
            assert!(result.client_ok, "client handshake failed for {requested:?}");
            assert_eq!(result.server.unwrap().0, Some(expected), "role for {requested:?}");
        }
    }

    #[test]
    fn legacy_client_config_still_loads_admin_identity() {
        let dir = ScratchDir::new("legacy");
        let pki = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        pki.write_to_dir(&dir.0).unwrap();
        let client = client_config_from_dir(&dir.0).unwrap();
        let result = handshake(server_config_from_dir(&dir.0).unwrap(), client);
        assert!(result.client_ok);
        let (role, cn) = result.server.unwrap();
        assert_eq!(role, Some(ClientRole::Admin));
        assert_eq!(cn.as_deref(), Some(LEGACY_OPERATOR_CN));
    }

    #[test]
    fn bundle_writes_every_role_file_with_secret_keys_at_0600() {
        let dir = ScratchDir::new("files");
        PkiBundle::generate("kiri-node-01", &[]).unwrap().write_to_dir(&dir.0).unwrap();
        for name in ["client", "viewer", "operator", "break-glass"] {
            assert!(dir.0.join(format!("{name}.crt")).exists(), "{name}.crt");
            assert!(dir.0.join(format!("{name}.key")).exists(), "{name}.key");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["client", "viewer", "operator", "break-glass", "node", "ca"] {
                let mode = fs::metadata(dir.0.join(format!("{name}.key"))).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{name}.key mode");
            }
        }
    }

    #[test]
    fn issued_node_cert_passes_mtls_and_rogue_ca_is_rejected() {
        let pki = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        let extra = vec!["kiri-node-02.lan".to_string()];
        let (node_cert, node_key) = issue_node_cert(&pki.ca_cert_pem, &pki.ca_key_pem, "kiri-node-02", &extra).unwrap();
        let server = server_config_from_pem(&pki.ca_cert_pem, &node_cert, &node_key).unwrap();

        let (cert, key) = issue_client_cert(&pki.ca_cert_pem, &pki.ca_key_pem, "kiri-viewer", ClientRole::Viewer).unwrap();
        let client = client_config_from_pem(&pki.ca_cert_pem, &cert, &key).unwrap();
        let ok = handshake(Arc::clone(&server), client);
        assert!(ok.client_ok);
        assert_eq!(ok.server.unwrap().0, Some(ClientRole::Viewer));

        let rogue = PkiBundle::generate("rogue", &[]).unwrap();
        let rogue_client = client_config_from_pem(&pki.ca_cert_pem, &rogue.viewer_cert_pem, &rogue.viewer_key_pem).unwrap();
        let rejected = handshake(server, rogue_client);
        assert!(rejected.server.is_err(), "server must reject a client from another CA");
    }

    #[test]
    fn issuing_with_a_mismatched_ca_key_is_refused() {
        let pki = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        let rogue = PkiBundle::generate("rogue", &[]).unwrap();
        let err = issue_client_cert(&pki.ca_cert_pem, &rogue.ca_key_pem, "kiri-viewer", ClientRole::Viewer).unwrap_err();
        assert!(matches!(err, TlsError::Certificate(_)), "got {err}");
        let err = issue_node_cert(&pki.ca_cert_pem, &rogue.ca_key_pem, "kiri-node-02", &[]).unwrap_err();
        assert!(matches!(err, TlsError::Certificate(_)), "got {err}");
    }

    /// A CA and node cert under a different subject name than the cluster CA, so the issuer check catches them.
    fn rogue_named_node_pem() -> (String, String, String) {
        let ca_key = KeyPair::generate().unwrap();
        let ca = Ca::new(ca_params("Rogue Test CA").self_signed(&ca_key).unwrap(), ca_key).unwrap();
        let node_key = KeyPair::generate().unwrap();
        let node = ca.sign(node_params("kiri-node-01", &[]), &node_key).unwrap();
        (ca.cert.pem(), node.pem(), node_key.serialize_pem())
    }

    #[test]
    fn rotate_from_pem_hot_swaps_and_bad_input_keeps_old_config() {
        let pki = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        let live = LiveServerTls::from_pem(&pki.ca_cert_pem, &pki.node_cert_pem, &pki.node_key_pem).unwrap();
        let before = live.current();

        let (new_cert, new_key) = issue_node_cert(&pki.ca_cert_pem, &pki.ca_key_pem, "kiri-node-01", &[]).unwrap();
        live.rotate_from_pem(&pki.ca_cert_pem, &new_cert, &new_key).unwrap();
        let after = live.current();
        assert!(!Arc::ptr_eq(&before, &after), "rotation must swap the config");

        let (cert, key) = issue_client_cert(&pki.ca_cert_pem, &pki.ca_key_pem, "kiri-operator-role", ClientRole::Operator).unwrap();
        let client = client_config_from_pem(&pki.ca_cert_pem, &cert, &key).unwrap();
        let result = handshake(live.current(), client);
        assert!(result.client_ok, "new connections must succeed after rotation");
        assert_eq!(result.server.unwrap().0, Some(ClientRole::Operator));

        // Garbage PEM, a key that does not match the cert, a cert from another CA with a different name,
        // and a cert from a rogue CA reusing the exact same cluster CA subject name must all fail.
        assert!(live.rotate_from_pem(&pki.ca_cert_pem, "not a pem", &new_key).is_err());
        assert!(live.rotate_from_pem(&pki.ca_cert_pem, &new_cert, &pki.node_key_pem).is_err());
        let (_, rogue_cert, rogue_key) = rogue_named_node_pem();
        assert!(live.rotate_from_pem(&pki.ca_cert_pem, &rogue_cert, &rogue_key).is_err());
        let same_name_rogue = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        assert!(live.rotate_from_pem(&pki.ca_cert_pem, &same_name_rogue.node_cert_pem, &same_name_rogue.node_key_pem).is_err());
        assert!(Arc::ptr_eq(&live.current(), &after), "failed rotations must not touch the live config");
    }

    #[test]
    fn persist_and_rotate_writes_atomically_and_rejects_bad_input_without_writing() {
        let dir = ScratchDir::new("persist");
        let pki = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        pki.write_to_dir(&dir.0).unwrap();
        let live = LiveServerTls::from_dir(&dir.0).unwrap();

        let (new_cert, new_key) = issue_node_cert(&pki.ca_cert_pem, &pki.ca_key_pem, "kiri-node-01", &[]).unwrap();
        live.persist_and_rotate(&dir.0, None, &new_cert, &new_key).unwrap();
        assert_eq!(fs::read_to_string(dir.0.join("node.crt")).unwrap(), new_cert);
        assert_eq!(fs::read_to_string(dir.0.join("node.key")).unwrap(), new_key);
        assert!(!dir.0.join("node.crt.tmp").exists(), "temp files must be renamed away");
        assert!(!dir.0.join("node.key.tmp").exists(), "temp files must be renamed away");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.0.join("node.key")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // A rotation that fails validation must not overwrite the files on disk.
        let (_, rogue_cert, rogue_key) = rogue_named_node_pem();
        assert!(live.persist_and_rotate(&dir.0, None, &rogue_cert, &rogue_key).is_err());
        assert_eq!(fs::read_to_string(dir.0.join("node.crt")).unwrap(), new_cert);

        // The rotated files load back into a working listener.
        let reloaded = LiveServerTls::from_dir(&dir.0).unwrap();
        let (cert, key) = issue_client_cert(&pki.ca_cert_pem, &pki.ca_key_pem, "kiri-viewer", ClientRole::Viewer).unwrap();
        let client = client_config_from_pem(&pki.ca_cert_pem, &cert, &key).unwrap();
        assert!(handshake(reloaded.current(), client).client_ok);
    }

    #[test]
    fn extracts_role_only_from_the_subject_organizational_unit() {
        let ca_key = KeyPair::generate().unwrap();
        let ca = Ca::new(ca_params("Test CA").self_signed(&ca_key).unwrap(), ca_key).unwrap();

        // CN carries the role text, but no OU does: no role.
        let mut cn_only = CertificateParams::default();
        cn_only.distinguished_name.push(DnType::CommonName, "kiri-role:admin");
        cn_only.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
        let cert = ca.sign(cn_only, &key).unwrap();
        let chain = [CertificateDer::from(cert.der().as_ref().to_vec())];
        assert_eq!(extract_client_role(&chain), None);
        assert_eq!(extract_client_cn(&chain).as_deref(), Some("kiri-role:admin"));

        // The role text sits in a SAN, not the subject: no role.
        let mut san_only = CertificateParams::default();
        san_only.distinguished_name.push(DnType::CommonName, "kiri-viewer");
        san_only.subject_alt_names = vec![SanType::DnsName("kiri-role:admin".to_string().try_into().unwrap())];
        san_only.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = ca.sign(san_only, &KeyPair::generate().unwrap()).unwrap();
        let chain = [CertificateDer::from(cert.der().as_ref().to_vec())];
        assert_eq!(extract_client_role(&chain), None);

        // Two role tags are ambiguous: no role. A second OU is added through a custom DN type with the OU OID.
        let mut two = client_params("kiri-two", ClientRole::Viewer);
        two.distinguished_name.push(DnType::CustomDnType(vec![2, 5, 4, 11]), "kiri-role:admin");
        let cert = ca.sign(two, &KeyPair::generate().unwrap()).unwrap();
        let chain = [CertificateDer::from(cert.der().as_ref().to_vec())];
        assert_eq!(extract_client_role(&chain), None);

        // An unknown role name: no role.
        let cert = ca.sign(client_params_with_ou("kiri-x", "kiri-role:root"), &KeyPair::generate().unwrap()).unwrap();
        let chain = [CertificateDer::from(cert.der().as_ref().to_vec())];
        assert_eq!(extract_client_role(&chain), None);
    }

    #[test]
    fn legacy_fallback_is_admin_only_for_untagged_kiri_operator() {
        let ca_key = KeyPair::generate().unwrap();
        let ca = Ca::new(ca_params("Test CA").self_signed(&ca_key).unwrap(), ca_key).unwrap();
        let chain_for = |params: CertificateParams| {
            let cert = ca.sign(params, &KeyPair::generate().unwrap()).unwrap();
            [CertificateDer::from(cert.der().as_ref().to_vec())]
        };
        let untagged = |cn: &str| {
            let mut p = CertificateParams::default();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            p
        };

        let legacy = chain_for(untagged(LEGACY_OPERATOR_CN));
        assert_eq!(extract_client_role(&legacy), None, "strict extraction never guesses");
        assert_eq!(extract_client_role_or_legacy(&legacy), Some(ClientRole::Admin));

        let other = chain_for(untagged("someone-else"));
        assert_eq!(extract_client_role_or_legacy(&other), None);

        // A tagged cert is never upgraded by the legacy rule, even when its tag is malformed.
        let malformed = chain_for(client_params_with_ou(LEGACY_OPERATOR_CN, "kiri-role:root"));
        assert_eq!(extract_client_role_or_legacy(&malformed), None);

        let tagged_viewer = chain_for(client_params(LEGACY_OPERATOR_CN, ClientRole::Viewer));
        assert_eq!(extract_client_role_or_legacy(&tagged_viewer), Some(ClientRole::Viewer));
    }

    fn client_params_with_ou(cn: &str, ou: &str) -> CertificateParams {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.distinguished_name.push(DnType::OrganizationalUnitName, ou);
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p
    }

    #[test]
    fn der_walker_rejects_malformed_and_truncated_certificates() {
        let pki = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        let der = parse_certs(&pki.client_cert_pem).unwrap().remove(0);
        let bytes = der.as_ref();
        assert_eq!(extract_client_role(std::slice::from_ref(&der)), Some(ClientRole::Admin));

        assert!(cert_fields(&[]).is_none());
        assert!(cert_fields(&bytes[..bytes.len() / 2]).is_none(), "truncated");
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(cert_fields(&trailing).is_none(), "trailing bytes");
        let mut indefinite = bytes.to_vec();
        indefinite[1] = 0x80;
        assert!(cert_fields(&indefinite).is_none(), "indefinite length");
        assert_eq!(extract_client_role(&[CertificateDer::from(vec![0x30, 0x00])]), None);
        assert_eq!(extract_client_role(&[]), None);
    }

    #[test]
    fn ca_with_mismatched_key_is_refused_by_live_builders() {
        let pki = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        let rogue = PkiBundle::generate("rogue", &[]).unwrap();
        let err = match LiveServerTls::from_pem(&pki.ca_cert_pem, &pki.node_cert_pem, &rogue.node_key_pem) {
            Err(e) => e,
            Ok(_) => panic!("mismatched node key must be refused"),
        };
        assert!(matches!(err, TlsError::Rustls(_)), "got {err}");
    }

    #[test]
    fn pinned_ca_fingerprint_accepts_matching_and_rejects_wrong_ca() {
        let pki = PkiBundle::generate("kiri-fleetd", &["127.0.0.1".into()]).unwrap();
        let fp = ca_fingerprint_sha256(&pki.ca_cert_pem).unwrap();
        assert_eq!(fp.len(), 64);

        let srv_cfg = server_config_tls_only_from_pem(&pki.ca_cert_pem, &pki.node_cert_pem, &pki.node_key_pem).unwrap();
        let good_cli = client_config_pinned_ca_fingerprint(&fp).unwrap();
        let bad_cli = client_config_pinned_ca_fingerprint(&"0".repeat(64)).unwrap();

        let run_handshake = |cli_cfg: Arc<ClientConfig>| -> Result<(), rustls::Error> {
            let mut client = rustls::ClientConnection::new(cli_cfg, server_name_from_addr("127.0.0.1:8443").unwrap())?;
            let mut server = rustls::ServerConnection::new(srv_cfg.clone())?;
            let mut c2s = Vec::new();
            let mut s2c = Vec::new();
            for _ in 0..16 {
                c2s.clear();
                client.write_tls(&mut c2s).unwrap();
                if !c2s.is_empty() {
                    server.read_tls(&mut c2s.as_slice()).unwrap();
                    server.process_new_packets()?;
                }
                s2c.clear();
                server.write_tls(&mut s2c).unwrap();
                if !s2c.is_empty() {
                    client.read_tls(&mut s2c.as_slice()).unwrap();
                    client.process_new_packets()?;
                }
                if !client.is_handshaking() && !server.is_handshaking() {
                    return Ok(());
                }
            }
            Ok(())
        };

        assert!(run_handshake(good_cli).is_ok(), "matching CA pin must succeed");
        assert!(run_handshake(bad_cli).is_err(), "wrong CA pin must fail handshake");
    }
}
