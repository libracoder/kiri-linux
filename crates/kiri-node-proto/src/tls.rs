//! Cluster PKI generation and mutual TLS (`rustls`) builders for `kiri-initd` and `kiri-node`.

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, date_time_ymd};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::fs;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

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
    #[error("invalid server name '{0}'")]
    ServerName(String),
}

/// Generated PEM bundle for a Kiri Linux cluster/node (CA, node server cert, operator client cert).
#[derive(Debug, Clone)]
pub struct PkiBundle {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub node_cert_pem: String,
    pub node_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

impl PkiBundle {
    /// Generates a fresh Ed25519 Cluster CA, a node server cert with SANs, and an operator client cert.
    pub fn generate(node_name: &str, extra_sans: &[String]) -> Result<Self, TlsError> {
        // 1. Cluster Root CA (valid from epoch so early-boot nodes without RTC/NTP still pass mTLS)
        let ca_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::default();
        ca_params.not_before = date_time_ymd(1970, 1, 1);
        ca_params.not_after = date_time_ymd(2099, 1, 1);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, "Kiri Linux Cluster CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key)?;

        // 2. Node server certificate
        let node_key = KeyPair::generate()?;
        let mut node_params = CertificateParams::default();
        node_params.not_before = date_time_ymd(1970, 1, 1);
        node_params.not_after = date_time_ymd(2099, 1, 1);
        node_params.distinguished_name.push(DnType::CommonName, node_name);
        node_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        node_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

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
                node_params.subject_alt_names.push(SanType::IpAddress(ip));
            } else if let Ok(dns) = s.clone().try_into() {
                node_params.subject_alt_names.push(SanType::DnsName(dns));
            }
        }
        let node_cert = node_params.signed_by(&node_key, &ca_cert, &ca_key)?;

        // 3. Operator client certificate
        let client_key = KeyPair::generate()?;
        let mut client_params = CertificateParams::default();
        client_params.not_before = date_time_ymd(1970, 1, 1);
        client_params.not_after = date_time_ymd(2099, 1, 1);
        client_params.distinguished_name.push(DnType::CommonName, "kiri-operator");
        client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_cert = client_params.signed_by(&client_key, &ca_cert, &ca_key)?;

        Ok(Self {
            ca_cert_pem: ca_cert.pem(),
            ca_key_pem: ca_key.serialize_pem(),
            node_cert_pem: node_cert.pem(),
            node_key_pem: node_key.serialize_pem(),
            client_cert_pem: client_cert.pem(),
            client_key_pem: client_key.serialize_pem(),
        })
    }

    /// Writes `ca.crt`, `ca.key`, `node.crt`, `node.key`, `client.crt`, `client.key` to `dir`.
    pub fn write_to_dir(&self, dir: &Path) -> Result<(), TlsError> {
        fs::create_dir_all(dir)?;
        write_file(dir.join("ca.crt"), &self.ca_cert_pem, false)?;
        write_file(dir.join("ca.key"), &self.ca_key_pem, true)?;
        write_file(dir.join("node.crt"), &self.node_cert_pem, false)?;
        write_file(dir.join("node.key"), &self.node_key_pem, true)?;
        write_file(dir.join("client.crt"), &self.client_cert_pem, false)?;
        write_file(dir.join("client.key"), &self.client_key_pem, true)?;
        Ok(())
    }
}

fn write_file(path: impl AsRef<Path>, content: &str, secret: bool) -> Result<(), TlsError> {
    fs::write(&path, content)?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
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

/// Loads `ca.crt`, `client.crt`, `client.key` from `dir` and builds a strict mTLS `ClientConfig`.
pub fn client_config_from_dir(dir: &Path) -> Result<Arc<ClientConfig>, TlsError> {
    let ca = fs::read_to_string(dir.join("ca.crt"))?;
    let cert = fs::read_to_string(dir.join("client.crt"))?;
    let key = fs::read_to_string(dir.join("client.key"))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Request, Response, read_frame, write_frame};
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn mtls_round_trip_and_rejects_untrusted_client() {
        let pki = PkiBundle::generate("kiri-node-01", &[]).unwrap();
        let server_cfg = server_config_from_pem(&pki.ca_cert_pem, &pki.node_cert_pem, &pki.node_key_pem).unwrap();
        let client_cfg = client_config_from_pem(&pki.ca_cert_pem, &pki.client_cert_pem, &pki.client_key_pem).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Trusted mTLS client succeeds
        let sc = Arc::clone(&server_cfg);
        let handle = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(sc).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let req: Request = read_frame(&mut tls).unwrap();
            assert!(matches!(req, Request::GetStatus));
            write_frame(&mut tls, &Response::Confirmed { active_slot: crate::Slot::A }).unwrap();
        });

        let tcp = TcpStream::connect(addr).unwrap();
        let sni = server_name_from_addr(&addr.to_string()).unwrap();
        let conn = rustls::ClientConnection::new(client_cfg, sni).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        write_frame(&mut tls, &Request::GetStatus).unwrap();
        let resp: Response = read_frame(&mut tls).unwrap();
        assert!(matches!(resp, Response::Confirmed { active_slot: crate::Slot::A }));
        handle.join().unwrap();

        // 2. Client signed by a DIFFERENT CA is rejected
        let rogue_pki = PkiBundle::generate("rogue", &[]).unwrap();
        let rogue_client = client_config_from_pem(&pki.ca_cert_pem, &rogue_pki.client_cert_pem, &rogue_pki.client_key_pem).unwrap();
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let sc2 = Arc::clone(&server_cfg);
        let handle2 = std::thread::spawn(move || {
            let (tcp, _) = listener2.accept().unwrap();
            let conn = rustls::ServerConnection::new(sc2).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let res: Result<Request, _> = read_frame(&mut tls);
            assert!(res.is_err());
        });

        let tcp2 = TcpStream::connect(addr2).unwrap();
        let sni2 = server_name_from_addr(&addr2.to_string()).unwrap();
        let conn2 = rustls::ClientConnection::new(rogue_client, sni2).unwrap();
        let mut tls2 = rustls::StreamOwned::new(conn2, tcp2);
        let _ = write_frame(&mut tls2, &Request::GetStatus);
        let resp2: Result<Response, _> = read_frame(&mut tls2);
        assert!(resp2.is_err());
        handle2.join().unwrap();
    }
}
