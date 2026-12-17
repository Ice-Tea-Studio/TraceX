//! TLS certificate probe: handshake on :443 (or host:port) and parse the peer chain.

use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_PORT: u16 = 443;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsErrorKind {
    EmptyTarget,
    InvalidTarget,
    Network,
    NoData,
}

#[derive(Debug, Clone)]
pub struct TlsSection {
    pub title_key: &'static str,
    pub rows: Vec<(&'static str, String)>,
}

#[derive(Debug, Clone)]
pub struct TlsReport {
    pub target: String,
    pub sections: Vec<TlsSection>,
    pub raw: String,
}

pub type TlsResult = Result<TlsReport, TlsErrorKind>;

/// Fetch and parse the TLS certificate chain for a host (optional :port).
pub fn lookup(raw: &str) -> TlsResult {
    let (host, port) = normalize(raw)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| TlsErrorKind::Network)?;
    rt.block_on(lookup_async(host, port))
}

async fn lookup_async(host: String, port: u16) -> TlsResult {
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let addr = format!("{host}:{port}");
    let socket = resolve(&addr).map_err(|_| TlsErrorKind::Network)?;
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(socket))
        .await
        .map_err(|_| TlsErrorKind::Network)?
        .map_err(|_| TlsErrorKind::Network)?;

    let server_name = ServerName::try_from(host.as_str())
        .map_err(|_| TlsErrorKind::InvalidTarget)?
        .to_owned();

    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|_| TlsErrorKind::Network)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, stream))
        .await
        .map_err(|_| TlsErrorKind::Network)?
        .map_err(|_| TlsErrorKind::Network)?;

    let (_, connection) = tls.get_ref();
    let certs = connection
        .peer_certificates()
        .map(|c| c.to_vec())
        .unwrap_or_default();
    if certs.is_empty() {
        return Err(TlsErrorKind::NoData);
    }

    let mut sections = Vec::new();
    let mut raw_parts = Vec::new();
    let target = format!("{host}:{port}");

    for (i, der) in certs.iter().enumerate() {
        let (_, cert) = X509Certificate::from_der(der.as_ref()).map_err(|_| TlsErrorKind::NoData)?;
        let subject = cert.subject().to_string();
        let issuer = cert.issuer().to_string();
        let not_before = cert.validity().not_before.to_string();
        let not_after = cert.validity().not_after.to_string();
        let serial = cert.raw_serial_as_string();

        let mut sans = Vec::new();
        if let Ok(Some(ext)) = cert.subject_alternative_name() {
            for name in &ext.value.general_names {
                sans.push(format!("{name}"));
            }
        }

        let mut rows = vec![
            ("Page.Tls.Field.Subject", subject.clone()),
            ("Page.Tls.Field.Issuer", issuer.clone()),
            ("Page.Tls.Field.NotBefore", not_before.clone()),
            ("Page.Tls.Field.NotAfter", not_after.clone()),
            ("Page.Tls.Field.Serial", serial.clone()),
        ];
        if !sans.is_empty() {
            rows.push(("Page.Tls.Field.San", sans.join(", ")));
        }

        if i == 0 {
            sections.push(TlsSection {
                title_key: "Page.Tls.Section.Leaf",
                rows,
            });
        } else {
            let mut chain_rows = vec![("Page.Tls.Field.Index", format!("#{i}"))];
            chain_rows.extend(rows);
            sections.push(TlsSection {
                title_key: "Page.Tls.Section.Chain",
                rows: chain_rows,
            });
        }

        raw_parts.push(format!(
            "[{i}] subject={subject}\n    issuer={issuer}\n    notBefore={not_before}\n    notAfter={not_after}\n    serial={serial}\n    san={}",
            sans.join(", ")
        ));
    }

    Ok(TlsReport {
        target,
        sections,
        raw: raw_parts.join("\n\n"),
    })
}

fn normalize(raw: &str) -> Result<(String, u16), TlsErrorKind> {
    let mut q = raw.trim().to_string();
    if q.is_empty() {
        return Err(TlsErrorKind::EmptyTarget);
    }
    if let Some(rest) = q
        .strip_prefix("https://")
        .or_else(|| q.strip_prefix("http://"))
    {
        q = rest.split('/').next().unwrap_or(rest).to_string();
    }
    if q.contains(char::is_whitespace) || q.contains('/') {
        return Err(TlsErrorKind::InvalidTarget);
    }

    // [ipv6]:port
    if q.starts_with('[') {
        let end = q.find(']').ok_or(TlsErrorKind::InvalidTarget)?;
        let host = q[1..end].to_string();
        let port = if let Some(p) = q[end + 1..].strip_prefix(':') {
            p.parse().map_err(|_| TlsErrorKind::InvalidTarget)?
        } else {
            DEFAULT_PORT
        };
        return Ok((host, port));
    }

    // host:port — only split when the suffix is numeric (avoid breaking IPv6 without brackets)
    if let Some((host, port_str)) = q.rsplit_once(':') {
        if !host.is_empty() && port_str.chars().all(|c| c.is_ascii_digit()) {
            let port: u16 = port_str.parse().map_err(|_| TlsErrorKind::InvalidTarget)?;
            return Ok((host.to_string(), port));
        }
    }

    if q.parse::<std::net::IpAddr>().is_ok() || is_plausible_domain(&q.to_lowercase()) {
        return Ok((q, DEFAULT_PORT));
    }
    Err(TlsErrorKind::InvalidTarget)
}

fn is_plausible_domain(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn resolve(addr: &str) -> std::io::Result<std::net::SocketAddr> {
    addr.to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no address"))
}

#[derive(Debug)]
struct AcceptAll;

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_host_default_port() {
        assert_eq!(normalize("Example.COM").unwrap(), ("Example.COM".into(), 443));
    }

    #[test]
    fn normalize_host_port() {
        assert_eq!(normalize("example.com:8443").unwrap(), ("example.com".into(), 8443));
    }

    #[test]
    fn normalize_https_url() {
        assert_eq!(
            normalize("https://example.com/path").unwrap(),
            ("example.com".into(), 443)
        );
    }
}
