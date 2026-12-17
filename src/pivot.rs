//! Host pivot: resolve addresses, reverse-IP neighbors, and same-certificate SANs.

use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

const HTTP_TIMEOUT: Duration = Duration::from_secs(12);
const TLS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_NEIGHBORS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PivotError {
    EmptyTarget,
    InvalidTarget,
    Resolve,
    NoData,
}

#[derive(Debug, Clone)]
pub struct PivotReport {
    pub target: String,
    pub addresses: Vec<String>,
    pub same_ip: Vec<String>,
    pub same_cert: Vec<String>,
    pub raw: String,
}

pub type PivotResult = Result<PivotReport, PivotError>;

/// Pivot from one host or IP: shared hosting neighbors + certificate SAN names.
pub fn lookup(raw: &str) -> PivotResult {
    let target = normalize(raw)?;
    let addresses = resolve_ips(&target)?;
    if addresses.is_empty() {
        return Err(PivotError::Resolve);
    }

    let mut same_ip = BTreeSet::new();
    for ip in &addresses {
        if let IpAddr::V4(v4) = ip {
            for name in reverse_ip_lookup(&v4.to_string()) {
                let n = name.trim_end_matches('.').to_lowercase();
                if !n.is_empty() && n != target {
                    same_ip.insert(n);
                }
            }
        }
    }

    let same_cert = cert_sans(&target)
        .into_iter()
        .map(|n| n.trim_end_matches('.').to_lowercase())
        .filter(|n| !n.is_empty() && n != &target && !n.starts_with('*'))
        .collect::<BTreeSet<_>>();

    let same_ip: Vec<String> = same_ip.into_iter().take(MAX_NEIGHBORS).collect();
    let same_cert: Vec<String> = same_cert.into_iter().collect();

    if same_ip.is_empty() && same_cert.is_empty() && addresses.is_empty() {
        return Err(PivotError::NoData);
    }

    let addr_str: Vec<String> = addresses.iter().map(|a| a.to_string()).collect();
    let raw = format_raw(&target, &addr_str, &same_ip, &same_cert);

    Ok(PivotReport {
        target,
        addresses: addr_str,
        same_ip,
        same_cert,
        raw,
    })
}

fn normalize(raw: &str) -> Result<String, PivotError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(PivotError::EmptyTarget);
    }
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s);
    let s = s.split(':').next().unwrap_or(s);
    let s = s.trim().trim_end_matches('.').to_lowercase();
    if s.is_empty() || s.contains(' ') {
        return Err(PivotError::InvalidTarget);
    }
    if s.parse::<IpAddr>().is_ok() {
        return Ok(s);
    }
    if !is_plausible_domain(&s) {
        return Err(PivotError::InvalidTarget);
    }
    Ok(s)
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

fn resolve_ips(host: &str) -> Result<Vec<IpAddr>, PivotError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let mut out = BTreeSet::new();
    let addrs = format!("{host}:0")
        .to_socket_addrs()
        .map_err(|_| PivotError::Resolve)?;
    for addr in addrs {
        out.insert(addr.ip());
    }
    if out.is_empty() {
        Err(PivotError::Resolve)
    } else {
        Ok(out.into_iter().collect())
    }
}

/// Passive reverse-IP via a public lookup endpoint (plain text, one host per line).
fn reverse_ip_lookup(ip: &str) -> Vec<String> {
    let url = format!("https://api.hackertarget.com/reverseiplookup/?q={ip}");
    let body = match ureq::AgentBuilder::new()
        .timeout(HTTP_TIMEOUT)
        .build()
        .get(&url)
        .set("User-Agent", "TraceX/0.1")
        .call()
    {
        Ok(resp) => resp.into_string().unwrap_or_default(),
        Err(_) => return Vec::new(),
    };

    let lower = body.to_lowercase();
    if lower.contains("error")
        || lower.contains("api count exceeded")
        || lower.contains("no records")
    {
        return Vec::new();
    }

    body.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && is_plausible_domain(&l.to_lowercase()))
        .collect()
}

fn cert_sans(host: &str) -> Vec<String> {
    // Bare IPs rarely present useful SNI SANs; still attempt for completeness.
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return Vec::new(),
    };
    rt.block_on(cert_sans_async(host)).unwrap_or_default()
}

async fn cert_sans_async(host: &str) -> Result<Vec<String>, ()> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let addr = format!("{host}:443");
    let socket = addr.to_socket_addrs().map_err(|_| ())?.next().ok_or(())?;
    let stream = tokio::time::timeout(TLS_TIMEOUT, TcpStream::connect(socket))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;

    let server_name = ServerName::try_from(host).map_err(|_| ())?.to_owned();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| ())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let tls = tokio::time::timeout(TLS_TIMEOUT, connector.connect(server_name, stream))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;

    let (_, connection) = tls.get_ref();
    let certs = connection
        .peer_certificates()
        .map(|c| c.to_vec())
        .unwrap_or_default();
    let leaf = certs.first().ok_or(())?;
    let (_, cert) = X509Certificate::from_der(leaf.as_ref()).map_err(|_| ())?;

    let mut names = BTreeSet::new();
    // Common Name
    for attr in cert.subject().iter_common_name() {
        if let Ok(v) = attr.as_str() {
            names.insert(v.to_string());
        }
    }
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(dns) = name {
                names.insert(dns.to_string());
            }
        }
    }
    Ok(names.into_iter().collect())
}

fn format_raw(
    target: &str,
    addresses: &[String],
    same_ip: &[String],
    same_cert: &[String],
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("PIVOT {target}"));
    lines.push(format!("addresses\t{}", addresses.join(", ")));
    lines.push(format!("same_ip\t{}", same_ip.len()));
    for n in same_ip {
        lines.push(format!("ip\t{n}"));
    }
    lines.push(format!("same_cert\t{}", same_cert.len()));
    for n in same_cert {
        lines.push(format!("cert\t{n}"));
    }
    lines.join("\n")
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
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_url() {
        assert_eq!(normalize("https://Example.COM/x").unwrap(), "example.com");
        assert!(normalize("").is_err());
    }
}
