//! DNS lookup via the system resolver (A/AAAA/CNAME/MX/NS/TXT/SOA, PTR for IPs).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::config::ResolverOpts;
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::Resolver;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    EmptyTarget,
    InvalidTarget,
    Network,
    NoData,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsRecord {
    pub type_name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsReport {
    pub target: String,
    pub records: Vec<DnsRecord>,
    pub raw: String,
}

pub type DnsResult = Result<DnsReport, DnsError>;

const FORWARD_TYPES: [RecordType; 7] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::MX,
    RecordType::NS,
    RecordType::TXT,
    RecordType::SOA,
];

/// Resolve DNS records for a domain, or PTR for an IP.
pub fn lookup(raw: &str) -> DnsResult {
    let query = normalize(raw)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| DnsError::Network)?;
    rt.block_on(lookup_async(query))
}

async fn lookup_async(query: String) -> DnsResult {
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(2);
    opts.attempts = 1;
    opts.cache_size = 32;

    let mut builder = Resolver::builder_with_config(
        hickory_resolver::config::ResolverConfig::default(),
        TokioConnectionProvider::default(),
    );
    *builder.options_mut() = opts;
    let resolver = Arc::new(builder.build());

    let mut records = Vec::new();

    if let Ok(ip) = query.parse::<IpAddr>() {
        if let Ok(lookup) = resolver.reverse_lookup(ip).await {
            for name in lookup.iter() {
                records.push(DnsRecord {
                    type_name: "PTR".into(),
                    value: name.to_string().trim_end_matches('.').to_string(),
                });
            }
        }
    } else {
        let mut tasks = Vec::with_capacity(FORWARD_TYPES.len());
        for record_type in FORWARD_TYPES {
            let resolver = Arc::clone(&resolver);
            let q = query.clone();
            tasks.push(async move { lookup_type(resolver, q, record_type).await });
        }
        for batch in futures_util::future::join_all(tasks).await {
            records.extend(batch);
        }
        records.sort_by(|a, b| {
            a.type_name
                .cmp(&b.type_name)
                .then_with(|| a.value.cmp(&b.value))
        });
    }

    if records.is_empty() {
        return Err(DnsError::NoData);
    }

    let raw = records
        .iter()
        .map(|r| format!("{}\t{}", r.type_name, r.value))
        .collect::<Vec<_>>()
        .join("\n");

    Ok(DnsReport {
        target: query,
        records,
        raw,
    })
}

async fn lookup_type(
    resolver: Arc<Resolver<TokioConnectionProvider>>,
    query: String,
    record_type: RecordType,
) -> Vec<DnsRecord> {
    match resolver.lookup(query, record_type).await {
        Ok(lookup) => lookup
            .iter()
            .map(|data| DnsRecord {
                type_name: record_type.to_string(),
                value: data.to_string(),
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn normalize(raw: &str) -> Result<String, DnsError> {
    let q = raw.trim().trim_end_matches('.').to_lowercase();
    if q.is_empty() {
        return Err(DnsError::EmptyTarget);
    }
    if q.contains("://") || q.contains('/') || q.contains(char::is_whitespace) {
        return Err(DnsError::InvalidTarget);
    }
    if q.parse::<IpAddr>().is_ok() {
        return Ok(q);
    }
    if q.len() > 253 || !is_plausible_domain(&q) {
        return Err(DnsError::InvalidTarget);
    }
    Ok(q)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_domain() {
        assert_eq!(normalize(" Example.COM. ").unwrap(), "example.com");
    }

    #[test]
    fn reject_url() {
        assert_eq!(normalize("https://example.com"), Err(DnsError::InvalidTarget));
    }
}
