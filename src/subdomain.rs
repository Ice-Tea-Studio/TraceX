//! Subdomain discovery via Certificate Transparency (crt.sh), then DNS resolve.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, StreamExt};
use hickory_resolver::config::ResolverOpts;
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::Resolver;
use serde::{Deserialize, Serialize};

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
const RESOLVE_CONCURRENCY: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubdomainError {
    EmptyTarget,
    InvalidTarget,
    Network,
    NoData,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubdomainHit {
    pub host: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubdomainReport {
    pub target: String,
    pub hits: Vec<SubdomainHit>,
    pub raw: String,
}

pub type SubdomainResult = Result<SubdomainReport, SubdomainError>;

#[derive(Debug, Deserialize)]
struct CrtRow {
    name_value: Option<String>,
    common_name: Option<String>,
}

/// Discover subdomains from CT logs, then resolve A/AAAA where possible.
pub fn lookup(raw: &str) -> SubdomainResult {
    let apex = normalize(raw)?;
    let names = fetch_ct_names(&apex)?;
    if names.is_empty() {
        return Err(SubdomainError::NoData);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| SubdomainError::Network)?;
    let hits = rt.block_on(resolve_names(names));

    let raw = hits
        .iter()
        .map(|h| {
            if h.addresses.is_empty() {
                h.host.clone()
            } else {
                format!("{}\t{}", h.host, h.addresses.join(", "))
            }
        })
        .collect::<Vec<_>>()
        .join("\n");

    Ok(SubdomainReport {
        target: apex,
        hits,
        raw,
    })
}

fn fetch_ct_names(apex: &str) -> Result<Vec<String>, SubdomainError> {
    let url = format!("https://crt.sh/?q=%25.{}&output=json", apex);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .user_agent("TraceX/0.1 (developer recon GUI)")
        .build();

    let response = agent.get(&url).call().map_err(|_| SubdomainError::Network)?;
    if !(200..300).contains(&response.status()) {
        return Err(SubdomainError::Network);
    }

    let body = response
        .into_string()
        .map_err(|_| SubdomainError::Network)?;
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.starts_with('<') {
        return Err(SubdomainError::NoData);
    }

    let rows: Vec<CrtRow> = serde_json::from_str(trimmed).map_err(|_| SubdomainError::NoData)?;
    let mut set = BTreeSet::new();
    for row in rows {
        for candidate in [row.name_value, row.common_name].into_iter().flatten() {
            for part in candidate.split(|c| c == '\n' || c == ',' || c == ' ') {
                if let Some(host) = sanitize_host(part, apex) {
                    set.insert(host);
                }
            }
        }
    }
    Ok(set.into_iter().collect())
}

fn sanitize_host(raw: &str, apex: &str) -> Option<String> {
    let mut host = raw.trim().trim_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    if let Some(rest) = host.strip_prefix("*.") {
        host = rest.to_string();
    }
    if host == apex || host.ends_with(&format!(".{apex}")) {
        Some(host)
    } else {
        None
    }
}

async fn resolve_names(names: Vec<String>) -> Vec<SubdomainHit> {
    let mut opts = ResolverOpts::default();
    opts.timeout = RESOLVE_TIMEOUT;
    opts.attempts = 1;
    opts.cache_size = 64;

    let mut builder = Resolver::builder_with_config(
        hickory_resolver::config::ResolverConfig::default(),
        TokioConnectionProvider::default(),
    );
    *builder.options_mut() = opts;
    let resolver = Arc::new(builder.build());

    stream::iter(names)
        .map(|name| {
            let resolver = Arc::clone(&resolver);
            async move {
                let addresses = resolve_host(resolver, &name).await;
                SubdomainHit { host: name, addresses }
            }
        })
        .buffer_unordered(RESOLVE_CONCURRENCY)
        .collect()
        .await
}

async fn resolve_host(
    resolver: Arc<Resolver<TokioConnectionProvider>>,
    name: &str,
) -> Vec<String> {
    let mut addrs = BTreeSet::new();
    for record_type in [RecordType::A, RecordType::AAAA] {
        if let Ok(lookup) = resolver.lookup(name, record_type).await {
            for data in lookup.iter() {
                addrs.insert(data.to_string());
            }
        }
    }
    addrs.into_iter().collect()
}

fn normalize(raw: &str) -> Result<String, SubdomainError> {
    let mut q = raw.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Err(SubdomainError::EmptyTarget);
    }
    if let Some(rest) = q
        .strip_prefix("https://")
        .or_else(|| q.strip_prefix("http://"))
    {
        q = rest.split('/').next().unwrap_or(rest).to_string();
    }
    q = q.trim_end_matches('.').to_string();
    if q.contains(char::is_whitespace) || q.contains('/') || q.contains(':') {
        return Err(SubdomainError::InvalidTarget);
    }
    if q.parse::<std::net::IpAddr>().is_ok() {
        return Err(SubdomainError::InvalidTarget);
    }
    if q.len() > 253 || !is_plausible_domain(&q) || !q.contains('.') {
        return Err(SubdomainError::InvalidTarget);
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
        assert_eq!(normalize(" Example.COM ").unwrap(), "example.com");
    }

    #[test]
    fn reject_ip() {
        assert_eq!(normalize("1.1.1.1"), Err(SubdomainError::InvalidTarget));
    }

    #[test]
    fn sanitize_filters_apex_tree() {
        assert_eq!(
            sanitize_host("API.Example.COM", "example.com").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(sanitize_host("evil.com", "example.com"), None);
        assert_eq!(
            sanitize_host("*.cdn.example.com", "example.com").as_deref(),
            Some("cdn.example.com")
        );
    }
}
