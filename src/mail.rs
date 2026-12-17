//! Mail Intel: MX path plus SPF / DKIM / DMARC policy surface.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::Duration;

use hickory_resolver::config::ResolverOpts;
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::Resolver;
use serde::Serialize;

const SPF_INCLUDE_DEPTH: usize = 3;
const DKIM_SELECTORS: &[&str] = &[
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "k2",
    "s1",
    "s2",
    "dkim",
    "mail",
    "smtp",
    "cm",
    "mandrill",
    "everlytickey1",
    "everlytickey2",
    "mxvault",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailError {
    EmptyTarget,
    InvalidTarget,
    Network,
    NoData,
}

#[derive(Debug, Clone)]
pub enum MailLog {
    ResolvingMx,
    MxFound { count: usize },
    ReadingSpf,
    SpfInclude { domain: String },
    ReadingDmarc,
    ProbingDkim { selector: String },
    DkimHit { selector: String },
    ReadingExtras,
    Analyzing,
    Complete,
}

#[derive(Debug, Clone)]
pub enum MailEvent {
    Log(MailLog),
    Finished(MailResult),
}

#[derive(Debug, Clone, Serialize)]
pub struct MxRecord {
    pub preference: u16,
    pub host: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SpfRecord {
    pub domain: String,
    pub raw: String,
    pub mechanisms: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DkimRecord {
    pub selector: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyRecord {
    pub name: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MailReport {
    pub target: String,
    pub mx: Vec<MxRecord>,
    pub spf: Vec<SpfRecord>,
    pub dkim: Vec<DkimRecord>,
    pub dmarc: Option<String>,
    pub extras: Vec<PolicyRecord>,
    pub findings: Vec<&'static str>,
    pub raw: String,
}

pub type MailResult = Result<MailReport, MailError>;

/// Collect mail routing and authentication records for a domain.
pub fn lookup(raw: &str, tx: &Sender<MailEvent>) -> MailResult {
    let target = normalize(raw)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| MailError::Network)?;
    rt.block_on(lookup_async(target, tx))
}

async fn lookup_async(target: String, tx: &Sender<MailEvent>) -> MailResult {
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(2);
    opts.attempts = 1;
    opts.cache_size = 64;

    let mut builder = Resolver::builder_with_config(
        hickory_resolver::config::ResolverConfig::default(),
        TokioConnectionProvider::default(),
    );
    *builder.options_mut() = opts;
    let resolver = Arc::new(builder.build());

    emit(tx, MailLog::ResolvingMx);
    let mx = lookup_mx(Arc::clone(&resolver), &target).await;
    emit(
        tx,
        MailLog::MxFound {
            count: mx.len(),
        },
    );

    emit(tx, MailLog::ReadingSpf);
    let spf = lookup_spf_tree(Arc::clone(&resolver), &target, tx).await;

    emit(tx, MailLog::ReadingDmarc);
    let dmarc = lookup_txt_joined(Arc::clone(&resolver), &format!("_dmarc.{target}"))
        .await
        .into_iter()
        .find(|t| t.to_ascii_lowercase().contains("v=dmarc1"));

    let mut dkim = Vec::new();
    for selector in DKIM_SELECTORS {
        emit(
            tx,
            MailLog::ProbingDkim {
                selector: (*selector).to_string(),
            },
        );
        let name = format!("{selector}._domainkey.{target}");
        let texts = lookup_txt_joined(Arc::clone(&resolver), &name).await;
        for raw in texts {
            if raw.to_ascii_lowercase().contains("v=dkim1") || raw.contains("p=") {
                emit(
                    tx,
                    MailLog::DkimHit {
                        selector: (*selector).to_string(),
                    },
                );
                dkim.push(DkimRecord {
                    selector: (*selector).to_string(),
                    raw,
                });
            }
        }
    }

    emit(tx, MailLog::ReadingExtras);
    let mut extras = Vec::new();
    for (label, host) in [
        ("MTA-STS", format!("_mta-sts.{target}")),
        ("TLS-RPT", format!("_smtp._tls.{target}")),
        ("BIMI", format!("default._bimi.{target}")),
    ] {
        if let Some(raw) = lookup_txt_joined(Arc::clone(&resolver), &host)
            .await
            .into_iter()
            .next()
        {
            extras.push(PolicyRecord {
                name: label.to_string(),
                raw,
            });
        }
    }

    if mx.is_empty() && spf.is_empty() && dkim.is_empty() && dmarc.is_none() && extras.is_empty() {
        return Err(MailError::NoData);
    }

    emit(tx, MailLog::Analyzing);
    let findings = build_findings(&mx, &spf, &dkim, dmarc.as_deref(), &extras);
    let raw = build_raw(&mx, &spf, &dkim, dmarc.as_deref(), &extras);
    emit(tx, MailLog::Complete);

    Ok(MailReport {
        target,
        mx,
        spf,
        dkim,
        dmarc,
        extras,
        findings,
        raw,
    })
}

fn emit(tx: &Sender<MailEvent>, log: MailLog) {
    let _ = tx.send(MailEvent::Log(log));
}

async fn lookup_mx(resolver: Arc<Resolver<TokioConnectionProvider>>, domain: &str) -> Vec<MxRecord> {
    let Ok(lookup) = resolver.mx_lookup(domain.to_string()).await else {
        return Vec::new();
    };
    let mut rows: Vec<_> = lookup
        .iter()
        .map(|mx| MxRecord {
            preference: mx.preference(),
            host: mx.exchange().to_string().trim_end_matches('.').to_string(),
        })
        .collect();
    rows.sort_by(|a, b| {
        a.preference
            .cmp(&b.preference)
            .then_with(|| a.host.cmp(&b.host))
    });
    rows
}

async fn lookup_spf_tree(
    resolver: Arc<Resolver<TokioConnectionProvider>>,
    domain: &str,
    tx: &Sender<MailEvent>,
) -> Vec<SpfRecord> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut queue = vec![(domain.to_string(), 0usize)];

    while let Some((current, depth)) = queue.pop() {
        if !seen.insert(current.clone()) {
            continue;
        }
        if depth > 0 {
            emit(
                tx,
                MailLog::SpfInclude {
                    domain: current.clone(),
                },
            );
        }
        let texts = lookup_txt_joined(Arc::clone(&resolver), &current).await;
        for raw in texts {
            let lower = raw.to_ascii_lowercase();
            if !lower.starts_with("v=spf1") {
                continue;
            }
            let mechanisms = split_spf_terms(&raw);
            if depth < SPF_INCLUDE_DEPTH {
                for term in &mechanisms {
                    if let Some(include) = term.strip_prefix("include:") {
                        queue.push((include.trim().to_string(), depth + 1));
                    }
                }
            }
            out.push(SpfRecord {
                domain: current.clone(),
                raw,
                mechanisms,
            });
        }
    }
    out
}

async fn lookup_txt_joined(
    resolver: Arc<Resolver<TokioConnectionProvider>>,
    name: &str,
) -> Vec<String> {
    match resolver.lookup(name.to_string(), RecordType::TXT).await {
        Ok(lookup) => lookup
            .iter()
            .filter_map(|rdata| {
                let text = rdata.to_string();
                let joined = text.replace("\" \"", "").replace('"', "");
                let trimmed = joined.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn split_spf_terms(raw: &str) -> Vec<String> {
    raw.split_whitespace()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn build_findings(
    mx: &[MxRecord],
    spf: &[SpfRecord],
    dkim: &[DkimRecord],
    dmarc: Option<&str>,
    extras: &[PolicyRecord],
) -> Vec<&'static str> {
    let mut findings = Vec::new();
    if mx.is_empty() {
        findings.push("Page.Mail.Finding.NoMx");
    } else {
        findings.push("Page.Mail.Finding.HasMx");
    }

    let root_spf = spf.first().map(|s| s.raw.to_ascii_lowercase());
    match root_spf.as_deref() {
        None => findings.push("Page.Mail.Finding.NoSpf"),
        Some(raw) if raw.contains("+all") => findings.push("Page.Mail.Finding.SpfPlusAll"),
        Some(raw) if raw.contains("~all") => findings.push("Page.Mail.Finding.SpfSoftFail"),
        Some(raw) if raw.contains("-all") => findings.push("Page.Mail.Finding.SpfHardFail"),
        Some(raw) if raw.contains("?all") => findings.push("Page.Mail.Finding.SpfNeutral"),
        Some(_) => findings.push("Page.Mail.Finding.SpfPresent"),
    }

    if dkim.is_empty() {
        findings.push("Page.Mail.Finding.NoDkim");
    } else {
        findings.push("Page.Mail.Finding.HasDkim");
    }

    match dmarc.map(|s| s.to_ascii_lowercase()) {
        None => findings.push("Page.Mail.Finding.NoDmarc"),
        Some(raw) if raw.contains("p=reject") => findings.push("Page.Mail.Finding.DmarcReject"),
        Some(raw) if raw.contains("p=quarantine") => {
            findings.push("Page.Mail.Finding.DmarcQuarantine")
        }
        Some(raw) if raw.contains("p=none") => findings.push("Page.Mail.Finding.DmarcNone"),
        Some(_) => findings.push("Page.Mail.Finding.DmarcPresent"),
    }

    if extras.iter().any(|e| e.name == "MTA-STS") {
        findings.push("Page.Mail.Finding.HasMtaSts");
    }
    if extras.iter().any(|e| e.name == "TLS-RPT") {
        findings.push("Page.Mail.Finding.HasTlsRpt");
    }
    findings
}

fn build_raw(
    mx: &[MxRecord],
    spf: &[SpfRecord],
    dkim: &[DkimRecord],
    dmarc: Option<&str>,
    extras: &[PolicyRecord],
) -> String {
    let mut lines = Vec::new();
    for row in mx {
        lines.push(format!("MX\t{}\t{}", row.preference, row.host));
    }
    for row in spf {
        lines.push(format!("SPF\t{}\t{}", row.domain, row.raw));
    }
    for row in dkim {
        lines.push(format!("DKIM\t{}\t{}", row.selector, row.raw));
    }
    if let Some(dmarc) = dmarc {
        lines.push(format!("DMARC\t{dmarc}"));
    }
    for row in extras {
        lines.push(format!("{}\t{}", row.name, row.raw));
    }
    lines.join("\n")
}

fn normalize(raw: &str) -> Result<String, MailError> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return Err(MailError::EmptyTarget);
    }
    if let Some(rest) = s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((user, host)) = s.split_once('@') {
        if !user.is_empty() {
            s = host.to_string();
        }
    }
    s = s.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() {
        return Err(MailError::EmptyTarget);
    }
    if s.parse::<IpAddr>().is_ok() || s.contains("://") || s.contains(char::is_whitespace) {
        return Err(MailError::InvalidTarget);
    }
    if s.len() > 253 || !is_plausible_domain(&s) {
        return Err(MailError::InvalidTarget);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_domain_and_email() {
        assert_eq!(normalize(" Example.COM. ").unwrap(), "example.com");
        assert_eq!(normalize("a@Example.COM").unwrap(), "example.com");
    }

    #[test]
    fn reject_ip() {
        assert_eq!(normalize("8.8.8.8"), Err(MailError::InvalidTarget));
    }

    #[test]
    fn spf_terms() {
        let terms = split_spf_terms("v=spf1 include:_spf.google.com -all");
        assert!(terms.iter().any(|t| t == "include:_spf.google.com"));
        assert!(terms.iter().any(|t| t == "-all"));
    }

    #[test]
    fn findings_cover_gaps() {
        let findings = build_findings(&[], &[], &[], None, &[]);
        assert!(findings.contains(&"Page.Mail.Finding.NoMx"));
        assert!(findings.contains(&"Page.Mail.Finding.NoSpf"));
        assert!(findings.contains(&"Page.Mail.Finding.NoDkim"));
        assert!(findings.contains(&"Page.Mail.Finding.NoDmarc"));
    }
}
