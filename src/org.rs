//! Org Footprint: multi-source public presence map for a company name, domain, or org slug.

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
use serde_json::Value;

use crate::fingerprint;
use crate::org_catalog;
use crate::org_probe::{self, CatalogHit, CatalogProgress, ProbeOutcome};
use crate::tls;

const HTTP_TIMEOUT: Duration = Duration::from_secs(6);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const REPOS_CAP: usize = 100;
const MEMBERS_CAP: usize = 100;
const CT_HOSTS_CAP: usize = 200;
const SEARCH_ORGS_CAP: usize = 8;
const CONTACTS_CAP: usize = 100;
const PROVIDERS_CAP: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrgError {
    EmptyTarget,
    InvalidTarget,
    Network,
    RateLimited,
    NoData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryKind {
    Domain,
    GithubOrg,
    Name,
}

#[derive(Debug, Clone)]
pub enum OrgLog {
    Classified { kind_key: &'static str },
    SearchingGithub,
    GithubOrgHit { login: String },
    GithubOrgMiss,
    SearchingGitlab,
    GitlabHit { path: String },
    FetchingRepos { login: String },
    FetchingMembers { login: String },
    ProbingPackages { slug: String },
    ReadingWikipedia,
    ResolvingDomain { domain: String },
    ReadingRdap { domain: String },
    ReadingDns { domain: String },
    ReadingMail { domain: String },
    ReadingTls { domain: String },
    ReadingWeb { domain: String },
    ReadingSecurityTxt { domain: String },
    ReadingAsn { address: String },
    HarvestingCt { domain: String },
    CatalogStarted { total: usize },
    CatalogProgress { done: usize, total: usize },
    CatalogHit { id: String, done: usize, total: usize },
    CatalogFinished { total: usize, hits: usize },
    Analyzing,
    Complete {
        orgs: usize,
        domains: usize,
        contacts: usize,
        providers: usize,
        catalog_hits: usize,
    },
}

#[derive(Debug, Clone)]
pub enum OrgEvent {
    Log(OrgLog),
    Finished(OrgResult),
}

#[derive(Debug, Clone, Serialize)]
pub struct GithubOrgProfile {
    pub login: String,
    pub name: String,
    pub description: String,
    pub blog: String,
    pub location: String,
    pub email: String,
    pub html_url: String,
    pub public_repos: u64,
    pub followers: u64,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrgRepo {
    pub full_name: String,
    pub description: String,
    pub language: String,
    pub stars: u64,
    pub html_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrgMember {
    pub login: String,
    pub html_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GitlabGroup {
    pub path: String,
    pub name: String,
    pub description: String,
    pub web_url: String,
    pub visibility: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackagePresence {
    pub ecosystem: String,
    pub name: String,
    pub url: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WikiHit {
    pub title: String,
    pub extract: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContactHit {
    pub value: String,
    pub source_key: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderHit {
    pub name: String,
    pub category_key: &'static str,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebSurface {
    pub final_url: String,
    pub title: String,
    pub status: u16,
    pub server: String,
    pub cdn_waf: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsOrgBits {
    pub subject: String,
    pub organization: String,
    pub common_name: String,
    pub issuer: String,
    pub sans: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsnHit {
    pub address: String,
    pub asn: String,
    pub org: String,
    pub network: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainSurface {
    pub domain: String,
    pub registrant: String,
    pub name_servers: Vec<String>,
    pub mx: Vec<String>,
    pub addresses: Vec<String>,
    pub related_hosts: Vec<String>,
    pub spf_includes: Vec<String>,
    pub dmarc: String,
    pub dmarc_reports: Vec<String>,
    pub security_contacts: Vec<String>,
    pub web: Option<WebSurface>,
    pub tls: Option<TlsOrgBits>,
    pub asns: Vec<AsnHit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrgReport {
    pub query: String,
    pub kind: QueryKind,
    pub kind_key: &'static str,
    pub github: Vec<GithubOrgProfile>,
    pub gitlab: Vec<GitlabGroup>,
    pub repos: Vec<OrgRepo>,
    pub members: Vec<OrgMember>,
    pub packages: Vec<PackagePresence>,
    pub wiki: Option<WikiHit>,
    pub domains: Vec<DomainSurface>,
    pub contacts: Vec<ContactHit>,
    pub providers: Vec<ProviderHit>,
    pub catalog: Vec<CatalogHit>,
    pub catalog_total: usize,
    pub catalog_hits: usize,
    pub findings: Vec<&'static str>,
}

pub type OrgResult = Result<OrgReport, OrgError>;

/// Collect a multi-source public organization footprint.
pub fn lookup(raw: &str, tx: &Sender<OrgEvent>) -> OrgResult {
    let query = normalize_query(raw)?;
    let kind = classify_query(&query);
    let kind_key = kind_key(kind);
    emit(tx, OrgLog::Classified { kind_key });

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .user_agent("TraceX/0.1 (developer recon GUI)")
        .build();

    let mut github = Vec::new();
    let mut gitlab = Vec::new();
    let mut repos = Vec::new();
    let mut members = Vec::new();
    let mut packages = Vec::new();
    let mut domains = Vec::new();
    let mut contacts: Vec<ContactHit> = Vec::new();
    let mut providers: Vec<ProviderHit> = Vec::new();
    let mut seen_domains = BTreeSet::new();
    let mut slugs = BTreeSet::new();

    emit(tx, OrgLog::SearchingGithub);
    let candidates = github_candidates(kind, &query);
    for login in &candidates {
        slugs.insert(login.to_ascii_lowercase());
    }
    for login in candidates {
        match fetch_github_org(&agent, &login) {
            Ok(profile) => {
                emit(
                    tx,
                    OrgLog::GithubOrgHit {
                        login: profile.login.clone(),
                    },
                );
                if let Some(domain) = domain_from_url(&profile.blog) {
                    seen_domains.insert(domain);
                }
                push_contact(&mut contacts, &profile.email, "Page.Org.Source.GithubEmail");
                emit(
                    tx,
                    OrgLog::FetchingRepos {
                        login: profile.login.clone(),
                    },
                );
                if let Ok(list) = fetch_org_repos(&agent, &profile.login) {
                    repos.extend(list);
                }
                emit(
                    tx,
                    OrgLog::FetchingMembers {
                        login: profile.login.clone(),
                    },
                );
                if let Ok(list) = fetch_org_members(&agent, &profile.login) {
                    members.extend(list);
                }
                slugs.insert(profile.login.to_ascii_lowercase());
                github.push(profile);
            }
            Err(OrgError::RateLimited) => {
                if github.is_empty() && domains.is_empty() {
                    return Err(OrgError::RateLimited);
                }
                break;
            }
            Err(_) => {}
        }
    }
    if github.is_empty() {
        emit(tx, OrgLog::GithubOrgMiss);
    }

    if kind == QueryKind::Name && github.is_empty() {
        if let Ok(found) = search_github_orgs(&agent, &query) {
            for login in found {
                match fetch_github_org(&agent, &login) {
                    Ok(profile) => {
                        emit(
                            tx,
                            OrgLog::GithubOrgHit {
                                login: profile.login.clone(),
                            },
                        );
                        if let Some(domain) = domain_from_url(&profile.blog) {
                            seen_domains.insert(domain);
                        }
                        push_contact(&mut contacts, &profile.email, "Page.Org.Source.GithubEmail");
                        emit(
                            tx,
                            OrgLog::FetchingRepos {
                                login: profile.login.clone(),
                            },
                        );
                        if let Ok(list) = fetch_org_repos(&agent, &profile.login) {
                            repos.extend(list);
                        }
                        emit(
                            tx,
                            OrgLog::FetchingMembers {
                                login: profile.login.clone(),
                            },
                        );
                        if let Ok(list) = fetch_org_members(&agent, &profile.login) {
                            members.extend(list);
                        }
                        slugs.insert(profile.login.to_ascii_lowercase());
                        github.push(profile);
                    }
                    Err(OrgError::RateLimited) => break,
                    Err(_) => {}
                }
            }
        }
    }

    emit(tx, OrgLog::SearchingGitlab);
    let gitlab_q = match kind {
        QueryKind::Name => query.clone(),
        QueryKind::GithubOrg => strip_github_org(&query),
        QueryKind::Domain => strip_url_noise(&query)
            .split('.')
            .next()
            .unwrap_or("")
            .to_string(),
    };
    if !gitlab_q.is_empty() {
        if let Ok(groups) = search_gitlab_groups(&agent, &gitlab_q) {
            for group in groups {
                emit(
                    tx,
                    OrgLog::GitlabHit {
                        path: group.path.clone(),
                    },
                );
                if let Some(domain) = domain_from_url(&group.web_url) {
                    // gitlab.com itself is not the org domain — skip host platform.
                    if domain != "gitlab.com" {
                        seen_domains.insert(domain);
                    }
                }
                slugs.insert(group.path.to_ascii_lowercase());
                gitlab.push(group);
            }
        }
    }

    if kind == QueryKind::Domain {
        if let Some(domain) = extract_domain(&query) {
            seen_domains.insert(domain);
        }
    }

    for slug in slugs.iter().cloned().take(4) {
        emit(
            tx,
            OrgLog::ProbingPackages {
                slug: slug.clone(),
            },
        );
        packages.extend(probe_packages(&agent, &slug));
    }

    let wiki = if kind == QueryKind::Name || kind == QueryKind::GithubOrg {
        emit(tx, OrgLog::ReadingWikipedia);
        let title = if kind == QueryKind::GithubOrg {
            strip_github_org(&query)
        } else {
            query.clone()
        };
        fetch_wikipedia(&agent, &title)
    } else {
        None
    };

    let mut domain_list: Vec<String> = seen_domains.into_iter().collect();
    if let Some(primary) = extract_domain(&query) {
        if let Some(idx) = domain_list.iter().position(|d| d == &primary) {
            let item = domain_list.remove(idx);
            domain_list.insert(0, item);
        } else if kind == QueryKind::Domain {
            domain_list.insert(0, primary);
        }
    }
    domain_list.truncate(3);

    let slug_hint = slugs.iter().next().map(|s| s.as_str()).or_else(|| {
        github
            .first()
            .map(|g| g.login.as_str())
            .or_else(|| gitlab.first().map(|g| g.path.as_str()))
    });
    let seeds = org_probe::build_seeds(
        &query,
        domain_list.first().map(|s| s.as_str()),
        slug_hint,
    );
    let (cat_tx, cat_rx) = std::sync::mpsc::channel::<CatalogProgress>();
    let seeds_for_probe = seeds.clone();
    let probe_handle = std::thread::spawn(move || org_probe::probe_catalog(&seeds_for_probe, &cat_tx));

    // Deep enrich runs in parallel with catalog probes; drain probe logs opportunistically.
    let drain_catalog = |rx: &std::sync::mpsc::Receiver<CatalogProgress>, tx: &Sender<OrgEvent>| {
        while let Ok(progress) = rx.try_recv() {
            match progress {
                CatalogProgress::Started { total } => emit(tx, OrgLog::CatalogStarted { total }),
                CatalogProgress::Progress { done, total } => {
                    emit(tx, OrgLog::CatalogProgress { done, total })
                }
                CatalogProgress::Hit {
                    id,
                    done,
                    total,
                    ..
                } => emit(tx, OrgLog::CatalogHit { id, done, total }),
                CatalogProgress::Finished { total, hits } => {
                    emit(tx, OrgLog::CatalogFinished { total, hits })
                }
            }
        }
    };

    for domain in &domain_list {
        drain_catalog(&cat_rx, tx);
        emit(
            tx,
            OrgLog::ResolvingDomain {
                domain: domain.clone(),
            },
        );
        match enrich_domain(&agent, domain, tx, &mut contacts, &mut providers) {
            Ok(surface) => domains.push(surface),
            Err(_) => {
                if kind == QueryKind::Domain {
                    domains.push(DomainSurface {
                        domain: domain.clone(),
                        registrant: String::new(),
                        name_servers: Vec::new(),
                        mx: Vec::new(),
                        addresses: Vec::new(),
                        related_hosts: Vec::new(),
                        spf_includes: Vec::new(),
                        dmarc: String::new(),
                        dmarc_reports: Vec::new(),
                        security_contacts: Vec::new(),
                        web: None,
                        tls: None,
                        asns: Vec::new(),
                    });
                }
            }
        }
    }

    while let Ok(progress) = cat_rx.recv() {
        match progress {
            CatalogProgress::Started { total } => emit(tx, OrgLog::CatalogStarted { total }),
            CatalogProgress::Progress { done, total } => {
                emit(tx, OrgLog::CatalogProgress { done, total })
            }
            CatalogProgress::Hit {
                id,
                done,
                total,
                ..
            } => emit(tx, OrgLog::CatalogHit { id, done, total }),
            CatalogProgress::Finished { total, hits } => {
                emit(tx, OrgLog::CatalogFinished { total, hits })
            }
        }
    }
    let catalog = probe_handle.join().unwrap_or_default();
    let catalog_total = org_catalog::SOURCES.len();
    let catalog_hits = catalog
        .iter()
        .filter(|h| h.outcome == ProbeOutcome::Hit)
        .count();

    repos.sort_by(|a, b| b.stars.cmp(&a.stars).then_with(|| a.full_name.cmp(&b.full_name)));
    dedupe_by(&mut repos, |r| r.full_name.clone());
    if repos.len() > REPOS_CAP {
        repos.truncate(REPOS_CAP);
    }
    dedupe_by(&mut members, |m| m.login.clone());
    if members.len() > MEMBERS_CAP {
        members.truncate(MEMBERS_CAP);
    }
    dedupe_by(&mut packages, |p| format!("{}:{}", p.ecosystem, p.name));
    dedupe_by(&mut contacts, |c| c.value.to_ascii_lowercase());
    if contacts.len() > CONTACTS_CAP {
        contacts.truncate(CONTACTS_CAP);
    }
    dedupe_by(&mut providers, |p| {
        format!("{}:{}:{}", p.category_key, p.name, p.evidence)
    });
    if providers.len() > PROVIDERS_CAP {
        providers.truncate(PROVIDERS_CAP);
    }

    domains.retain(|d| {
        !d.registrant.is_empty()
            || !d.name_servers.is_empty()
            || !d.mx.is_empty()
            || !d.addresses.is_empty()
            || !d.related_hosts.is_empty()
            || d.web.is_some()
            || d.tls.is_some()
            || !d.asns.is_empty()
            || !d.security_contacts.is_empty()
            || !d.spf_includes.is_empty()
            || !d.dmarc.is_empty()
            || kind == QueryKind::Domain
    });

    if github.is_empty()
        && gitlab.is_empty()
        && domains.is_empty()
        && packages.is_empty()
        && wiki.is_none()
        && catalog_hits == 0
    {
        return Err(OrgError::NoData);
    }

    emit(tx, OrgLog::Analyzing);
    let findings = build_findings(
        &github,
        &gitlab,
        &repos,
        &members,
        &packages,
        &wiki,
        &domains,
        &contacts,
        &providers,
        catalog_hits,
        catalog_total,
    );
    emit(
        tx,
        OrgLog::Complete {
            orgs: github.len() + gitlab.len(),
            domains: domains.len(),
            contacts: contacts.len(),
            providers: providers.len(),
            catalog_hits,
        },
    );

    Ok(OrgReport {
        query,
        kind,
        kind_key,
        github,
        gitlab,
        repos,
        members,
        packages,
        wiki,
        domains,
        contacts,
        providers,
        catalog,
        catalog_total,
        catalog_hits,
        findings,
    })
}

fn emit(tx: &Sender<OrgEvent>, log: OrgLog) {
    let _ = tx.send(OrgEvent::Log(log));
}

fn kind_key(kind: QueryKind) -> &'static str {
    match kind {
        QueryKind::Domain => "Page.Org.Kind.Domain",
        QueryKind::GithubOrg => "Page.Org.Kind.GithubOrg",
        QueryKind::Name => "Page.Org.Kind.Name",
    }
}

fn normalize_query(raw: &str) -> Result<String, OrgError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OrgError::EmptyTarget);
    }
    if trimmed.len() > 200 {
        return Err(OrgError::InvalidTarget);
    }
    Ok(trimmed.to_string())
}

fn classify_query(query: &str) -> QueryKind {
    let lower = query.to_ascii_lowercase();
    if lower.contains("github.com/") {
        return QueryKind::GithubOrg;
    }
    if looks_like_domain(query) {
        return QueryKind::Domain;
    }
    if looks_like_org_slug(query) {
        return QueryKind::GithubOrg;
    }
    QueryKind::Name
}

fn looks_like_domain(value: &str) -> bool {
    let host = strip_url_noise(value);
    if host.contains(' ') || host.contains('@') || !host.contains('.') {
        return false;
    }
    let labels: Vec<_> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn looks_like_org_slug(value: &str) -> bool {
    let s = strip_github_org(value);
    if s.is_empty() || s.len() > 39 || s.contains('/') || s.contains(' ') || s.contains('.') {
        return false;
    }
    !value.contains('@')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn strip_url_noise(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for prefix in ["https://", "http://", "www."] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_string();
        }
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    s.trim_matches('.').to_string()
}

fn strip_github_org(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    for prefix in [
        "https://www.github.com/",
        "http://www.github.com/",
        "https://github.com/",
        "http://github.com/",
        "www.github.com/",
        "github.com/",
        "@",
    ] {
        let lower = s.to_ascii_lowercase();
        if lower.starts_with(prefix) {
            s = s[prefix.len()..].to_string();
            break;
        }
    }
    s = s.trim_matches('/').to_string();
    if let Some((first, _)) = s.split_once('/') {
        s = first.to_string();
    }
    s
}

fn extract_domain(raw: &str) -> Option<String> {
    let host = strip_url_noise(raw);
    if looks_like_domain(&host) {
        Some(host)
    } else {
        None
    }
}

fn domain_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    extract_domain(trimmed)
}

fn github_candidates(kind: QueryKind, query: &str) -> Vec<String> {
    match kind {
        QueryKind::GithubOrg => vec![strip_github_org(query)],
        QueryKind::Domain => {
            let host = strip_url_noise(query);
            let mut out = Vec::new();
            if let Some(label) = host.split('.').next() {
                if looks_like_org_slug(label) {
                    out.push(label.to_string());
                }
            }
            let compact = host.replace('.', "-");
            if looks_like_org_slug(&compact) && !out.iter().any(|s| s == &compact) {
                out.push(compact);
            }
            out
        }
        QueryKind::Name => Vec::new(),
    }
}

fn push_contact(out: &mut Vec<ContactHit>, value: &str, source_key: &'static str) {
    let v = value.trim();
    if v.is_empty() || !v.contains('@') {
        return;
    }
    let lower = v.to_ascii_lowercase();
    if out.iter().any(|c| c.value.eq_ignore_ascii_case(&lower)) {
        return;
    }
    out.push(ContactHit {
        value: lower,
        source_key,
    });
}

fn push_provider(
    out: &mut Vec<ProviderHit>,
    name: &str,
    category_key: &'static str,
    evidence: &str,
) {
    let name = name.trim();
    if name.is_empty() {
        return;
    }
    if out.iter().any(|p| {
        p.name.eq_ignore_ascii_case(name)
            && p.category_key == category_key
            && p.evidence == evidence
    }) {
        return;
    }
    out.push(ProviderHit {
        name: name.to_string(),
        category_key,
        evidence: evidence.to_string(),
    });
}

fn dedupe_by<T, F, K>(items: &mut Vec<T>, key_fn: F)
where
    F: Fn(&T) -> K,
    K: Ord,
{
    let mut seen = BTreeSet::new();
    items.retain(|item| seen.insert(key_fn(item)));
}

fn fetch_github_org(agent: &ureq::Agent, login: &str) -> Result<GithubOrgProfile, OrgError> {
    let url = format!("https://api.github.com/orgs/{login}");
    let value = get_github_json(agent, &url)?;
    let login = json_str(&value, &["login"]);
    if login.is_empty() {
        return Err(OrgError::NoData);
    }
    Ok(GithubOrgProfile {
        name: json_str(&value, &["name"]),
        description: json_str(&value, &["description"]),
        blog: json_str(&value, &["blog"]),
        location: json_str(&value, &["location"]),
        email: json_str(&value, &["email"]),
        html_url: json_str(&value, &["html_url"]),
        public_repos: value.get("public_repos").and_then(Value::as_u64).unwrap_or(0),
        followers: value.get("followers").and_then(Value::as_u64).unwrap_or(0),
        verified: value
            .get("is_verified")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        login,
    })
}

fn search_github_orgs(agent: &ureq::Agent, name: &str) -> Result<Vec<String>, OrgError> {
    let q = format!("{} type:org", name.trim());
    let url = format!(
        "https://api.github.com/search/users?q={}&per_page={SEARCH_ORGS_CAP}",
        urlencoding_minimal(&q)
    );
    let value = get_github_json(agent, &url)?;
    let Some(items) = value.get("items").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in items {
        let login = json_str(item, &["login"]);
        if !login.is_empty() {
            out.push(login);
        }
    }
    Ok(out)
}

fn fetch_org_repos(agent: &ureq::Agent, login: &str) -> Result<Vec<OrgRepo>, OrgError> {
    let url = format!(
        "https://api.github.com/orgs/{login}/repos?per_page={REPOS_CAP}&type=public&sort=updated"
    );
    let value = get_github_json(agent, &url)?;
    let Some(arr) = value.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in arr {
        let full_name = json_str(item, &["full_name"]);
        if full_name.is_empty() {
            continue;
        }
        out.push(OrgRepo {
            full_name,
            description: json_str(item, &["description"]),
            language: json_str(item, &["language"]),
            stars: item
                .get("stargazers_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            html_url: json_str(item, &["html_url"]),
        });
    }
    Ok(out)
}

fn fetch_org_members(agent: &ureq::Agent, login: &str) -> Result<Vec<OrgMember>, OrgError> {
    let url = format!("https://api.github.com/orgs/{login}/public_members?per_page={MEMBERS_CAP}");
    let value = get_github_json(agent, &url)?;
    let Some(arr) = value.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in arr {
        let login = json_str(item, &["login"]);
        if login.is_empty() {
            continue;
        }
        out.push(OrgMember {
            html_url: json_str(item, &["html_url"]),
            login,
        });
    }
    Ok(out)
}

fn search_gitlab_groups(agent: &ureq::Agent, query: &str) -> Result<Vec<GitlabGroup>, OrgError> {
    let url = format!(
        "https://gitlab.com/api/v4/groups?search={}&per_page=5",
        urlencoding_minimal(query)
    );
    let response = match agent.get(&url).call() {
        Ok(r) => r,
        Err(_) => return Ok(Vec::new()),
    };
    if !(200..300).contains(&response.status()) {
        return Ok(Vec::new());
    }
    let body = response.into_string().map_err(|_| OrgError::Network)?;
    let Ok(arr) = serde_json::from_str::<Vec<Value>>(&body) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in arr.into_iter().take(5) {
        let path = json_str(&item, &["full_path"]);
        let path = if path.is_empty() {
            json_str(&item, &["path"])
        } else {
            path
        };
        if path.is_empty() {
            continue;
        }
        out.push(GitlabGroup {
            name: json_str(&item, &["name"]),
            description: json_str(&item, &["description"]),
            web_url: json_str(&item, &["web_url"]),
            visibility: json_str(&item, &["visibility"]),
            path,
        });
    }
    Ok(out)
}

fn probe_packages(agent: &ureq::Agent, slug: &str) -> Vec<PackagePresence> {
    let mut out = Vec::new();

    // Docker Hub organization.
    let docker_url = format!("https://hub.docker.com/v2/orgs/{slug}/");
    if let Ok(value) = get_json_loose(agent, &docker_url) {
        let name = json_str(&value, &["orgname"]);
        if !name.is_empty() {
            out.push(PackagePresence {
                ecosystem: "Docker Hub".to_string(),
                name: name.clone(),
                url: format!("https://hub.docker.com/u/{name}"),
                detail: json_str(&value, &["full_description"])
                    .chars()
                    .take(160)
                    .collect(),
            });
        }
    }

    // crates.io user / team-like login.
    let crates_url = format!("https://crates.io/api/v1/users/{slug}");
    if let Ok(value) = get_json_loose(agent, &crates_url) {
        let user = value.get("user").cloned().unwrap_or(Value::Null);
        let login = json_str(&user, &["login"]);
        if !login.is_empty() {
            out.push(PackagePresence {
                ecosystem: "crates.io".to_string(),
                name: login.clone(),
                url: format!("https://crates.io/users/{login}"),
                detail: json_str(&user, &["name"]),
            });
        }
    }

    // npm scoped packages signal (search).
    let npm_url = format!(
        "https://registry.npmjs.org/-/v1/search?text=scope:{}&size=5",
        urlencoding_minimal(slug)
    );
    if let Ok(value) = get_json_loose(agent, &npm_url) {
        let total = value
            .pointer("/objects")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        if total > 0 {
            let names: Vec<String> = value
                .pointer("/objects")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|o| o.pointer("/package/name").and_then(Value::as_str))
                .map(|s| s.to_string())
                .take(5)
                .collect();
            out.push(PackagePresence {
                ecosystem: "npm".to_string(),
                name: format!("@{slug}"),
                url: format!("https://www.npmjs.com/org/{slug}"),
                detail: names.join(", "),
            });
        }
    }

    out
}

fn fetch_wikipedia(agent: &ureq::Agent, title: &str) -> Option<WikiHit> {
    let encoded = title.replace(' ', "_");
    let url = format!(
        "https://en.wikipedia.org/api/rest_v1/page/summary/{}",
        urlencoding_minimal(&encoded)
    );
    let value = get_json_loose(agent, &url).ok()?;
    let kind = json_str(&value, &["type"]);
    if kind == "disambiguation" || kind == "https://mediawiki.org/wiki/HyperSwitch/errors/not_found"
    {
        // Fall back to opensearch.
        return wikipedia_search(agent, title);
    }
    let page_title = json_str(&value, &["title"]);
    let extract = json_str(&value, &["extract"]);
    let page_url = value
        .pointer("/content_urls/desktop/page")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if page_title.is_empty() || extract.is_empty() {
        return wikipedia_search(agent, title);
    }
    Some(WikiHit {
        title: page_title,
        extract: extract.chars().take(400).collect(),
        url: page_url,
    })
}

fn wikipedia_search(agent: &ureq::Agent, title: &str) -> Option<WikiHit> {
    let url = format!(
        "https://en.wikipedia.org/w/api.php?action=opensearch&limit=1&namespace=0&format=json&search={}",
        urlencoding_minimal(title)
    );
    let response = agent.get(&url).call().ok()?;
    if !(200..300).contains(&response.status()) {
        return None;
    }
    let body = response.into_string().ok()?;
    let value: Value = serde_json::from_str(&body).ok()?;
    let name = value
        .get(1)
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)?
        .to_string();
    let page_url = value
        .get(3)
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if name.is_empty() {
        return None;
    }
    // Pull summary for the matched title.
    let encoded = name.replace(' ', "_");
    let summary_url = format!(
        "https://en.wikipedia.org/api/rest_v1/page/summary/{}",
        urlencoding_minimal(&encoded)
    );
    let summary = get_json_loose(agent, &summary_url).ok()?;
    let extract = json_str(&summary, &["extract"]);
    Some(WikiHit {
        title: name,
        extract: extract.chars().take(400).collect(),
        url: page_url,
    })
}

fn enrich_domain(
    agent: &ureq::Agent,
    domain: &str,
    tx: &Sender<OrgEvent>,
    contacts: &mut Vec<ContactHit>,
    providers: &mut Vec<ProviderHit>,
) -> Result<DomainSurface, OrgError> {
    emit(
        tx,
        OrgLog::ReadingRdap {
            domain: domain.to_string(),
        },
    );
    let (registrant, name_servers, rdap_emails) = rdap_bits(agent, domain);
    for email in rdap_emails {
        push_contact(contacts, &email, "Page.Org.Source.Rdap");
    }

    emit(
        tx,
        OrgLog::ReadingDns {
            domain: domain.to_string(),
        },
    );
    let (mx, addresses, dns_ns, txts) = dns_bits(domain);
    let mut ns = name_servers;
    for item in dns_ns {
        if !ns.iter().any(|n| n.eq_ignore_ascii_case(&item)) {
            ns.push(item);
        }
    }

    emit(
        tx,
        OrgLog::ReadingMail {
            domain: domain.to_string(),
        },
    );
    let spf_raw = txts
        .iter()
        .find(|t| t.to_ascii_lowercase().starts_with("v=spf1"))
        .cloned()
        .unwrap_or_default();
    let spf_includes = parse_spf_includes(&spf_raw);
    let dmarc = lookup_txt_sync(&format!("_dmarc.{domain}"))
        .into_iter()
        .find(|t| t.to_ascii_lowercase().contains("v=dmarc1"))
        .unwrap_or_default();
    let dmarc_reports = parse_dmarc_reports(&dmarc);
    for email in &dmarc_reports {
        push_contact(contacts, email, "Page.Org.Source.Dmarc");
    }
    for host in &mx {
        if let Some(name) = classify_mail_provider(host) {
            push_provider(providers, name, "Page.Org.Provider.Mail", host);
        }
    }
    for include in &spf_includes {
        if let Some(name) = classify_spf_vendor(include) {
            push_provider(providers, name, "Page.Org.Provider.Mail", include);
        }
    }
    for host in &ns {
        if let Some(name) = classify_dns_provider(host) {
            push_provider(providers, name, "Page.Org.Provider.Dns", host);
        }
    }

    emit(
        tx,
        OrgLog::ReadingTls {
            domain: domain.to_string(),
        },
    );
    let tls_bits = match tls::lookup(domain) {
        Ok(report) => parse_tls_org(&report),
        Err(_) => None,
    };
    if let Some(tls) = tls_bits.as_ref() {
        if !tls.organization.is_empty() {
            // Organization string is not an email — skip contact push.
        }
    }

    emit(
        tx,
        OrgLog::ReadingWeb {
            domain: domain.to_string(),
        },
    );
    let web = match fingerprint::lookup(domain) {
        Ok(fp) => {
            for hint in &fp.cdn_waf {
                push_provider(providers, hint, "Page.Org.Provider.Cdn", &fp.final_url);
            }
            Some(WebSurface {
                final_url: fp.final_url,
                title: fp.title.unwrap_or_default(),
                status: fp.status,
                server: fp.server.unwrap_or_default(),
                cdn_waf: fp.cdn_waf,
            })
        }
        Err(_) => None,
    };

    emit(
        tx,
        OrgLog::ReadingSecurityTxt {
            domain: domain.to_string(),
        },
    );
    let security_contacts = fetch_security_txt(agent, domain);
    for line in &security_contacts {
        if let Some(email) = extract_email_from_line(line) {
            push_contact(contacts, &email, "Page.Org.Source.SecurityTxt");
        }
    }

    let mut asns = Vec::new();
    for addr in addresses.iter().take(2) {
        emit(
            tx,
            OrgLog::ReadingAsn {
                address: addr.clone(),
            },
        );
        if let Some(hit) = fetch_asn_for_ip(agent, addr) {
            if !hit.org.is_empty() {
                push_provider(
                    providers,
                    &hit.org,
                    "Page.Org.Provider.Hosting",
                    &hit.asn,
                );
            }
            asns.push(hit);
        }
    }

    emit(
        tx,
        OrgLog::HarvestingCt {
            domain: domain.to_string(),
        },
    );
    let related_hosts = ct_related_hosts(agent, domain).unwrap_or_default();

    if registrant.is_empty()
        && ns.is_empty()
        && mx.is_empty()
        && addresses.is_empty()
        && related_hosts.is_empty()
        && web.is_none()
        && tls_bits.is_none()
        && asns.is_empty()
        && security_contacts.is_empty()
        && spf_includes.is_empty()
        && dmarc.is_empty()
    {
        return Err(OrgError::NoData);
    }

    Ok(DomainSurface {
        domain: domain.to_string(),
        registrant,
        name_servers: ns,
        mx,
        addresses,
        related_hosts,
        spf_includes,
        dmarc,
        dmarc_reports,
        security_contacts,
        web,
        tls: tls_bits,
        asns,
    })
}

fn parse_tls_org(report: &tls::TlsReport) -> Option<TlsOrgBits> {
    let leaf = report.sections.first()?;
    let subject = leaf
        .rows
        .iter()
        .find(|(k, _)| *k == "Page.Tls.Field.Subject")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let issuer = leaf
        .rows
        .iter()
        .find(|(k, _)| *k == "Page.Tls.Field.Issuer")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let san_raw = leaf
        .rows
        .iter()
        .find(|(k, _)| *k == "Page.Tls.Field.San")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let sans = if san_raw.is_empty() {
        Vec::new()
    } else {
        san_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .take(30)
            .collect()
    };
    let organization = dn_attr(&subject, "O").unwrap_or_default();
    let common_name = dn_attr(&subject, "CN").unwrap_or_default();
    if subject.is_empty() && sans.is_empty() {
        return None;
    }
    Some(TlsOrgBits {
        subject,
        organization,
        common_name,
        issuer,
        sans,
    })
}

fn dn_attr(dn: &str, key: &str) -> Option<String> {
    // x509-parser formats like: CN=example.com + O=Example Inc + ...
    for part in dn.split(|c| c == ',' || c == '+') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(key) {
            let v = v.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn fetch_security_txt(agent: &ureq::Agent, domain: &str) -> Vec<String> {
    let urls = [
        format!("https://{domain}/.well-known/security.txt"),
        format!("https://{domain}/security.txt"),
    ];
    for url in urls {
        let Ok(response) = agent.get(&url).call() else {
            continue;
        };
        if !(200..300).contains(&response.status()) {
            continue;
        }
        let Ok(body) = response.into_string() else {
            continue;
        };
        if body.trim().is_empty() || body.trim_start().starts_with('<') {
            continue;
        }
        let mut out = Vec::new();
        for line in body.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("contact:")
                || lower.starts_with("encryption:")
                || lower.starts_with("acknowledgments:")
                || lower.starts_with("policy:")
                || lower.starts_with("hiring:")
                || lower.starts_with("expires:")
            {
                out.push(line.to_string());
            }
            if out.len() >= 20 {
                break;
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    Vec::new()
}

fn extract_email_from_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("contact:")
        .or_else(|| lower.strip_prefix("encryption:"))
        .unwrap_or(line)
        .trim();
    let rest = rest.strip_prefix("mailto:").unwrap_or(rest).trim();
    if rest.contains('@') && !rest.contains(' ') {
        return Some(rest.to_string());
    }
    // Fallback: first email-looking token.
    for token in rest.split(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == ',') {
        let t = token.trim().trim_start_matches("mailto:");
        if t.contains('@') && t.contains('.') {
            return Some(t.to_string());
        }
    }
    None
}

fn fetch_asn_for_ip(agent: &ureq::Agent, address: &str) -> Option<AsnHit> {
    // Prefer BGPView for compact ASN + org.
    let url = format!("https://api.bgpview.io/ip/{address}");
    if let Ok(value) = get_json_loose(agent, &url) {
        let data = value.get("data")?;
        let prefixes = data.get("prefixes")?.as_array()?;
        let prefix = prefixes.first()?;
        let asn = prefix
            .pointer("/asn/asn")
            .and_then(Value::as_u64)
            .map(|n| format!("AS{n}"))
            .unwrap_or_default();
        let org = prefix
            .pointer("/asn/name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let org = if org.is_empty() {
            prefix
                .pointer("/asn/description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        } else {
            org
        };
        let network = prefix
            .get("prefix")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !asn.is_empty() || !org.is_empty() {
            return Some(AsnHit {
                address: address.to_string(),
                asn,
                org,
                network,
            });
        }
    }

    // RDAP fallback.
    let url = format!("https://rdap.org/ip/{address}");
    let value = get_json_loose(agent, &url).ok()?;
    let network = json_str(&value, &["handle"]);
    let name = json_str(&value, &["name"]);
    let mut asn = String::new();
    if let Some(arr) = value.get("entities").and_then(Value::as_array) {
        for entity in arr {
            let handle = json_str(entity, &["handle"]);
            if handle.to_ascii_uppercase().starts_with("AS") {
                asn = handle;
                break;
            }
        }
    }
    if asn.is_empty() && name.is_empty() {
        return None;
    }
    Some(AsnHit {
        address: address.to_string(),
        asn,
        org: name,
        network,
    })
}

fn rdap_bits(agent: &ureq::Agent, domain: &str) -> (String, Vec<String>, Vec<String>) {
    let tld = domain.rsplit('.').next().unwrap_or("");
    let urls = [
        format!("https://rdap.nic.{tld}/domain/{domain}"),
        format!("https://rdap.verisign.com/{tld}/v1/domain/{domain}"),
        format!("https://rdap.org/domain/{domain}"),
    ];
    for url in urls {
        let Ok(response) = agent.get(&url).call() else {
            continue;
        };
        if !(200..300).contains(&response.status()) {
            continue;
        }
        let Ok(body) = response.into_string() else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&body) else {
            continue;
        };
        let (registrant, emails) = rdap_registrant_and_emails(&value);
        let mut ns = Vec::new();
        if let Some(arr) = value.get("nameservers").and_then(Value::as_array) {
            for item in arr {
                let name = json_str(item, &["ldhName"]);
                if !name.is_empty() {
                    ns.push(name.trim_end_matches('.').to_ascii_lowercase());
                }
            }
        }
        return (registrant, ns, emails);
    }
    (String::new(), Vec::new(), Vec::new())
}

fn rdap_registrant_and_emails(value: &Value) -> (String, Vec<String>) {
    let mut registrant = String::new();
    let mut emails = Vec::new();
    let Some(entities) = value.get("entities").and_then(Value::as_array) else {
        return (registrant, emails);
    };
    for entity in entities {
        let (name, org, email) = vcard_bits(entity);
        if !email.is_empty() {
            emails.push(email);
        }
        let roles = entity
            .get("roles")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let is_registrant = roles.iter().any(|r| {
            r.as_str()
                .map(|s| s.eq_ignore_ascii_case("registrant"))
                .unwrap_or(false)
        });
        if is_registrant && registrant.is_empty() {
            registrant = if !org.is_empty() { org } else { name };
        }
        // Nested entities.
        if let Some(nested) = entity.get("entities").and_then(Value::as_array) {
            for child in nested {
                let (_, _, email) = vcard_bits(child);
                if !email.is_empty() {
                    emails.push(email);
                }
            }
        }
    }
    (registrant, emails)
}

fn vcard_bits(entity: &Value) -> (String, String, String) {
    let mut name = String::new();
    let mut org = String::new();
    let mut email = String::new();
    let Some(vcard) = entity.pointer("/vcardArray/1").and_then(Value::as_array) else {
        return (name, org, email);
    };
    for entry in vcard {
        let Some(arr) = entry.as_array() else {
            continue;
        };
        if arr.len() < 4 {
            continue;
        }
        let Some(key) = arr[0].as_str() else {
            continue;
        };
        let value = &arr[3];
        match key {
            "fn" => name = value.as_str().unwrap_or("").to_string(),
            "org" => {
                org = match value {
                    Value::String(s) => s.clone(),
                    Value::Array(a) => a
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" "),
                    _ => String::new(),
                };
            }
            "email" => email = value.as_str().unwrap_or("").to_string(),
            _ => {}
        }
    }
    (name, org, email)
}

fn dns_bits(domain: &str) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
    };
    rt.block_on(async {
        let resolver = build_resolver();
        let mx = lookup_strings(Arc::clone(&resolver), domain, RecordType::MX).await;
        let ns = lookup_strings(Arc::clone(&resolver), domain, RecordType::NS).await;
        let mut addresses = lookup_strings(Arc::clone(&resolver), domain, RecordType::A).await;
        addresses.extend(lookup_strings(Arc::clone(&resolver), domain, RecordType::AAAA).await);
        let txt = lookup_strings(resolver, domain, RecordType::TXT).await;
        (mx, addresses, ns, txt)
    })
}

fn lookup_txt_sync(name: &str) -> Vec<String> {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return Vec::new(),
    };
    rt.block_on(async {
        let resolver = build_resolver();
        lookup_strings(resolver, name, RecordType::TXT).await
    })
}

fn build_resolver() -> Arc<Resolver<TokioConnectionProvider>> {
    let mut opts = ResolverOpts::default();
    opts.timeout = DNS_TIMEOUT;
    opts.attempts = 1;
    opts.cache_size = 32;
    let mut builder = Resolver::builder_with_config(
        hickory_resolver::config::ResolverConfig::default(),
        TokioConnectionProvider::default(),
    );
    *builder.options_mut() = opts;
    Arc::new(builder.build())
}

async fn lookup_strings(
    resolver: Arc<Resolver<TokioConnectionProvider>>,
    name: &str,
    rtype: RecordType,
) -> Vec<String> {
    let Ok(response) = resolver.lookup(name, rtype).await else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for record in response.iter() {
        let text = record.to_string();
        let cleaned = text.trim().trim_end_matches('.').to_string();
        if cleaned.is_empty() {
            continue;
        }
        if rtype == RecordType::MX {
            let host = cleaned
                .split_whitespace()
                .last()
                .unwrap_or(&cleaned)
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !host.is_empty() {
                out.push(host);
            }
        } else if rtype == RecordType::A || rtype == RecordType::AAAA {
            if cleaned.parse::<IpAddr>().is_ok() {
                out.push(cleaned);
            }
        } else if rtype == RecordType::TXT {
            let t = cleaned.trim_matches('"').to_string();
            if !t.is_empty() {
                out.push(t);
            }
        } else {
            out.push(cleaned.to_ascii_lowercase());
        }
    }
    out.sort();
    out.dedup();
    out
}

fn parse_spf_includes(spf: &str) -> Vec<String> {
    let mut out = Vec::new();
    for term in spf.split_whitespace() {
        let lower = term.to_ascii_lowercase();
        for prefix in ["include:", "redirect="] {
            if let Some(rest) = lower.strip_prefix(prefix) {
                if !rest.is_empty() {
                    out.push(rest.to_string());
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn parse_dmarc_reports(dmarc: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in dmarc.split(';') {
        let part = part.trim();
        let lower = part.to_ascii_lowercase();
        for key in ["rua=", "ruf="] {
            if let Some(rest) = lower.strip_prefix(key) {
                for item in rest.split(',') {
                    let item = item.trim().trim_start_matches("mailto:");
                    if item.contains('@') {
                        out.push(item.to_string());
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn classify_mail_provider(mx: &str) -> Option<&'static str> {
    let h = mx.to_ascii_lowercase();
    if h.contains("google") || h.contains("googlemail") || h.contains("aspmx") {
        return Some("Google Workspace");
    }
    if h.contains("outlook") || h.contains("protection.outlook") || h.contains("mail.protection") {
        return Some("Microsoft 365");
    }
    if h.contains("pphosted") || h.contains("proofpoint") {
        return Some("Proofpoint");
    }
    if h.contains("mimecast") {
        return Some("Mimecast");
    }
    if h.contains("mailgun") {
        return Some("Mailgun");
    }
    if h.contains("amazonses") || h.contains("amazonaws") {
        return Some("Amazon SES");
    }
    if h.contains("zoho") {
        return Some("Zoho Mail");
    }
    if h.contains("protonmail") || h.contains("proton.me") {
        return Some("Proton Mail");
    }
    if h.contains("fastmail") {
        return Some("Fastmail");
    }
    None
}

fn classify_spf_vendor(include: &str) -> Option<&'static str> {
    let h = include.to_ascii_lowercase();
    if h.contains("google") {
        return Some("Google Workspace");
    }
    if h.contains("spf.protection.outlook") || h.contains("microsoft") {
        return Some("Microsoft 365");
    }
    if h.contains("sendgrid") {
        return Some("SendGrid");
    }
    if h.contains("mailgun") {
        return Some("Mailgun");
    }
    if h.contains("amazonses") || h.contains("aws") {
        return Some("Amazon SES");
    }
    if h.contains("mandrill") {
        return Some("Mandrill");
    }
    if h.contains("sparkpost") {
        return Some("SparkPost");
    }
    if h.contains("zendesk") {
        return Some("Zendesk");
    }
    if h.contains("salesforce") || h.contains("_spf.salesforce") {
        return Some("Salesforce");
    }
    None
}

fn classify_dns_provider(ns: &str) -> Option<&'static str> {
    let h = ns.to_ascii_lowercase();
    if h.contains("cloudflare") {
        return Some("Cloudflare");
    }
    if h.contains("awsdns") || h.contains("amazonaws") {
        return Some("Amazon Route 53");
    }
    if h.contains("domaincontrol") || h.contains("godaddy") {
        return Some("GoDaddy");
    }
    if h.contains("googledomains") || h.contains("google.com") {
        return Some("Google Domains / Cloud DNS");
    }
    if h.contains("azure-dns") {
        return Some("Azure DNS");
    }
    if h.contains("nsone") || h.contains("ns1") {
        return Some("NS1");
    }
    if h.contains("ultradns") {
        return Some("UltraDNS");
    }
    if h.contains("dnsimple") {
        return Some("DNSimple");
    }
    None
}

fn ct_related_hosts(agent: &ureq::Agent, apex: &str) -> Result<Vec<String>, OrgError> {
    let url = format!("https://crt.sh/?q=%25.{}&output=json", apex);
    let response = agent.get(&url).call().map_err(|_| OrgError::Network)?;
    if !(200..300).contains(&response.status()) {
        return Err(OrgError::Network);
    }
    let body = response.into_string().map_err(|_| OrgError::Network)?;
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.starts_with('<') {
        return Ok(Vec::new());
    }
    let rows: Vec<Value> = serde_json::from_str(trimmed).map_err(|_| OrgError::NoData)?;
    let mut set = BTreeSet::new();
    for row in rows {
        for key in ["name_value", "common_name"] {
            if let Some(candidate) = row.get(key).and_then(Value::as_str) {
                for part in candidate.split(|c| c == '\n' || c == ',' || c == ' ') {
                    if let Some(host) = sanitize_ct_host(part, apex) {
                        set.insert(host);
                    }
                }
            }
        }
        if set.len() >= CT_HOSTS_CAP {
            break;
        }
    }
    Ok(set.into_iter().take(CT_HOSTS_CAP).collect())
}

fn sanitize_ct_host(raw: &str, apex: &str) -> Option<String> {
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

fn get_github_json(agent: &ureq::Agent, url: &str) -> Result<Value, OrgError> {
    let req = agent
        .get(url)
        .set("Accept", "application/vnd.github+json")
        .set("X-GitHub-Api-Version", "2022-11-28");
    let response = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(403, _)) => return Err(OrgError::RateLimited),
        Err(ureq::Error::Status(404, _)) => return Err(OrgError::NoData),
        Err(_) => return Err(OrgError::Network),
    };
    if response.status() == 403 {
        return Err(OrgError::RateLimited);
    }
    if response.status() == 404 {
        return Err(OrgError::NoData);
    }
    if !(200..300).contains(&response.status()) {
        return Err(OrgError::Network);
    }
    let body = response.into_string().map_err(|_| OrgError::Network)?;
    serde_json::from_str(&body).map_err(|_| OrgError::NoData)
}

fn get_json_loose(agent: &ureq::Agent, url: &str) -> Result<Value, OrgError> {
    let response = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(404, _)) => return Err(OrgError::NoData),
        Err(_) => return Err(OrgError::Network),
    };
    if response.status() == 404 {
        return Err(OrgError::NoData);
    }
    if !(200..300).contains(&response.status()) {
        return Err(OrgError::Network);
    }
    let body = response.into_string().map_err(|_| OrgError::Network)?;
    serde_json::from_str(&body).map_err(|_| OrgError::NoData)
}

fn json_str(value: &Value, path: &[&str]) -> String {
    let mut cur = value;
    for key in path {
        match cur.get(*key) {
            Some(next) => cur = next,
            None => return String::new(),
        }
    }
    match cur {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string().trim_matches('"').to_string(),
    }
}

fn urlencoding_minimal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn build_findings(
    github: &[GithubOrgProfile],
    gitlab: &[GitlabGroup],
    repos: &[OrgRepo],
    members: &[OrgMember],
    packages: &[PackagePresence],
    wiki: &Option<WikiHit>,
    domains: &[DomainSurface],
    contacts: &[ContactHit],
    providers: &[ProviderHit],
    catalog_hits: usize,
    catalog_total: usize,
) -> Vec<&'static str> {
    let mut out = Vec::new();
    if catalog_total > 0 {
        if catalog_hits == 0 {
            out.push("Page.Org.Finding.NoCatalogHits");
        } else {
            out.push("Page.Org.Finding.HasCatalogHits");
        }
    }
    if github.is_empty() {
        out.push("Page.Org.Finding.NoGithub");
    } else {
        out.push("Page.Org.Finding.HasGithub");
        if github.iter().any(|g| g.verified) {
            out.push("Page.Org.Finding.VerifiedOrg");
        }
    }
    if !gitlab.is_empty() {
        out.push("Page.Org.Finding.HasGitlab");
    }
    if !packages.is_empty() {
        out.push("Page.Org.Finding.HasPackages");
    }
    if wiki.is_some() {
        out.push("Page.Org.Finding.HasWiki");
    }
    if repos.is_empty() {
        out.push("Page.Org.Finding.NoRepos");
    } else {
        out.push("Page.Org.Finding.HasRepos");
    }
    if members.is_empty() {
        out.push("Page.Org.Finding.NoPublicMembers");
    } else {
        out.push("Page.Org.Finding.HasPublicMembers");
    }
    if domains.is_empty() {
        out.push("Page.Org.Finding.NoDomain");
    } else {
        out.push("Page.Org.Finding.HasDomain");
        if domains.iter().any(|d| !d.related_hosts.is_empty()) {
            out.push("Page.Org.Finding.HasCtHosts");
        }
        if domains.iter().any(|d| !d.registrant.is_empty()) {
            out.push("Page.Org.Finding.HasRegistrant");
        }
        if domains.iter().any(|d| d.tls.is_some()) {
            out.push("Page.Org.Finding.HasTls");
        }
        if domains.iter().any(|d| d.web.is_some()) {
            out.push("Page.Org.Finding.HasWeb");
        }
        if domains.iter().any(|d| !d.security_contacts.is_empty()) {
            out.push("Page.Org.Finding.HasSecurityTxt");
        }
        if domains.iter().any(|d| !d.asns.is_empty()) {
            out.push("Page.Org.Finding.HasAsn");
        }
    }
    if !contacts.is_empty() {
        out.push("Page.Org.Finding.HasContacts");
    }
    if !providers.is_empty() {
        out.push("Page.Org.Finding.HasProviders");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_domain_org_name() {
        assert_eq!(classify_query("example.com"), QueryKind::Domain);
        assert_eq!(
            classify_query("https://github.com/kubernetes"),
            QueryKind::GithubOrg
        );
        assert_eq!(classify_query("kubernetes"), QueryKind::GithubOrg);
        assert_eq!(classify_query("Acme Security Labs"), QueryKind::Name);
    }

    #[test]
    fn extract_and_slug() {
        assert_eq!(
            extract_domain("https://www.Example.COM/path").as_deref(),
            Some("example.com")
        );
        assert_eq!(strip_github_org("https://github.com/foo/bar"), "foo");
        assert!(domain_from_url("https://stripe.com").is_some());
    }

    #[test]
    fn sanitize_ct() {
        assert_eq!(
            sanitize_ct_host("*.api.example.com", "example.com").as_deref(),
            Some("api.example.com")
        );
        assert!(sanitize_ct_host("other.com", "example.com").is_none());
    }

    #[test]
    fn providers_and_mail() {
        assert_eq!(
            classify_mail_provider("aspmx.l.google.com"),
            Some("Google Workspace")
        );
        assert_eq!(
            classify_dns_provider("ns1.cloudflare.com"),
            Some("Cloudflare")
        );
        assert_eq!(
            parse_spf_includes("v=spf1 include:_spf.google.com -all"),
            vec!["_spf.google.com".to_string()]
        );
        assert_eq!(
            parse_dmarc_reports("v=DMARC1; p=none; rua=mailto:d@a.com"),
            vec!["d@a.com".to_string()]
        );
        assert_eq!(
            extract_email_from_line("Contact: mailto:sec@example.com").as_deref(),
            Some("sec@example.com")
        );
    }

    #[test]
    fn dn_attr_parses_o_and_cn() {
        let dn = "CN=www.example.com + O=Example Inc + C=US";
        assert_eq!(dn_attr(dn, "O").as_deref(), Some("Example Inc"));
        assert_eq!(dn_attr(dn, "CN").as_deref(), Some("www.example.com"));
    }
}
