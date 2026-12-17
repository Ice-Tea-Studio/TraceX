//! Identity Pivot: expand an email / name / GitHub login into related accounts and repos.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

const HTTP_TIMEOUT: Duration = Duration::from_secs(12);
const DEFAULT_HIT_CAP: usize = 100;
const HIT_CAP_MAX: usize = 300;
const ACCOUNT_ENRICH_MAX: usize = 8;
const REPOS_PER_USER: usize = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdPivotError {
    EmptyTarget,
    InvalidTarget,
    InvalidLimit,
    Network,
    RateLimited,
    NoData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryKind {
    Email,
    Username,
    Name,
}

#[derive(Debug, Clone)]
pub enum IdPivotLog {
    Classified { kind_key: &'static str },
    SearchingCommits,
    CommitPage { page: u32, have: usize, max: usize },
    CommitDone { count: usize },
    CommitTruncated { count: usize },
    ResolvingUser { login: String },
    UserFound { login: String },
    UserMissing { login: String },
    FetchingRepos { login: String },
    FetchingOrgs { login: String },
    Analyzing,
    Complete {
        accounts: usize,
        repos: usize,
        orgs: usize,
    },
}

#[derive(Debug, Clone)]
pub enum IdPivotEvent {
    Log(IdPivotLog),
    Finished(IdPivotResult),
}

#[derive(Debug, Clone, Serialize)]
pub struct PivotedAccount {
    pub login: String,
    pub name: String,
    pub company: String,
    pub blog: String,
    pub location: String,
    pub email: String,
    pub bio: String,
    pub public_repos: u64,
    pub followers: u64,
    pub html_url: String,
    pub commit_hits: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PivotedRepo {
    pub full_name: String,
    pub description: String,
    pub language: String,
    pub stars: u64,
    pub html_url: String,
    pub owner_login: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PivotedOrg {
    pub login: String,
    pub description: String,
    pub html_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObservedIdentity {
    pub name: String,
    pub email: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdPivotReport {
    pub query: String,
    pub kind: QueryKind,
    pub kind_key: &'static str,
    pub commit_hits: usize,
    pub accounts: Vec<PivotedAccount>,
    pub repos: Vec<PivotedRepo>,
    pub orgs: Vec<PivotedOrg>,
    pub observed: Vec<ObservedIdentity>,
}

pub type IdPivotResult = Result<IdPivotReport, IdPivotError>;

pub fn default_hit_cap_text() -> String {
    DEFAULT_HIT_CAP.to_string()
}

pub fn parse_hit_cap(raw: &str) -> Result<usize, IdPivotError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_HIT_CAP);
    }
    let n: usize = trimmed.parse().map_err(|_| IdPivotError::InvalidLimit)?;
    if n == 0 || n > HIT_CAP_MAX {
        return Err(IdPivotError::InvalidLimit);
    }
    Ok(n)
}

/// Expand a seed identity across public GitHub commit search + profile enrichment.
pub fn analyze(raw: &str, hit_cap: usize, tx: &Sender<IdPivotEvent>) -> IdPivotResult {
    let query = normalize_query(raw)?;
    let kind = classify_query(&query);
    let kind_key = kind_key(kind);
    emit(tx, IdPivotLog::Classified { kind_key });

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .user_agent("TraceX/0.1 (developer recon GUI)")
        .build();

    let mut login_hits: BTreeMap<String, usize> = BTreeMap::new();
    let mut repo_names: BTreeSet<String> = BTreeSet::new();
    let mut observed: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut seed_login: Option<String> = None;

    if kind == QueryKind::Username {
        let login = strip_github_user(&query);
        seed_login = Some(login.clone());
        *login_hits.entry(login).or_default() += 1;
    }

    emit(tx, IdPivotLog::SearchingCommits);
    let (commit_hits, truncated) =
        search_commits(&agent, kind, &query, hit_cap, tx, &mut login_hits, &mut repo_names, &mut observed)?;

    if truncated {
        emit(
            tx,
            IdPivotLog::CommitTruncated {
                count: commit_hits,
            },
        );
    }
    emit(
        tx,
        IdPivotLog::CommitDone {
            count: commit_hits,
        },
    );

    // Prefer seed login first, then by commit frequency.
    let mut logins: Vec<(String, usize)> = login_hits.into_iter().collect();
    logins.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if let Some(seed) = seed_login.as_ref() {
        if let Some(idx) = logins.iter().position(|(l, _)| l == seed) {
            let item = logins.remove(idx);
            logins.insert(0, item);
        }
    }
    logins.truncate(ACCOUNT_ENRICH_MAX);

    if logins.is_empty() && commit_hits == 0 {
        return Err(IdPivotError::NoData);
    }

    emit(tx, IdPivotLog::Analyzing);

    let mut accounts = Vec::new();
    let mut repos = Vec::new();
    let mut orgs = Vec::new();
    let mut seen_repos: BTreeSet<String> = BTreeSet::new();
    let mut seen_orgs: BTreeSet<String> = BTreeSet::new();

    for (login, hits) in &logins {
        emit(
            tx,
            IdPivotLog::ResolvingUser {
                login: login.clone(),
            },
        );
        match fetch_user(&agent, login) {
            Ok(mut account) => {
                account.commit_hits = *hits;
                emit(
                    tx,
                    IdPivotLog::UserFound {
                        login: login.clone(),
                    },
                );
                emit(
                    tx,
                    IdPivotLog::FetchingRepos {
                        login: login.clone(),
                    },
                );
                if let Ok(user_repos) = fetch_repos(&agent, login) {
                    for repo in user_repos {
                        if seen_repos.insert(repo.full_name.clone()) {
                            repos.push(repo);
                        }
                    }
                }
                emit(
                    tx,
                    IdPivotLog::FetchingOrgs {
                        login: login.clone(),
                    },
                );
                if let Ok(user_orgs) = fetch_orgs(&agent, login) {
                    for org in user_orgs {
                        if seen_orgs.insert(org.login.clone()) {
                            orgs.push(org);
                        }
                    }
                }
                accounts.push(account);
            }
            Err(IdPivotError::RateLimited) => {
                if accounts.is_empty() && repos.is_empty() {
                    return Err(IdPivotError::RateLimited);
                }
                break;
            }
            Err(_) => {
                emit(
                    tx,
                    IdPivotLog::UserMissing {
                        login: login.clone(),
                    },
                );
            }
        }
    }

    // Surface commit-discovered repos even when owner enrichment was thin.
    for full_name in repo_names {
        if seen_repos.contains(&full_name) {
            continue;
        }
        let owner = full_name.split('/').next().unwrap_or("").to_string();
        repos.push(PivotedRepo {
            full_name: full_name.clone(),
            description: String::new(),
            language: String::new(),
            stars: 0,
            html_url: format!("https://github.com/{full_name}"),
            owner_login: owner,
        });
        seen_repos.insert(full_name);
    }

    let mut observed_list: Vec<_> = observed
        .into_iter()
        .map(|((name, email), count)| ObservedIdentity { name, email, count })
        .collect();
    observed_list.sort_by(|a, b| b.count.cmp(&a.count));
    observed_list.truncate(40);

    repos.sort_by(|a, b| b.stars.cmp(&a.stars).then_with(|| a.full_name.cmp(&b.full_name)));
    if repos.len() > 60 {
        repos.truncate(60);
    }
    orgs.sort_by(|a, b| a.login.cmp(&b.login));

    if accounts.is_empty() && repos.is_empty() && observed_list.is_empty() {
        return Err(IdPivotError::NoData);
    }

    emit(
        tx,
        IdPivotLog::Complete {
            accounts: accounts.len(),
            repos: repos.len(),
            orgs: orgs.len(),
        },
    );

    Ok(IdPivotReport {
        query,
        kind,
        kind_key,
        commit_hits,
        accounts,
        repos,
        orgs,
        observed: observed_list,
    })
}

fn emit(tx: &Sender<IdPivotEvent>, log: IdPivotLog) {
    let _ = tx.send(IdPivotEvent::Log(log));
}

fn kind_key(kind: QueryKind) -> &'static str {
    match kind {
        QueryKind::Email => "Page.IdPivot.Kind.Email",
        QueryKind::Username => "Page.IdPivot.Kind.Username",
        QueryKind::Name => "Page.IdPivot.Kind.Name",
    }
}

fn normalize_query(raw: &str) -> Result<String, IdPivotError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IdPivotError::EmptyTarget);
    }
    Ok(trimmed.to_string())
}

fn classify_query(query: &str) -> QueryKind {
    let lower = query.to_ascii_lowercase();
    if lower.contains("github.com/") || looks_like_username(query) {
        return QueryKind::Username;
    }
    if looks_like_email(query) {
        return QueryKind::Email;
    }
    QueryKind::Name
}

fn looks_like_email(value: &str) -> bool {
    let Some((user, domain)) = value.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && domain.contains('.')
        && !domain.contains(' ')
        && value.chars().all(|c| !c.is_whitespace())
}

fn looks_like_username(value: &str) -> bool {
    let s = strip_github_user(value);
    if s.is_empty() || s.len() > 39 || s.contains('/') || s.contains(' ') {
        return false;
    }
    // Display names often have capitals and spaces; bare login-like tokens without @.
    !value.contains('@')
        && !value.contains(' ')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !s.contains('.')
}

fn strip_github_user(raw: &str) -> String {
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
        // github.com/login/... → login
        s = first.to_string();
    }
    s
}

fn search_commits(
    agent: &ureq::Agent,
    kind: QueryKind,
    query: &str,
    hit_cap: usize,
    tx: &Sender<IdPivotEvent>,
    login_hits: &mut BTreeMap<String, usize>,
    repo_names: &mut BTreeSet<String>,
    observed: &mut BTreeMap<(String, String), usize>,
) -> Result<(usize, bool), IdPivotError> {
    let q = match kind {
        QueryKind::Email => format!("author-email:{}", escape_search(query)),
        QueryKind::Username => format!("author:{}", escape_search(&strip_github_user(query))),
        QueryKind::Name => format!("author-name:\"{}\"", escape_search(query)),
    };

    let mut have = 0usize;
    let mut page = 1u32;
    let mut truncated = false;
    let per_page = 100.min(hit_cap);

    while have < hit_cap && page <= 3 {
        let url = format!(
            "https://api.github.com/search/commits?q={}&per_page={per_page}&page={page}",
            urlencoding_minimal(&q)
        );
        let req = agent
            .get(&url)
            .set("Accept", "application/vnd.github+json")
            .set("X-GitHub-Api-Version", "2022-11-28");

        let response = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(403, _)) => {
                if have == 0 {
                    return Err(IdPivotError::RateLimited);
                }
                truncated = true;
                break;
            }
            Err(ureq::Error::Status(422, _)) => return Err(IdPivotError::InvalidTarget),
            Err(ureq::Error::Status(_, _)) | Err(_) => {
                if have == 0 {
                    return Err(IdPivotError::Network);
                }
                truncated = true;
                break;
            }
        };
        if response.status() == 403 {
            if have == 0 {
                return Err(IdPivotError::RateLimited);
            }
            truncated = true;
            break;
        }
        if !(200..300).contains(&response.status()) {
            if have == 0 {
                return Err(IdPivotError::Network);
            }
            truncated = true;
            break;
        }

        let body = response.into_string().map_err(|_| IdPivotError::Network)?;
        let data: Value = serde_json::from_str(&body).map_err(|_| IdPivotError::NoData)?;
        let items = data
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if items.is_empty() {
            break;
        }

        for item in &items {
            if have >= hit_cap {
                break;
            }
            have += 1;
            if let Some(login) = item
                .pointer("/author/login")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                *login_hits.entry(login.to_string()).or_default() += 1;
            }
            if let Some(full_name) = item
                .pointer("/repository/full_name")
                .and_then(Value::as_str)
            {
                repo_names.insert(full_name.to_string());
            }
            let name = item
                .pointer("/commit/author/name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let email = item
                .pointer("/commit/author/email")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !name.is_empty() || !email.is_empty() {
                *observed.entry((name, email)).or_default() += 1;
            }
        }

        emit(
            tx,
            IdPivotLog::CommitPage {
                page,
                have,
                max: hit_cap,
            },
        );

        if items.len() < per_page {
            break;
        }
        page += 1;
    }

    Ok((have, truncated))
}

fn fetch_user(agent: &ureq::Agent, login: &str) -> Result<PivotedAccount, IdPivotError> {
    let url = format!("https://api.github.com/users/{login}");
    let value = get_json(agent, &url)?;
    Ok(PivotedAccount {
        login: json_str(&value, &["login"]),
        name: json_str(&value, &["name"]),
        company: json_str(&value, &["company"]),
        blog: json_str(&value, &["blog"]),
        location: json_str(&value, &["location"]),
        email: json_str(&value, &["email"]),
        bio: json_str(&value, &["bio"]),
        public_repos: value.get("public_repos").and_then(Value::as_u64).unwrap_or(0),
        followers: value.get("followers").and_then(Value::as_u64).unwrap_or(0),
        html_url: json_str(&value, &["html_url"]),
        commit_hits: 0,
    })
}

fn fetch_repos(agent: &ureq::Agent, login: &str) -> Result<Vec<PivotedRepo>, IdPivotError> {
    let url = format!(
        "https://api.github.com/users/{login}/repos?per_page={REPOS_PER_USER}&type=owner&sort=updated"
    );
    let value = get_json(agent, &url)?;
    let Some(arr) = value.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in arr {
        let full_name = json_str(item, &["full_name"]);
        if full_name.is_empty() {
            continue;
        }
        out.push(PivotedRepo {
            full_name,
            description: json_str(item, &["description"]),
            language: json_str(item, &["language"]),
            stars: item.get("stargazers_count").and_then(Value::as_u64).unwrap_or(0),
            html_url: json_str(item, &["html_url"]),
            owner_login: login.to_string(),
        });
    }
    Ok(out)
}

fn fetch_orgs(agent: &ureq::Agent, login: &str) -> Result<Vec<PivotedOrg>, IdPivotError> {
    let url = format!("https://api.github.com/users/{login}/orgs?per_page=30");
    let value = get_json(agent, &url)?;
    let Some(arr) = value.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in arr {
        let login = json_str(item, &["login"]);
        if login.is_empty() {
            continue;
        }
        out.push(PivotedOrg {
            html_url: format!("https://github.com/{login}"),
            login,
            description: json_str(item, &["description"]),
        });
    }
    Ok(out)
}

fn get_json(agent: &ureq::Agent, url: &str) -> Result<Value, IdPivotError> {
    let req = agent
        .get(url)
        .set("Accept", "application/vnd.github+json")
        .set("X-GitHub-Api-Version", "2022-11-28");
    let response = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(403, _)) => return Err(IdPivotError::RateLimited),
        Err(ureq::Error::Status(404, _)) => return Err(IdPivotError::NoData),
        Err(_) => return Err(IdPivotError::Network),
    };
    if response.status() == 403 {
        return Err(IdPivotError::RateLimited);
    }
    if response.status() == 404 {
        return Err(IdPivotError::NoData);
    }
    if !(200..300).contains(&response.status()) {
        return Err(IdPivotError::Network);
    }
    let body = response.into_string().map_err(|_| IdPivotError::Network)?;
    serde_json::from_str(&body).map_err(|_| IdPivotError::NoData)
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

fn escape_search(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_email_and_user() {
        assert_eq!(classify_query("a@b.co"), QueryKind::Email);
        assert_eq!(classify_query("octocat"), QueryKind::Username);
        assert_eq!(
            classify_query("https://github.com/octocat"),
            QueryKind::Username
        );
        assert_eq!(classify_query("Linus Torvalds"), QueryKind::Name);
    }

    #[test]
    fn parse_cap() {
        assert_eq!(parse_hit_cap("").unwrap(), 100);
        assert_eq!(parse_hit_cap("50").unwrap(), 50);
        assert!(parse_hit_cap("0").is_err());
        assert!(parse_hit_cap("9999").is_err());
    }

    #[test]
    fn github_identity_pivot_smoke() {
        let (tx, rx) = std::sync::mpsc::channel();
        let result = analyze("octocat", 5, &tx);
        let logs: Vec<_> = rx.try_iter().collect();
        assert!(
            logs.iter()
                .any(|e| matches!(e, IdPivotEvent::Log(IdPivotLog::Classified { .. }))),
            "expected classify log, got {logs:?}"
        );
        let report = result.expect("octocat pivot should return data");
        assert!(matches!(report.kind, QueryKind::Username));
        assert!(!report.accounts.is_empty() || !report.repos.is_empty());
    }
}
