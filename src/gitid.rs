//! Git identity & work-pattern analysis from local repos or GitHub.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

const HTTP_TIMEOUT: Duration = Duration::from_secs(12);
const DEFAULT_MAX_COMMITS: usize = 500;
const MAX_COMMITS_CAP: usize = 5000;

const PERSONAL_DOMAINS: &[&str] = &[
    "gmail.com",
    "qq.com",
    "163.com",
    "outlook.com",
    "hotmail.com",
    "126.com",
    "foxmail.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
    "yahoo.com",
    "sina.com",
    "sohu.com",
    "live.com",
    "msn.com",
    "mail.ru",
    "yandex.ru",
    "gmx.com",
    "139.com",
    "yeah.net",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitIdError {
    EmptyTarget,
    InvalidTarget,
    InvalidLimit,
    LocalGit,
    Network,
    RateLimited,
    NoData,
}

/// Streaming progress for the UI log panel (product-visible via keys in the app).
#[derive(Debug, Clone)]
pub enum GitIdLog {
    DetectLocal,
    DetectRemote { repo: String },
    ReadingLocal,
    LocalParsed { count: usize },
    FetchStart { max: usize },
    FetchPage { page: u32, have: usize, max: usize },
    FetchDone { count: usize },
    FetchTruncated { count: usize },
    TzFromPayload { found: usize },
    TzSampling { sample: usize },
    Analyzing,
    Complete { count: usize },
}

#[derive(Debug, Clone)]
pub enum GitIdEvent {
    Log(GitIdLog),
    Finished(GitIdResult),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitIdSource {
    Local,
    GitHub,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmailCount {
    pub email: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentityCount {
    pub name: String,
    pub email: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TzCount {
    pub tz: String,
    pub count: usize,
    pub region_key: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainCount {
    pub domain: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AliasCluster {
    pub anchor: String,
    pub aliases: Vec<String>,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct GitIdReport {
    pub source: GitIdSourceKind,
    pub target: String,
    pub total_commits: usize,
    pub unique_authors: usize,
    pub unique_emails: usize,
    pub unique_identities: usize,
    pub primary_tz: String,
    pub region_key: &'static str,
    pub tz_consistency: f32,
    pub tz_diversity: usize,
    pub chronotype_key: &'static str,
    pub work_style_key: &'static str,
    pub night_ratio: f32,
    pub weekend_ratio: f32,
    pub peak_hour: u32,
    pub peak_weekday: u32,
    pub top_author_name: String,
    pub top_author_share: f32,
    pub email_corp_share: f32,
    pub email_personal_share: f32,
    pub email_privacy_share: f32,
    pub first_date: String,
    pub last_date: String,
    pub active_days: usize,
    pub hours: [usize; 24],
    pub weekdays: [usize; 7],
    /// Flattened punchcard: index = weekday * 24 + hour
    pub matrix: Vec<usize>,
    pub timezones: Vec<TzCount>,
    pub top_org_domains: Vec<DomainCount>,
    pub email_corp: Vec<EmailCount>,
    pub email_personal: Vec<EmailCount>,
    pub email_privacy: Vec<EmailCount>,
    pub identities: Vec<IdentityCount>,
    /// Same email bound to multiple display names.
    pub name_aliases: Vec<AliasCluster>,
    /// Same display name bound to multiple emails.
    pub email_aliases: Vec<AliasCluster>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GitIdSourceKind {
    Local,
    GitHub,
}

pub type GitIdResult = Result<GitIdReport, GitIdError>;

#[derive(Debug, Clone)]
struct CommitMeta {
    name: String,
    email: String,
    hour: u32,
    weekday: u32,
    tz: String,
    date_str: String,
}

pub fn default_max_commits_text() -> String {
    DEFAULT_MAX_COMMITS.to_string()
}

pub fn parse_max_commits(raw: &str) -> Result<usize, GitIdError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_MAX_COMMITS);
    }
    let n: usize = trimmed.parse().map_err(|_| GitIdError::InvalidLimit)?;
    if n == 0 || n > MAX_COMMITS_CAP {
        return Err(GitIdError::InvalidLimit);
    }
    Ok(n)
}

/// Analyze a local git directory or GitHub owner/repo, streaming log events.
pub fn analyze(raw: &str, max_commits: usize, tx: &Sender<GitIdEvent>) -> GitIdResult {
    let target = normalize_target(raw)?;
    let commits = match detect_source(&target) {
        GitIdSource::Local => {
            emit(tx, GitIdLog::DetectLocal);
            emit(tx, GitIdLog::ReadingLocal);
            let commits = analyze_local(&target, max_commits)?;
            emit(
                tx,
                GitIdLog::LocalParsed {
                    count: commits.len(),
                },
            );
            commits
        }
        GitIdSource::GitHub => {
            let repo = normalize_github_repo(&target)?;
            emit(
                tx,
                GitIdLog::DetectRemote {
                    repo: repo.clone(),
                },
            );
            analyze_github(&repo, max_commits, tx)?
        }
    };

    if commits.is_empty() {
        return Err(GitIdError::NoData);
    }

    emit(tx, GitIdLog::Analyzing);
    let report = evaluate(&commits, &target, detect_source(&target));
    emit(
        tx,
        GitIdLog::Complete {
            count: report.total_commits,
        },
    );
    Ok(report)
}

fn emit(tx: &Sender<GitIdEvent>, log: GitIdLog) {
    let _ = tx.send(GitIdEvent::Log(log));
}

fn detect_source(target: &str) -> GitIdSource {
    let lower = target.to_ascii_lowercase();
    if lower.contains("github.com") || lower.starts_with("git@github.com:") {
        return GitIdSource::GitHub;
    }
    let path = Path::new(target);
    if path.exists() {
        return GitIdSource::Local;
    }
    // Drive / absolute / relative filesystem paths stay local.
    if target.len() >= 3 && target.as_bytes()[1] == b':' && (target.as_bytes()[2] == b'\\' || target.as_bytes()[2] == b'/')
    {
        return GitIdSource::Local;
    }
    if target.starts_with('.') || target.starts_with('/') || target.starts_with('\\') {
        return GitIdSource::Local;
    }
    // owner/repo form → GitHub.
    if normalize_github_repo(target).is_ok() {
        return GitIdSource::GitHub;
    }
    GitIdSource::Local
}

fn normalize_target(raw: &str) -> Result<String, GitIdError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GitIdError::EmptyTarget);
    }
    Ok(trimmed.to_string())
}

fn normalize_github_repo(raw: &str) -> Result<String, GitIdError> {
    let mut s = raw.trim().to_string();
    if let Some(q) = s.find('?') {
        s.truncate(q);
    }
    if let Some(h) = s.find('#') {
        s.truncate(h);
    }
    for prefix in [
        "https://www.github.com/",
        "http://www.github.com/",
        "https://github.com/",
        "http://github.com/",
        "www.github.com/",
        "github.com/",
        "git@github.com:",
    ] {
        let lower = s.to_ascii_lowercase();
        if lower.starts_with(prefix) {
            s = s[prefix.len()..].to_string();
            break;
        }
    }
    s = s.trim_matches('/').trim_end_matches(".git").to_string();
    // Keep only owner/repo even if extra path segments exist (/tree/main, etc.).
    let parts: Vec<_> = s.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return Err(GitIdError::InvalidTarget);
    }
    let owner = parts[0];
    let repo = parts[1];
    if !is_github_name(owner) || !is_github_name(repo) {
        return Err(GitIdError::InvalidTarget);
    }
    Ok(format!("{owner}/{repo}"))
}

fn is_github_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn analyze_local(repo_path: &str, max_commits: usize) -> Result<Vec<CommitMeta>, GitIdError> {
    let path = Path::new(repo_path);
    if !path.is_dir() {
        return Err(GitIdError::InvalidTarget);
    }

    // Prefer %ai (includes offset). Some Git builds leave %z unexpanded.
    let output = Command::new("git")
        .args([
            "-C",
            repo_path,
            "log",
            "--all",
            "--no-merges",
            &format!("-n{max_commits}"),
            "--format=%an|%ae|%ai",
        ])
        .output()
        .map_err(|_| GitIdError::LocalGit)?;

    if !output.status.success() {
        return Err(GitIdError::LocalGit);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut commits = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<_> = line.splitn(3, '|').collect();
        if parts.len() < 3 {
            continue;
        }
        let name = parts[0].trim().to_string();
        let email = parts[1].trim().to_ascii_lowercase();
        // %ai → "2026-12-15 17:08:39 -0700"
        let ai = parts[2].trim();
        let Some((datetime, tz_raw)) = ai.rsplit_once(' ') else {
            continue;
        };
        let tz = normalize_tz(tz_raw);
        if let Some(meta) = commit_from_ai_local(&name, &email, datetime, &tz) {
            commits.push(meta);
        }
    }
    Ok(commits)
}

/// `%ai` datetime is already in the author's local clock; hour/weekday need no extra offset.
fn commit_from_ai_local(
    name: &str,
    email: &str,
    datetime: &str,
    tz: &str,
) -> Option<CommitMeta> {
    let parts: Vec<_> = datetime
        .split(|c| c == '-' || c == ':' || c == ' ')
        .collect();
    if parts.len() < 6 {
        return None;
    }
    let year: i32 = parts[0].parse().ok()?;
    let month: u32 = parts[1].parse().ok()?;
    let day: u32 = parts[2].parse().ok()?;
    let hour: u32 = parts[3].parse().ok()?;
    let min: u32 = parts[4].parse().ok()?;
    let sec: u32 = parts[5].parse().ok()?;
    // Build a local civil unix-like day number only to derive weekday.
    let local_ts = civil_to_unix(year, month, day, hour, min, sec)?;
    let (_h, weekday) = hour_weekday_from_unix(local_ts)?;
    Some(CommitMeta {
        name: name.to_string(),
        email: email.to_string(),
        hour,
        weekday,
        tz: normalize_tz(tz),
        date_str: format!("{year:04}-{month:02}-{day:02}"),
    })
}

fn analyze_github(
    owner_repo: &str,
    max_commits: usize,
    tx: &Sender<GitIdEvent>,
) -> Result<Vec<CommitMeta>, GitIdError> {
    emit(tx, GitIdLog::FetchStart { max: max_commits });

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .user_agent("TraceX/0.1 (developer recon GUI)")
        .build();

    let mut raw_items: Vec<Value> = Vec::new();
    let mut page: u32 = 1;
    let per_page: usize = 100;
    let mut truncated = false;

    while raw_items.len() < max_commits {
        let batch = (max_commits - raw_items.len()).min(per_page);
        let url = format!(
            "https://api.github.com/repos/{owner_repo}/commits?per_page={batch}&page={page}"
        );
        let req = agent
            .get(&url)
            .set("Accept", "application/vnd.github+json")
            .set("X-GitHub-Api-Version", "2022-11-28");

        let response = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(403, _)) => {
                if raw_items.is_empty() {
                    return Err(GitIdError::RateLimited);
                }
                truncated = true;
                break;
            }
            Err(ureq::Error::Status(404, _)) => return Err(GitIdError::InvalidTarget),
            Err(ureq::Error::Status(_, _)) => {
                if raw_items.is_empty() {
                    return Err(GitIdError::Network);
                }
                truncated = true;
                break;
            }
            Err(_) => {
                if raw_items.is_empty() {
                    return Err(GitIdError::Network);
                }
                truncated = true;
                break;
            }
        };
        if response.status() == 403 {
            if raw_items.is_empty() {
                return Err(GitIdError::RateLimited);
            }
            truncated = true;
            break;
        }
        if !(200..300).contains(&response.status()) {
            if raw_items.is_empty() {
                return Err(GitIdError::Network);
            }
            truncated = true;
            break;
        }

        let body = response.into_string().map_err(|_| GitIdError::Network)?;
        let data: Value = serde_json::from_str(&body).map_err(|_| GitIdError::NoData)?;
        let Some(arr) = data.as_array() else {
            break;
        };
        if arr.is_empty() {
            break;
        }
        let got = arr.len();
        raw_items.extend(arr.iter().cloned());
        emit(
            tx,
            GitIdLog::FetchPage {
                page,
                have: raw_items.len().min(max_commits),
                max: max_commits,
            },
        );
        if got < batch {
            break;
        }
        page += 1;
    }

    if raw_items.len() > max_commits {
        raw_items.truncate(max_commits);
    }
    if truncated {
        emit(
            tx,
            GitIdLog::FetchTruncated {
                count: raw_items.len(),
            },
        );
    }
    emit(
        tx,
        GitIdLog::FetchDone {
            count: raw_items.len(),
        },
    );

    let mut intermediate = Vec::new();
    let mut missing_shas = Vec::new();
    let mut payload_hits = 0usize;

    for item in &raw_items {
        let commit = item.get("commit").cloned().unwrap_or(Value::Null);
        let author = commit.get("author").cloned().unwrap_or(Value::Null);
        let name = author
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Unknown")
            .trim()
            .to_string();
        let email = author
            .get("email")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let sha = item
            .get("sha")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let raw_date = author
            .get("date")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let tz = extract_tz_from_payload(item);
        if tz.is_empty() {
            if !sha.is_empty() {
                missing_shas.push(sha.clone());
            }
        } else {
            payload_hits += 1;
        }
        intermediate.push((name, email, sha, raw_date, tz));
    }

    emit(
        tx,
        GitIdLog::TzFromPayload {
            found: payload_hits,
        },
    );

    let mut sample_tz: HashMap<String, String> = HashMap::new();
    if !missing_shas.is_empty() {
        // Keep sampling tiny — patch fetches compete with the public API budget.
        let sample: Vec<_> = missing_shas.into_iter().take(5).collect();
        emit(
            tx,
            GitIdLog::TzSampling {
                sample: sample.len(),
            },
        );
        for sha in &sample {
            let tz = fetch_patch_timezone(&agent, owner_repo, sha);
            sample_tz.insert(sha.clone(), tz);
        }
    }

    let mut commits = Vec::new();
    for (name, email, sha, raw_date, tz) in intermediate {
        if raw_date.is_empty() {
            continue;
        }
        let tz_use = if !tz.is_empty() {
            tz
        } else {
            sample_tz
                .get(&sha)
                .cloned()
                .unwrap_or_else(|| "+0000".into())
        };
        if let Some(meta) = commit_from_iso(&name, &email, &raw_date, &tz_use) {
            commits.push(meta);
        }
    }
    Ok(commits)
}

fn fetch_patch_timezone(agent: &ureq::Agent, owner_repo: &str, sha: &str) -> String {
    let url = format!("https://github.com/{owner_repo}/commit/{sha}.patch");
    let Ok(resp) = agent.get(&url).call() else {
        return "+0000".into();
    };
    let Ok(body) = resp.into_string() else {
        return "+0000".into();
    };
    let header = body.chars().take(1024).collect::<String>();
    for line in header.lines() {
        if let Some(rest) = line.strip_prefix("Date:") {
            if let Some(tz) = rest.split_whitespace().last() {
                if tz.len() == 5 && (tz.starts_with('+') || tz.starts_with('-')) {
                    return normalize_tz(tz);
                }
            }
        }
    }
    "+0000".into()
}

fn extract_tz_from_payload(item: &Value) -> String {
    let payload = item
        .pointer("/commit/verification/payload")
        .and_then(Value::as_str)
        .unwrap_or("");
    // committer Name <email> unix_ts ±HHMM
    let re_tail = regex_simple_tz(payload);
    re_tail.unwrap_or_default()
}

fn regex_simple_tz(payload: &str) -> Option<String> {
    for line in payload.lines() {
        // Look for "> 1740000000 -0800" style tails.
        if let Some(idx) = line.rfind('>') {
            let tail = line[idx + 1..].trim();
            let parts: Vec<_> = tail.split_whitespace().collect();
            if parts.len() >= 2 {
                let tz = parts[parts.len() - 1];
                if tz.len() == 5 && (tz.starts_with('+') || tz.starts_with('-')) {
                    if tz[1..].chars().all(|c| c.is_ascii_digit()) {
                        return Some(normalize_tz(tz));
                    }
                }
            }
        }
    }
    None
}

fn commit_from_iso(name: &str, email: &str, raw_date: &str, tz: &str) -> Option<CommitMeta> {
    // GitHub author.date is UTC ISO-8601, e.g. 2024-01-02T15:04:05Z
    let clean = raw_date
        .replace('Z', "")
        .replace('T', " ");
    let base = clean.split('.').next().unwrap_or(&clean);
    let parts: Vec<_> = base.split(|c| c == '-' || c == ':' || c == ' ').collect();
    if parts.len() < 6 {
        return None;
    }
    let year: i32 = parts[0].parse().ok()?;
    let month: u32 = parts[1].parse().ok()?;
    let day: u32 = parts[2].parse().ok()?;
    let hour_utc: u32 = parts[3].parse().ok()?;
    let min: u32 = parts[4].parse().ok()?;
    let sec: u32 = parts[5].parse().ok()?;

    let tz_norm = normalize_tz(tz);
    let offset_secs = tz_offset_secs(&tz_norm)?;
    // Convert UTC civil time to unix, then apply offset for local clock.
    let utc_ts = civil_to_unix(year, month, day, hour_utc, min, sec)?;
    let local = utc_ts + offset_secs;
    let (hour, weekday) = hour_weekday_from_unix(local)?;
    let local_days = local.div_euclid(86400);
    let (ly, lm, ld) = unix_days_to_civil(local_days)?;
    Some(CommitMeta {
        name: name.to_string(),
        email: email.to_string(),
        hour,
        weekday,
        tz: tz_norm,
        date_str: format!("{ly:04}-{lm:02}-{ld:02}"),
    })
}

fn unix_days_to_civil(days: i64) -> Option<(i32, u32, u32)> {
    // Inverse of Howard Hinnant's days_from_civil.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    Some((y as i32, m, d))
}

fn civil_to_unix(year: i32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || day == 0 || day > 31 || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    // Days from civil (Howard Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u32;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era as i64) * 146097 + doe as i64 - 719468;
    Some(days * 86400 + (hour as i64) * 3600 + (min as i64) * 60 + sec as i64)
}

fn hour_weekday_from_unix(ts: i64) -> Option<(u32, u32)> {
    // Unix epoch Thursday=4; we want Mon=0 .. Sun=6 like Python weekday().
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400) as u32;
    let hour = secs / 3600;
    let weekday = ((days + 3).rem_euclid(7)) as u32; // 1970-01-01 was Thursday
    // Python: Monday=0 ... Sunday=6. Unix epoch day 0 = Thursday.
    // (days + 3) % 7: day0 -> 3 (Thu)? Wait:
    // Thursday should map to 3 in Mon=0 system. days=0 -> (0+3)%7=3. Good.
    Some((hour, weekday))
}

fn normalize_tz(tz_raw: &str) -> String {
    if tz_raw.is_empty() || tz_raw == "Z" {
        return "+0000".into();
    }
    let mut tz = tz_raw.replace(':', "");
    tz = tz.trim().to_string();
    if !(tz.starts_with('+') || tz.starts_with('-')) {
        tz = format!("+{tz}");
    }
    let sign = tz.chars().next().unwrap_or('+');
    let digits: String = tz.chars().skip(1).filter(|c| c.is_ascii_digit()).collect();
    // Accept H, HH, HHMM → always emit ±HHMM.
    let padded = match digits.len() {
        1 => format!("0{digits}00"),
        2 => format!("{digits}00"),
        3 => format!("0{digits}"),
        4 => digits,
        _ => return "+0000".into(),
    };
    format!("{sign}{padded}")
}

fn tz_offset_secs(tz: &str) -> Option<i64> {
    if tz.len() != 5 {
        return None;
    }
    let sign = if &tz[0..1] == "-" { -1i64 } else { 1i64 };
    let hours: i64 = tz[1..3].parse().ok()?;
    let mins: i64 = tz[3..5].parse().ok()?;
    Some(sign * (hours * 3600 + mins * 60))
}

fn region_key_for_tz(tz: &str) -> &'static str {
    match tz {
        "+0800" => "Page.GitId.Region.Plus0800",
        "+0900" => "Page.GitId.Region.Plus0900",
        "+0700" => "Page.GitId.Region.Plus0700",
        "+0530" => "Page.GitId.Region.Plus0530",
        "+0000" => "Page.GitId.Region.Plus0000",
        "+0100" => "Page.GitId.Region.Plus0100",
        "+0200" => "Page.GitId.Region.Plus0200",
        "-0400" => "Page.GitId.Region.Minus0400",
        "-0500" => "Page.GitId.Region.Minus0500",
        "-0700" => "Page.GitId.Region.Minus0700",
        "-0800" => "Page.GitId.Region.Minus0800",
        _ => "Page.GitId.Region.Other",
    }
}

fn evaluate(commits: &[CommitMeta], target: &str, source: GitIdSource) -> GitIdReport {
    let total = commits.len();
    let mut hours = [0usize; 24];
    let mut weekdays = [0usize; 7];
    let mut matrix = vec![0usize; 7 * 24];
    let mut tz_counter: HashMap<String, usize> = HashMap::new();
    let mut email_counter: HashMap<String, usize> = HashMap::new();
    let mut name_counter: HashMap<String, usize> = HashMap::new();
    let mut identity_counter: HashMap<(String, String), usize> = HashMap::new();
    let mut names_for_email: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut emails_for_name: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut dates: HashMap<String, usize> = HashMap::new();

    for c in commits {
        hours[c.hour as usize] += 1;
        weekdays[c.weekday as usize] += 1;
        matrix[(c.weekday as usize) * 24 + (c.hour as usize)] += 1;
        *tz_counter.entry(c.tz.clone()).or_default() += 1;
        if !c.email.is_empty() {
            *email_counter.entry(c.email.clone()).or_default() += 1;
            if !c.name.is_empty() {
                *names_for_email
                    .entry(c.email.clone())
                    .or_default()
                    .entry(c.name.clone())
                    .or_default() += 1;
            }
        }
        if !c.name.is_empty() {
            *name_counter.entry(c.name.clone()).or_default() += 1;
            if !c.email.is_empty() {
                *emails_for_name
                    .entry(c.name.clone())
                    .or_default()
                    .entry(c.email.clone())
                    .or_default() += 1;
            }
        }
        *identity_counter
            .entry((c.name.clone(), c.email.clone()))
            .or_default() += 1;
        if !c.date_str.is_empty() {
            *dates.entry(c.date_str.clone()).or_default() += 1;
        }
    }

    let mut timezones: Vec<_> = tz_counter
        .into_iter()
        .map(|(tz, count)| TzCount {
            region_key: region_key_for_tz(&tz),
            tz,
            count,
        })
        .collect();
    timezones.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.tz.cmp(&b.tz)));
    let tz_diversity = timezones.len();

    let (primary_tz, primary_cnt) = timezones
        .first()
        .map(|t| (t.tz.clone(), t.count))
        .unwrap_or_else(|| ("+0000".into(), 0));
    let region_key = region_key_for_tz(&primary_tz);
    let tz_consistency = if total > 0 {
        (primary_cnt as f32 / total as f32) * 100.0
    } else {
        0.0
    };

    let mut email_corp = Vec::new();
    let mut email_personal = Vec::new();
    let mut email_privacy = Vec::new();
    let mut corp_commits = 0usize;
    let mut personal_commits = 0usize;
    let mut privacy_commits = 0usize;
    let mut org_domains: HashMap<String, usize> = HashMap::new();

    for (email, count) in &email_counter {
        let entry = EmailCount {
            email: email.clone(),
            count: *count,
        };
        if email.contains("noreply") {
            privacy_commits += count;
            email_privacy.push(entry);
        } else if PERSONAL_DOMAINS
            .iter()
            .any(|d| email.ends_with(&format!("@{d}")))
        {
            personal_commits += count;
            email_personal.push(entry);
        } else {
            corp_commits += count;
            email_corp.push(entry);
            if let Some(domain) = email.split('@').nth(1) {
                if !domain.is_empty() {
                    *org_domains.entry(domain.to_ascii_lowercase()).or_default() += *count;
                }
            }
        }
    }
    email_corp.sort_by(|a, b| b.count.cmp(&a.count));
    email_personal.sort_by(|a, b| b.count.cmp(&a.count));
    email_privacy.sort_by(|a, b| b.count.cmp(&a.count));

    let mut top_org_domains: Vec<_> = org_domains
        .into_iter()
        .map(|(domain, count)| DomainCount { domain, count })
        .collect();
    top_org_domains.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
    top_org_domains.truncate(8);

    let mut identities: Vec<_> = identity_counter
        .into_iter()
        .map(|((name, email), count)| IdentityCount { name, email, count })
        .collect();
    identities.sort_by(|a, b| b.count.cmp(&a.count));

    let mut name_aliases: Vec<_> = names_for_email
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|(email, names)| {
            let count: usize = names.values().sum();
            let mut aliases: Vec<_> = names.into_iter().map(|(n, _)| n).collect();
            aliases.sort();
            AliasCluster {
                anchor: email,
                aliases,
                count,
            }
        })
        .collect();
    name_aliases.sort_by(|a, b| b.count.cmp(&a.count));
    name_aliases.truncate(8);

    let mut email_aliases: Vec<_> = emails_for_name
        .into_iter()
        .filter(|(_, emails)| emails.len() > 1)
        .map(|(name, emails)| {
            let count: usize = emails.values().sum();
            let mut aliases: Vec<_> = emails.into_iter().map(|(e, _)| e).collect();
            aliases.sort();
            AliasCluster {
                anchor: name,
                aliases,
                count,
            }
        })
        .collect();
    email_aliases.sort_by(|a, b| b.count.cmp(&a.count));
    email_aliases.truncate(8);

    let night = (0..6).map(|h| hours[h]).sum::<usize>();
    let work = (9..18).map(|h| hours[h]).sum::<usize>();
    let evening = (18..24).map(|h| hours[h]).sum::<usize>();
    let night_ratio = (night as f32 / total as f32) * 100.0;
    let weekend = weekdays[5] + weekdays[6];
    let weekend_ratio = (weekend as f32 / total as f32) * 100.0;

    let peak_hour = hours
        .iter()
        .enumerate()
        .max_by_key(|(_, c)| *c)
        .map(|(h, _)| h as u32)
        .unwrap_or(0);
    let peak_weekday = weekdays
        .iter()
        .enumerate()
        .max_by_key(|(_, c)| *c)
        .map(|(d, _)| d as u32)
        .unwrap_or(0);

    let (top_author_name, top_author_count) = name_counter
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .unwrap_or_default();
    let top_author_share = if total > 0 {
        (top_author_count as f32 / total as f32) * 100.0
    } else {
        0.0
    };

    let email_corp_share = if total > 0 {
        (corp_commits as f32 / total as f32) * 100.0
    } else {
        0.0
    };
    let email_personal_share = if total > 0 {
        (personal_commits as f32 / total as f32) * 100.0
    } else {
        0.0
    };
    let email_privacy_share = if total > 0 {
        (privacy_commits as f32 / total as f32) * 100.0
    } else {
        0.0
    };

    let mut date_keys: Vec<_> = dates.keys().cloned().collect();
    date_keys.sort();
    let first_date = date_keys.first().cloned().unwrap_or_default();
    let last_date = date_keys.last().cloned().unwrap_or_default();
    let active_days = dates.len();

    let chronotype_key = if night_ratio > 20.0 {
        "Page.GitId.Chronotype.Night"
    } else if (work as f32 / total as f32) > 0.6 {
        "Page.GitId.Chronotype.WorkHours"
    } else if (evening as f32 / total as f32) > 0.4 {
        "Page.GitId.Chronotype.Evening"
    } else {
        "Page.GitId.Chronotype.Scattered"
    };

    let work_style_key = if weekend_ratio > 30.0 {
        "Page.GitId.WorkStyle.Side"
    } else {
        "Page.GitId.WorkStyle.Pro"
    };

    GitIdReport {
        source: match source {
            GitIdSource::Local => GitIdSourceKind::Local,
            GitIdSource::GitHub => GitIdSourceKind::GitHub,
        },
        target: target.to_string(),
        total_commits: total,
        unique_authors: identities
            .iter()
            .map(|i| i.name.as_str())
            .filter(|n| !n.is_empty())
            .collect::<std::collections::HashSet<_>>()
            .len(),
        unique_emails: email_corp.len() + email_personal.len() + email_privacy.len(),
        unique_identities: identities.len(),
        primary_tz,
        region_key,
        tz_consistency,
        tz_diversity,
        chronotype_key,
        work_style_key,
        night_ratio,
        weekend_ratio,
        peak_hour,
        peak_weekday,
        top_author_name,
        top_author_share,
        email_corp_share,
        email_personal_share,
        email_privacy_share,
        first_date,
        last_date,
        active_days,
        hours,
        weekdays,
        matrix,
        timezones,
        top_org_domains,
        email_corp,
        email_personal,
        email_privacy,
        identities,
        name_aliases,
        email_aliases,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_tz_variants() {
        assert_eq!(normalize_tz("Z"), "+0000");
        assert_eq!(normalize_tz("+8"), "+0800");
        assert_eq!(normalize_tz("-08:00"), "-0800");
    }

    #[test]
    fn github_repo_from_url() {
        assert_eq!(
            normalize_github_repo("https://github.com/Ice-Tea-Studio/TraceX").unwrap(),
            "Ice-Tea-Studio/TraceX"
        );
        assert_eq!(
            normalize_github_repo("https://www.github.com/Ice-Tea-Studio/TraceX/tree/main").unwrap(),
            "Ice-Tea-Studio/TraceX"
        );
        assert_eq!(
            detect_source("Ice-Tea-Studio/TraceX"),
            GitIdSource::GitHub
        );
    }

    #[test]
    fn github_fetch_smoke() {
        let (tx, rx) = std::sync::mpsc::channel();
        let result = analyze("Ice-Tea-Studio/TraceX", 5, &tx);
        let logs: Vec<_> = rx.try_iter().collect();
        assert!(
            logs.iter().any(|e| matches!(e, GitIdEvent::Log(GitIdLog::FetchPage { .. }))),
            "expected fetch progress events, got {logs:?}"
        );
        let report = result.expect("github fetch should return a report");
        assert!(report.total_commits >= 1);
        assert!(matches!(report.source, GitIdSourceKind::GitHub));
    }

    #[test]
    fn parse_limit_default() {
        assert_eq!(parse_max_commits("").unwrap(), 500);
        assert_eq!(parse_max_commits("100").unwrap(), 100);
        assert_eq!(parse_max_commits("5000").unwrap(), 5000);
        assert!(parse_max_commits("0").is_err());
        assert!(parse_max_commits("5001").is_err());
    }

    #[test]
    fn weekday_epoch() {
        // 1970-01-01 00:00:00 UTC = Thursday = 3
        let (hour, weekday) = hour_weekday_from_unix(0).unwrap();
        assert_eq!(hour, 0);
        assert_eq!(weekday, 3);
    }

    #[test]
    fn evaluate_basic() {
        let commits = vec![
            CommitMeta {
                name: "A".into(),
                email: "a@corp.example".into(),
                hour: 10,
                weekday: 1,
                tz: "+0800".into(),
                date_str: "2026-01-01".into(),
            },
            CommitMeta {
                name: "A".into(),
                email: "a@gmail.com".into(),
                hour: 22,
                weekday: 5,
                tz: "+0800".into(),
                date_str: "2026-01-02".into(),
            },
        ];
        let report = evaluate(&commits, "demo", GitIdSource::Local);
        assert_eq!(report.total_commits, 2);
        assert_eq!(report.primary_tz, "+0800");
        assert_eq!(report.email_corp.len(), 1);
        assert_eq!(report.email_personal.len(), 1);
        assert_eq!(report.top_org_domains[0].domain, "corp.example");
        assert_eq!(report.active_days, 2);
    }
}
