//! Mention Search: public mention / paste footprint for a person or organization seed.

use std::collections::BTreeSet;
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HITS: usize = 160;
const SNIPPET_CHARS: usize = 280;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MentionError {
    EmptyTarget,
    InvalidTarget,
    Network,
    RateLimited,
    NoData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryKind {
    Email,
    Handle,
    Name,
}

#[derive(Debug, Clone)]
pub enum MentionLog {
    Classified { kind_key: &'static str },
    Searching { source_key: &'static str },
    Complete { hits: usize, sources: usize },
}

#[derive(Debug, Clone)]
pub enum MentionEvent {
    Log(MentionLog),
    Finished(MentionResult),
}

#[derive(Debug, Clone, Serialize)]
pub struct MentionHit {
    pub source_key: &'static str,
    pub title: String,
    pub url: String,
    pub snippet: String,
    pub when: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MentionReport {
    pub query: String,
    pub kind: QueryKind,
    pub kind_key: &'static str,
    pub hits: Vec<MentionHit>,
    pub sources: Vec<String>,
    pub findings: Vec<&'static str>,
}

pub type MentionResult = Result<MentionReport, MentionError>;

/// Collect public mentions of a person or organization seed across many surfaces.
pub fn lookup(raw: &str, tx: &Sender<MentionEvent>) -> MentionResult {
    let query = normalize(raw)?;
    let kind = classify(&query);
    let kind_key = kind_key(kind);
    emit(tx, MentionLog::Classified { kind_key });

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .user_agent("TraceX/0.1 (developer recon GUI)")
        .build();

    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();
    let mut rate_limited = false;

    // Knowledge / encyclopedic
    run_source(
        tx,
        "Page.Mention.Log.SearchingWikipedia",
        &mut hits,
        &mut seen,
        || wiki_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingWikidata",
        &mut hits,
        &mut seen,
        || wikidata_hits(&agent, &query),
    );

    // Code forges
    emit(
        tx,
        MentionLog::Searching {
            source_key: "Page.Mention.Log.SearchingGithub",
        },
    );
    match github_hits(&agent, kind, &query) {
        Ok(list) => push_hits(&mut hits, &mut seen, list),
        Err(MentionError::RateLimited) => rate_limited = true,
        Err(_) => {}
    }
    run_source(
        tx,
        "Page.Mention.Log.SearchingGitlab",
        &mut hits,
        &mut seen,
        || gitlab_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingBitbucket",
        &mut hits,
        &mut seen,
        || bitbucket_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingCodeberg",
        &mut hits,
        &mut seen,
        || codeberg_hits(&agent, &query),
    );

    // Discussion / social-public
    run_source(
        tx,
        "Page.Mention.Log.SearchingHn",
        &mut hits,
        &mut seen,
        || hn_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingLobsters",
        &mut hits,
        &mut seen,
        || lobsters_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingReddit",
        &mut hits,
        &mut seen,
        || reddit_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingStackOverflow",
        &mut hits,
        &mut seen,
        || stackexchange_hits(&agent, &query, "stackoverflow", "Page.Mention.Source.StackOverflow"),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingStackExchange",
        &mut hits,
        &mut seen,
        || {
            let mut out = stackexchange_hits(
                &agent,
                &query,
                "serverfault",
                "Page.Mention.Source.StackExchange",
            );
            out.extend(stackexchange_hits(
                &agent,
                &query,
                "superuser",
                "Page.Mention.Source.StackExchange",
            ));
            out.extend(stackexchange_hits(
                &agent,
                &query,
                "askubuntu",
                "Page.Mention.Source.StackExchange",
            ));
            out
        },
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingDevto",
        &mut hits,
        &mut seen,
        || devto_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingMastodon",
        &mut hits,
        &mut seen,
        || mastodon_hits(&agent, &query),
    );

    // Identity / crypto-adjacent public directories
    run_source(
        tx,
        "Page.Mention.Log.SearchingKeybase",
        &mut hits,
        &mut seen,
        || keybase_hits(&agent, &query),
    );

    // Package registries
    run_source(
        tx,
        "Page.Mention.Log.SearchingNpm",
        &mut hits,
        &mut seen,
        || npm_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingCrates",
        &mut hits,
        &mut seen,
        || crates_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingPypi",
        &mut hits,
        &mut seen,
        || pypi_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingRubygems",
        &mut hits,
        &mut seen,
        || rubygems_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingPackagist",
        &mut hits,
        &mut seen,
        || packagist_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingNuget",
        &mut hits,
        &mut seen,
        || nuget_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingDocker",
        &mut hits,
        &mut seen,
        || docker_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingHuggingFace",
        &mut hits,
        &mut seen,
        || huggingface_hits(&agent, &query),
    );

    // Academic / archival
    run_source(
        tx,
        "Page.Mention.Log.SearchingCrossref",
        &mut hits,
        &mut seen,
        || crossref_hits(&agent, kind, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingOpenAlex",
        &mut hits,
        &mut seen,
        || openalex_hits(&agent, kind, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingOrcid",
        &mut hits,
        &mut seen,
        || orcid_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingOpenLibrary",
        &mut hits,
        &mut seen,
        || openlibrary_hits(&agent, &query),
    );
    run_source(
        tx,
        "Page.Mention.Log.SearchingArchive",
        &mut hits,
        &mut seen,
        || archive_hits(&agent, &query),
    );

    // Paste / leak-surface via public web site filters (no scrape of gated paste APIs)
    run_source(
        tx,
        "Page.Mention.Log.SearchingPastes",
        &mut hits,
        &mut seen,
        || paste_surface_hits(&agent, &query),
    );

    // General web
    run_source(
        tx,
        "Page.Mention.Log.SearchingWeb",
        &mut hits,
        &mut seen,
        || ddg_hits(&agent, &query),
    );

    if hits.is_empty() {
        if rate_limited {
            return Err(MentionError::RateLimited);
        }
        return Err(MentionError::NoData);
    }

    let findings = build_findings(kind, &hits);
    let sources = unique_sources(&hits);
    emit(
        tx,
        MentionLog::Complete {
            hits: hits.len(),
            sources: sources.len(),
        },
    );

    Ok(MentionReport {
        query,
        kind,
        kind_key,
        hits,
        sources,
        findings,
    })
}

fn run_source<F>(
    tx: &Sender<MentionEvent>,
    source_key: &'static str,
    hits: &mut Vec<MentionHit>,
    seen: &mut BTreeSet<String>,
    f: F,
) where
    F: FnOnce() -> Vec<MentionHit>,
{
    emit(tx, MentionLog::Searching { source_key });
    push_hits(hits, seen, f());
}

fn emit(tx: &Sender<MentionEvent>, log: MentionLog) {
    let _ = tx.send(MentionEvent::Log(log));
}

fn normalize(raw: &str) -> Result<String, MentionError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(MentionError::EmptyTarget);
    }
    let s = s.trim_start_matches('@').trim();
    if s.is_empty() || s.chars().count() > 120 {
        return Err(MentionError::InvalidTarget);
    }
    if s.contains('\n') || s.contains('\r') {
        return Err(MentionError::InvalidTarget);
    }
    Ok(s.to_string())
}

fn classify(query: &str) -> QueryKind {
    if query.contains('@') && query.contains('.') && !query.contains(' ') {
        QueryKind::Email
    } else if !query.contains(' ')
        && query.len() <= 39
        && query
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        QueryKind::Handle
    } else {
        QueryKind::Name
    }
}

fn kind_key(kind: QueryKind) -> &'static str {
    match kind {
        QueryKind::Email => "Page.Mention.Kind.Email",
        QueryKind::Handle => "Page.Mention.Kind.Handle",
        QueryKind::Name => "Page.Mention.Kind.Name",
    }
}

fn push_hits(hits: &mut Vec<MentionHit>, seen: &mut BTreeSet<String>, incoming: Vec<MentionHit>) {
    for hit in incoming {
        if hits.len() >= MAX_HITS {
            break;
        }
        let key = if hit.url.is_empty() {
            format!("{}|{}", hit.source_key, hit.title.to_ascii_lowercase())
        } else {
            hit.url.to_ascii_lowercase()
        };
        if seen.insert(key) {
            hits.push(hit);
        }
    }
}

fn wiki_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://en.wikipedia.org/w/api.php?action=opensearch&limit=8&namespace=0&format=json&search={}",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let titles = value.get(1).and_then(Value::as_array);
    let descs = value.get(2).and_then(Value::as_array);
    let urls = value.get(3).and_then(Value::as_array);
    let mut out = Vec::new();
    if let (Some(titles), Some(urls)) = (titles, urls) {
        for (i, title) in titles.iter().enumerate() {
            let title = title.as_str().unwrap_or("").trim();
            if title.is_empty() {
                continue;
            }
            let page_url = urls
                .get(i)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let snippet = descs
                .and_then(|d| d.get(i))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            out.push(MentionHit {
                source_key: "Page.Mention.Source.Wikipedia",
                title: title.to_string(),
                url: page_url,
                snippet: clip(&snippet),
                when: String::new(),
            });
        }
    }
    out
}

fn wikidata_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://www.wikidata.org/w/api.php?action=wbsearchentities&search={}&language=en&limit=8&format=json",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("search").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let id = json_str(item, &["id"]);
        let title = first_str(item, &["label", "id"]);
        let snippet = json_str(item, &["description"]);
        if id.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Wikidata",
            title,
            url: format!("https://www.wikidata.org/wiki/{id}"),
            snippet: clip(&snippet),
            when: String::new(),
        });
    }
    out
}

fn github_hits(
    agent: &ureq::Agent,
    kind: QueryKind,
    query: &str,
) -> Result<Vec<MentionHit>, MentionError> {
    let mut out = Vec::new();

    let issues_q = match kind {
        QueryKind::Email => format!("\"{}\"", escape_search(query)),
        QueryKind::Handle => escape_search(query),
        QueryKind::Name => format!("\"{}\"", escape_search(query)),
    };
    let issues_url = format!(
        "https://api.github.com/search/issues?q={}&per_page=12",
        urlencode(&format!("{issues_q} type:issue"))
    );
    for item in github_search(agent, &issues_url)? {
        out.push(gh_issue_hit(item));
    }

    let commits_url = format!(
        "https://api.github.com/search/commits?q={}&per_page=10",
        urlencode(&match kind {
            QueryKind::Email => format!("author-email:{}", escape_search(query)),
            QueryKind::Handle => format!("author:{}", escape_search(query)),
            QueryKind::Name => format!("author-name:\"{}\"", escape_search(query)),
        })
    );
    if let Ok(commits) = github_search(agent, &commits_url) {
        for item in commits {
            out.push(gh_commit_hit(item));
        }
    }

    let users_url = format!(
        "https://api.github.com/search/users?q={}&per_page=8",
        urlencode(query)
    );
    if let Ok(users) = github_search(agent, &users_url) {
        for item in users {
            let login = json_str(&item, &["login"]);
            let url = json_str(&item, &["html_url"]);
            if login.is_empty() || url.is_empty() {
                continue;
            }
            out.push(MentionHit {
                source_key: "Page.Mention.Source.Github",
                title: login,
                url,
                snippet: clip(&json_str(&item, &["type"])),
                when: String::new(),
            });
        }
    }

    let repos_url = format!(
        "https://api.github.com/search/repositories?q={}&per_page=8",
        urlencode(&match kind {
            QueryKind::Email => format!("\"{}\"", escape_search(query)),
            QueryKind::Handle => escape_search(query),
            QueryKind::Name => format!("\"{}\"", escape_search(query)),
        })
    );
    if let Ok(repos) = github_search(agent, &repos_url) {
        for item in repos {
            let title = json_str(&item, &["full_name"]);
            let url = json_str(&item, &["html_url"]);
            if title.is_empty() || url.is_empty() {
                continue;
            }
            out.push(MentionHit {
                source_key: "Page.Mention.Source.Github",
                title,
                url,
                snippet: clip(&json_str(&item, &["description"])),
                when: json_str(&item, &["updated_at"]),
            });
        }
    }

    Ok(out)
}

fn github_search(agent: &ureq::Agent, url: &str) -> Result<Vec<Value>, MentionError> {
    let req = agent
        .get(url)
        .set("Accept", "application/vnd.github+json")
        .set("X-GitHub-Api-Version", "2022-11-28")
        .set("User-Agent", "TraceX/0.1 (developer recon GUI)");
    let response = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(403, _)) | Err(ureq::Error::Status(429, _)) => {
            return Err(MentionError::RateLimited)
        }
        Err(_) => return Err(MentionError::Network),
    };
    if response.status() == 403 || response.status() == 429 {
        return Err(MentionError::RateLimited);
    }
    if !(200..300).contains(&response.status()) {
        return Ok(Vec::new());
    }
    let raw = response.into_string().map_err(|_| MentionError::Network)?;
    let value: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
    Ok(value
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

fn gh_issue_hit(item: Value) -> MentionHit {
    let title = json_str(&item, &["title"]);
    let url = json_str(&item, &["html_url"]);
    let body = json_str(&item, &["body"]);
    MentionHit {
        source_key: "Page.Mention.Source.Github",
        title: if title.is_empty() { url.clone() } else { title },
        url,
        snippet: clip(&body),
        when: json_str(&item, &["updated_at"]),
    }
}

fn gh_commit_hit(item: Value) -> MentionHit {
    let sha = json_str(&item, &["sha"]);
    let short = if sha.len() >= 7 { &sha[..7] } else { sha.as_str() };
    let message = item
        .pointer("/commit/message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let url = json_str(&item, &["html_url"]);
    let repo = item
        .pointer("/repository/full_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    MentionHit {
        source_key: "Page.Mention.Source.Github",
        title: if repo.is_empty() {
            format!("commit {short}")
        } else {
            format!("{repo} {short}")
        },
        url,
        snippet: clip(&message),
        when: item
            .pointer("/commit/author/date")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    }
}

fn gitlab_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let mut out = Vec::new();
    for scope in ["projects", "users", "issues", "merge_requests"] {
        let url = format!(
            "https://gitlab.com/api/v4/search?scope={scope}&search={}&per_page=8",
            urlencode(query)
        );
        let Some(value) = get_json(agent, &url) else {
            continue;
        };
        let Some(arr) = value.as_array() else { continue };
        for item in arr.iter().take(8) {
            let title = first_str(item, &["name_with_namespace", "name", "username", "title"]);
            let page_url = first_str(item, &["web_url", "html_url"]);
            if title.is_empty() {
                continue;
            }
            out.push(MentionHit {
                source_key: "Page.Mention.Source.Gitlab",
                title,
                url: page_url,
                snippet: clip(&first_str(item, &["description", "bio", "public_email"])),
                when: first_str(item, &["updated_at", "created_at"]),
            });
        }
    }
    out
}

fn bitbucket_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://api.bitbucket.org/2.0/repositories?role=member&q=name~\"{}\"&pagelen=8",
        escape_search(query).replace('"', "")
    );
    // Public search endpoint is limited; fall back to workspace/repo search query param.
    let alt = format!(
        "https://api.bitbucket.org/2.0/repositories?q=name~\"{}\"&pagelen=8",
        urlencode(&escape_search(query).replace('"', ""))
    );
    let value = get_json(agent, &alt).or_else(|| get_json(agent, &url));
    let Some(value) = value else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("values").and_then(Value::as_array) else {
        return out;
    };
    for item in arr.iter().take(8) {
        let title = first_str(item, &["full_name", "name"]);
        let page_url = item
            .pointer("/links/html/href")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if title.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Bitbucket",
            title,
            url: page_url,
            snippet: clip(&json_str(item, &["description"])),
            when: json_str(item, &["updated_on"]),
        });
    }
    out
}

fn codeberg_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    // Forgejo/Gitea compatible public search.
    let url = format!(
        "https://codeberg.org/api/v1/repos/search?q={}&limit=8",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("data").and_then(Value::as_array) else {
        return out;
    };
    for item in arr.iter().take(8) {
        let title = first_str(item, &["full_name", "name"]);
        let page_url = json_str(item, &["html_url"]);
        if title.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Codeberg",
            title,
            url: page_url,
            snippet: clip(&json_str(item, &["description"])),
            when: json_str(item, &["updated_at"]),
        });
    }
    out
}

fn hn_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://hn.algolia.com/api/v1/search?query={}&tags=(story,comment)&hitsPerPage=15",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("hits").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let title = first_str(item, &["title", "story_title"]);
        let object_id = json_str(item, &["objectID"]);
        let story_url = json_str(item, &["url"]);
        let hn_url = if object_id.is_empty() {
            story_url.clone()
        } else {
            format!("https://news.ycombinator.com/item?id={object_id}")
        };
        let snippet = first_str(item, &["comment_text", "story_text"]);
        if title.is_empty() && snippet.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Hn",
            title: if title.is_empty() {
                clip(&snippet)
            } else {
                title
            },
            url: if hn_url.is_empty() { story_url } else { hn_url },
            snippet: clip(&snippet),
            when: json_str(item, &["created_at"]),
        });
    }
    out
}

fn lobsters_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://lobste.rs/search?q={}&what=stories&order=newest",
        urlencode(query)
    );
    let req = agent
        .get(&url)
        .set("Accept", "application/json")
        .set("User-Agent", "TraceX/0.1 (developer recon GUI)");
    let Ok(response) = req.call() else {
        return Vec::new();
    };
    if !(200..300).contains(&response.status()) {
        return Vec::new();
    }
    let Ok(raw) = response.into_string() else {
        return Vec::new();
    };
    // Prefer JSON if available; otherwise parse light HTML titles.
    if let Ok(value) = serde_json::from_str::<Value>(&raw) {
        let mut out = Vec::new();
        if let Some(arr) = value.as_array() {
            for item in arr.iter().take(12) {
                let title = json_str(item, &["title"]);
                let page_url = first_str(item, &["short_id_url", "url"]);
                if title.is_empty() {
                    continue;
                }
                out.push(MentionHit {
                    source_key: "Page.Mention.Source.Lobsters",
                    title,
                    url: page_url,
                    snippet: clip(&json_str(item, &["description_plain"])),
                    when: json_str(item, &["created_at"]),
                });
            }
        }
        return out;
    }
    parse_lobsters_html(&raw)
}

fn parse_lobsters_html(html: &str) -> Vec<MentionHit> {
    let mut out = Vec::new();
    let mut rest = html;
    while out.len() < 10 {
        let Some(idx) = rest.find("class=\"u-url\"") else { break };
        let after = &rest[idx..];
        let Some(href_idx) = after.find("href=\"") else {
            rest = &after[12..];
            continue;
        };
        let href_rest = &after[href_idx + 6..];
        let end = href_rest.find('"').unwrap_or(0);
        let href = &href_rest[..end];
        let url = if href.starts_with("http") {
            href.to_string()
        } else {
            format!("https://lobste.rs{href}")
        };
        let title = nearby_anchor_text(href_rest);
        if !title.is_empty() {
            out.push(MentionHit {
                source_key: "Page.Mention.Source.Lobsters",
                title,
                url,
                snippet: String::new(),
                when: String::new(),
            });
        }
        rest = &href_rest[end.max(1)..];
    }
    out
}

fn nearby_anchor_text(after_href: &str) -> String {
    let Some(gt) = after_href.find('>') else {
        return String::new();
    };
    let rest = &after_href[gt + 1..];
    let end = rest.find('<').unwrap_or(rest.len().min(160));
    clip(rest[..end].trim())
}

fn reddit_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://www.reddit.com/search.json?q={}&limit=12&sort=relevance&t=all",
        urlencode(query)
    );
    let req = agent
        .get(&url)
        .set("User-Agent", "TraceX/0.1 (developer recon GUI)");
    let Ok(response) = req.call() else {
        return Vec::new();
    };
    if !(200..300).contains(&response.status()) {
        return Vec::new();
    }
    let Ok(raw) = response.into_string() else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(children) = value.pointer("/data/children").and_then(Value::as_array) else {
        return out;
    };
    for child in children {
        let Some(data) = child.get("data") else { continue };
        let title = json_str(data, &["title"]);
        let permalink = json_str(data, &["permalink"]);
        let url = if permalink.starts_with("http") {
            permalink
        } else if permalink.is_empty() {
            json_str(data, &["url"])
        } else {
            format!("https://www.reddit.com{permalink}")
        };
        if title.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Reddit",
            title,
            url,
            snippet: clip(&json_str(data, &["selftext"])),
            when: String::new(),
        });
    }
    out
}

fn stackexchange_hits(
    agent: &ureq::Agent,
    query: &str,
    site: &str,
    source_key: &'static str,
) -> Vec<MentionHit> {
    let url = format!(
        "https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance&q={}&site={site}&pagesize=8&filter=default",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("items").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let title = html_unescape(&json_str(item, &["title"]));
        let page_url = json_str(item, &["link"]);
        if title.is_empty() || page_url.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key,
            title,
            url: page_url,
            snippet: String::new(),
            when: String::new(),
        });
    }
    out
}

fn devto_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://dev.to/search/feed_content?per_page=12&page=1&search_fields=article&q={}",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        // Fallback: recent articles filtered client-side is weak; try tag-less list search endpoint.
        return devto_articles_fallback(agent, query);
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("result").and_then(Value::as_array) else {
        return devto_articles_fallback(agent, query);
    };
    for item in arr.iter().take(12) {
        let title = first_str(item, &["title"]);
        let path = first_str(item, &["path"]);
        if title.is_empty() {
            continue;
        }
        let page_url = if path.starts_with("http") {
            path
        } else if path.is_empty() {
            String::new()
        } else {
            format!("https://dev.to{path}")
        };
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Devto",
            title,
            url: page_url,
            snippet: clip(&first_str(item, &["class_name"])),
            when: first_str(item, &["published_at_int"]),
        });
    }
    if out.is_empty() {
        return devto_articles_fallback(agent, query);
    }
    out
}

fn devto_articles_fallback(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = "https://dev.to/api/articles?per_page=30";
    let Some(value) = get_json(agent, url) else {
        return Vec::new();
    };
    let needle = query.to_ascii_lowercase();
    let mut out = Vec::new();
    let Some(arr) = value.as_array() else {
        return out;
    };
    for item in arr {
        let title = json_str(item, &["title"]);
        let desc = json_str(item, &["description"]);
        let blob = format!("{title} {desc}").to_ascii_lowercase();
        if !blob.contains(&needle) {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Devto",
            title,
            url: json_str(item, &["url"]),
            snippet: clip(&desc),
            when: json_str(item, &["published_at"]),
        });
        if out.len() >= 8 {
            break;
        }
    }
    out
}

fn mastodon_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://mastodon.social/api/v2/search?q={}&type=accounts&limit=8",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("accounts").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let acct = first_str(item, &["acct", "username"]);
        let page_url = json_str(item, &["url"]);
        if acct.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Mastodon",
            title: acct,
            url: page_url,
            snippet: clip(&json_str(item, &["display_name"])),
            when: String::new(),
        });
    }
    // Also pull statuses when available.
    if let Some(statuses) = value.get("statuses").and_then(Value::as_array) {
        for item in statuses.iter().take(6) {
            let page_url = json_str(item, &["url"]);
            let content = json_str(item, &["content"]);
            if page_url.is_empty() {
                continue;
            }
            out.push(MentionHit {
                source_key: "Page.Mention.Source.Mastodon",
                title: clip(&strip_tags(&content)),
                url: page_url,
                snippet: clip(&content),
                when: json_str(item, &["created_at"]),
            });
        }
    }
    out
}

fn keybase_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://keybase.io/_/api/1.0/user/autocomplete.json?q={}",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value
        .pointer("/completions")
        .and_then(Value::as_array)
        else {
            return out;
        };
    for item in arr.iter().take(8) {
        let username = item
            .pointer("/components/username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if username.is_empty() {
            continue;
        }
        let full = item
            .pointer("/components/full_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Keybase",
            title: username.clone(),
            url: format!("https://keybase.io/{username}"),
            snippet: clip(&full),
            when: String::new(),
        });
    }
    out
}

fn npm_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://registry.npmjs.org/-/v1/search?text={}&size=10",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("objects").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let pkg = item.get("package").cloned().unwrap_or(Value::Null);
        let name = json_str(&pkg, &["name"]);
        if name.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Npm",
            title: name.clone(),
            url: format!("https://www.npmjs.com/package/{name}"),
            snippet: clip(&json_str(&pkg, &["description"])),
            when: json_str(&pkg, &["date"]),
        });
    }
    out
}

fn crates_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://crates.io/api/v1/crates?q={}&per_page=10",
        urlencode(query)
    );
    let req = agent
        .get(&url)
        .set("User-Agent", "TraceX/0.1 (developer recon GUI)");
    let Ok(response) = req.call() else {
        return Vec::new();
    };
    if !(200..300).contains(&response.status()) {
        return Vec::new();
    }
    let Ok(raw) = response.into_string() else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("crates").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let name = json_str(item, &["name"]);
        if name.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Crates",
            title: name.clone(),
            url: format!("https://crates.io/crates/{name}"),
            snippet: clip(&json_str(item, &["description"])),
            when: json_str(item, &["updated_at"]),
        });
    }
    out
}

fn pypi_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    // Warehouse JSON search is limited; use XML-RPC-less JSON via pypi.org search HTML is brittle.
    // Exact package probe + simple name slug attempt.
    let slug = query
        .trim()
        .to_ascii_lowercase()
        .replace(' ', "-")
        .replace('_', "-");
    let mut out = Vec::new();
    for candidate in [query.to_ascii_lowercase(), slug] {
        if candidate.is_empty() || candidate.contains(' ') {
            continue;
        }
        let url = format!("https://pypi.org/pypi/{candidate}/json");
        let Some(value) = get_json(agent, &url) else {
            continue;
        };
        let info = value.get("info").cloned().unwrap_or(Value::Null);
        let name = json_str(&info, &["name"]);
        if name.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Pypi",
            title: name.clone(),
            url: format!("https://pypi.org/project/{name}/"),
            snippet: clip(&json_str(&info, &["summary"])),
            when: String::new(),
        });
        break;
    }
    out
}

fn rubygems_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://rubygems.org/api/v1/search.json?query={}",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.as_array() else {
        return out;
    };
    for item in arr.iter().take(10) {
        let name = json_str(item, &["name"]);
        if name.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Rubygems",
            title: name.clone(),
            url: format!("https://rubygems.org/gems/{name}"),
            snippet: clip(&json_str(item, &["info"])),
            when: String::new(),
        });
    }
    out
}

fn packagist_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://packagist.org/search.json?q={}",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("results").and_then(Value::as_array) else {
        return out;
    };
    for item in arr.iter().take(10) {
        let name = json_str(item, &["name"]);
        let page_url = json_str(item, &["url"]);
        if name.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Packagist",
            title: name,
            url: page_url,
            snippet: clip(&json_str(item, &["description"])),
            when: String::new(),
        });
    }
    out
}

fn nuget_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://azuresearch-usnc.nuget.org/query?q={}&take=10",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("data").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let id = json_str(item, &["id"]);
        if id.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Nuget",
            title: id.clone(),
            url: format!("https://www.nuget.org/packages/{id}"),
            snippet: clip(&json_str(item, &["description"])),
            when: String::new(),
        });
    }
    out
}

fn docker_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://hub.docker.com/v2/search/repositories/?query={}&page_size=10",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("results").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let name = first_str(item, &["repo_name", "name"]);
        if name.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Docker",
            title: name.clone(),
            url: format!("https://hub.docker.com/r/{name}"),
            snippet: clip(&json_str(item, &["short_description"])),
            when: String::new(),
        });
    }
    out
}

fn huggingface_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let mut out = Vec::new();
    for (kind, path) in [("models", "models"), ("datasets", "datasets"), ("spaces", "spaces")] {
        let url = format!(
            "https://huggingface.co/api/{path}?search={}&limit=6",
            urlencode(query)
        );
        let Some(value) = get_json(agent, &url) else {
            continue;
        };
        let Some(arr) = value.as_array() else { continue };
        for item in arr {
            let id = first_str(item, &["id", "modelId", "name"]);
            if id.is_empty() {
                continue;
            }
            out.push(MentionHit {
                source_key: "Page.Mention.Source.HuggingFace",
                title: format!("{kind}: {id}"),
                url: format!("https://huggingface.co/{id}"),
                snippet: clip(&first_str(item, &["pipeline_tag", "description"])),
                when: String::new(),
            });
        }
    }
    out
}

fn crossref_hits(agent: &ureq::Agent, kind: QueryKind, query: &str) -> Vec<MentionHit> {
    let q = match kind {
        QueryKind::Name | QueryKind::Handle => format!("query.author={}", urlencode(query)),
        QueryKind::Email => format!("query={}", urlencode(query)),
    };
    let url = format!("https://api.crossref.org/works?{q}&rows=8");
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.pointer("/message/items").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let title = item
            .get("title")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let doi = json_str(item, &["DOI"]);
        if title.is_empty() {
            continue;
        }
        let page_url = if doi.is_empty() {
            String::new()
        } else {
            format!("https://doi.org/{doi}")
        };
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Crossref",
            title,
            url: page_url,
            snippet: clip(&doi),
            when: String::new(),
        });
    }
    out
}

fn openalex_hits(agent: &ureq::Agent, kind: QueryKind, query: &str) -> Vec<MentionHit> {
    let url = match kind {
        QueryKind::Name | QueryKind::Handle => format!(
            "https://api.openalex.org/authors?search={}&per_page=8",
            urlencode(query)
        ),
        QueryKind::Email => format!(
            "https://api.openalex.org/works?search={}&per_page=8",
            urlencode(query)
        ),
    };
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("results").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let title = first_str(item, &["display_name", "title"]);
        let page_url = first_str(item, &["id"]);
        if title.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.OpenAlex",
            title,
            url: page_url,
            snippet: clip(&first_str(item, &["orcid", "type"])),
            when: String::new(),
        });
    }
    out
}

fn orcid_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://pub.orcid.org/v3.0/expanded-search/?q={}&rows=8",
        urlencode(query)
    );
    let req = agent
        .get(&url)
        .set("Accept", "application/json")
        .set("User-Agent", "TraceX/0.1 (developer recon GUI)");
    let Ok(response) = req.call() else {
        return Vec::new();
    };
    if !(200..300).contains(&response.status()) {
        return Vec::new();
    }
    let Ok(raw) = response.into_string() else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value
        .get("expanded-result")
        .and_then(Value::as_array)
        else {
            return out;
        };
    for item in arr.iter().take(8) {
        let orcid = json_str(item, &["orcid-id"]);
        let given = json_str(item, &["given-names"]);
        let family = json_str(item, &["family-names"]);
        let title = format!("{given} {family}").trim().to_string();
        if orcid.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Orcid",
            title: if title.is_empty() {
                orcid.clone()
            } else {
                title
            },
            url: format!("https://orcid.org/{orcid}"),
            snippet: clip(&orcid),
            when: String::new(),
        });
    }
    out
}

fn openlibrary_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://openlibrary.org/search.json?q={}&limit=8",
        urlencode(query)
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.get("docs").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let title = json_str(item, &["title"]);
        let key = json_str(item, &["key"]);
        if title.is_empty() || key.is_empty() {
            continue;
        }
        let authors = item
            .get("author_name")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        out.push(MentionHit {
            source_key: "Page.Mention.Source.OpenLibrary",
            title,
            url: format!("https://openlibrary.org{key}"),
            snippet: clip(&authors),
            when: String::new(),
        });
    }
    out
}

fn archive_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://archive.org/advancedsearch.php?q={}&fl[]=identifier&fl[]=title&fl[]=description&rows=8&page=1&output=json",
        urlencode(&format!("\"{query}\""))
    );
    let Some(value) = get_json(agent, &url) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(arr) = value.pointer("/response/docs").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let id = json_str(item, &["identifier"]);
        let title = first_str(item, &["title", "identifier"]);
        if id.is_empty() {
            continue;
        }
        out.push(MentionHit {
            source_key: "Page.Mention.Source.Archive",
            title,
            url: format!("https://archive.org/details/{id}"),
            snippet: clip(&json_str(item, &["description"])),
            when: String::new(),
        });
    }
    out
}

fn paste_surface_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    // Public web surface for paste sites via DuckDuckGo site filters.
    let mut out = Vec::new();
    for (site, source_key) in [
        ("pastebin.com", "Page.Mention.Source.Pastebin"),
        ("paste.ee", "Page.Mention.Source.PasteEe"),
        ("dpaste.org", "Page.Mention.Source.Dpaste"),
        ("gist.github.com", "Page.Mention.Source.Gist"),
        ("ideone.com", "Page.Mention.Source.Ideone"),
    ] {
        let q = format!("site:{site} \"{query}\"");
        let url = format!("https://html.duckduckgo.com/html/?q={}", urlencode(&q));
        let req = agent
            .get(&url)
            .set("User-Agent", "TraceX/0.1 (developer recon GUI)")
            .set("Accept", "text/html");
        let Ok(response) = req.call() else {
            continue;
        };
        if !(200..300).contains(&response.status()) {
            continue;
        }
        let Ok(html) = response.into_string() else {
            continue;
        };
        for mut hit in parse_ddg_html(&html).into_iter().take(4) {
            hit.source_key = source_key;
            out.push(hit);
        }
    }
    out
}

fn ddg_hits(agent: &ureq::Agent, query: &str) -> Vec<MentionHit> {
    let url = format!(
        "https://html.duckduckgo.com/html/?q={}",
        urlencode(query)
    );
    let req = agent
        .get(&url)
        .set("User-Agent", "TraceX/0.1 (developer recon GUI)")
        .set("Accept", "text/html");
    let Ok(response) = req.call() else {
        return Vec::new();
    };
    if !(200..300).contains(&response.status()) {
        return Vec::new();
    }
    let Ok(html) = response.into_string() else {
        return Vec::new();
    };
    parse_ddg_html(&html)
}

fn parse_ddg_html(html: &str) -> Vec<MentionHit> {
    let mut out = Vec::new();
    let mut rest = html;
    while out.len() < 12 {
        let Some(idx) = rest.find("uddg=") else { break };
        let after = &rest[idx + 5..];
        let end = after
            .find('"')
            .or_else(|| after.find('&'))
            .unwrap_or(after.len().min(800));
        let encoded = &after[..end];
        let url = urldecode(encoded);
        if url.starts_with("http://") || url.starts_with("https://") {
            let title = nearby_title(&rest[..idx.saturating_add(80).min(rest.len())], after);
            if !out.iter().any(|h: &MentionHit| h.url == url) {
                out.push(MentionHit {
                    source_key: "Page.Mention.Source.Web",
                    title: if title.is_empty() {
                        host_of(&url).unwrap_or_else(|| url.clone())
                    } else {
                        title
                    },
                    url,
                    snippet: String::new(),
                    when: String::new(),
                });
            }
        }
        rest = &after[end.min(after.len())..];
    }
    out
}

fn nearby_title(before: &str, after: &str) -> String {
    let blob = format!("{before}{after}");
    let lower = blob.to_ascii_lowercase();
    if let Some(gt) = lower.find('>') {
        if let Some(end) = lower[gt + 1..].find('<') {
            let t = html_unescape(blob[gt + 1..gt + 1 + end].trim());
            if t.len() >= 3 && t.len() <= 180 && !t.contains("uddg") {
                return t;
            }
        }
    }
    String::new()
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let host = rest.split('/').next()?;
    Some(host.trim().to_string())
}

fn build_findings(kind: QueryKind, hits: &[MentionHit]) -> Vec<&'static str> {
    let mut out = Vec::new();
    match kind {
        QueryKind::Email => out.push("Page.Mention.Finding.EmailSeed"),
        QueryKind::Handle => out.push("Page.Mention.Finding.HandleSeed"),
        QueryKind::Name => out.push("Page.Mention.Finding.NameSeed"),
    }

    let checks: &[(&'static str, &'static str)] = &[
        ("Page.Mention.Source.Wikipedia", "Page.Mention.Finding.Wikipedia"),
        ("Page.Mention.Source.Wikidata", "Page.Mention.Finding.Wikidata"),
        ("Page.Mention.Source.Github", "Page.Mention.Finding.Github"),
        ("Page.Mention.Source.Gitlab", "Page.Mention.Finding.Gitlab"),
        ("Page.Mention.Source.Bitbucket", "Page.Mention.Finding.Bitbucket"),
        ("Page.Mention.Source.Codeberg", "Page.Mention.Finding.Codeberg"),
        ("Page.Mention.Source.Hn", "Page.Mention.Finding.Hn"),
        ("Page.Mention.Source.Lobsters", "Page.Mention.Finding.Lobsters"),
        ("Page.Mention.Source.Reddit", "Page.Mention.Finding.Reddit"),
        ("Page.Mention.Source.StackOverflow", "Page.Mention.Finding.StackOverflow"),
        ("Page.Mention.Source.StackExchange", "Page.Mention.Finding.StackExchange"),
        ("Page.Mention.Source.Devto", "Page.Mention.Finding.Devto"),
        ("Page.Mention.Source.Mastodon", "Page.Mention.Finding.Mastodon"),
        ("Page.Mention.Source.Keybase", "Page.Mention.Finding.Keybase"),
        ("Page.Mention.Source.Npm", "Page.Mention.Finding.Packages"),
        ("Page.Mention.Source.Crates", "Page.Mention.Finding.Packages"),
        ("Page.Mention.Source.Pypi", "Page.Mention.Finding.Packages"),
        ("Page.Mention.Source.Rubygems", "Page.Mention.Finding.Packages"),
        ("Page.Mention.Source.Packagist", "Page.Mention.Finding.Packages"),
        ("Page.Mention.Source.Nuget", "Page.Mention.Finding.Packages"),
        ("Page.Mention.Source.Docker", "Page.Mention.Finding.Packages"),
        ("Page.Mention.Source.HuggingFace", "Page.Mention.Finding.HuggingFace"),
        ("Page.Mention.Source.Crossref", "Page.Mention.Finding.Academic"),
        ("Page.Mention.Source.OpenAlex", "Page.Mention.Finding.Academic"),
        ("Page.Mention.Source.Orcid", "Page.Mention.Finding.Academic"),
        ("Page.Mention.Source.OpenLibrary", "Page.Mention.Finding.OpenLibrary"),
        ("Page.Mention.Source.Archive", "Page.Mention.Finding.Archive"),
        ("Page.Mention.Source.Pastebin", "Page.Mention.Finding.Pastes"),
        ("Page.Mention.Source.PasteEe", "Page.Mention.Finding.Pastes"),
        ("Page.Mention.Source.Dpaste", "Page.Mention.Finding.Pastes"),
        ("Page.Mention.Source.Gist", "Page.Mention.Finding.Pastes"),
        ("Page.Mention.Source.Ideone", "Page.Mention.Finding.Pastes"),
        ("Page.Mention.Source.Web", "Page.Mention.Finding.Web"),
    ];

    let mut seen_findings = BTreeSet::new();
    for (source, finding) in checks {
        if hits.iter().any(|h| h.source_key == *source) && seen_findings.insert(*finding) {
            out.push(*finding);
        }
    }
    out
}

fn unique_sources(hits: &[MentionHit]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for h in hits {
        set.insert(h.source_key.to_string());
    }
    set.into_iter().collect()
}

fn get_json(agent: &ureq::Agent, url: &str) -> Option<Value> {
    let response = agent
        .get(url)
        .set("User-Agent", "TraceX/0.1 (developer recon GUI)")
        .call()
        .ok()?;
    if !(200..300).contains(&response.status()) {
        return None;
    }
    let raw = response.into_string().ok()?;
    serde_json::from_str(&raw).ok()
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
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn first_str(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        let s = json_str(value, &[key]);
        if !s.is_empty() {
            return html_unescape(&strip_tags(&s));
        }
    }
    String::new()
}

fn clip(s: &str) -> String {
    let cleaned = html_unescape(&strip_tags(s));
    let trimmed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    trimmed.chars().take(SNIPPET_CHARS).collect()
}

fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

fn escape_search(s: &str) -> String {
    s.replace('"', " ")
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn urldecode(s: &str) -> String {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = &s[i + 1..i + 3];
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_kinds() {
        assert_eq!(classify("ada@example.com"), QueryKind::Email);
        assert_eq!(classify("octocat"), QueryKind::Handle);
        assert_eq!(classify("Ada Lovelace"), QueryKind::Name);
    }

    #[test]
    fn normalize_at() {
        assert_eq!(normalize(" @octocat ").unwrap(), "octocat");
    }

    #[test]
    fn parse_ddg_uddg() {
        let html = r#"<a href="https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fpage">Example</a>"#;
        let hits = parse_ddg_html(html);
        assert!(hits.iter().any(|h| h.url == "https://example.com/page"));
    }
}
