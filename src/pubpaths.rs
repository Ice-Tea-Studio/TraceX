//! Public Paths: robots.txt, sitemap, and common public path clues.

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde::Serialize;

const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 512 * 1024;
const MAX_SITEMAP_URLS: usize = 80;
const MAX_CHILD_SITEMAPS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PubPathsError {
    EmptyTarget,
    InvalidTarget,
    NoData,
}

#[derive(Debug, Clone)]
pub enum PubPathsLog {
    FetchingRobots,
    ParsingRobots { rules: usize },
    FetchingSitemap { url: String },
    Probing { path: String },
    Complete { hits: usize },
}

#[derive(Debug, Clone)]
pub enum PubPathsEvent {
    Log(PubPathsLog),
    Finished(PubPathsResult),
}

#[derive(Debug, Clone, Serialize)]
pub struct PathHit {
    pub path: String,
    pub status: u16,
    pub kind: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RobotsRule {
    pub directive: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PubPathsReport {
    pub target: String,
    pub base_url: String,
    pub robots_present: bool,
    pub robots_rules: Vec<RobotsRule>,
    pub sitemap_urls: Vec<String>,
    pub hits: Vec<PathHit>,
    pub findings: Vec<&'static str>,
}

pub type PubPathsResult = Result<PubPathsReport, PubPathsError>;

/// Collect robots / sitemap / common public path clues for a host.
pub fn lookup(raw: &str, tx: &Sender<PubPathsEvent>) -> PubPathsResult {
    let host = normalize(raw)?;
    let prefer_http = raw.trim().starts_with("http://");
    let base = if prefer_http {
        format!("http://{host}")
    } else {
        format!("https://{host}")
    };

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .redirects(3)
        .user_agent("TraceX/0.1 (developer recon GUI)")
        .build();

    let mut robots_rules = Vec::new();
    let mut sitemap_urls = Vec::new();
    let mut hits = Vec::new();
    let mut robots_present = false;

    emit(tx, PubPathsLog::FetchingRobots);
    let robots_url = format!("{base}/robots.txt");
    match fetch_text(&agent, &robots_url) {
        Some((status, body)) => {
            hits.push(PathHit {
                path: "/robots.txt".into(),
                status,
                kind: "robots".into(),
                note: content_note(status, body.len()),
            });
            if (200..300).contains(&status) && !body.trim().is_empty() {
                robots_present = true;
                let (rules, maps) = parse_robots(&body);
                robots_rules = rules;
                for m in maps {
                    push_unique(&mut sitemap_urls, m);
                }
                emit(
                    tx,
                    PubPathsLog::ParsingRobots {
                        rules: robots_rules.len(),
                    },
                );
            }
        }
        None => {
            hits.push(PathHit {
                path: "/robots.txt".into(),
                status: 0,
                kind: "robots".into(),
                note: "unreachable".into(),
            });
        }
    }

    // Default sitemap candidates when robots did not name any.
    if sitemap_urls.is_empty() {
        for candidate in [
            format!("{base}/sitemap.xml"),
            format!("{base}/sitemap_index.xml"),
            format!("{base}/sitemap.txt"),
        ] {
            push_unique(&mut sitemap_urls, candidate);
        }
    }

    let mut discovered_from_sitemaps = Vec::new();
    let maps_to_fetch: Vec<String> = sitemap_urls.iter().take(6).cloned().collect();
    for map_url in maps_to_fetch {
        emit(
            tx,
            PubPathsLog::FetchingSitemap {
                url: map_url.clone(),
            },
        );
        let path_label = path_of(&map_url).unwrap_or_else(|| map_url.clone());
        match fetch_text(&agent, &map_url) {
            Some((status, body)) => {
                hits.push(PathHit {
                    path: path_label,
                    status,
                    kind: "sitemap".into(),
                    note: content_note(status, body.len()),
                });
                if (200..300).contains(&status) {
                    let (locs, children) = parse_sitemap(&body);
                    for loc in locs {
                        push_unique(&mut discovered_from_sitemaps, loc);
                    }
                    for (i, child) in children.into_iter().enumerate() {
                        if i >= MAX_CHILD_SITEMAPS {
                            break;
                        }
                        if !sitemap_urls.iter().any(|u| u == &child) {
                            push_unique(&mut sitemap_urls, child.clone());
                            emit(
                                tx,
                                PubPathsLog::FetchingSitemap {
                                    url: child.clone(),
                                },
                            );
                            if let Some((st, child_body)) = fetch_text(&agent, &child) {
                                let child_path =
                                    path_of(&child).unwrap_or_else(|| child.clone());
                                hits.push(PathHit {
                                    path: child_path,
                                    status: st,
                                    kind: "sitemap".into(),
                                    note: content_note(st, child_body.len()),
                                });
                                if (200..300).contains(&st) {
                                    let (locs, _) = parse_sitemap(&child_body);
                                    for loc in locs {
                                        push_unique(&mut discovered_from_sitemaps, loc);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            None => {
                hits.push(PathHit {
                    path: path_label,
                    status: 0,
                    kind: "sitemap".into(),
                    note: "unreachable".into(),
                });
            }
        }
    }

    if discovered_from_sitemaps.len() > MAX_SITEMAP_URLS {
        discovered_from_sitemaps.truncate(MAX_SITEMAP_URLS);
    }

    for probe in COMMON_PROBES {
        // Skip probes already covered by robots/sitemap fetch rows.
        if hits.iter().any(|h| h.path == *probe) {
            continue;
        }
        emit(tx, PubPathsLog::Probing { path: (*probe).into() });
        let url = format!("{base}{probe}");
        match probe_status(&agent, &url) {
            Some(status) => {
                // Keep interesting statuses: present, redirect, auth, or odd success-ish.
                if status == 0 {
                    continue;
                }
                if interesting_status(status) || ALWAYS_SHOW.contains(probe) {
                    hits.push(PathHit {
                        path: (*probe).into(),
                        status,
                        kind: "probe".into(),
                        note: status_note(status),
                    });
                }
            }
            None => {}
        }
    }

    // Surface a sample of sitemap-listed URLs as listed hits (not re-fetched).
    for loc in discovered_from_sitemaps.iter().take(40) {
        let path = path_of(loc).unwrap_or_else(|| loc.clone());
        hits.push(PathHit {
            path,
            status: 0,
            kind: "listed".into(),
            note: "sitemap".into(),
        });
    }

    dedupe_hits(&mut hits);

    if !robots_present
        && discovered_from_sitemaps.is_empty()
        && hits
            .iter()
            .filter(|h| h.kind != "listed" && interesting_status(h.status))
            .count()
            == 0
    {
        return Err(PubPathsError::NoData);
    }

    let findings = build_findings(robots_present, &robots_rules, &discovered_from_sitemaps, &hits);
    emit(
        tx,
        PubPathsLog::Complete {
            hits: hits.iter().filter(|h| h.kind != "listed").count(),
        },
    );

    Ok(PubPathsReport {
        target: host,
        base_url: base,
        robots_present,
        robots_rules,
        sitemap_urls: discovered_from_sitemaps,
        hits,
        findings,
    })
}

const COMMON_PROBES: &[&str] = &[
    "/.well-known/security.txt",
    "/security.txt",
    "/.well-known/change-password",
    "/.well-known/assetlinks.json",
    "/.well-known/apple-app-site-association",
    "/humans.txt",
    "/ads.txt",
    "/app-ads.txt",
    "/llms.txt",
    "/favicon.ico",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/browserconfig.xml",
    "/manifest.json",
    "/site.webmanifest",
    "/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/api-docs",
    "/graphql",
    "/.git/HEAD",
];

const ALWAYS_SHOW: &[&str] = &[
    "/.well-known/security.txt",
    "/security.txt",
    "/humans.txt",
    "/ads.txt",
    "/llms.txt",
    "/favicon.ico",
    "/manifest.json",
];

fn interesting_status(status: u16) -> bool {
    matches!(status, 200..=299 | 301 | 302 | 307 | 308 | 401 | 403)
}

fn status_note(status: u16) -> String {
    match status {
        200..=299 => "present".into(),
        301 | 302 | 307 | 308 => "redirect".into(),
        401 => "auth".into(),
        403 => "forbidden".into(),
        404 => "missing".into(),
        0 => "unreachable".into(),
        _ => format!("http {status}"),
    }
}

fn content_note(status: u16, bytes: usize) -> String {
    if !(200..300).contains(&status) {
        return status_note(status);
    }
    format!("{bytes} B")
}

fn emit(tx: &Sender<PubPathsEvent>, log: PubPathsLog) {
    let _ = tx.send(PubPathsEvent::Log(log));
}

fn normalize(raw: &str) -> Result<String, PubPathsError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(PubPathsError::EmptyTarget);
    }
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s);
    let s = s.trim().trim_end_matches('.').to_lowercase();
    if s.is_empty() || s.contains(' ') {
        return Err(PubPathsError::InvalidTarget);
    }
    Ok(s)
}

fn fetch_text(agent: &ureq::Agent, url: &str) -> Option<(u16, String)> {
    let resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(code, r)) => {
            let body = read_body(r);
            return Some((code as u16, body));
        }
        Err(_) => return None,
    };
    let status = resp.status();
    let body = read_body(resp);
    Some((status, body))
}

fn probe_status(agent: &ureq::Agent, url: &str) -> Option<u16> {
    // Prefer HEAD; fall back to GET when HEAD is rejected.
    match agent.request("HEAD", url).call() {
        Ok(r) => Some(r.status()),
        Err(ureq::Error::Status(code, _)) => Some(code as u16),
        Err(_) => match agent.get(url).call() {
            Ok(r) => Some(r.status()),
            Err(ureq::Error::Status(code, _)) => Some(code as u16),
            Err(_) => None,
        },
    }
}

fn read_body(resp: ureq::Response) -> String {
    let mut buf = Vec::new();
    let mut reader = resp.into_reader();
    let mut chunk = [0_u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remain = MAX_BODY.saturating_sub(buf.len());
                if remain == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n.min(remain)]);
                if buf.len() >= MAX_BODY {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn parse_robots(body: &str) -> (Vec<RobotsRule>, Vec<String>) {
    let mut rules = Vec::new();
    let mut sitemaps = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().to_string();
        if value.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("sitemap") {
            sitemaps.push(value);
            continue;
        }
        if key.eq_ignore_ascii_case("user-agent")
            || key.eq_ignore_ascii_case("allow")
            || key.eq_ignore_ascii_case("disallow")
            || key.eq_ignore_ascii_case("crawl-delay")
        {
            rules.push(RobotsRule {
                directive: key.to_ascii_lowercase(),
                value,
            });
        }
    }
    if rules.len() > 120 {
        rules.truncate(120);
    }
    (rules, sitemaps)
}

fn parse_sitemap(body: &str) -> (Vec<String>, Vec<String>) {
    let mut locs = Vec::new();
    let mut children = Vec::new();
    let lower = body.to_lowercase();
    let is_index = lower.contains("<sitemapindex");
    let mut rest = body;
    while let Some(idx) = rest.to_lowercase().find("<loc") {
        let after = &rest[idx..];
        let Some(gt) = after.find('>') else { break };
        let start = &after[gt + 1..];
        let start_l = start.to_lowercase();
        let Some(end) = start_l.find("</loc>") else { break };
        let loc = start[..end].trim();
        let loc = html_unescape(loc);
        if !loc.is_empty() {
            if is_index {
                children.push(loc);
            } else {
                locs.push(loc);
            }
        }
        rest = &start[end + 6..];
        if locs.len() + children.len() > MAX_SITEMAP_URLS + MAX_CHILD_SITEMAPS {
            break;
        }
    }
    // Plain-text sitemap: one URL per line.
    if locs.is_empty() && children.is_empty() && !lower.contains('<') {
        for line in body.lines() {
            let line = line.trim();
            if line.starts_with("http://") || line.starts_with("https://") {
                locs.push(line.to_string());
                if locs.len() >= MAX_SITEMAP_URLS {
                    break;
                }
            }
        }
    }
    (locs, children)
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn path_of(url: &str) -> Option<String> {
    let without = url.split('?').next().unwrap_or(url);
    if let Some(idx) = without.find("://") {
        let rest = &without[idx + 3..];
        if let Some(slash) = rest.find('/') {
            return Some(rest[slash..].to_string());
        }
        return Some("/".into());
    }
    if without.starts_with('/') {
        return Some(without.to_string());
    }
    None
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.iter().any(|v| v == &value) {
        list.push(value);
    }
}

fn dedupe_hits(hits: &mut Vec<PathHit>) {
    let mut seen = BTreeSet::new();
    hits.retain(|h| seen.insert(format!("{}|{}|{}", h.kind, h.path, h.status)));
}

fn build_findings(
    robots_present: bool,
    rules: &[RobotsRule],
    sitemap_urls: &[String],
    hits: &[PathHit],
) -> Vec<&'static str> {
    let mut out = Vec::new();
    if robots_present {
        out.push("Page.PubPaths.Finding.Robots");
        if rules.iter().any(|r| r.directive == "disallow") {
            out.push("Page.PubPaths.Finding.Disallow");
        }
    } else {
        out.push("Page.PubPaths.Finding.NoRobots");
    }
    if !sitemap_urls.is_empty() {
        out.push("Page.PubPaths.Finding.SitemapUrls");
    }
    if hits.iter().any(|h| {
        h.path.contains("security.txt") && (200..300).contains(&h.status)
    }) {
        out.push("Page.PubPaths.Finding.SecurityTxt");
    }
    if hits
        .iter()
        .any(|h| h.path == "/.git/HEAD" && (200..300).contains(&h.status))
    {
        out.push("Page.PubPaths.Finding.GitHead");
    }
    if hits.iter().any(|h| {
        (h.path.contains("swagger") || h.path.contains("openapi") || h.path == "/api-docs")
            && interesting_status(h.status)
    }) {
        out.push("Page.PubPaths.Finding.ApiDocs");
    }
    if hits
        .iter()
        .any(|h| h.path == "/llms.txt" && (200..300).contains(&h.status))
    {
        out.push("Page.PubPaths.Finding.LlmsTxt");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_host() {
        assert_eq!(normalize("https://Example.com/a").unwrap(), "example.com");
    }

    #[test]
    fn robots_parse() {
        let body = "User-agent: *\nDisallow: /admin\nSitemap: https://ex.com/sitemap.xml\n";
        let (rules, maps) = parse_robots(body);
        assert!(rules.iter().any(|r| r.directive == "disallow"));
        assert_eq!(maps.len(), 1);
    }

    #[test]
    fn sitemap_locs() {
        let body = r#"<?xml version="1.0"?><urlset><url><loc>https://ex.com/a</loc></url></urlset>"#;
        let (locs, children) = parse_sitemap(body);
        assert_eq!(locs, vec!["https://ex.com/a".to_string()]);
        assert!(children.is_empty());
    }
}
