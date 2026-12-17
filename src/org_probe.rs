//! Concurrent URL presence probes against the Org Footprint catalog.

use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde::Serialize;
use crate::org_catalog::{SourceDef, SOURCES};

const PROBE_CONNECT: Duration = Duration::from_secs(2);
const PROBE_READ: Duration = Duration::from_secs(2);
const WORKERS: usize = 40;
const USER_AGENT: &str = "TraceX/0.1 (developer recon GUI)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    Hit,
    Miss,
    Skipped,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct CatalogHit {
    pub id: String,
    pub category_key: &'static str,
    pub url: String,
    pub outcome: ProbeOutcome,
    pub http_status: u16,
}

#[derive(Debug, Clone)]
pub struct SeedTokens {
    pub slug: String,
    pub domain: String,
    pub name: String,
}

pub fn build_seeds(query: &str, domain: Option<&str>, slug_hint: Option<&str>) -> SeedTokens {
    let slug = slug_hint
        .map(|s| slugify(s))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| slugify(query));
    let domain = domain
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .unwrap_or_default();
    let name = query.trim().replace(' ', "_");
    SeedTokens { slug, domain, name }
}

pub fn probe_catalog(
    seeds: &SeedTokens,
    log: &Sender<CatalogProgress>,
) -> Vec<CatalogHit> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(PROBE_CONNECT)
        .timeout_read(PROBE_READ)
        .user_agent(USER_AGENT)
        .build();
    let agent = Arc::new(agent);

    let jobs: Vec<&SourceDef> = SOURCES
        .iter()
        .filter(|s| !s.needs_domain || !seeds.domain.is_empty())
        .collect();
    let total = jobs.len();
    let _ = log.send(CatalogProgress::Started { total });

    let queue = Arc::new(Mutex::new(jobs.into_iter().collect::<Vec<_>>()));
    let results = Arc::new(Mutex::new(Vec::with_capacity(total)));
    let done = Arc::new(Mutex::new(0usize));

    let workers = WORKERS.min(total.max(1));
    thread::scope(|scope| {
        for _ in 0..workers {
            let queue = Arc::clone(&queue);
            let results = Arc::clone(&results);
            let done = Arc::clone(&done);
            let agent = Arc::clone(&agent);
            let log = log.clone();
            let seeds = seeds.clone();
            scope.spawn(move || loop {
                let job = {
                    let mut q = queue.lock().unwrap();
                    q.pop()
                };
                let Some(src) = job else { break };
                let hit = probe_one(&agent, src, &seeds);
                let finished = {
                    let mut n = done.lock().unwrap();
                    *n += 1;
                    *n
                };
                if hit.outcome == ProbeOutcome::Hit {
                    let _ = log.send(CatalogProgress::Hit {
                        id: hit.id.clone(),
                        url: hit.url.clone(),
                        done: finished,
                        total,
                    });
                } else if finished % 25 == 0 || finished == total {
                    let _ = log.send(CatalogProgress::Progress {
                        done: finished,
                        total,
                    });
                }
                results.lock().unwrap().push(hit);
            });
        }
    });

    let mut out = results.lock().unwrap().clone();
    out.sort_by(|a, b| {
        outcome_rank(a.outcome)
            .cmp(&outcome_rank(b.outcome))
            .then_with(|| a.id.cmp(&b.id))
    });
    let hits = out.iter().filter(|h| h.outcome == ProbeOutcome::Hit).count();
    let _ = log.send(CatalogProgress::Finished {
        total,
        hits,
    });
    out
}

#[derive(Debug, Clone)]
pub enum CatalogProgress {
    Started { total: usize },
    Progress { done: usize, total: usize },
    Hit {
        id: String,
        #[allow(dead_code)]
        url: String,
        done: usize,
        total: usize,
    },
    Finished { total: usize, hits: usize },
}

fn outcome_rank(o: ProbeOutcome) -> u8 {
    match o {
        ProbeOutcome::Hit => 0,
        ProbeOutcome::Error => 1,
        ProbeOutcome::Miss => 2,
        ProbeOutcome::Skipped => 3,
    }
}

fn probe_one(agent: &ureq::Agent, src: &SourceDef, seeds: &SeedTokens) -> CatalogHit {
    let url = render(src.template, seeds);
    if url.is_empty() {
        return CatalogHit {
            id: src.id.to_string(),
            category_key: src.category_key,
            url,
            outcome: ProbeOutcome::Skipped,
            http_status: 0,
        };
    }

    // Prefer HEAD to avoid downloading bodies; fall back to GET when HEAD is rejected.
    let status = match agent.head(&url).set("Accept", "*/*").call() {
        Ok(r) => r.status(),
        Err(ureq::Error::Status(405 | 501, _)) => match agent.get(&url).set("Accept", "*/*").call() {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(code, _)) => code,
            Err(_) => 0,
        },
        Err(ureq::Error::Status(code, _)) => code,
        Err(_) => 0,
    };
    if status == 0 {
        return CatalogHit {
            id: src.id.to_string(),
            category_key: src.category_key,
            url,
            outcome: ProbeOutcome::Error,
            http_status: 0,
        };
    }
    CatalogHit {
        id: src.id.to_string(),
        category_key: src.category_key,
        url,
        outcome: classify_status(status),
        http_status: status,
    }
}

fn classify_status(status: u16) -> ProbeOutcome {
    match status {
        200..=399 | 401 | 403 => ProbeOutcome::Hit,
        404 | 410 => ProbeOutcome::Miss,
        _ => ProbeOutcome::Error,
    }
}

fn render(template: &str, seeds: &SeedTokens) -> String {
    template
        .replace("{slug}", &seeds.slug)
        .replace("{domain}", &seeds.domain)
        .replace("{name}", &urlencoding_minimal(&seeds.name))
}

fn slugify(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for prefix in [
        "https://www.github.com/",
        "http://www.github.com/",
        "https://github.com/",
        "http://github.com/",
        "www.github.com/",
        "github.com/",
        "https://",
        "http://",
        "www.",
        "@",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_string();
        }
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if s.contains('.') && !s.contains(' ') {
        // Domain seed → left label as slug.
        if let Some(label) = s.split('.').next() {
            s = label.to_string();
        }
    }
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else if c.is_whitespace() || c == '.' {
                '-'
            } else {
                '-'
            }
        })
        .collect();
    out.trim_matches('-').to_string()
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
