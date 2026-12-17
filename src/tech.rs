//! Tech Surface: collectable stack, script, stylesheet, and cookie surface.

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde::Serialize;

const HTTP_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_REDIRECTS: u32 = 8;
const MAX_BODY: usize = 512 * 1024;
const MAX_ITEMS: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TechError {
    EmptyTarget,
    InvalidTarget,
    Network,
    NoData,
}

#[derive(Debug, Clone)]
pub enum TechLog {
    Fetching,
    FollowingRedirect { to: String },
    ParsingHtml,
    Complete {
        scripts: usize,
        cookies: usize,
    },
}

#[derive(Debug, Clone)]
pub enum TechEvent {
    Log(TechLog),
    Finished(TechResult),
}

#[derive(Debug, Clone, Serialize)]
pub struct CookieHint {
    pub name: String,
    pub flags: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetaHint {
    pub name: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TechReport {
    pub target: String,
    pub final_url: String,
    pub status: u16,
    pub title: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub generators: Vec<String>,
    pub frameworks: Vec<String>,
    pub scripts: Vec<String>,
    pub styles: Vec<String>,
    pub cookies: Vec<CookieHint>,
    pub meta: Vec<MetaHint>,
    pub endpoints: Vec<String>,
    pub findings: Vec<&'static str>,
}

pub type TechResult = Result<TechReport, TechError>;

/// Collect the public tech / script / cookie surface of a site.
pub fn lookup(raw: &str, tx: &Sender<TechEvent>) -> TechResult {
    let host = normalize(raw)?;
    let start_url = if raw.trim().starts_with("http://") {
        format!("http://{host}/")
    } else {
        format!("https://{host}/")
    };

    emit(tx, TechLog::Fetching);
    let (final_url, status, header_map, body) = fetch_chain(&start_url, tx)?;
    emit(tx, TechLog::ParsingHtml);

    let title = extract_title(&body);
    let server = header_get(&header_map, "server");
    let powered_by = header_get(&header_map, "x-powered-by");
    let cookies = parse_cookies(&header_map);
    let scripts = extract_attr_urls(&body, "script", "src");
    let styles = extract_stylesheet_hrefs(&body);
    let meta = extract_meta(&body);
    let generators = collect_generators(&meta, powered_by.as_deref());
    let frameworks = detect_frameworks(&header_map, &body, &scripts, &styles);
    let endpoints = extract_endpoints(&body, &scripts);

    if status == 0
        && body.is_empty()
        && scripts.is_empty()
        && styles.is_empty()
        && cookies.is_empty()
        && frameworks.is_empty()
    {
        return Err(TechError::NoData);
    }

    let findings = build_findings(
        &generators,
        &frameworks,
        &scripts,
        &styles,
        &cookies,
        &endpoints,
        powered_by.as_deref(),
    );

    emit(
        tx,
        TechLog::Complete {
            scripts: scripts.len(),
            cookies: cookies.len(),
        },
    );

    Ok(TechReport {
        target: host,
        final_url,
        status,
        title,
        server,
        powered_by,
        generators,
        frameworks,
        scripts,
        styles,
        cookies,
        meta,
        endpoints,
        findings,
    })
}

fn emit(tx: &Sender<TechEvent>, log: TechLog) {
    let _ = tx.send(TechEvent::Log(log));
}

fn normalize(raw: &str) -> Result<String, TechError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(TechError::EmptyTarget);
    }
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s);
    let s = s.trim().trim_end_matches('.').to_lowercase();
    if s.is_empty() || s.contains(' ') {
        return Err(TechError::InvalidTarget);
    }
    Ok(s)
}

fn fetch_chain(
    start_url: &str,
    tx: &Sender<TechEvent>,
) -> Result<(String, u16, Vec<(String, String)>, String), TechError> {
    let agent = ureq::AgentBuilder::new()
        .timeout(HTTP_TIMEOUT)
        .redirects(0)
        .build();

    let mut url = start_url.to_string();
    let mut last_headers = Vec::new();
    let mut last_status = 0_u16;
    let mut body = String::new();

    for hop in 0..=MAX_REDIRECTS {
        let resp = match agent
            .get(&url)
            .set(
                "User-Agent",
                "Mozilla/5.0 (compatible; TraceX/0.1; +recon)",
            )
            .set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
            .call()
        {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                last_status = code as u16;
                last_headers = collect_headers(&r);
                body = read_body(r);
                break;
            }
            Err(_) => {
                if url.starts_with("https://") && hop == 0 {
                    url = url.replacen("https://", "http://", 1);
                    continue;
                }
                return Err(TechError::Network);
            }
        };

        last_status = resp.status();
        last_headers = collect_headers(&resp);
        let location = resp.header("location").map(|s| s.to_string());

        if (300..400).contains(&last_status) {
            let Some(loc) = location else {
                body = read_body(resp);
                break;
            };
            let next = resolve_redirect(&url, &loc);
            emit(
                tx,
                TechLog::FollowingRedirect {
                    to: next.clone(),
                },
            );
            url = next;
            continue;
        }

        body = read_body(resp);
        break;
    }

    Ok((url, last_status, last_headers, body))
}

fn collect_headers(resp: &ureq::Response) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for name in [
        "server",
        "x-powered-by",
        "content-type",
        "set-cookie",
        "x-generator",
        "x-drupal-cache",
        "x-shopify-stage",
        "x-nextjs-cache",
        "x-vercel-id",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-runtime",
        "via",
    ] {
        if let Some(v) = resp.header(name) {
            out.push((name.to_string(), v.to_string()));
        }
    }
    out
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

fn resolve_redirect(current: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.to_string();
    }
    if let Ok(base) = url_base(current) {
        if location.starts_with('/') {
            return format!("{base}{location}");
        }
        return format!("{base}/{location}");
    }
    location.to_string()
}

fn url_base(url: &str) -> Result<String, ()> {
    let without = url.split('?').next().unwrap_or(url);
    let parts: Vec<&str> = without.splitn(4, '/').collect();
    if parts.len() >= 3 {
        Ok(format!("{}//{}", parts[0], parts[2]))
    } else {
        Err(())
    }
}

fn header_get(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn extract_title(body: &str) -> Option<String> {
    let lower = body.to_lowercase();
    let start = lower.find("<title")?;
    let after = &body[start..];
    let after_lower = &lower[start..];
    let gt = after_lower.find('>')?;
    let rest = &after[gt + 1..];
    let rest_lower = &after_lower[gt + 1..];
    let end = rest_lower.find("</title>")?;
    let title = html_unescape(rest[..end].trim());
    if title.is_empty() {
        None
    } else {
        Some(title.chars().take(200).collect())
    }
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

fn parse_cookies(headers: &[(String, String)]) -> Vec<CookieHint> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let mut parts = v.split(';');
        let Some(nv) = parts.next() else { continue };
        let name = nv.split('=').next().unwrap_or(nv).trim();
        if name.is_empty() || !seen.insert(name.to_ascii_lowercase()) {
            continue;
        }
        let mut flags = Vec::new();
        for part in parts {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let key = p.split('=').next().unwrap_or(p).trim();
            if key.eq_ignore_ascii_case("httponly")
                || key.eq_ignore_ascii_case("secure")
                || key.eq_ignore_ascii_case("samesite")
                || key.eq_ignore_ascii_case("path")
                || key.eq_ignore_ascii_case("domain")
            {
                flags.push(p.to_string());
            }
        }
        out.push(CookieHint {
            name: name.to_string(),
            flags: flags.join("; "),
        });
        if out.len() >= MAX_ITEMS {
            break;
        }
    }
    out
}

fn extract_attr_urls(body: &str, tag: &str, attr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let lower = body.to_lowercase();
    let open = format!("<{tag}");
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&open) {
        let start = search_from + rel;
        let after = &body[start..];
        let after_l = &lower[start..];
        let Some(gt) = after_l.find('>') else { break };
        let tag_blob = &after[..=gt];
        let tag_blob_l = &after_l[..=gt];
        if let Some(url) = attr_value(tag_blob, tag_blob_l, attr) {
            let url = html_unescape(url.trim());
            if !url.is_empty() && !url.starts_with("data:") && seen.insert(url.clone()) {
                out.push(url);
                if out.len() >= MAX_ITEMS {
                    break;
                }
            }
        }
        search_from = start + gt + 1;
        if search_from >= body.len() {
            break;
        }
    }
    out
}

fn extract_stylesheet_hrefs(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let lower = body.to_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("<link") {
        let start = search_from + rel;
        let after = &body[start..];
        let after_l = &lower[start..];
        let Some(gt) = after_l.find('>') else { break };
        let tag_blob = &after[..=gt];
        let tag_blob_l = &after_l[..=gt];
        let is_style = tag_blob_l.contains("rel=\"stylesheet\"")
            || tag_blob_l.contains("rel='stylesheet'")
            || tag_blob_l.contains("rel=stylesheet");
        if is_style {
            if let Some(url) = attr_value(tag_blob, tag_blob_l, "href") {
                let url = html_unescape(url.trim());
                if !url.is_empty() && seen.insert(url.clone()) {
                    out.push(url);
                    if out.len() >= MAX_ITEMS {
                        break;
                    }
                }
            }
        }
        search_from = start + gt + 1;
        if search_from >= body.len() {
            break;
        }
    }
    out
}

fn attr_value<'a>(tag: &'a str, tag_l: &str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=");
    let idx = tag_l.find(&needle)?;
    let after = &tag[idx + needle.len()..];
    let bytes = after.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let quote = bytes[0] as char;
        let rest = &after[1..];
        let end = rest.find(quote)?;
        Some(&rest[..end])
    } else {
        let end = after
            .find(|c: char| c.is_whitespace() || c == '>')
            .unwrap_or(after.len());
        Some(&after[..end])
    }
}

fn extract_meta(body: &str) -> Vec<MetaHint> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let lower = body.to_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("<meta") {
        let start = search_from + rel;
        let after = &body[start..];
        let after_l = &lower[start..];
        let Some(gt) = after_l.find('>') else { break };
        let tag_blob = &after[..=gt];
        let tag_blob_l = &after_l[..=gt];
        let name = attr_value(tag_blob, tag_blob_l, "name")
            .or_else(|| attr_value(tag_blob, tag_blob_l, "property"))
            .map(|s| html_unescape(s.trim()))
            .unwrap_or_default();
        let content = attr_value(tag_blob, tag_blob_l, "content")
            .map(|s| html_unescape(s.trim()))
            .unwrap_or_default();
        let name_l = name.to_ascii_lowercase();
        if !name.is_empty()
            && !content.is_empty()
            && interesting_meta(&name_l)
            && seen.insert(format!("{name_l}|{content}"))
        {
            out.push(MetaHint {
                name,
                content: content.chars().take(240).collect(),
            });
            if out.len() >= 40 {
                break;
            }
        }
        search_from = start + gt + 1;
        if search_from >= body.len() {
            break;
        }
    }
    out
}

fn interesting_meta(name: &str) -> bool {
    name == "generator"
        || name == "application-name"
        || name == "framework"
        || name.starts_with("og:")
        || name.starts_with("twitter:")
        || name.contains("verify")
        || name == "theme-color"
        || name == "viewport"
}

fn collect_generators(meta: &[MetaHint], powered_by: Option<&str>) -> Vec<String> {
    let mut out = BTreeSet::new();
    for m in meta {
        if m.name.eq_ignore_ascii_case("generator") {
            out.insert(m.content.clone());
        }
    }
    if let Some(pb) = powered_by {
        out.insert(pb.to_string());
    }
    out.into_iter().take(20).collect()
}

fn detect_frameworks(
    headers: &[(String, String)],
    body: &str,
    scripts: &[String],
    styles: &[String],
) -> Vec<String> {
    let mut hits = BTreeSet::new();
    let body_l = body.to_lowercase();
    let header_blob = headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join("\n")
        .to_lowercase();
    let asset_blob = scripts
        .iter()
        .chain(styles.iter())
        .cloned()
        .collect::<Vec<_>>()
        .join("\n")
        .to_lowercase();

    let rules: &[(&str, &str)] = &[
        ("wp-content", "WordPress"),
        ("wordpress", "WordPress"),
        ("cdn.shopify", "Shopify"),
        ("shopify", "Shopify"),
        ("_next/static", "Next.js"),
        ("__next", "Next.js"),
        ("nuxt", "Nuxt"),
        ("_nuxt", "Nuxt"),
        ("drupal", "Drupal"),
        ("joomla", "Joomla"),
        ("laravel", "Laravel"),
        ("django", "Django"),
        ("rails", "Ruby on Rails"),
        ("react", "React"),
        ("vue.", "Vue"),
        ("vue@", "Vue"),
        ("angular", "Angular"),
        ("ghost", "Ghost"),
        ("squarespace", "Squarespace"),
        ("wix.com", "Wix"),
        ("webflow", "Webflow"),
        ("gatsby", "Gatsby"),
        ("astro", "Astro"),
        ("svelte", "Svelte"),
        ("remix", "Remix"),
        ("vercel", "Vercel"),
        ("netlify", "Netlify"),
        ("cloudflare", "Cloudflare"),
        ("jquery", "jQuery"),
        ("bootstrap", "Bootstrap"),
        ("tailwind", "Tailwind"),
        ("gtag(", "Google Analytics"),
        ("googletagmanager", "Google Tag Manager"),
        ("hotjar", "Hotjar"),
        ("segment.", "Segment"),
        ("sentry", "Sentry"),
        ("datadog", "Datadog"),
        ("newrelic", "New Relic"),
        ("php", "PHP"),
        ("asp.net", "ASP.NET"),
        ("x-aspnet", "ASP.NET"),
        ("express", "Express"),
    ];

    for (needle, label) in rules {
        let n = needle.to_lowercase();
        if body_l.contains(&n) || header_blob.contains(&n) || asset_blob.contains(&n) {
            hits.insert((*label).to_string());
        }
    }
    hits.into_iter().collect()
}

fn extract_endpoints(body: &str, scripts: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    let blob = format!("{body}\n{}", scripts.join("\n"));
    // Conservative URL harvest for API-ish paths.
    for token in blob.split(|c: char| c.is_whitespace() || "\"'<>(){},;".contains(c)) {
        let t = token.trim();
        if t.len() < 4 || t.len() > 180 {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        let looks_api = lower.contains("/api/")
            || lower.contains("/v1/")
            || lower.contains("/v2/")
            || lower.contains("/graphql")
            || lower.ends_with(".json")
            || lower.contains("/rest/");
        if !looks_api {
            continue;
        }
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with('/')
        {
            out.insert(t.chars().take(180).collect::<String>());
        }
        if out.len() >= 40 {
            break;
        }
    }
    out.into_iter().collect()
}

fn build_findings(
    generators: &[String],
    frameworks: &[String],
    scripts: &[String],
    styles: &[String],
    cookies: &[CookieHint],
    endpoints: &[String],
    powered_by: Option<&str>,
) -> Vec<&'static str> {
    let mut out = Vec::new();
    if !generators.is_empty() || powered_by.is_some() {
        out.push("Page.Tech.Finding.Generator");
    }
    if !frameworks.is_empty() {
        out.push("Page.Tech.Finding.Frameworks");
    }
    if !scripts.is_empty() {
        out.push("Page.Tech.Finding.Scripts");
    }
    if !styles.is_empty() {
        out.push("Page.Tech.Finding.Styles");
    }
    if !cookies.is_empty() {
        out.push("Page.Tech.Finding.Cookies");
        if cookies.iter().any(|c| {
            let f = c.flags.to_ascii_lowercase();
            !f.contains("httponly") || !f.contains("secure")
        }) {
            out.push("Page.Tech.Finding.CookieFlags");
        }
    }
    if !endpoints.is_empty() {
        out.push("Page.Tech.Finding.Endpoints");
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
    fn script_src_extract() {
        let html = r#"<script src="/app.js"></script><script src="https://cdn.ex/x.js"></script>"#;
        let urls = extract_attr_urls(html, "script", "src");
        assert_eq!(urls.len(), 2);
    }

    #[test]
    fn cookie_flags() {
        let headers = vec![(
            "set-cookie".into(),
            "sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax".into(),
        )];
        let cookies = parse_cookies(&headers);
        assert_eq!(cookies.len(), 1);
        assert_eq!(cookies[0].name, "sid");
        assert!(cookies[0].flags.to_ascii_lowercase().contains("httponly"));
    }
}
