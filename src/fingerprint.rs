//! Site fingerprint: redirects, title, headers, CDN/WAF and light tech hints.

use std::collections::BTreeSet;
use std::time::Duration;

const HTTP_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_REDIRECTS: u32 = 8;
const MAX_BODY: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FingerprintError {
    EmptyTarget,
    InvalidTarget,
    Network,
    NoData,
}

#[derive(Debug, Clone)]
pub struct FingerprintReport {
    pub target: String,
    pub final_url: String,
    pub status: u16,
    pub redirects: Vec<String>,
    pub title: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub cdn_waf: Vec<String>,
    pub tech: Vec<String>,
    pub headers: Vec<(String, String)>,
    pub raw: String,
}

pub type FingerprintResult = Result<FingerprintReport, FingerprintError>;

/// Probe a site over HTTP(S) and extract a compact fingerprint.
pub fn lookup(raw: &str) -> FingerprintResult {
    let host = normalize(raw)?;
    let start_url = if raw.trim().starts_with("http://") {
        format!("http://{host}/")
    } else {
        format!("https://{host}/")
    };

    let (final_url, status, redirects, header_map, body) = fetch_chain(&start_url)?;

    let title = extract_title(&body);
    let server = header_get(&header_map, "server");
    let powered_by = header_get(&header_map, "x-powered-by");
    let cdn_waf = detect_cdn_waf(&header_map, server.as_deref());
    let tech = detect_tech(&header_map, &body, powered_by.as_deref());
    let headers = interesting_headers(&header_map);

    if status == 0 && body.is_empty() && headers.is_empty() {
        return Err(FingerprintError::NoData);
    }

    let raw = format_raw(
        &host,
        &final_url,
        status,
        &redirects,
        title.as_deref(),
        &cdn_waf,
        &tech,
        &headers,
    );

    Ok(FingerprintReport {
        target: host,
        final_url,
        status,
        redirects,
        title,
        server,
        powered_by,
        cdn_waf,
        tech,
        headers,
        raw,
    })
}

fn normalize(raw: &str) -> Result<String, FingerprintError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(FingerprintError::EmptyTarget);
    }
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s);
    // Keep host:port if present for non-default deployments.
    let s = s.trim().trim_end_matches('.').to_lowercase();
    if s.is_empty() || s.contains(' ') {
        return Err(FingerprintError::InvalidTarget);
    }
    Ok(s)
}

fn fetch_chain(
    start_url: &str,
) -> Result<(String, u16, Vec<String>, Vec<(String, String)>, String), FingerprintError> {
    let agent = ureq::AgentBuilder::new()
        .timeout(HTTP_TIMEOUT)
        .redirects(0)
        .build();

    let mut url = start_url.to_string();
    let mut redirects = Vec::new();
    let mut last_headers = Vec::new();
    let mut last_status = 0_u16;
    let mut body = String::new();

    for _ in 0..=MAX_REDIRECTS {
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
                // HTTPS failed: one fallback to HTTP for the initial hop only.
                if url.starts_with("https://") && redirects.is_empty() {
                    url = url.replacen("https://", "http://", 1);
                    continue;
                }
                return Err(FingerprintError::Network);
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
            redirects.push(format!("{last_status} -> {next}"));
            url = next;
            continue;
        }

        body = read_body(resp);
        break;
    }

    Ok((url, last_status, redirects, last_headers, body))
}

fn collect_headers(resp: &ureq::Response) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for name in interesting_header_names() {
        if let Some(v) = resp.header(name) {
            out.push((name.to_string(), v.to_string()));
        }
    }
    // Also keep a few dynamic security / CDN headers if present.
    for name in [
        "cf-ray",
        "cf-cache-status",
        "x-amz-cf-id",
        "x-cache",
        "x-cdn",
        "x-sucuri-id",
        "x-akamai-transformed",
        "via",
        "x-vercel-id",
        "x-github-request-id",
    ] {
        if let Some(v) = resp.header(name) {
            if !out.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) {
                out.push((name.to_string(), v.to_string()));
            }
        }
    }
    out
}

fn interesting_header_names() -> &'static [&'static str] {
    &[
        "server",
        "x-powered-by",
        "content-type",
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "set-cookie",
    ]
}

fn read_body(resp: ureq::Response) -> String {
    let mut buf = Vec::new();
    let mut reader = resp.into_reader();
    let mut chunk = [0_u8; 8192];
    loop {
        match std::io::Read::read(&mut reader, &mut chunk) {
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
    // https: / / host / ...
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
    let title = rest[..end].trim();
    let title = html_unescape(title);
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

fn detect_cdn_waf(headers: &[(String, String)], server: Option<&str>) -> Vec<String> {
    let mut hits = BTreeSet::new();
    let blob = headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join("\n")
        .to_lowercase();
    let server_l = server.unwrap_or("").to_lowercase();

    let rules: &[(&str, &str)] = &[
        ("cloudflare", "Cloudflare"),
        ("cf-ray", "Cloudflare"),
        ("akamai", "Akamai"),
        ("x-akamai", "Akamai"),
        ("fastly", "Fastly"),
        ("x-served-by", "Fastly"),
        ("cloudfront", "CloudFront"),
        ("x-amz-cf", "CloudFront"),
        ("sucuri", "Sucuri"),
        ("x-sucuri", "Sucuri"),
        ("incapsula", "Imperva"),
        ("imperva", "Imperva"),
        ("vercel", "Vercel"),
        ("netlify", "Netlify"),
        ("github.io", "GitHub Pages"),
        ("x-github", "GitHub"),
        ("bunnycdn", "BunnyCDN"),
        ("keycdn", "KeyCDN"),
        ("stackpath", "StackPath"),
        ("ddos-guard", "DDoS-Guard"),
    ];

    for (needle, label) in rules {
        if blob.contains(needle) || server_l.contains(needle) {
            hits.insert((*label).to_string());
        }
    }
    hits.into_iter().collect()
}

fn detect_tech(
    headers: &[(String, String)],
    body: &str,
    powered_by: Option<&str>,
) -> Vec<String> {
    let mut hits = BTreeSet::new();
    let body_l = body.to_lowercase();
    let header_blob = headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join("\n")
        .to_lowercase();

    if let Some(pb) = powered_by {
        hits.insert(pb.to_string());
    }

    let rules: &[(&str, &str)] = &[
        ("wp-content", "WordPress"),
        ("wordpress", "WordPress"),
        ("Shopify", "Shopify"),
        ("cdn.shopify", "Shopify"),
        ("__next", "Next.js"),
        ("_next/static", "Next.js"),
        ("nuxt", "Nuxt"),
        ("drupal", "Drupal"),
        ("joomla", "Joomla"),
        ("laravel", "Laravel"),
        ("django", "Django"),
        ("rails", "Ruby on Rails"),
        ("react", "React"),
        ("vue.", "Vue"),
        ("angular", "Angular"),
        ("ghost", "Ghost"),
        ("squarespace", "Squarespace"),
        ("wix.com", "Wix"),
        ("webflow", "Webflow"),
        ("grafana", "Grafana"),
        ("kibana", "Kibana"),
        ("php", "PHP"),
        ("asp.net", "ASP.NET"),
        ("x-aspnet", "ASP.NET"),
        ("express", "Express"),
    ];

    for (needle, label) in rules {
        let n = needle.to_lowercase();
        if body_l.contains(&n) || header_blob.contains(&n) {
            hits.insert((*label).to_string());
        }
    }

    if header_blob.contains("text/html") && body_l.contains("<html") {
        hits.insert("HTML".into());
    }

    hits.into_iter().collect()
}

fn interesting_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers.to_vec()
}

fn format_raw(
    host: &str,
    final_url: &str,
    status: u16,
    redirects: &[String],
    title: Option<&str>,
    cdn_waf: &[String],
    tech: &[String],
    headers: &[(String, String)],
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("FINGERPRINT {host}"));
    lines.push(format!("final_url\t{final_url}"));
    lines.push(format!("status\t{status}"));
    if let Some(t) = title {
        lines.push(format!("title\t{t}"));
    }
    for r in redirects {
        lines.push(format!("redirect\t{r}"));
    }
    if !cdn_waf.is_empty() {
        lines.push(format!("cdn_waf\t{}", cdn_waf.join(", ")));
    }
    if !tech.is_empty() {
        lines.push(format!("tech\t{}", tech.join(", ")));
    }
    for (k, v) in headers {
        lines.push(format!("header\t{k}\t{v}"));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_host() {
        assert_eq!(normalize("https://Example.com/a").unwrap(), "example.com");
    }

    #[test]
    fn title_extract() {
        let html = "<html><head><title>Hello &amp; Hi</title></head></html>";
        assert_eq!(extract_title(html).as_deref(), Some("Hello & Hi"));
    }
}
