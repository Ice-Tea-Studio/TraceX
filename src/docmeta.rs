//! Doc Meta: pull author / software / path clues from a public document URL.

use std::io::Read;
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde::Serialize;

const HTTP_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocMetaError {
    EmptyTarget,
    InvalidTarget,
    Network,
    TooLarge,
    NoData,
}

#[derive(Debug, Clone)]
pub enum DocMetaLog {
    Fetching,
    Detected { kind: &'static str },
    Parsing,
    Complete { fields: usize },
}

#[derive(Debug, Clone)]
pub enum DocMetaEvent {
    Log(DocMetaLog),
    Finished(DocMetaResult),
}

#[derive(Debug, Clone, Serialize)]
pub struct MetaField {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DocMetaReport {
    pub target: String,
    pub final_url: String,
    pub content_type: String,
    pub kind: String,
    pub bytes: usize,
    pub fields: Vec<MetaField>,
    pub paths: Vec<String>,
    pub findings: Vec<&'static str>,
}

pub type DocMetaResult = Result<DocMetaReport, DocMetaError>;

/// Fetch a public document URL and extract metadata clues.
pub fn lookup(raw: &str, tx: &Sender<DocMetaEvent>) -> DocMetaResult {
    let target = normalize(raw)?;
    emit(tx, DocMetaLog::Fetching);

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .user_agent("TraceX/0.1 (developer recon GUI)")
        .build();

    let response = agent.get(&target).call().map_err(|_| DocMetaError::Network)?;
    if !(200..300).contains(&response.status()) {
        return Err(DocMetaError::Network);
    }
    let content_type = response
        .header("content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let final_url = target.clone();
    let mut body = Vec::new();
    response
        .into_reader()
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| DocMetaError::Network)?;
    if body.len() > MAX_BYTES {
        return Err(DocMetaError::TooLarge);
    }

    let kind = detect_kind(&content_type, &final_url, &body);
    emit(tx, DocMetaLog::Detected { kind });
    emit(tx, DocMetaLog::Parsing);

    let mut fields = Vec::new();
    let mut paths = Vec::new();
    match kind {
        "pdf" => parse_pdf(&body, &mut fields, &mut paths),
        "html" => parse_html(&body, &mut fields),
        _ => {
            if body.starts_with(b"%PDF") {
                parse_pdf(&body, &mut fields, &mut paths);
            } else {
                parse_html(&body, &mut fields);
            }
        }
    }

    harvest_paths(&body, &mut paths);
    paths.sort();
    paths.dedup();
    if paths.len() > 40 {
        paths.truncate(40);
    }
    fields.sort_by(|a, b| a.key.cmp(&b.key));
    dedupe_fields(&mut fields);

    if fields.is_empty() && paths.is_empty() {
        return Err(DocMetaError::NoData);
    }

    let findings = build_findings(&fields, &paths, kind);
    emit(
        tx,
        DocMetaLog::Complete {
            fields: fields.len(),
        },
    );

    Ok(DocMetaReport {
        target,
        final_url,
        content_type,
        kind: kind.to_string(),
        bytes: body.len(),
        fields,
        paths,
        findings,
    })
}

fn emit(tx: &Sender<DocMetaEvent>, log: DocMetaLog) {
    let _ = tx.send(DocMetaEvent::Log(log));
}

fn normalize(raw: &str) -> Result<String, DocMetaError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(DocMetaError::EmptyTarget);
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        return Ok(s.to_string());
    }
    if s.contains('.') && !s.contains(' ') {
        return Ok(format!("https://{s}"));
    }
    Err(DocMetaError::InvalidTarget)
}

fn detect_kind(content_type: &str, url: &str, body: &[u8]) -> &'static str {
    if content_type.contains("pdf")
        || url.to_ascii_lowercase().contains(".pdf")
        || body.starts_with(b"%PDF")
    {
        return "pdf";
    }
    if content_type.contains("html")
        || body.starts_with(b"<!DOCTYPE")
        || body.starts_with(b"<html")
        || body.starts_with(b"<HTML")
    {
        return "html";
    }
    "unknown"
}

fn parse_pdf(body: &[u8], fields: &mut Vec<MetaField>, paths: &mut Vec<String>) {
    let text = String::from_utf8_lossy(body);
    for key in [
        "Title",
        "Author",
        "Subject",
        "Keywords",
        "Creator",
        "Producer",
        "CreationDate",
        "ModDate",
    ] {
        if let Some(value) = pdf_info_string(&text, key) {
            if key == "Creator" || key == "Producer" || key == "Author" || key == "Title" {
                harvest_paths(value.as_bytes(), paths);
            }
            fields.push(MetaField {
                key: key.to_string(),
                value,
            });
        }
    }
    for (key, needle) in [
        ("Xmp.CreatorTool", "xmp:CreatorTool"),
        ("Xmp.Creator", "dc:creator"),
        ("Xmp.Producer", "pdf:Producer"),
        ("Xmp.Author", "pdf:Author"),
    ] {
        if let Some(value) = xml_tag_value(&text, needle) {
            fields.push(MetaField {
                key: key.to_string(),
                value,
            });
        }
    }
}

fn pdf_info_string(text: &str, key: &str) -> Option<String> {
    let patterns = [
        format!("/{key}("),
        format!("/{key} ("),
        format!("/{key}<"),
    ];
    for pat in patterns {
        if let Some(idx) = text.find(&pat) {
            let rest = &text[idx + pat.len() - 1..];
            if let Some(v) = read_pdf_string(rest) {
                let v = clean_meta(&v);
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn read_pdf_string(rest: &str) -> Option<String> {
    let bytes = rest.as_bytes();
    if bytes.first() == Some(&b'(') {
        let mut out = String::new();
        let mut i = 1;
        let b = bytes;
        while i < b.len() {
            match b[i] {
                b')' => return Some(out),
                b'\\' if i + 1 < b.len() => {
                    match b[i + 1] {
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        c => out.push(c as char),
                    }
                    i += 2;
                }
                c => {
                    out.push(c as char);
                    i += 1;
                }
            }
            if out.len() > 500 {
                break;
            }
        }
        return Some(out);
    }
    if bytes.first() == Some(&b'<') {
        let end = rest.find('>')?;
        let hex = &rest[1..end];
        let cleaned: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        if cleaned.len() % 2 == 0 {
            let mut out = Vec::new();
            let mut chars = cleaned.chars();
            while let (Some(a), Some(b)) = (chars.next(), chars.next()) {
                if let (Some(hi), Some(lo)) = (a.to_digit(16), b.to_digit(16)) {
                    out.push(((hi << 4) | lo) as u8);
                }
            }
            if out.starts_with(&[0xFE, 0xFF]) && out.len() >= 2 {
                let mut s = String::new();
                for chunk in out[2..].chunks(2) {
                    if chunk.len() == 2 {
                        let code = u16::from_be_bytes([chunk[0], chunk[1]]);
                        if let Some(ch) = char::from_u32(code as u32) {
                            s.push(ch);
                        }
                    }
                }
                return Some(s);
            }
            return Some(String::from_utf8_lossy(&out).to_string());
        }
    }
    None
}

fn xml_tag_value(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let idx = text.find(&open)?;
    let after = &text[idx..];
    let start = after.find('>')? + 1;
    let close = format!("</{tag}>");
    let end = after[start..].find(&close)? + start;
    let raw = after[start..end].trim();
    let plain = clean_meta(&strip_tags(raw));
    if plain.is_empty() {
        None
    } else {
        Some(plain)
    }
}

fn strip_tags(raw: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in raw.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

fn parse_html(body: &[u8], fields: &mut Vec<MetaField>) {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    if let Some(title) = html_title(&text, &lower) {
        fields.push(MetaField {
            key: "Title".to_string(),
            value: title,
        });
    }
    for (key, names) in [
        ("Author", &["author", "article:author", "og:article:author"][..]),
        ("Description", &["description", "og:description"][..]),
        ("Generator", &["generator"][..]),
        ("Application", &["application-name"][..]),
    ] {
        for name in names {
            if let Some(value) = html_meta(&text, &lower, name) {
                fields.push(MetaField {
                    key: key.to_string(),
                    value,
                });
                break;
            }
        }
    }
}

fn html_title(text: &str, lower: &str) -> Option<String> {
    let start = lower.find("<title")?;
    let after = &text[start..];
    let gt = after.find('>')? + 1;
    let end_rel = after[gt..].to_ascii_lowercase().find("</title>")?;
    Some(clean_meta(after[gt..gt + end_rel].trim()))
}

fn html_meta(text: &str, lower: &str, name: &str) -> Option<String> {
    let patterns = [
        format!("name=\"{name}\""),
        format!("name='{name}'"),
        format!("property=\"{name}\""),
        format!("property='{name}'"),
    ];
    for pat in patterns {
        if let Some(idx) = lower.find(&pat) {
            let window_start = idx.saturating_sub(80);
            let window_end = (idx + 220).min(lower.len());
            let slice = &text[window_start..window_end];
            if let Some(v) = attr_value(slice, "content") {
                let v = clean_meta(&v);
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn attr_value(slice: &str, attr: &str) -> Option<String> {
    let lower = slice.to_ascii_lowercase();
    let key = format!("{attr}=");
    let idx = lower.find(&key)?;
    let rest = slice[idx + key.len()..].trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let end = rest[1..].find(quote)? + 1;
    Some(rest[1..end].to_string())
}

fn harvest_paths(bytes: &[u8], paths: &mut Vec<String>) {
    let text = String::from_utf8_lossy(bytes);
    for token in text.split(|c: char| {
        c.is_whitespace() || c == '"' || c == '\'' || c == ')' || c == '('
    }) {
        let t = token.trim().trim_matches(['\\', '/', ',']);
        if t.len() < 4 || t.len() > 260 {
            continue;
        }
        let looks_win = t.len() > 3
            && t.as_bytes()[1] == b':'
            && (t.as_bytes()[0] as char).is_ascii_alphabetic()
            && (t.contains('\\') || t.contains('/'));
        let looks_unix = t.starts_with("/Users/")
            || t.starts_with("/home/")
            || t.starts_with("/var/")
            || t.starts_with("/tmp/");
        if looks_win || looks_unix {
            paths.push(t.replace('\\', "/"));
        }
    }
}

fn clean_meta(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(400)
        .collect()
}

fn dedupe_fields(fields: &mut Vec<MetaField>) {
    let mut seen = std::collections::BTreeSet::new();
    fields.retain(|f| seen.insert(format!("{}={}", f.key, f.value)));
}

fn build_findings(fields: &[MetaField], paths: &[String], kind: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    match kind {
        "pdf" => out.push("Page.DocMeta.Finding.Pdf"),
        "html" => out.push("Page.DocMeta.Finding.Html"),
        _ => out.push("Page.DocMeta.Finding.Unknown"),
    }
    if fields
        .iter()
        .any(|f| f.key == "Author" || f.key.ends_with("Author"))
    {
        out.push("Page.DocMeta.Finding.HasAuthor");
    }
    if fields
        .iter()
        .any(|f| f.key == "Creator" || f.key == "Producer" || f.key == "Generator")
    {
        out.push("Page.DocMeta.Finding.HasSoftware");
    }
    if !paths.is_empty() {
        out.push("Page.DocMeta.Finding.HasPaths");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_info_and_paths() {
        let sample = b"%PDF-1.4\n1 0 obj<< /Title (Quarterly)\n/Author (Ada Lovelace)\n/Creator (C:\\\\Users\\\\ada\\\\report.docx)\n/Producer (Acrobat Distiller)\\n>>endobj\n";
        let mut fields = Vec::new();
        let mut paths = Vec::new();
        parse_pdf(sample, &mut fields, &mut paths);
        harvest_paths(sample, &mut paths);
        assert!(fields.iter().any(|f| f.key == "Author" && f.value.contains("Ada")));
        assert!(paths.iter().any(|p| p.contains("Users/ada")));
    }

    #[test]
    fn html_meta_author() {
        let html = br#"<html><head><title>Hello</title><meta name="author" content="Grace Hopper"><meta name="generator" content="Hugo"></head></html>"#;
        let mut fields = Vec::new();
        parse_html(html, &mut fields);
        assert!(fields.iter().any(|f| f.key == "Author"));
        assert!(fields.iter().any(|f| f.key == "Generator"));
    }
}
