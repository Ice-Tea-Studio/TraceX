//! Registration lookup: RDAP first (fast, structured), classic WHOIS fallback.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde_json::Value;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(8);
const HTTP_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_HOPS: usize = 3;
const IANA: &str = "whois.iana.org";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhoisError {
    EmptyTarget,
    InvalidTarget,
    Network,
    NoData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupSource {
    Rdap,
    Whois,
}

#[derive(Debug, Clone)]
pub struct WhoisSection {
    pub title_key: &'static str,
    pub rows: Vec<(&'static str, String)>,
}

#[derive(Debug, Clone)]
pub struct WhoisReport {
    pub source: LookupSource,
    pub sections: Vec<WhoisSection>,
    pub raw: String,
}

pub type WhoisResult = Result<WhoisReport, WhoisError>;

/// Prefer RDAP; fall back to TCP/43 WHOIS with smart referral stopping.
pub fn lookup(raw: &str) -> WhoisResult {
    let query = normalize(raw)?;

    if let Ok(report) = lookup_rdap(&query) {
        return Ok(report);
    }

    lookup_whois(&query)
}

fn lookup_rdap(query: &str) -> WhoisResult {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .user_agent("TraceX/0.1 (developer recon GUI)")
        .build();

    let mut last_err = WhoisError::Network;
    for url in rdap_urls(query) {
        match fetch_rdap(&agent, &url) {
            Ok(report) => return Ok(report),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

fn rdap_urls(query: &str) -> Vec<String> {
    if query.parse::<std::net::IpAddr>().is_ok() {
        // Regional RIR bootstrap via rdap.org is a last resort for IPs.
        return vec![format!("https://rdap.org/ip/{query}")];
    }

    let tld = query.rsplit('.').next().unwrap_or(query);
    // Prefer direct registry RDAP hosts — much faster than rdap.org redirect chains.
    vec![
        format!("https://rdap.nic.{tld}/domain/{query}"),
        format!("https://rdap.verisign.com/{tld}/v1/domain/{query}"),
        format!("https://rdap.org/domain/{query}"),
    ]
}

fn fetch_rdap(agent: &ureq::Agent, url: &str) -> WhoisResult {
    let response = agent.get(url).call().map_err(|_| WhoisError::Network)?;
    if !(200..300).contains(&response.status()) {
        return Err(WhoisError::NoData);
    }

    let raw = response.into_string().map_err(|_| WhoisError::Network)?;
    let value: Value = serde_json::from_str(&raw).map_err(|_| WhoisError::NoData)?;
    let sections = parse_rdap(&value);
    if sections.iter().all(|s| s.rows.is_empty()) {
        return Err(WhoisError::NoData);
    }

    Ok(WhoisReport {
        source: LookupSource::Rdap,
        sections,
        raw: serde_json::to_string_pretty(&value).unwrap_or(raw),
    })
}

fn parse_rdap(value: &Value) -> Vec<WhoisSection> {
    let mut overview = Vec::new();
    push_str(&mut overview, "Page.Whois.Field.Domain", json_str(value, &["ldhName"]));
    push_str(&mut overview, "Page.Whois.Field.Handle", json_str(value, &["handle"]));
    if let Some(status) = value.get("status").and_then(Value::as_array) {
        let joined = status
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        push_str(&mut overview, "Page.Whois.Field.Status", joined);
    }

    let mut dates = Vec::new();
    if let Some(events) = value.get("events").and_then(Value::as_array) {
        for event in events {
            let action = event
                .get("eventAction")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let date = event
                .get("eventDate")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let key = match action {
                "registration" => "Page.Whois.Field.Created",
                "expiration" => "Page.Whois.Field.Expires",
                "last changed" | "last update of RDAP database" => "Page.Whois.Field.Updated",
                _ => continue,
            };
            push_str(&mut dates, key, date);
        }
    }

    let mut registrar = Vec::new();
    let mut contacts = Vec::new();
    if let Some(entities) = value.get("entities").and_then(Value::as_array) {
        for entity in entities {
            let roles = entity
                .get("roles")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let (name, org, email) = vcard_bits(entity);
            let summary = [name, org, email]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            if roles.to_ascii_lowercase().contains("registrar") {
                push_str(&mut registrar, "Page.Whois.Field.Registrar", summary);
                if let Some(handle) = entity.get("handle").and_then(Value::as_str) {
                    push_str(
                        &mut registrar,
                        "Page.Whois.Field.RegistrarId",
                        handle.to_string(),
                    );
                }
            } else if !summary.is_empty() {
                let value = if roles.is_empty() {
                    summary
                } else {
                    format!("{roles}: {summary}")
                };
                contacts.push(("Page.Whois.Field.Contact", value));
            }
        }
    }

    let mut nameservers = Vec::new();
    if let Some(ns) = value.get("nameservers").and_then(Value::as_array) {
        for (i, server) in ns.iter().enumerate() {
            let host = json_str(server, &["ldhName"]);
            if !host.is_empty() {
                nameservers.push((
                    if i == 0 {
                        "Page.Whois.Field.NameServer"
                    } else {
                        "Page.Whois.Field.NameServer"
                    },
                    host,
                ));
            }
        }
    }

    let mut sections = Vec::new();
    if !overview.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.Overview",
            rows: overview,
        });
    }
    if !dates.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.Dates",
            rows: dates,
        });
    }
    if !registrar.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.Registrar",
            rows: registrar,
        });
    }
    if !nameservers.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.NameServers",
            rows: nameservers,
        });
    }
    if !contacts.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.Contacts",
            rows: contacts,
        });
    }
    sections
}

fn lookup_whois(query: &str) -> WhoisResult {
    let mut server = IANA.to_string();
    let mut best = String::new();

    for _ in 0..MAX_HOPS {
        let body = query_server(&server, query).map_err(|_| WhoisError::Network)?;
        if body.trim().is_empty() || is_thin_miss(&body) {
            break;
        }
        best = body;

        // Registry payload is enough — skip the often-slow/broken registrar hop.
        if has_domain_record(&best) {
            break;
        }

        match referral_server(&best) {
            Some(next) if !next.eq_ignore_ascii_case(&server) => server = next,
            _ => break,
        }
    }

    if best.trim().is_empty() {
        return Err(WhoisError::NoData);
    }

    let sections = parse_whois_text(&best);
    Ok(WhoisReport {
        source: LookupSource::Whois,
        sections,
        raw: best,
    })
}

fn parse_whois_text(body: &str) -> Vec<WhoisSection> {
    let mut overview = Vec::new();
    let mut dates = Vec::new();
    let mut registrar = Vec::new();
    let mut nameservers = Vec::new();
    let mut other = Vec::new();

    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('%') || line.starts_with('#') || line.starts_with('>')
        {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key_l = key.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if value.is_empty() {
            continue;
        }

        match key_l.as_str() {
            "domain name" | "domain" => {
                push_str(&mut overview, "Page.Whois.Field.Domain", value)
            }
            "registry domain id" | "domain id" => {
                push_str(&mut overview, "Page.Whois.Field.Handle", value)
            }
            "domain status" | "status" => push_str(&mut overview, "Page.Whois.Field.Status", value),
            "creation date" | "created date" | "created" | "registered on" => {
                push_str(&mut dates, "Page.Whois.Field.Created", value)
            }
            "updated date" | "last updated" | "changed" | "modified" => {
                push_str(&mut dates, "Page.Whois.Field.Updated", value)
            }
            "registry expiry date" | "registrar registration expiration date" | "expiry date"
            | "expires" | "expiration date" => {
                push_str(&mut dates, "Page.Whois.Field.Expires", value)
            }
            "registrar" => push_str(&mut registrar, "Page.Whois.Field.Registrar", value),
            "registrar iana id" => {
                push_str(&mut registrar, "Page.Whois.Field.RegistrarId", value)
            }
            "registrar whois server" => {
                push_str(&mut registrar, "Page.Whois.Field.WhoisServer", value)
            }
            "registrar url" | "url" => {
                push_str(&mut registrar, "Page.Whois.Field.RegistrarUrl", value)
            }
            "registrar abuse contact email" => {
                push_str(&mut registrar, "Page.Whois.Field.AbuseEmail", value)
            }
            "registrar abuse contact phone" => {
                push_str(&mut registrar, "Page.Whois.Field.AbusePhone", value)
            }
            "name server" | "nserver" | "nameserver" => {
                nameservers.push(("Page.Whois.Field.NameServer", value))
            }
            "registrant organization" | "registrant name" | "registrant country"
            | "registrant state/province" | "admin organization" | "tech organization" => {
                other.push(("Page.Whois.Field.Contact", format!("{key}: {value}")))
            }
            _ => {}
        }
    }

    let mut sections = Vec::new();
    if !overview.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.Overview",
            rows: overview,
        });
    }
    if !dates.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.Dates",
            rows: dates,
        });
    }
    if !registrar.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.Registrar",
            rows: registrar,
        });
    }
    if !nameservers.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.NameServers",
            rows: nameservers,
        });
    }
    if !other.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.Contacts",
            rows: other,
        });
    }

    if sections.is_empty() {
        sections.push(WhoisSection {
            title_key: "Page.Whois.Section.Overview",
            rows: vec![("Page.Whois.Field.Domain", String::new())],
        });
    }
    sections
}

fn normalize(raw: &str) -> Result<String, WhoisError> {
    let q = raw.trim().trim_end_matches('.').to_lowercase();
    if q.is_empty() {
        return Err(WhoisError::EmptyTarget);
    }
    if q.contains("://") || q.contains('/') || q.contains(char::is_whitespace) {
        return Err(WhoisError::InvalidTarget);
    }
    if q.parse::<std::net::IpAddr>().is_ok() {
        return Ok(q);
    }
    if q.len() > 253 || !is_plausible_domain(&q) {
        return Err(WhoisError::InvalidTarget);
    }
    Ok(q)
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

fn query_server(server: &str, query: &str) -> std::io::Result<String> {
    let addr = format!("{server}:43");
    let mut stream = TcpStream::connect_timeout(&resolve(&addr)?, CONNECT_TIMEOUT)?;
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    write!(stream, "{query}\r\n")?;
    stream.flush()?;

    let mut buf = String::new();
    stream.read_to_string(&mut buf)?;
    Ok(buf)
}

fn resolve(addr: &str) -> std::io::Result<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    addr.to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no address"))
}

fn referral_server(body: &str) -> Option<String> {
    for line in body.lines() {
        let line = line.trim();
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("whois:") {
            let original = line.split_once(':').map(|(_, v)| v).unwrap_or(rest);
            let host = clean_host(original);
            if !host.is_empty() {
                return Some(host);
            }
        }
        if let Some(rest) = lower.strip_prefix("registrar whois server:") {
            let original = line.split_once(':').map(|(_, v)| v).unwrap_or(rest);
            let host = clean_host(original);
            if !host.is_empty() {
                return Some(host);
            }
        }
    }
    None
}

fn clean_host(value: &str) -> String {
    value
        .trim()
        .trim_start_matches("whois://")
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_thin_miss(body: &str) -> bool {
    let t = body.trim().to_ascii_lowercase();
    if t.is_empty() {
        return true;
    }
    matches!(
        t.as_str(),
        "not found"
            | "not found."
            | "no match"
            | "no match."
            | "no entries found"
            | "nothing found"
    ) || t.starts_with("no match for")
        || t.starts_with("not found:")
        || (t.len() < 48 && t.contains("not found"))
}

fn has_domain_record(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("domain name:") || lower.contains("\ndomain:")
}

fn push_str(rows: &mut Vec<(&'static str, String)>, key: &'static str, value: String) {
    if !value.is_empty() {
        rows.push((key, value));
    }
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
        other => other.to_string(),
    }
}

fn vcard_bits(entity: &Value) -> (String, String, String) {
    let mut name = String::new();
    let mut org = String::new();
    let mut email = String::new();
    let Some(arr) = entity.get("vcardArray").and_then(Value::as_array) else {
        return (name, org, email);
    };
    let Some(cards) = arr.get(1).and_then(Value::as_array) else {
        return (name, org, email);
    };
    for item in cards {
        let Some(row) = item.as_array() else {
            continue;
        };
        let Some(kind) = row.first().and_then(Value::as_str) else {
            continue;
        };
        let value = row.last().cloned().unwrap_or(Value::Null);
        match kind {
            "fn" => name = value.as_str().unwrap_or("").to_string(),
            "org" => {
                org = match value {
                    Value::String(s) => s,
                    Value::Array(a) => a
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" "),
                    _ => String::new(),
                }
            }
            "email" => email = value.as_str().unwrap_or("").to_string(),
            _ => {}
        }
    }
    (name, org, email)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_domain() {
        assert_eq!(normalize(" Example.COM. ").unwrap(), "example.com");
    }

    #[test]
    fn reject_url() {
        assert_eq!(normalize("https://example.com"), Err(WhoisError::InvalidTarget));
    }

    #[test]
    fn parse_whois_sections() {
        let sample = "Domain Name: ICETEA.ONE\nCreation Date: 2026-10-06\nRegistrar: Example LLC\nName Server: NS1.EXAMPLE.COM\n";
        let sections = parse_whois_text(sample);
        assert!(sections.iter().any(|s| s.title_key == "Page.Whois.Section.Overview"));
        assert!(sections.iter().any(|s| {
            s.rows
                .iter()
                .any(|(k, v)| *k == "Page.Whois.Field.Domain" && v == "ICETEA.ONE")
        }));
    }

    #[test]
    fn thin_miss_not_found() {
        assert!(is_thin_miss("not found\n"));
    }
}
