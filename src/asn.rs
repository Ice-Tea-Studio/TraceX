//! ASN / IP network intel via RDAP (resolve hostnames first when needed).

use std::net::IpAddr;
use std::time::Duration;

use serde_json::Value;

const HTTP_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsnError {
    EmptyTarget,
    InvalidTarget,
    Resolve,
    Network,
    NoData,
}

#[derive(Debug, Clone)]
pub struct AsnSection {
    pub title_key: &'static str,
    pub rows: Vec<(&'static str, String)>,
}

#[derive(Debug, Clone)]
pub struct AsnReport {
    pub query: String,
    pub address: String,
    pub sections: Vec<AsnSection>,
    pub raw: String,
}

pub type AsnResult = Result<AsnReport, AsnError>;

/// Look up IP network / ASN registration for an IP or hostname.
pub fn lookup(raw: &str) -> AsnResult {
    let query = normalize(raw)?;
    let ip = resolve_ip(&query)?;

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .user_agent("TraceX/0.1 (developer recon GUI)")
        .build();

    let (network, network_raw) = fetch_ip_network(&agent, &ip)?;
    let mut sections = parse_network(&network, &ip);

    if let Some(asn) = extract_asn(&network) {
        if let Ok((autnum, autnum_raw)) = fetch_autnum(&agent, asn) {
            let asn_rows = parse_autnum(&autnum, asn);
            if !asn_rows.is_empty() {
                sections.push(AsnSection {
                    title_key: "Page.Asn.Section.Asn",
                    rows: asn_rows,
                });
            }
            // Prefer combined raw when ASN detail was fetched.
            let combined = serde_json::json!({
                "ip": network,
                "autnum": autnum,
            });
            let raw = serde_json::to_string_pretty(&combined)
                .unwrap_or_else(|_| format!("{network_raw}\n{autnum_raw}"));
            return Ok(AsnReport {
                query,
                address: ip.to_string(),
                sections,
                raw,
            });
        }

        // ASN number known but autnum lookup failed — still surface the number.
        let mut rows = Vec::new();
        push_str(&mut rows, "Page.Asn.Field.Asn", format!("AS{asn}"));
        sections.push(AsnSection {
            title_key: "Page.Asn.Section.Asn",
            rows,
        });
    }

    if sections.iter().all(|s| s.rows.is_empty()) {
        return Err(AsnError::NoData);
    }

    Ok(AsnReport {
        query,
        address: ip.to_string(),
        sections,
        raw: network_raw,
    })
}

fn fetch_ip_network(agent: &ureq::Agent, ip: &IpAddr) -> Result<(Value, String), AsnError> {
    let mut last = AsnError::Network;
    for url in [
        format!("https://rdap.org/ip/{ip}"),
        format!("https://rdap.arin.net/registry/ip/{ip}"),
    ] {
        match fetch_json(agent, &url) {
            Ok(pair) => return Ok(pair),
            Err(err) => last = err,
        }
    }
    Err(last)
}

fn fetch_autnum(agent: &ureq::Agent, asn: u32) -> Result<(Value, String), AsnError> {
    let mut last = AsnError::Network;
    for url in [
        format!("https://rdap.org/autnum/{asn}"),
        format!("https://rdap.arin.net/registry/autnum/{asn}"),
    ] {
        match fetch_json(agent, &url) {
            Ok(pair) => return Ok(pair),
            Err(err) => last = err,
        }
    }
    Err(last)
}

fn fetch_json(agent: &ureq::Agent, url: &str) -> Result<(Value, String), AsnError> {
    let response = agent.get(url).call().map_err(|_| AsnError::Network)?;
    if !(200..300).contains(&response.status()) {
        return Err(AsnError::NoData);
    }
    let raw = response.into_string().map_err(|_| AsnError::Network)?;
    let value: Value = serde_json::from_str(&raw).map_err(|_| AsnError::NoData)?;
    let pretty = serde_json::to_string_pretty(&value).unwrap_or(raw);
    Ok((value, pretty))
}

fn parse_network(value: &Value, ip: &IpAddr) -> Vec<AsnSection> {
    let mut overview = Vec::new();
    push_str(&mut overview, "Page.Asn.Field.Address", ip.to_string());
    push_str(
        &mut overview,
        "Page.Asn.Field.Handle",
        json_str(value, &["handle"]),
    );
    push_str(
        &mut overview,
        "Page.Asn.Field.Name",
        json_str(value, &["name"]),
    );
    push_str(
        &mut overview,
        "Page.Asn.Field.Type",
        json_str(value, &["type"]),
    );
    push_str(
        &mut overview,
        "Page.Asn.Field.Country",
        json_str(value, &["country"]),
    );
    if let Some(status) = value.get("status").and_then(Value::as_array) {
        let joined = status
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        push_str(&mut overview, "Page.Asn.Field.Status", joined);
    }

    let mut range = Vec::new();
    push_str(
        &mut range,
        "Page.Asn.Field.Start",
        json_str(value, &["startAddress"]),
    );
    push_str(
        &mut range,
        "Page.Asn.Field.End",
        json_str(value, &["endAddress"]),
    );
    push_str(
        &mut range,
        "Page.Asn.Field.IpVersion",
        json_str(value, &["ipVersion"]),
    );
    if let Some(cidrs) = value.get("cidr0_cidrs").and_then(Value::as_array) {
        let mut parts = Vec::new();
        for cidr in cidrs {
            let v4 = json_str(cidr, &["v4prefix"]);
            let v6 = json_str(cidr, &["v6prefix"]);
            let len = cidr
                .get("length")
                .and_then(Value::as_u64)
                .map(|n| n.to_string())
                .unwrap_or_default();
            if !v4.is_empty() && !len.is_empty() {
                parts.push(format!("{v4}/{len}"));
            } else if !v6.is_empty() && !len.is_empty() {
                parts.push(format!("{v6}/{len}"));
            }
        }
        if !parts.is_empty() {
            push_str(&mut range, "Page.Asn.Field.Cidr", parts.join(", "));
        }
    }

    let mut org = Vec::new();
    let mut abuse = Vec::new();
    if let Some(entities) = value.get("entities").and_then(Value::as_array) {
        collect_entities(entities, &mut org, &mut abuse);
    }

    let mut sections = Vec::new();
    if !overview.is_empty() {
        sections.push(AsnSection {
            title_key: "Page.Asn.Section.Overview",
            rows: overview,
        });
    }
    if !range.is_empty() {
        sections.push(AsnSection {
            title_key: "Page.Asn.Section.Network",
            rows: range,
        });
    }
    if !org.is_empty() {
        sections.push(AsnSection {
            title_key: "Page.Asn.Section.Organization",
            rows: org,
        });
    }
    if !abuse.is_empty() {
        sections.push(AsnSection {
            title_key: "Page.Asn.Section.Abuse",
            rows: abuse,
        });
    }
    sections
}

fn parse_autnum(value: &Value, asn: u32) -> Vec<(&'static str, String)> {
    let mut rows = Vec::new();
    push_str(&mut rows, "Page.Asn.Field.Asn", format!("AS{asn}"));
    push_str(
        &mut rows,
        "Page.Asn.Field.AsnName",
        json_str(value, &["name"]),
    );
    push_str(
        &mut rows,
        "Page.Asn.Field.AsnHandle",
        json_str(value, &["handle"]),
    );
    push_str(
        &mut rows,
        "Page.Asn.Field.AsnType",
        json_str(value, &["type"]),
    );
    if let Some(entities) = value.get("entities").and_then(Value::as_array) {
        let mut org = Vec::new();
        let mut abuse = Vec::new();
        collect_entities(entities, &mut org, &mut abuse);
        for (key, value) in org {
            if key == "Page.Asn.Field.Org" {
                push_str(&mut rows, "Page.Asn.Field.AsnOrg", value);
            }
        }
    }
    rows
}

fn collect_entities(
    entities: &[Value],
    org: &mut Vec<(&'static str, String)>,
    abuse: &mut Vec<(&'static str, String)>,
) {
    for entity in entities {
        let roles = entity
            .get("roles")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_ascii_lowercase())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let (name, organization, email) = vcard_bits(entity);
        let handle = json_str(entity, &["handle"]);
        let summary = [name.clone(), organization.clone()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" · ");

        let is_abuse = roles.iter().any(|r| r.contains("abuse"));
        let is_registrant = roles.iter().any(|r| {
            matches!(
                r.as_str(),
                "registrant" | "registration" | "administrative" | "technical"
            )
        });

        if is_abuse {
            if !summary.is_empty() {
                push_str(abuse, "Page.Asn.Field.AbuseContact", summary);
            }
            if !email.is_empty() {
                push_str(abuse, "Page.Asn.Field.AbuseEmail", email);
            }
            if !handle.is_empty() {
                push_str(abuse, "Page.Asn.Field.AbuseHandle", handle);
            }
        } else if is_registrant || org.is_empty() {
            if !summary.is_empty() {
                push_str(org, "Page.Asn.Field.Org", summary);
            } else if !handle.is_empty() {
                push_str(org, "Page.Asn.Field.Org", handle);
            }
            if !email.is_empty() {
                push_str(org, "Page.Asn.Field.OrgEmail", email);
            }
        }

        if let Some(nested) = entity.get("entities").and_then(Value::as_array) {
            collect_entities(nested, org, abuse);
        }
    }
}

fn extract_asn(value: &Value) -> Option<u32> {
    // ARIN origin AS extension.
    if let Some(n) = value
        .get("arin_originas0_originautnum")
        .and_then(Value::as_u64)
    {
        if n > 0 && n <= u32::MAX as u64 {
            return Some(n as u32);
        }
    }

    // Some registries nest origin AS numbers under remarks or links.
    if let Some(arr) = value.get("originAS").and_then(Value::as_array) {
        for item in arr {
            if let Some(n) = item.as_u64() {
                if n > 0 && n <= u32::MAX as u64 {
                    return Some(n as u32);
                }
            }
            if let Some(s) = item.as_str() {
                if let Some(n) = parse_asn_token(s) {
                    return Some(n);
                }
            }
        }
    }

    if let Some(entities) = value.get("entities").and_then(Value::as_array) {
        for entity in entities {
            let handle = json_str(entity, &["handle"]);
            if let Some(n) = parse_asn_token(&handle) {
                return Some(n);
            }
            if let Some(nested) = entity.get("entities").and_then(Value::as_array) {
                for child in nested {
                    let handle = json_str(child, &["handle"]);
                    if let Some(n) = parse_asn_token(&handle) {
                        return Some(n);
                    }
                }
            }
        }
    }

    // Last resort: scan remarks text for ASnnnn.
    if let Some(remarks) = value.get("remarks").and_then(Value::as_array) {
        for remark in remarks {
            if let Some(desc) = remark.get("description").and_then(Value::as_array) {
                for line in desc.iter().filter_map(Value::as_str) {
                    if let Some(n) = parse_asn_token(line) {
                        return Some(n);
                    }
                }
            }
        }
    }

    None
}

fn parse_asn_token(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let upper = trimmed.to_ascii_uppercase();
    // Prefer ASN before AS so "ASN13335" does not become "N13335".
    let token = upper
        .strip_prefix("ASN")
        .or_else(|| upper.strip_prefix("AS"))
        .unwrap_or(trimmed);
    let digits: String = token.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok().filter(|n| *n > 0)
}

fn resolve_ip(query: &str) -> Result<IpAddr, AsnError> {
    if let Ok(ip) = query.parse::<IpAddr>() {
        return Ok(ip);
    }

    use std::net::ToSocketAddrs;
    let addrs = format!("{query}:0")
        .to_socket_addrs()
        .map_err(|_| AsnError::Resolve)?
        .map(|sa| sa.ip())
        .collect::<Vec<_>>();
    addrs
        .iter()
        .copied()
        .find(|ip| ip.is_ipv4())
        .or_else(|| addrs.into_iter().next())
        .ok_or(AsnError::Resolve)
}

fn normalize(raw: &str) -> Result<String, AsnError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AsnError::EmptyTarget);
    }
    let mut s = trimmed.to_string();
    if let Some(rest) = s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        // Keep IPv6 literals in brackets; strip :port for hostnames / IPv4.
        if !host.starts_with('[') && port.chars().all(|c| c.is_ascii_digit()) {
            s = host.to_string();
        }
    }
    s = s.trim_matches(|c| c == '[' || c == ']').trim().to_string();
    if s.is_empty() {
        return Err(AsnError::EmptyTarget);
    }
    if s.parse::<IpAddr>().is_ok() {
        return Ok(s);
    }
    let host = s.trim_end_matches('.').to_ascii_lowercase();
    if !is_hostname(&host) {
        return Err(AsnError::InvalidTarget);
    }
    Ok(host)
}

fn is_hostname(host: &str) -> bool {
    if host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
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
        Value::Number(n) => n.to_string(),
        other => {
            let s = other.to_string();
            if s == "null" {
                String::new()
            } else {
                s.trim_matches('"').to_string()
            }
        }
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
    fn normalize_ip() {
        assert_eq!(normalize(" 8.8.8.8 ").unwrap(), "8.8.8.8");
    }

    #[test]
    fn normalize_host() {
        assert_eq!(normalize("DNS.GOOGLE").unwrap(), "dns.google");
    }

    #[test]
    fn reject_empty() {
        assert_eq!(normalize("  "), Err(AsnError::EmptyTarget));
    }

    #[test]
    fn parse_asn_from_handle() {
        assert_eq!(parse_asn_token("AS15169"), Some(15169));
        assert_eq!(parse_asn_token("asn13335"), Some(13335));
    }

    #[test]
    fn extract_arin_origin() {
        let value = serde_json::json!({"arin_originas0_originautnum": 15169});
        assert_eq!(extract_asn(&value), Some(15169));
    }
}
