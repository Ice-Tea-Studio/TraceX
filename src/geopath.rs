//! Geo Path: enrich a host / IP / path seed with geographic and network context.

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

const HTTP_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_ADDRESSES: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoPathError {
    EmptyTarget,
    InvalidTarget,
    Resolve,
    NoData,
}

#[derive(Debug, Clone)]
pub enum GeoPathLog {
    Resolving,
    Resolved { count: usize },
    Enriching { ip: String },
    Complete { points: usize },
}

#[derive(Debug, Clone)]
pub enum GeoPathEvent {
    Log(GeoPathLog),
    Finished(GeoPathResult),
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoPoint {
    pub ip: String,
    pub country: String,
    pub region: String,
    pub city: String,
    pub latitude: String,
    pub longitude: String,
    pub timezone: String,
    pub asn: String,
    pub as_name: String,
    pub org: String,
    pub isp: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoPathReport {
    pub target: String,
    pub host: String,
    pub path_hint: String,
    pub addresses: Vec<String>,
    pub points: Vec<GeoPoint>,
    pub findings: Vec<&'static str>,
}

pub type GeoPathResult = Result<GeoPathReport, GeoPathError>;

/// Resolve a seed and enrich each address with public geo / ASN context.
pub fn lookup(raw: &str, tx: &Sender<GeoPathEvent>) -> GeoPathResult {
    let (host, path_hint) = normalize(raw)?;
    emit(tx, GeoPathLog::Resolving);

    let addresses = resolve_addresses(&host)?;
    emit(
        tx,
        GeoPathLog::Resolved {
            count: addresses.len(),
        },
    );

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .user_agent("TraceX/0.1 (developer recon GUI)")
        .build();

    let mut points = Vec::new();
    for ip in &addresses {
        emit(tx, GeoPathLog::Enriching { ip: ip.to_string() });
        if let Some(point) = enrich_ip(&agent, *ip) {
            points.push(point);
        }
    }

    if points.is_empty() {
        return Err(GeoPathError::NoData);
    }

    let findings = build_findings(&path_hint, &addresses, &points);
    emit(
        tx,
        GeoPathLog::Complete {
            points: points.len(),
        },
    );

    Ok(GeoPathReport {
        target: raw.trim().to_string(),
        host,
        path_hint,
        addresses: addresses.iter().map(ToString::to_string).collect(),
        points,
        findings,
    })
}

fn emit(tx: &Sender<GeoPathEvent>, log: GeoPathLog) {
    let _ = tx.send(GeoPathEvent::Log(log));
}

fn normalize(raw: &str) -> Result<(String, String), GeoPathError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GeoPathError::EmptyTarget);
    }

    let mut path_hint = String::new();
    let mut s = trimmed.to_string();

    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        s = rest.to_string();
    }

    if let Some((host_part, path_part)) = s.split_once('/') {
        path_hint = format!("/{}", path_part.trim_start_matches('/'));
        if path_hint == "/" {
            path_hint.clear();
        }
        s = host_part.to_string();
    }

    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.starts_with('[') && port.chars().all(|c| c.is_ascii_digit()) {
            s = host.to_string();
        }
    }

    s = s.trim_matches(|c| c == '[' || c == ']').trim().to_string();
    if s.is_empty() {
        return Err(GeoPathError::EmptyTarget);
    }

    if s.parse::<IpAddr>().is_ok() {
        return Ok((s, path_hint));
    }

    let host = s.trim_end_matches('.').to_ascii_lowercase();
    if !is_hostname(&host) {
        return Err(GeoPathError::InvalidTarget);
    }
    Ok((host, path_hint))
}

fn is_hostname(host: &str) -> bool {
    if host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn resolve_addresses(query: &str) -> Result<Vec<IpAddr>, GeoPathError> {
    if let Ok(ip) = query.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }

    let addrs = format!("{query}:0")
        .to_socket_addrs()
        .map_err(|_| GeoPathError::Resolve)?
        .map(|sa| sa.ip())
        .collect::<Vec<_>>();

    let mut out = Vec::new();
    for ip in addrs.iter().copied().filter(IpAddr::is_ipv4) {
        if !out.contains(&ip) {
            out.push(ip);
        }
        if out.len() >= MAX_ADDRESSES {
            break;
        }
    }
    if out.len() < MAX_ADDRESSES {
        for ip in addrs.into_iter().filter(IpAddr::is_ipv6) {
            if !out.contains(&ip) {
                out.push(ip);
            }
            if out.len() >= MAX_ADDRESSES {
                break;
            }
        }
    }

    if out.is_empty() {
        Err(GeoPathError::Resolve)
    } else {
        Ok(out)
    }
}

fn enrich_ip(agent: &ureq::Agent, ip: IpAddr) -> Option<GeoPoint> {
    if is_non_public(ip) {
        return Some(GeoPoint {
            ip: ip.to_string(),
            country: String::new(),
            region: String::new(),
            city: String::new(),
            latitude: String::new(),
            longitude: String::new(),
            timezone: String::new(),
            asn: String::new(),
            as_name: String::new(),
            org: String::new(),
            isp: String::new(),
            source: "local".into(),
        });
    }

    if let Some(mut point) = fetch_geojs(agent, ip) {
        merge_rdap(agent, ip, &mut point);
        return Some(point);
    }
    if let Some(mut point) = fetch_ipwho(agent, ip) {
        merge_rdap(agent, ip, &mut point);
        return Some(point);
    }

    // Fall back to RDAP-only enrichment when geo providers fail.
    let mut point = GeoPoint {
        ip: ip.to_string(),
        country: String::new(),
        region: String::new(),
        city: String::new(),
        latitude: String::new(),
        longitude: String::new(),
        timezone: String::new(),
        asn: String::new(),
        as_name: String::new(),
        org: String::new(),
        isp: String::new(),
        source: "rdap".into(),
    };
    if merge_rdap(agent, ip, &mut point) {
        Some(point)
    } else {
        None
    }
}

fn is_non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

fn fetch_geojs(agent: &ureq::Agent, ip: IpAddr) -> Option<GeoPoint> {
    let url = format!("https://get.geojs.io/v1/ip/geo/{ip}.json");
    let value = fetch_json(agent, &url)?;
    Some(GeoPoint {
        ip: ip.to_string(),
        country: first_str(&value, &["country", "country_code"]),
        region: first_str(&value, &["region", "region_code"]),
        city: json_string(&value, "city"),
        latitude: json_string(&value, "latitude"),
        longitude: json_string(&value, "longitude"),
        timezone: json_string(&value, "timezone"),
        asn: normalize_asn(&json_string(&value, "asn")),
        as_name: json_string(&value, "organization_name"),
        org: json_string(&value, "organization"),
        isp: json_string(&value, "organization_name"),
        source: "geojs".into(),
    })
}

fn fetch_ipwho(agent: &ureq::Agent, ip: IpAddr) -> Option<GeoPoint> {
    let url = format!("https://ipwho.is/{ip}");
    let value = fetch_json(agent, &url)?;
    if value.get("success").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    let connection = value.get("connection").cloned().unwrap_or(Value::Null);
    Some(GeoPoint {
        ip: ip.to_string(),
        country: first_str(&value, &["country", "country_code"]),
        region: first_str(&value, &["region", "region_code"]),
        city: json_string(&value, "city"),
        latitude: number_or_string(&value, "latitude"),
        longitude: number_or_string(&value, "longitude"),
        timezone: value
            .pointer("/timezone/id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        asn: normalize_asn(&number_or_string(&connection, "asn")),
        as_name: json_string(&connection, "org"),
        org: json_string(&connection, "org"),
        isp: json_string(&connection, "isp"),
        source: "ipwho".into(),
    })
}

fn merge_rdap(agent: &ureq::Agent, ip: IpAddr, point: &mut GeoPoint) -> bool {
    for url in [
        format!("https://rdap.org/ip/{ip}"),
        format!("https://rdap.arin.net/registry/ip/{ip}"),
    ] {
        let Some(value) = fetch_json(agent, &url) else {
            continue;
        };
        if point.country.is_empty() {
            let c = json_string(&value, "country");
            if !c.is_empty() {
                point.country = c;
            }
        }
        if point.org.is_empty() {
            let name = json_string(&value, "name");
            if !name.is_empty() {
                point.org = name;
            }
        }
        if point.asn.is_empty() {
            if let Some(asn) = extract_asn(&value) {
                point.asn = format!("AS{asn}");
            }
        }
        if point.source != "rdap"
            && point.source != "local"
            && !point.source.contains("+rdap")
        {
            point.source = format!("{}+rdap", point.source);
        }
        return true;
    }
    false
}

fn extract_asn(value: &Value) -> Option<u32> {
    if let Some(n) = value
        .get("arin_originas0_originautnum")
        .and_then(Value::as_u64)
    {
        return u32::try_from(n).ok();
    }
    if let Some(arr) = value.get("entities").and_then(Value::as_array) {
        for ent in arr {
            if let Some(handle) = ent.get("handle").and_then(Value::as_str) {
                if let Some(asn) = parse_asn_token(handle) {
                    return Some(asn);
                }
            }
        }
    }
    None
}

fn parse_asn_token(token: &str) -> Option<u32> {
    let t = token.trim().to_ascii_uppercase();
    let digits = t
        .strip_prefix("AS")
        .or_else(|| t.strip_prefix("ASN"))
        .unwrap_or(&t);
    digits.parse().ok()
}

fn fetch_json(agent: &ureq::Agent, url: &str) -> Option<Value> {
    let response = agent.get(url).call().ok()?;
    if !(200..300).contains(&response.status()) {
        return None;
    }
    let raw = response.into_string().ok()?;
    serde_json::from_str(&raw).ok()
}

fn json_string(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn number_or_string(value: &Value, key: &str) -> String {
    json_string(value, key)
}

fn first_str(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        let s = json_string(value, key);
        if !s.is_empty() {
            return s;
        }
    }
    String::new()
}

fn normalize_asn(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    if let Some(n) = parse_asn_token(t) {
        return format!("AS{n}");
    }
    if t.chars().all(|c| c.is_ascii_digit()) {
        return format!("AS{t}");
    }
    t.to_string()
}

fn build_findings(
    path_hint: &str,
    addresses: &[IpAddr],
    points: &[GeoPoint],
) -> Vec<&'static str> {
    let mut out = Vec::new();
    if !path_hint.is_empty() {
        out.push("Page.GeoPath.Finding.PathHint");
    }
    if addresses.iter().any(|ip| is_non_public(*ip)) {
        out.push("Page.GeoPath.Finding.NonPublic");
    }
    let countries: Vec<_> = points
        .iter()
        .map(|p| p.country.trim().to_ascii_uppercase())
        .filter(|c| !c.is_empty())
        .collect();
    if countries.len() >= 2 {
        let first = &countries[0];
        if countries.iter().any(|c| c != first) {
            out.push("Page.GeoPath.Finding.MultiCountry");
        }
    }
    if points.iter().any(|p| !p.city.is_empty() || !p.region.is_empty()) {
        out.push("Page.GeoPath.Finding.Locality");
    }
    if points.iter().any(|p| !p.asn.is_empty()) {
        out.push("Page.GeoPath.Finding.Asn");
    }
    if points
        .iter()
        .any(|p| !p.latitude.is_empty() && !p.longitude.is_empty())
    {
        out.push("Page.GeoPath.Finding.Coordinates");
    }
    if out.is_empty() {
        out.push("Page.GeoPath.Finding.Resolved");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_host_and_path() {
        let (host, path) = normalize("https://Example.com/docs/a").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(path, "/docs/a");
    }

    #[test]
    fn normalize_ip() {
        let (host, path) = normalize("8.8.8.8").unwrap();
        assert_eq!(host, "8.8.8.8");
        assert!(path.is_empty());
    }

    #[test]
    fn asn_token() {
        assert_eq!(parse_asn_token("AS15169"), Some(15169));
        assert_eq!(normalize_asn("13335"), "AS13335");
    }
}
