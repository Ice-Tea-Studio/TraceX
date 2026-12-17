//! Single-host TCP connect probe with bounded concurrency.

use std::collections::BTreeSet;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

use futures_util::stream::{self, StreamExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
const CONCURRENCY: usize = 64;
const MAX_PORTS: usize = 4096;

const PORTS_COMMON: &str =
    "21,22,25,53,80,110,143,443,445,993,995,1433,1521,3306,3389,5432,5900,6379,8000,8080,8443,27017";
const PORTS_TOP100: &str = "7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,144,179,199,389,427,443,444,445,465,513,514,515,543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1110,1433,1720,1723,1755,1900,2000,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,8443,8888,9100,9999,10000,32768,49152,49153,49154,49155,49156,49157";
const PORTS_WEB: &str = "80,443,8000,8008,8080,8081,8443,8888,9000,9443";
const PORTS_WEB_ALT: &str = "81,82,83,8000,8001,8008,8080,8081,8088,8090,8443,8880,8888,9000,9080,9443,10443";
const PORTS_SSL: &str = "443,465,636,989,990,992,993,995,8443,9443";
const PORTS_MAIL: &str = "25,110,143,465,587,993,995,2525";
const PORTS_DNS: &str = "53,853,5353";
const PORTS_FTP: &str = "20,21,69,989,990,115,2121";
const PORTS_DATABASE: &str =
    "1433,1521,1830,3050,3306,3351,5432,5984,6379,7000,7001,7199,7474,8086,9042,9200,9300,27017,27018,28017";
const PORTS_CACHE: &str = "11211,6379,6380,11214,11215,22122";
const PORTS_QUEUE: &str = "5672,5671,15672,61613,61614,61616,9092,9093,4222,8222";
const PORTS_REMOTE: &str = "22,23,3389,5900,5901,5902,5985,5986,7070";
const PORTS_WINDOWS: &str = "135,139,445,3389,5985,5986,47001";
const PORTS_LINUX: &str = "22,111,2049,6000,6001,6010";
const PORTS_LDAP: &str = "389,636,3268,3269";
const PORTS_VPN: &str = "500,1194,1701,1723,4500,943,9443";
const PORTS_PROXY: &str = "1080,3128,8080,8118,8888,9050,9051,3127";
const PORTS_DEVOPS: &str =
    "2375,2376,2377,4243,6443,8001,8080,8443,9000,9090,9418,10250,10255,3000,5000";
const PORTS_CLOUD: &str = "80,443,8080,8443,9443,10250,6443,2376,9000";
const PORTS_VOIP: &str = "5060,5061,1720,3478,5349";
const PORTS_IOT: &str = "23,81,88,554,1883,8883,49152";
const PORTS_FILESHARE: &str = "137,138,139,445,2049,111,873,548";
const PORTS_MONITOR: &str = "161,162,514,1514,2003,3000,8086,9090,9093,9100";
const PORTS_GAMING: &str = "27015,27016,25565,7777,7778,19132,3074";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortPreset {
    Common,
    Top100,
    Web,
    WebAlt,
    Ssl,
    Mail,
    Dns,
    Ftp,
    Database,
    Cache,
    Queue,
    Remote,
    Windows,
    Linux,
    Ldap,
    Vpn,
    Proxy,
    DevOps,
    Cloud,
    Voip,
    Iot,
    FileShare,
    Monitor,
    Gaming,
    Custom,
}

/// Ordered preset chips for the Port Scanner UI (Custom last).
pub const PORT_PRESETS: &[(PortPreset, &'static str)] = &[
    (PortPreset::Common, "Page.PortScan.Preset.Common"),
    (PortPreset::Top100, "Page.PortScan.Preset.Top100"),
    (PortPreset::Web, "Page.PortScan.Preset.Web"),
    (PortPreset::WebAlt, "Page.PortScan.Preset.WebAlt"),
    (PortPreset::Ssl, "Page.PortScan.Preset.Ssl"),
    (PortPreset::Mail, "Page.PortScan.Preset.Mail"),
    (PortPreset::Dns, "Page.PortScan.Preset.Dns"),
    (PortPreset::Ftp, "Page.PortScan.Preset.Ftp"),
    (PortPreset::Database, "Page.PortScan.Preset.Database"),
    (PortPreset::Cache, "Page.PortScan.Preset.Cache"),
    (PortPreset::Queue, "Page.PortScan.Preset.Queue"),
    (PortPreset::Remote, "Page.PortScan.Preset.Remote"),
    (PortPreset::Windows, "Page.PortScan.Preset.Windows"),
    (PortPreset::Linux, "Page.PortScan.Preset.Linux"),
    (PortPreset::Ldap, "Page.PortScan.Preset.Ldap"),
    (PortPreset::Vpn, "Page.PortScan.Preset.Vpn"),
    (PortPreset::Proxy, "Page.PortScan.Preset.Proxy"),
    (PortPreset::DevOps, "Page.PortScan.Preset.DevOps"),
    (PortPreset::Cloud, "Page.PortScan.Preset.Cloud"),
    (PortPreset::Voip, "Page.PortScan.Preset.Voip"),
    (PortPreset::Iot, "Page.PortScan.Preset.Iot"),
    (PortPreset::FileShare, "Page.PortScan.Preset.FileShare"),
    (PortPreset::Monitor, "Page.PortScan.Preset.Monitor"),
    (PortPreset::Gaming, "Page.PortScan.Preset.Gaming"),
    (PortPreset::Custom, "Page.PortScan.Preset.Custom"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortscanError {
    EmptyTarget,
    InvalidTarget,
    EmptyPorts,
    InvalidPorts,
    TooManyPorts,
    Network,
    NoData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    Open,
    Closed,
    Filtered,
}

#[derive(Debug, Clone)]
pub struct PortHit {
    pub port: u16,
    pub state: PortState,
    pub service_hint: &'static str,
}

#[derive(Debug, Clone)]
pub struct PortscanReport {
    pub target: String,
    pub address: String,
    pub hits: Vec<PortHit>,
    pub raw: String,
}

pub type PortscanResult = Result<PortscanReport, PortscanError>;

pub fn default_ports_text() -> &'static str {
    PORTS_COMMON
}

pub fn preset_ports(preset: PortPreset) -> Option<&'static str> {
    match preset {
        PortPreset::Common => Some(PORTS_COMMON),
        PortPreset::Top100 => Some(PORTS_TOP100),
        PortPreset::Web => Some(PORTS_WEB),
        PortPreset::WebAlt => Some(PORTS_WEB_ALT),
        PortPreset::Ssl => Some(PORTS_SSL),
        PortPreset::Mail => Some(PORTS_MAIL),
        PortPreset::Dns => Some(PORTS_DNS),
        PortPreset::Ftp => Some(PORTS_FTP),
        PortPreset::Database => Some(PORTS_DATABASE),
        PortPreset::Cache => Some(PORTS_CACHE),
        PortPreset::Queue => Some(PORTS_QUEUE),
        PortPreset::Remote => Some(PORTS_REMOTE),
        PortPreset::Windows => Some(PORTS_WINDOWS),
        PortPreset::Linux => Some(PORTS_LINUX),
        PortPreset::Ldap => Some(PORTS_LDAP),
        PortPreset::Vpn => Some(PORTS_VPN),
        PortPreset::Proxy => Some(PORTS_PROXY),
        PortPreset::DevOps => Some(PORTS_DEVOPS),
        PortPreset::Cloud => Some(PORTS_CLOUD),
        PortPreset::Voip => Some(PORTS_VOIP),
        PortPreset::Iot => Some(PORTS_IOT),
        PortPreset::FileShare => Some(PORTS_FILESHARE),
        PortPreset::Monitor => Some(PORTS_MONITOR),
        PortPreset::Gaming => Some(PORTS_GAMING),
        PortPreset::Custom => None,
    }
}

/// Probe TCP ports on one host. `ports_text` accepts lists and ranges: `80,443,8000-8010`.
pub fn lookup(host_raw: &str, ports_text: &str) -> PortscanResult {
    let host = normalize_host(host_raw)?;
    let ports = parse_ports(ports_text)?;
    if ports.is_empty() {
        return Err(PortscanError::EmptyPorts);
    }
    if ports.len() > MAX_PORTS {
        return Err(PortscanError::TooManyPorts);
    }

    let addr = resolve_host(&host).map_err(|_| PortscanError::Network)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| PortscanError::Network)?;

    let mut hits = rt.block_on(scan_ports(addr, ports));
    hits.sort_by_key(|h| h.port);

    if hits.is_empty() {
        return Err(PortscanError::NoData);
    }

    let raw = hits
        .iter()
        .map(|h| {
            format!(
                "{}\t{}\t{}",
                h.port,
                state_label(h.state),
                h.service_hint
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    Ok(PortscanReport {
        target: host,
        address: addr.ip().to_string(),
        hits,
        raw,
    })
}

async fn scan_ports(base: SocketAddr, ports: Vec<u16>) -> Vec<PortHit> {
    stream::iter(ports)
        .map(|port| async move {
            let mut addr = base;
            addr.set_port(port);
            let state = probe(addr).await;
            PortHit {
                port,
                state,
                service_hint: service_hint(port),
            }
        })
        .buffer_unordered(CONCURRENCY)
        .collect()
        .await
}

async fn probe(addr: SocketAddr) -> PortState {
    match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => PortState::Open,
        Ok(Err(err)) => {
            // Refused usually means reachable but closed; other errors treat as filtered.
            if err.kind() == std::io::ErrorKind::ConnectionRefused {
                PortState::Closed
            } else {
                PortState::Filtered
            }
        }
        Err(_) => PortState::Filtered,
    }
}

fn normalize_host(raw: &str) -> Result<String, PortscanError> {
    let mut q = raw.trim().to_string();
    if q.is_empty() {
        return Err(PortscanError::EmptyTarget);
    }
    if let Some(rest) = q
        .strip_prefix("https://")
        .or_else(|| q.strip_prefix("http://"))
    {
        q = rest.split('/').next().unwrap_or(rest).to_string();
    }
    // Drop accidental :port on host field — ports come from the ports box.
    if let Some((host, port_str)) = q.rsplit_once(':') {
        if !host.is_empty()
            && !host.starts_with('[')
            && port_str.chars().all(|c| c.is_ascii_digit())
        {
            q = host.to_string();
        }
    }
    if q.starts_with('[') && q.ends_with(']') {
        q = q[1..q.len() - 1].to_string();
    }
    q = q.trim_end_matches('.').to_string();
    if q.contains(char::is_whitespace) || q.contains('/') {
        return Err(PortscanError::InvalidTarget);
    }
    if q.parse::<std::net::IpAddr>().is_ok() {
        return Ok(q);
    }
    let lower = q.to_ascii_lowercase();
    if is_plausible_domain(&lower) {
        return Ok(lower);
    }
    Err(PortscanError::InvalidTarget)
}

pub fn parse_ports(text: &str) -> Result<Vec<u16>, PortscanError> {
    let mut set = BTreeSet::new();
    for part in text.split(|c| c == ',' || c == ' ' || c == ';' || c == '\n' || c == '\t') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let start: u16 = a.trim().parse().map_err(|_| PortscanError::InvalidPorts)?;
            let end: u16 = b.trim().parse().map_err(|_| PortscanError::InvalidPorts)?;
            if start == 0 || end == 0 || start > end {
                return Err(PortscanError::InvalidPorts);
            }
            for p in start..=end {
                set.insert(p);
                if set.len() > MAX_PORTS {
                    return Err(PortscanError::TooManyPorts);
                }
            }
        } else {
            let p: u16 = part.parse().map_err(|_| PortscanError::InvalidPorts)?;
            if p == 0 {
                return Err(PortscanError::InvalidPorts);
            }
            set.insert(p);
            if set.len() > MAX_PORTS {
                return Err(PortscanError::TooManyPorts);
            }
        }
    }
    Ok(set.into_iter().collect())
}

fn resolve_host(host: &str) -> std::io::Result<SocketAddr> {
    // Port 0 placeholder; overwritten per probe.
    (host, 0u16)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no address"))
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

fn state_label(state: PortState) -> &'static str {
    match state {
        PortState::Open => "open",
        PortState::Closed => "closed",
        PortState::Filtered => "filtered",
    }
}

fn service_hint(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        143 => "imap",
        443 => "https",
        445 => "smb",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1521 => "oracle",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgres",
        5900 => "vnc",
        6379 => "redis",
        8000 | 8080 => "http-alt",
        8443 => "https-alt",
        27017 => "mongodb",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_list_and_range() {
        let ports = parse_ports("80,443,8000-8002").unwrap();
        assert_eq!(ports, vec![80, 443, 8000, 8001, 8002]);
    }

    #[test]
    fn normalize_strips_url_and_port() {
        assert_eq!(
            normalize_host("https://Example.COM:8443/path").unwrap(),
            "example.com"
        );
    }
}
