//! ICMP traceroute: raise TTL hop-by-hop and record each responder.

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::time::Duration;

const DEFAULT_MAX_HOPS: u32 = 30;
const MAX_HOPS_CAP: u32 = 64;
const PROBES_PER_HOP: u32 = 3;
const TIMEOUT_MS: u32 = 1000;
const PROBE_GAP: Duration = Duration::from_millis(50);
const PAYLOAD: [u8; 32] = [b'T'; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TracerouteError {
    EmptyTarget,
    InvalidTarget,
    InvalidMaxHops,
    Resolve,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopKind {
    /// Intermediate router (TTL expired in transit).
    Transit,
    /// Final destination answered the echo.
    Destination,
    /// No reply within the timeout.
    Timeout,
}

#[derive(Debug, Clone)]
pub struct TraceProbe {
    pub rtt_ms: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct TraceHop {
    pub hop: u32,
    pub kind: HopKind,
    pub address: Option<String>,
    pub probes: Vec<TraceProbe>,
}

#[derive(Debug, Clone)]
pub struct TracerouteReport {
    pub target: String,
    pub address: String,
    pub hops: Vec<TraceHop>,
    pub reached: bool,
    pub raw: String,
}

pub type TracerouteResult = Result<TracerouteReport, TracerouteError>;

pub fn default_max_hops_text() -> String {
    DEFAULT_MAX_HOPS.to_string()
}

/// Trace the path to one IPv4 host. `max_hops_text` caps TTL (1..=64, default 30).
pub fn lookup(host_raw: &str, max_hops_text: &str) -> TracerouteResult {
    let host = normalize_host(host_raw)?;
    let max_hops = parse_max_hops(max_hops_text)?;
    let dest = resolve_ipv4(&host)?;

    let hops = run_trace(dest, max_hops);
    let reached = hops.iter().any(|h| h.kind == HopKind::Destination);
    let raw = format_raw(&host, &dest.to_string(), &hops, reached);

    Ok(TracerouteReport {
        target: host,
        address: dest.to_string(),
        hops,
        reached,
        raw,
    })
}

fn normalize_host(raw: &str) -> Result<String, TracerouteError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(TracerouteError::EmptyTarget);
    }
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s);
    let s = s.trim().trim_end_matches('.');
    if s.is_empty() {
        return Err(TracerouteError::EmptyTarget);
    }
    if s.contains(' ') || s.contains('\t') {
        return Err(TracerouteError::InvalidTarget);
    }
    Ok(s.to_string())
}

fn parse_max_hops(raw: &str) -> Result<u32, TracerouteError> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(DEFAULT_MAX_HOPS);
    }
    let n: u32 = s.parse().map_err(|_| TracerouteError::InvalidMaxHops)?;
    if n == 0 || n > MAX_HOPS_CAP {
        return Err(TracerouteError::InvalidMaxHops);
    }
    Ok(n)
}

fn resolve_ipv4(host: &str) -> Result<Ipv4Addr, TracerouteError> {
    if let Ok(IpAddr::V4(v4)) = host.parse::<IpAddr>() {
        return Ok(v4);
    }
    if let Ok(IpAddr::V6(_)) = host.parse::<IpAddr>() {
        return Err(TracerouteError::Unsupported);
    }

    let mut addrs = format!("{host}:0")
        .to_socket_addrs()
        .map_err(|_| TracerouteError::Resolve)?;
    let mut saw_v6 = false;
    for addr in &mut addrs {
        match addr.ip() {
            IpAddr::V4(v4) => return Ok(v4),
            IpAddr::V6(_) => saw_v6 = true,
        }
    }
    if saw_v6 {
        Err(TracerouteError::Unsupported)
    } else {
        Err(TracerouteError::Resolve)
    }
}

fn format_raw(host: &str, address: &str, hops: &[TraceHop], reached: bool) -> String {
    let mut lines = Vec::new();
    lines.push(format!("TRACEROUTE {host} ({address})"));
    for h in hops {
        let addr = h.address.as_deref().unwrap_or("*");
        let rtts = h
            .probes
            .iter()
            .map(|p| match p.rtt_ms {
                Some(ms) => format!("{ms}ms"),
                None => "*".into(),
            })
            .collect::<Vec<_>>()
            .join(" ");
        let tag = match h.kind {
            HopKind::Destination => " dest",
            HopKind::Transit => "",
            HopKind::Timeout => "",
        };
        lines.push(format!("{:>2}  {addr}  {rtts}{tag}", h.hop));
    }
    lines.push(if reached {
        "reached: yes".into()
    } else {
        "reached: no".into()
    });
    lines.join("\n")
}

#[derive(Clone, Copy)]
struct ProbeReply {
    kind: HopKind,
    address: Option<Ipv4Addr>,
    rtt_ms: Option<u32>,
}

#[cfg(windows)]
fn run_trace(dest: Ipv4Addr, max_hops: u32) -> Vec<TraceHop> {
    use std::mem;
    use windows::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, ICMP_ECHO_REPLY,
    };

    let Ok(handle) = (unsafe { IcmpCreateFile() }) else {
        return Vec::new();
    };

    let dest_addr = u32::from_ne_bytes(dest.octets());
    let reply_size = mem::size_of::<ICMP_ECHO_REPLY>() + PAYLOAD.len() + 8;
    let mut hops = Vec::with_capacity(max_hops as usize);

    for hop in 1..=max_hops {
        let mut probes = Vec::with_capacity(PROBES_PER_HOP as usize);
        let mut hop_addr: Option<Ipv4Addr> = None;
        let mut hop_kind = HopKind::Timeout;

        for probe_i in 0..PROBES_PER_HOP {
            let reply = unsafe {
                echo_with_ttl(handle, dest_addr, hop as u8, reply_size, dest)
            };
            if let Some(addr) = reply.address {
                hop_addr = Some(addr);
            }
            match reply.kind {
                HopKind::Destination => hop_kind = HopKind::Destination,
                HopKind::Transit if hop_kind != HopKind::Destination => {
                    hop_kind = HopKind::Transit;
                }
                _ => {}
            }
            probes.push(TraceProbe {
                rtt_ms: reply.rtt_ms,
            });
            if probe_i + 1 < PROBES_PER_HOP {
                std::thread::sleep(PROBE_GAP);
            }
        }

        hops.push(TraceHop {
            hop,
            kind: hop_kind,
            address: hop_addr.map(|a| a.to_string()),
            probes,
        });

        if hop_kind == HopKind::Destination {
            break;
        }
    }

    unsafe {
        let _ = IcmpCloseHandle(handle);
    }
    hops
}

#[cfg(windows)]
unsafe fn echo_with_ttl(
    handle: windows::Win32::Foundation::HANDLE,
    dest_addr: u32,
    ttl: u8,
    reply_size: usize,
    dest: Ipv4Addr,
) -> ProbeReply {
    use windows::Win32::NetworkManagement::IpHelper::{
        IcmpSendEcho, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT,
    };

    let opts = IP_OPTION_INFORMATION {
        Ttl: ttl,
        Tos: 0,
        Flags: 0,
        OptionsSize: 0,
        OptionsData: std::ptr::null_mut(),
    };
    let mut reply = vec![0u8; reply_size];

    let n = IcmpSendEcho(
        handle,
        dest_addr,
        PAYLOAD.as_ptr() as *const _,
        PAYLOAD.len() as u16,
        Some(&opts as *const _),
        reply.as_mut_ptr() as *mut _,
        reply_size as u32,
        TIMEOUT_MS,
    );

    if n == 0 {
        return ProbeReply {
            kind: HopKind::Timeout,
            address: None,
            rtt_ms: None,
        };
    }

    let reply_ref = &*(reply.as_ptr() as *const ICMP_ECHO_REPLY);
    // Address is network-order octets packed into a host u32 (Windows IPAddr).
    let responder = Ipv4Addr::from(reply_ref.Address.to_ne_bytes());

    if reply_ref.Status == IP_SUCCESS {
        // Destination answered (or an echo reply from the target).
        let addr = if responder.is_unspecified() {
            dest
        } else {
            responder
        };
        ProbeReply {
            kind: HopKind::Destination,
            address: Some(addr),
            rtt_ms: Some(reply_ref.RoundTripTime),
        }
    } else if reply_ref.Status == IP_TTL_EXPIRED_TRANSIT {
        ProbeReply {
            kind: HopKind::Transit,
            address: Some(responder),
            rtt_ms: Some(reply_ref.RoundTripTime),
        }
    } else {
        // Other ICMP errors still carry a useful responder when present.
        let address = if responder.is_unspecified() {
            None
        } else {
            Some(responder)
        };
        ProbeReply {
            kind: if address.is_some() {
                HopKind::Transit
            } else {
                HopKind::Timeout
            },
            address,
            rtt_ms: None,
        }
    }
}

#[cfg(not(windows))]
fn run_trace(_dest: Ipv4Addr, _max_hops: u32) -> Vec<TraceHop> {
    // ICMP TTL traceroute needs platform ICMP APIs; no unprivileged portable path yet.
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_and_hops() {
        assert_eq!(
            normalize_host("https://example.com/x").unwrap(),
            "example.com"
        );
        assert_eq!(parse_max_hops("").unwrap(), 30);
        assert_eq!(parse_max_hops("20").unwrap(), 20);
        assert!(parse_max_hops("0").is_err());
        assert!(parse_max_hops("100").is_err());
    }

    #[test]
    fn traceroute_localhost() {
        let report = lookup("127.0.0.1", "5").expect("localhost traceroute");
        assert_eq!(report.address, "127.0.0.1");
        assert!(!report.hops.is_empty());
        assert!(report.reached);
        assert_eq!(report.hops[0].kind, HopKind::Destination);
    }
}
