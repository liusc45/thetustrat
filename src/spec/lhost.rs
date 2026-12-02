//! `--lhost` values: IP/hostname parsing and the `auto` resolver.
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::FatratError;

pub fn is_rfc1123_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.is_ascii()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// An IP or an RFC 1123 hostname, nothing else: every byte path (clap, serde, the menu)
/// goes through `from_str`, so an injected value never becomes a `Lhost`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Lhost {
    Ip(IpAddr),
    Host(String),
}

impl FromStr for Lhost {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Lhost::Ip(ip));
        }
        if is_rfc1123_host(s) || is_scoped_or_bracketed_ipv6(s) {
            return Ok(Lhost::Host(s.to_owned()));
        }
        Err(format!("not an IP address or an RFC 1123 hostname: {s:?}"))
    }
}

/// Scoped (`fe80::1%eth0`) or bracketed (`[fd00::1]`) IPv6, the forms Metasploit accepts
/// for link-local listeners. The zone is an interface name or index: a strict single token,
/// so these forms cannot carry CR/LF, whitespace or a `!` shell escape either.
fn is_scoped_or_bracketed_ipv6(s: &str) -> bool {
    let inner = match s.strip_prefix('[') {
        Some(rest) => match rest.strip_suffix(']') {
            Some(inner) => inner,
            None => return false,
        },
        None => s,
    };
    let (addr, zone) = match inner.split_once('%') {
        Some((addr, zone)) if !zone.is_empty() => (addr, zone),
        Some(_) => return false,
        None => (inner, ""),
    };
    addr.parse::<Ipv6Addr>().is_ok()
        && zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl<'de> Deserialize<'de> for Lhost {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for Lhost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Host(host) => write!(f, "{host}"),
        }
    }
}

/// Boundary parse for raw text (CLI strings, MCP params): a rejected value keeps the
/// stable `spec` error shape instead of becoming a clap usage error.
pub fn parse_lhost(s: &str) -> Result<Lhost, FatratError> {
    s.parse().map_err(|_| FatratError::Spec {
        field: "/lhost".into(),
        value: s.into(),
        reason: "not an IP address or an RFC 1123 hostname".into(),
    })
}

/// `--lhost auto`: resolves the address of the interface owning the default route.
/// The UDP connect never sends a packet; it only asks the kernel for the source address.
pub fn resolve_lhost(lhost: Lhost) -> Result<Lhost, FatratError> {
    match &lhost {
        Lhost::Host(host) if host == "auto" => {
            let socket = std::net::UdpSocket::bind("0.0.0.0:0")
                .map_err(|e| FatratError::Tool(format!("lhost auto: {e}")))?;
            socket
                .connect("8.8.8.8:53")
                .map_err(|e| FatratError::Tool(format!("lhost auto: no default route: {e}")))?;
            let ip = socket
                .local_addr()
                .map_err(|e| FatratError::Tool(format!("lhost auto: {e}")))?
                .ip();
            Ok(Lhost::Ip(ip))
        }
        _ => Ok(lhost),
    }
}
