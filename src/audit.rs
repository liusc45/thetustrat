//! Lab inventory audit: a scope-guarded TCP exposure scan, ported to Rust from the
//! Mirai reference scanner (jgamblin/Mirai-Source-Code, GPL-3.0).
//!
//! Kept from the original: the shape of the scan (a bounded set of concurrent
//! connections with a rate cap, a bounded banner read), the report, and the rule that
//! nothing is reported without evidence.
//!
//! Dropped from the original: the raw SYN scanner (a connect scan needs no privileges
//! and cannot leave the lab by accident), the random internet-wide address generation,
//! the telnet credential brute force and the loader that pushed the payload to whatever
//! it found. What replaces the brute force is `crate::iocs::credentials()`: the list is
//! available to the operator, and the audit reports exposure, never a login attempt.
//!
//! Added on top: every destination is checked against `scope.toml` right before the
//! socket is opened, the scan fails closed without a scope, and the caps default well
//! below the original's firehose (128 connections / 160 pps).

use std::cmp::max;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::Instant;

use crate::error::FatratError;
use crate::scope::Scope;

/// The original scanner allowed this many concurrent connections and this many
/// packets per second (`mirai/bot/scanner.h`).
pub const ORIGINAL_MAX_CONNECTIONS: usize = 128;
pub const ORIGINAL_RATE_PER_SECOND: usize = 160;
/// The original read 256-byte buffers from the service it probed.
pub const ORIGINAL_BANNER_BYTES: usize = 256;

/// Ours, by default: a lab does not need the original's firehose.
pub const DEFAULT_MAX_CONNECTIONS: usize = 32;
pub const DEFAULT_RATE_PER_SECOND: usize = 50;
pub const DEFAULT_MAX_HOSTS: usize = 256;
pub const DEFAULT_TIMEOUT_MS: u64 = 800;
pub const BANNER_BYTES: usize = ORIGINAL_BANNER_BYTES;
pub const DEFAULT_PORTS: &[u16] = &[22, 23, 80, 443, 8080];

/// One probed endpoint and what the probe found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub host: IpAddr,
    pub port: u16,
    /// The port accepted a connection.
    pub open: bool,
    /// Well-known service name for the port, when there is one.
    pub service: Option<&'static str>,
    /// The bytes the service sent first: the evidence behind the finding.
    pub banner: Option<String>,
}

/// What to probe and how hard.
#[derive(Clone, Debug)]
pub struct ScanPlan {
    pub targets: Vec<(IpAddr, u16)>,
    pub max_connections: usize,
    pub rate_per_second: usize,
    pub timeout: Duration,
}

impl ScanPlan {
    /// Expands the lab ranges and pairs every host with every port, capped.
    pub fn build(
        cidrs: &[String],
        ports: &[u16],
        max_hosts: usize,
        max_connections: usize,
        rate_per_second: usize,
        timeout_ms: u64,
    ) -> Result<Self, FatratError> {
        if cidrs.is_empty() {
            return Err(spec_error("/cidr", "", "no lab range given"));
        }
        if ports.is_empty() {
            return Err(spec_error("/ports", "", "no port given"));
        }
        let mut hosts = Vec::new();
        for cidr in cidrs {
            for host in expand_cidr(cidr, max_hosts.saturating_sub(hosts.len()))? {
                hosts.push(host);
            }
        }
        if hosts.is_empty() {
            return Err(spec_error(
                "/cidr",
                &cidrs.join(","),
                "the range has no host",
            ));
        }
        let targets = hosts
            .into_iter()
            .flat_map(|host| ports.iter().map(move |port| (host, *port)))
            .collect();
        Ok(Self {
            targets,
            max_connections: max_connections.max(1),
            rate_per_second: rate_per_second.max(1),
            timeout: Duration::from_millis(timeout_ms.max(50)),
        })
    }
}

fn spec_error(field: &str, value: &str, reason: &str) -> FatratError {
    FatratError::Spec {
        field: field.into(),
        value: value.into(),
        reason: reason.into(),
    }
}

/// Expands an IPv4 CIDR into its host addresses, capped.
pub fn expand_cidr(cidr: &str, max: usize) -> Result<Vec<IpAddr>, FatratError> {
    let (net, prefix) = match cidr.split_once('/') {
        Some((net, prefix)) => (net, prefix),
        None => (cidr, "32"),
    };
    let base: Ipv4Addr = net
        .parse()
        .map_err(|_| spec_error("/cidr", cidr, "not an IPv4 range, e.g. 10.0.0.0/24"))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| spec_error("/cidr", cidr, "not an IPv4 range, e.g. 10.0.0.0/24"))?;
    if prefix > 32 {
        return Err(spec_error("/cidr", cidr, "prefix must be 0..=32"));
    }
    let size = 1u32 << (32 - prefix);
    let start = u32::from(base) & !(size - 1);
    // A /31 and a /32 are point-to-point / single host: every address is a host.
    // Otherwise the network and the broadcast addresses are not hosts.
    let (first, last) = if size <= 2 {
        (start, start + size - 1)
    } else {
        (start + 1, start + size - 2)
    };
    let mut out = Vec::new();
    let mut addr = first;
    while addr <= last && out.len() < max {
        out.push(IpAddr::V4(Ipv4Addr::from(addr)));
        addr += 1;
    }
    Ok(out)
}

/// Probes every target of the plan, honouring the concurrency and rate caps.
pub async fn scan(plan: &ScanPlan, scope: Option<&Scope>) -> Result<Vec<Finding>, FatratError> {
    let scope = scope.ok_or_else(|| {
        spec_error(
            "/scope",
            "",
            "no scope.toml: the audit refuses to run without a declared lab scope",
        )
    })?;
    scope.check_not_expired()?;

    let permits = Arc::new(Semaphore::new(plan.max_connections));
    let limiter = Arc::new(RateLimiter::new(plan.rate_per_second));
    let mut findings = Vec::with_capacity(plan.targets.len());

    for (host, port) in &plan.targets {
        // The scope is checked here, at the point of use: not only in the arguments.
        scope.allow_ip(*host)?;
        limiter.wait().await;
        let permit = permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| FatratError::Tool(format!("audit semaphore: {e}")))?;
        findings.push(probe(*host, *port, plan.timeout).await);
        drop(permit);
    }
    Ok(findings)
}

/// One connection attempt. A finding needs the banner: the bytes the service sent.
async fn probe(host: IpAddr, port: u16, timeout: Duration) -> Finding {
    let addr = SocketAddr::new(host, port);
    let stream = match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => stream,
        _ => {
            return Finding {
                host,
                port,
                open: false,
                service: service_of(port),
                banner: None,
            }
        }
    };
    let mut stream = stream;
    let mut buf = vec![0u8; BANNER_BYTES];
    let read = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf))
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0);
    let banner = String::from_utf8_lossy(&buf[..read]).trim_end().to_owned();
    Finding {
        host,
        port,
        open: true,
        service: service_of(port),
        banner: (!banner.is_empty()).then_some(banner),
    }
}

fn service_of(port: u16) -> Option<&'static str> {
    match port {
        22 => Some("ssh"),
        23 => Some("telnet"),
        80 => Some("http"),
        443 => Some("https"),
        8080 => Some("http-alt"),
        _ => None,
    }
}

/// A global rate cap: the next connection may not start before its slot.
struct RateLimiter {
    interval: Duration,
    next: Mutex<Instant>,
}

impl RateLimiter {
    fn new(per_second: usize) -> Self {
        Self {
            interval: Duration::from_secs_f64(1.0 / per_second.max(1) as f64),
            next: Mutex::new(Instant::now()),
        }
    }

    async fn wait(&self) {
        let at = {
            let mut next = self.next.lock().await;
            let at = max(*next, Instant::now());
            *next = at + self.interval;
            at
        };
        tokio::time::sleep_until(at).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn cidr_expansion_skips_network_and_broadcast() {
        let ips =
            |items: &[&str]| -> Vec<IpAddr> { items.iter().map(|s| s.parse().unwrap()).collect() };
        // A /30 has two usable hosts: .0 is the network, .3 is the broadcast.
        assert_eq!(
            expand_cidr("10.0.0.0/30", 16).unwrap(),
            ips(&["10.0.0.1", "10.0.0.2"])
        );
        // A /32 is one host; a /31 is a point-to-point pair.
        assert_eq!(
            expand_cidr("127.0.0.1/32", 16).unwrap(),
            ips(&["127.0.0.1"])
        );
        assert_eq!(
            expand_cidr("10.0.0.4/31", 16).unwrap(),
            ips(&["10.0.0.4", "10.0.0.5"])
        );
        assert_eq!(expand_cidr("10.0.0.0/24", 4).unwrap().len(), 4);
        assert!(expand_cidr("10.0.0.0/33", 4).is_err());
        assert!(expand_cidr("not-a-range", 4).is_err());
    }

    #[tokio::test]
    async fn a_local_listener_is_found_with_its_banner() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
        });
        let plan = ScanPlan::build(&["127.0.0.1/32".to_owned()], &[port], 4, 4, 100, 500).unwrap();
        let scope = Scope {
            allowed_cidrs: vec!["127.0.0.0/8".into()],
            ..Scope::default()
        };
        let findings = scan(&plan, Some(&scope)).await.unwrap();
        assert_eq!(findings.len(), 1);
        assert!(findings[0].open);
        assert_eq!(findings[0].service, None);
        assert_eq!(findings[0].banner.as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
    }

    #[tokio::test]
    async fn the_scope_is_checked_at_the_point_of_use() {
        let plan = ScanPlan::build(&["10.0.0.0/30".to_owned()], &[23], 8, 2, 100, 300).unwrap();
        let scope = Scope {
            allowed_cidrs: vec!["192.168.0.0/16".into()],
            ..Scope::default()
        };
        let err = scan(&plan, Some(&scope)).await.unwrap_err();
        assert!(matches!(err, FatratError::Spec { ref field, .. } if field == "/lhost"));

        let err = scan(&plan, None).await.unwrap_err();
        assert!(matches!(err, FatratError::Spec { ref field, .. } if field == "/scope"));
    }
}
