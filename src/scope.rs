//! Optional lab boundary from `$THETUSTRAT_HOME/scope.toml`.

use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use serde::Deserialize;

use crate::error::FatratError;
use crate::spec::Lhost;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Scope {
    pub allowed_cidrs: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub expires_at: Option<String>,
}

impl Scope {
    pub fn load(home: &Path) -> Result<Option<Self>, FatratError> {
        let path = home.join("scope.toml");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let scope: Scope = toml::from_str(&text)
            .map_err(|e| FatratError::Tool(format!("{}: {e}", path.display())))?;
        Ok(Some(scope))
    }

    pub fn check_not_expired(&self) -> Result<(), FatratError> {
        let Some(raw) = &self.expires_at else {
            return Ok(());
        };
        // Accept YYYY-MM-DD or full RFC3339 date prefix comparison on the date part.
        let today = chrono_today();
        let day = raw.get(..10).unwrap_or(raw);
        // Fails closed: anything that is not a plain YYYY-MM-DD date (optionally followed
        // by a time) is treated as expired rather than compared as opaque text.
        let well_formed = day.len() == 10
            && day.as_bytes()[4] == b'-'
            && day.as_bytes()[7] == b'-'
            && day
                .bytes()
                .enumerate()
                .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
        let month_day_valid = well_formed
            && day[5..7].parse::<u8>().is_ok_and(|m| (1..=12).contains(&m))
            && day[8..10]
                .parse::<u8>()
                .is_ok_and(|d| (1..=31).contains(&d));
        if !month_day_valid || day < today.as_str() {
            return Err(FatratError::Spec {
                field: "/scope".into(),
                value: raw.clone(),
                reason: "lab scope expired, or expires_at is not a YYYY-MM-DD date".into(),
            });
        }
        Ok(())
    }

    pub fn allow_lhost(&self, lhost: &Lhost) -> Result<(), FatratError> {
        self.check_not_expired()?;
        if self.allowed_cidrs.is_empty() && self.allowed_domains.is_empty() {
            return Ok(());
        }
        match lhost {
            Lhost::Ip(ip) => self.allow_ip(*ip),
            Lhost::Host(host) => {
                if host == "auto" {
                    return Ok(());
                }
                let ok = self
                    .allowed_domains
                    .iter()
                    .any(|d| host.eq_ignore_ascii_case(d) || host_ends_with(host, d));
                if ok {
                    Ok(())
                } else {
                    Err(FatratError::Spec {
                        field: "/lhost".into(),
                        value: host.clone(),
                        reason: "hostname outside scope.toml allowed_domains".into(),
                    })
                }
            }
        }
    }

    pub fn allow_ip(&self, ip: IpAddr) -> Result<(), FatratError> {
        self.check_not_expired()?;
        if self.allowed_cidrs.is_empty() {
            return Ok(());
        }
        let ok = self.allowed_cidrs.iter().any(|cidr| ip_in_cidr(ip, cidr));
        if ok {
            Ok(())
        } else {
            Err(FatratError::Spec {
                field: "/lhost".into(),
                value: ip.to_string(),
                reason: "address outside scope.toml allowed_cidrs".into(),
            })
        }
    }
}

fn host_ends_with(host: &str, domain: &str) -> bool {
    host.len() > domain.len()
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
        && host[host.len() - domain.len()..].eq_ignore_ascii_case(domain)
}

fn chrono_today() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Civil date from days since Unix epoch (UTC), good enough for lab expiry.
    let days = (secs / 86400) as i64;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    // Howard Hinnant algorithms (public domain).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64 + era * 400) as i32;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net, prefix)) = cidr.split_once('/') else {
        return IpAddr::from_str(cidr).ok() == Some(ip);
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match (ip, IpAddr::from_str(net)) {
        (IpAddr::V4(ip), Ok(IpAddr::V4(net))) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (IpAddr::V6(ip), Ok(IpAddr::V6(net))) if prefix <= 128 => {
            let ip = u128::from(ip);
            let net = u128::from(net);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            ip & mask == net & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_malformed_or_past_expiry_fails_closed() {
        for raw in ["not-a-date", "2000-01-01", "2026-13-40"] {
            let scope = Scope {
                expires_at: Some(raw.into()),
                ..Scope::default()
            };
            let err = scope.check_not_expired().unwrap_err();
            assert!(err.to_string().contains("scope"), "{raw}: {err}");
        }
        let scope = Scope {
            expires_at: Some("2999-01-01T00:00:00Z".into()),
            ..Scope::default()
        };
        assert!(scope.check_not_expired().is_ok());
        assert!(Scope::default().check_not_expired().is_ok());
    }

    #[test]
    fn cidr_and_domain_gates() {
        let scope = Scope {
            allowed_cidrs: vec!["10.0.0.0/8".into()],
            allowed_domains: vec!["lab.example".into()],
            expires_at: None,
        };
        assert!(scope
            .allow_lhost(&Lhost::Ip("10.1.2.3".parse().unwrap()))
            .is_ok());
        assert!(scope
            .allow_lhost(&Lhost::Ip("192.168.0.1".parse().unwrap()))
            .is_err());
        assert!(scope
            .allow_lhost(&Lhost::Host("lab.example".into()))
            .is_ok());
        assert!(scope
            .allow_lhost(&Lhost::Host("evil.example".into()))
            .is_err());
    }
}
