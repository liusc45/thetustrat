//! IOC presets: known indicators shipped with the tool, the YARA rule that detects
//! them, and the default-credential list used by the lab audit. Read-only data, no
//! network, no execution.
//!
//! The `mirai` preset is derived from public facts about the Mirai family (jgamblin/
//! Mirai-Source-Code, GPL-3.0): the string table is obfuscated with the effective
//! XOR byte 0x22 (the 4-byte table key 0xDEADBEEF applied as k1^k2^k3^k4 per byte),
//! the scanner talks to port 23 and reports to 48101, and the local behaviour uses
//! busybox. No code from that source is copied here: only facts.

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::error::FatratError;

pub const MIRAI: &str = "mirai";
pub const PRESETS: &[&str] = &[MIRAI];

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IocFormat {
    /// The indicator set as JSON
    Json,
    /// The YARA rule that matches the artifacts of the family
    Yara,
    /// The default-credential list used by the lab audit
    Credentials,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IocSet {
    pub name: String,
    pub source: String,
    pub note: String,
    pub table_key: String,
    pub effective_xor_byte: String,
    pub table_entries: usize,
    pub credential_pairs: usize,
    pub ports: Vec<u16>,
    pub paths: Vec<String>,
    pub strings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Credential {
    pub user: String,
    pub password: String,
    pub weight: u32,
}

/// The presets this build knows about.
pub fn presets() -> &'static [&'static str] {
    PRESETS
}

fn unknown(name: &str) -> FatratError {
    FatratError::Spec {
        field: "/preset".into(),
        value: name.into(),
        reason: format!("unknown IOC preset; known: {}", PRESETS.join(", ")),
    }
}

/// The indicator set of a preset.
pub fn preset(name: &str) -> Result<IocSet, FatratError> {
    let json = match name {
        MIRAI => include_str!("../assets/iocs-mirai.json"),
        other => return Err(unknown(other)),
    };
    serde_json::from_str(json).map_err(|e| FatratError::Tool(format!("ioc preset {name}: {e}")))
}

/// The YARA rule of a preset, ready to write to disk.
pub fn yara(name: &str) -> Result<&'static str, FatratError> {
    match name {
        MIRAI => Ok(include_str!("../assets/mirai-table.yara")),
        other => Err(unknown(other)),
    }
}

/// The default-credential list of a preset, parsed.
pub fn credentials(name: &str) -> Result<Vec<Credential>, FatratError> {
    let text = match name {
        MIRAI => include_str!("../assets/default-credentials.txt"),
        other => return Err(unknown(other)),
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        // Only "# " marks a comment: a credential whose user starts with "#" is data.
        if line.is_empty() || line.starts_with("# ") {
            continue;
        }
        let mut fields = line.split('\t');
        let (Some(user), Some(password), Some(weight)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err(FatratError::Tool(format!(
                "ioc preset {name}: malformed credential line {line:?}"
            )));
        };
        let weight = weight.parse::<u32>().map_err(|e| {
            FatratError::Tool(format!("ioc preset {name}: bad weight in {line:?}: {e}"))
        })?;
        out.push(Credential {
            user: user.to_owned(),
            password: password.to_owned(),
            weight,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mirai_preset_is_consistent() {
        let set = preset(MIRAI).unwrap();
        assert_eq!(set.name, MIRAI);
        assert_eq!(set.table_key, "0xDEADBEEF");
        assert_eq!(set.effective_xor_byte, "0x22");
        assert!(set.ports.contains(&23) && set.ports.contains(&48101));
        assert!(set.table_entries > 40);
        assert!(set.strings.iter().any(|s| s.contains("busybox")));

        let rule = yara(MIRAI).unwrap();
        assert!(rule.contains("rule Mirai_StringTable_Xor22"));
        assert!(rule.contains("EF BE AD DE"));

        let creds = credentials(MIRAI).unwrap();
        assert_eq!(creds.len(), set.credential_pairs);
        assert!(creds
            .iter()
            .any(|c| c.user == "root" && c.password == "admin"));
        assert!(creds.iter().all(|c| c.weight > 0));
    }

    #[test]
    fn an_unknown_preset_is_a_spec_error() {
        for err in [
            preset("nope").unwrap_err(),
            yara("nope").unwrap_err(),
            credentials("nope").unwrap_err(),
        ] {
            assert!(matches!(err, FatratError::Spec { ref field, .. } if field == "/preset"));
        }
    }
}
