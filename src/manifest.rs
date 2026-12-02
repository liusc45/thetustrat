use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::RunContext;
use crate::error::{redact, FatratError};
use crate::msfvenom::Artifact;
use crate::tools;
use crate::verify::ArtifactKind;

#[derive(Serialize)]
pub struct Manifest {
    pub run_id: String,
    pub started_at: u64,
    pub tool_versions: BTreeMap<String, String>,
    pub artifacts: Vec<ArtifactRecord>,
    pub params: Value,
}

#[derive(Serialize)]
pub struct ArtifactRecord {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
    pub kind: ArtifactKind,
    pub argv_redacted: Vec<String>,
}

impl ArtifactRecord {
    pub fn of(artifact: &Artifact) -> Result<Self, FatratError> {
        let (Some(bytes), Some(sha256)) = (artifact.bytes, artifact.sha256.as_deref()) else {
            return Err(FatratError::Tool(format!(
                "{} was not verified",
                artifact.path.display()
            )));
        };
        Ok(Self {
            path: artifact.path.clone(),
            bytes,
            sha256: sha256.into(),
            kind: artifact.kind,
            argv_redacted: artifact.argv.iter().map(|a| redact(a)).collect(),
        })
    }
}

impl Manifest {
    pub fn new(params: Value) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let hash: String =
            Sha256::digest(format!("{}-{}-{}", now.as_nanos(), std::process::id(), seq))
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
        Self {
            run_id: format!("{}-{}-{seq}", now.as_secs(), &hash[..6]),
            started_at: now.as_secs(),
            tool_versions: BTreeMap::new(),
            artifacts: Vec::new(),
            params,
        }
    }

    pub fn push(&mut self, artifact: &Artifact) -> Result<(), FatratError> {
        self.artifacts.push(ArtifactRecord::of(artifact)?);
        Ok(())
    }

    pub async fn record_tools(&mut self, ctx: &RunContext, names: &[&str]) {
        for &name in names {
            let version = match tools::find(name) {
                Ok(tool) => tools::detect_version(ctx, tool)
                    .await
                    .map_or_else(|_| "unknown".into(), |v| v.to_string()),
                Err(_) => "unknown".into(),
            };
            self.tool_versions.insert(name.into(), version);
        }
    }

    pub async fn finish(
        mut self,
        ctx: &RunContext,
        tool_names: &[&str],
    ) -> Result<PathBuf, FatratError> {
        self.record_tools(ctx, tool_names).await;
        self.write(&ctx.out_dir)
    }

    pub fn write(&self, out_dir: &Path) -> Result<PathBuf, FatratError> {
        let dir = out_dir.join("runs").join(&self.run_id);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("manifest.json");
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| FatratError::Tool(format!("serializing manifest: {e}")))?;
        std::fs::write(&path, redact(&text))?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn run_id_is_timestamp_plus_six_hex_plus_seq() {
        let a = Manifest::new(json!({}));
        let b = Manifest::new(json!({}));
        let mut parts = a.run_id.split('-');
        let secs = parts.next().unwrap();
        let hex = parts.next().unwrap();
        let seq = parts.next().unwrap();
        assert_eq!(secs.parse::<u64>().unwrap(), a.started_at);
        assert_eq!(hex.len(), 6);
        assert!(hex.bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(seq.parse::<u64>().is_ok());
        assert_ne!(a.run_id, b.run_id);
    }

    #[test]
    fn records_redact_argv_and_refuse_unverified_artifacts() {
        let artifact = Artifact {
            path: "/out/a.exe".into(),
            kind: ArtifactKind::Pe,
            argv: vec!["--ks-pass".into(), "pass:hunter2".into()],
            bytes: Some(3),
            sha256: Some("abc".into()),
        };
        let record = ArtifactRecord::of(&artifact).unwrap();
        assert_eq!(record.argv_redacted, ["--ks-pass", "pass:[REDACTED]"]);
        assert!(record.argv_redacted.iter().all(|a| !a.contains("hunter2")));
        let unverified = Artifact {
            bytes: None,
            sha256: None,
            ..artifact
        };
        assert!(ArtifactRecord::of(&unverified).is_err());
    }

    #[test]
    fn write_stores_a_redacted_manifest_under_runs() {
        let out_dir = tempfile::tempdir().unwrap();
        let mut manifest = Manifest::new(json!({ "note": "KEY_PASS=hunter2" }));
        manifest
            .tool_versions
            .insert("msfvenom".into(), "6.4.0".into());
        let path = manifest.write(out_dir.path()).unwrap();
        assert_eq!(
            path,
            out_dir
                .path()
                .join("runs")
                .join(&manifest.run_id)
                .join("manifest.json")
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"msfvenom\": \"6.4.0\""), "{text}");
        assert!(text.contains("KEY_PASS=[REDACTED]"), "{text}");
        assert!(!text.contains("hunter2"));
    }
}
