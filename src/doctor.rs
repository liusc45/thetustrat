use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::RunContext;
use crate::error::FatratError;
use crate::tools::{self, Tool, Version};

const DOWNLOAD_TIMEOUT_SECS: u64 = 600;
const MAX_DOWNLOAD_BYTES: u64 = 1 << 30;

#[derive(Serialize)]
pub struct ToolReport {
    pub name: String,
    pub found: bool,
    pub path: Option<String>,
    pub version: Option<Version>,
    pub min_version: Version,
    pub version_ok: bool,
    pub perms_ok: bool,
    pub fix: Option<String>,
}

#[derive(Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub tools: Vec<ToolReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fixes: Vec<FixResult>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Fix {
    Instructions { detail: String },
    Installed { path: PathBuf },
    Failed { detail: String },
}

#[derive(Serialize)]
pub struct FixResult {
    pub tool: String,
    #[serde(flatten)]
    pub fix: Fix,
}

pub async fn check(ctx: &RunContext, tools: &[Tool]) -> DoctorReport {
    let mut reports = Vec::with_capacity(tools.len());
    for tool in tools {
        reports.push(check_tool(ctx, tool).await);
    }
    let ok = reports
        .iter()
        .all(|report| report.version_ok && report.perms_ok);
    DoctorReport {
        ok,
        tools: reports,
        fixes: Vec::new(),
    }
}

async fn check_tool(ctx: &RunContext, tool: &Tool) -> ToolReport {
    let mut report = ToolReport {
        name: tool.name.clone(),
        found: false,
        path: None,
        version: None,
        min_version: tool.min_version,
        version_ok: false,
        perms_ok: false,
        fix: None,
    };
    report.found = tool
        .candidates(ctx)
        .into_iter()
        .any(|candidate| candidate.exists());
    match tool.resolve(ctx) {
        Ok(path) => {
            report.perms_ok = true;
            report.path = Some(path.display().to_string());
            match tools::detect_version(ctx, tool).await {
                Ok(version) => {
                    report.version = Some(version);
                    report.version_ok = version >= tool.min_version;
                    if !report.version_ok {
                        report.fix = Some(format!(
                            "upgrade {} to >= {} (thetustrat doctor --fix {})",
                            tool.name, tool.min_version, tool.name
                        ));
                    }
                }
                Err(e) => report.fix = Some(format!("could not determine the version: {e}")),
            }
        }
        Err(FatratError::MissingTool { fix, .. }) => report.fix = Some(fix),
        Err(e) => report.fix = Some(e.to_string()),
    }
    report
}

pub async fn fix(ctx: &RunContext, tools: &[Tool], dry_run: bool) -> DoctorReport {
    let mut report = check(ctx, tools).await;
    let mut fixes = Vec::new();
    let mut installed = false;
    for state in report
        .tools
        .iter()
        .filter(|state| !(state.version_ok && state.perms_ok))
    {
        let Some(tool) = tools.iter().find(|tool| tool.name == state.name) else {
            continue;
        };
        let fix = match downloads().get(&tool.name) {
            Some(download) if dry_run => Fix::Instructions {
                detail: format!(
                    "would download {} to {}",
                    download.url,
                    ctx.thetustrat_home.join(&tool.pinned_rel_path).display()
                ),
            },
            Some(download) => match install_blocking(ctx, tool, download).await {
                Ok(path) => {
                    installed = true;
                    Fix::Installed { path }
                }
                Err(detail) => Fix::Failed { detail },
            },
            None => Fix::Instructions {
                detail: instructions(tool, state),
            },
        };
        fixes.push(FixResult {
            tool: tool.name.clone(),
            fix,
        });
    }
    if installed {
        report = check(ctx, tools).await;
    }
    report.fixes = fixes;
    report
}

fn instructions(tool: &Tool, state: &ToolReport) -> String {
    let how = install_hint(tool);
    if !state.found {
        how
    } else if !state.perms_ok {
        format!("fix the reported permission problem, or install a clean copy: {how}")
    } else {
        format!("upgrade {} to >= {}: {how}", tool.name, tool.min_version)
    }
}

fn install_hint(tool: &Tool) -> String {
    let flutter = format!(
        "git clone https://github.com/flutter/flutter.git -b {} --depth 1",
        tool.min_version
    );
    let (apt, brew) = match tool.name.as_str() {
        "msfvenom" | "msfconsole" => (
            "apt install metasploit-framework",
            "brew install --cask metasploit",
        ),
        "apktool" => ("apt install apktool", "brew install apktool"),
        "apksigner" | "aapt2" | "zipalign" => (
            "sdkmanager \"build-tools;37.0.0\"",
            "sdkmanager \"build-tools;37.0.0\"",
        ),
        "java" | "keytool" => (
            "apt install openjdk-17-jdk",
            "brew install --cask temurin@17",
        ),
        "flutter" => (flutter.as_str(), flutter.as_str()),
        _ => ("apt install mingw-w64", "brew install mingw-w64"),
    };
    format!(
        "Debian/Kali: `sudo {apt}`; macOS: `{brew}`; or put a {} >= {} binary at $THETUSTRAT_HOME/{}",
        tool.name, tool.min_version, tool.pinned_rel_path
    )
}

async fn install_blocking(
    ctx: &RunContext,
    tool: &Tool,
    download: &Download,
) -> Result<PathBuf, String> {
    let (home, tool, download) = (ctx.thetustrat_home.clone(), tool.clone(), download.clone());
    tokio::task::spawn_blocking(move || install(&home, &tool, &download))
        .await
        .map_err(|e| e.to_string())?
}

#[derive(Clone, Debug, Deserialize)]
struct Download {
    url: String,
    sha256: String,
}

fn downloads() -> &'static BTreeMap<String, Download> {
    static DOWNLOADS: OnceLock<BTreeMap<String, Download>> = OnceLock::new();
    DOWNLOADS.get_or_init(|| {
        #[derive(Deserialize)]
        struct Entry {
            name: String,
            download: Option<Download>,
        }
        #[derive(Deserialize)]
        struct Manifest {
            tool: Vec<Entry>,
        }
        toml::from_str::<Manifest>(tools::TOOLS_TOML)
            .expect("embedded tools.toml is valid")
            .tool
            .into_iter()
            .filter_map(|entry| entry.download.map(|download| (entry.name, download)))
            .collect()
    })
}

fn install(home: &Path, tool: &Tool, download: &Download) -> Result<PathBuf, String> {
    let target = home.join(&tool.pinned_rel_path);
    if let Some(dir) = target.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let part = target.with_extension("part");
    let installed =
        fetch(&download.url, &part).and_then(|()| place(&part, &download.sha256, &target));
    if installed.is_err() {
        let _ = fs::remove_file(&part);
    }
    installed.map(|()| target)
}

fn fetch(url: &str, part: &Path) -> Result<(), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(DOWNLOAD_TIMEOUT_SECS))
        .build();
    let response = agent
        .get(url)
        .call()
        .map_err(|e| format!("download failed: {e}"))?;
    let mut file = File::create(part).map_err(|e| e.to_string())?;
    let written = std::io::copy(
        &mut response.into_reader().take(MAX_DOWNLOAD_BYTES + 1),
        &mut file,
    )
    .map_err(|e| format!("download failed: {e}"))?;
    if written > MAX_DOWNLOAD_BYTES {
        return Err(format!("download exceeds {MAX_DOWNLOAD_BYTES} bytes"));
    }
    Ok(())
}

fn place(part: &Path, expected: &str, target: &Path) -> Result<(), String> {
    let expected = expected.to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("tools.toml: download.sha256 must be 64 hex digits".into());
    }
    let mut file = File::open(part).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let (mut buf, mut first) = ([0u8; 64 * 1024], true);
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        // No zip crate: a zip download is refused instead of extracted unvalidated (Zip-Slip).
        if first && buf.starts_with(b"PK\x03\x04") {
            return Err(format!(
                "the download is a zip archive, which thetustrat does not extract; unpack it so that \
                 `{}` exists, then re-run `thetustrat doctor`",
                target.display()
            ));
        }
        first = false;
        hasher.update(&buf[..n]);
    }
    let got = hex(&hasher.finalize());
    if got != expected {
        return Err(format!("sha256 mismatch: expected {expected}, got {got}"));
    }
    fs::set_permissions(part, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    fs::rename(part, target).map_err(|e| e.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(name: &str) -> Tool {
        tools::find(name).unwrap().clone()
    }

    #[test]
    fn every_tool_has_an_install_hint() {
        for tool in tools::all() {
            let hint = install_hint(tool);
            assert!(hint.starts_with("Debian/Kali: `sudo "), "{hint}");
            assert!(hint.contains("macOS: `"), "{hint}");
            assert!(hint.contains(&tool.name) && hint.contains(tool.pinned_rel_path.as_str()));
            assert_eq!(
                hint.contains("mingw-w64"),
                tool.name.contains("mingw"),
                "{hint}"
            );
        }
        assert!(install_hint(&tool("aapt2")).contains("sdkmanager \"build-tools;"));
        assert!(install_hint(&tool("zipalign")).contains("sdkmanager"));
        assert!(install_hint(&tool("java")).contains("openjdk-17"));
        assert!(install_hint(&tool("keytool")).contains("openjdk-17"));
    }

    #[test]
    fn place_verifies_hash_rejects_zips_and_sets_exec_bits() {
        let dir = tempfile::tempdir().unwrap();
        let (part, target) = (
            dir.path().join("msfvenom.part"),
            dir.path().join("msfvenom"),
        );
        let bin = b"#!/bin/sh\necho msfvenom\n";
        fs::write(&part, bin).unwrap();
        place(&part, &hex(&Sha256::digest(bin)), &target).unwrap();
        assert!(!part.exists());
        assert_eq!(fs::read(&target).unwrap(), bin);
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        let before = fs::read(&target).unwrap();
        for (content, needle) in [
            (&b"PK\x03\x04zip"[..], "zip archive"),
            (b"other", "sha256 mismatch"),
        ] {
            fs::write(&part, content).unwrap();
            let err = place(&part, &"0".repeat(64), &target).unwrap_err();
            assert!(err.contains(needle), "{err}");
        }
        assert!(place(&part, "nothex", &target)
            .unwrap_err()
            .contains("64 hex"));
        assert_eq!(fs::read(&target).unwrap(), before, "target untouched");
    }
}
