use std::ffi::OsString;
use std::fmt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::OnceLock;

#[cfg(unix)]
use nix::unistd::Uid;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::RunContext;
use crate::error::FatratError;
use crate::exec;

pub const TOOLS_TOML: &str = include_str!("../tools.toml");
const VERSION_PROBE_MAX_SECS: u64 = 60;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub name: String,
    pub min_version: Version,
    pub pinned_rel_path: String,
    pub system_paths: Vec<String>,
    pub version_args: Vec<String>,
    pub normal_secs: u64,
    pub(crate) download: Option<Download>,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Download {
    pub url: String,
    #[serde(default)]
    pub sha256: String,
}

#[derive(Deserialize)]
struct Manifest {
    tool: Vec<Tool>,
}

pub fn all() -> &'static [Tool] {
    static TOOLS: OnceLock<Vec<Tool>> = OnceLock::new();
    TOOLS.get_or_init(|| {
        toml::from_str::<Manifest>(TOOLS_TOML)
            .expect("embedded tools.toml is valid")
            .tool
    })
}

pub fn find(name: &str) -> Result<&'static Tool, FatratError> {
    all()
        .iter()
        .find(|tool| tool.name == name)
        .ok_or_else(|| FatratError::Tool(format!("unknown tool `{name}`")))
}

impl Tool {
    pub fn candidates(&self, ctx: &RunContext) -> Vec<PathBuf> {
        let mut paths = vec![ctx.thetustrat_home.join(&self.pinned_rel_path)];
        if ctx.system_paths {
            paths.extend(self.system_paths.iter().map(PathBuf::from));
        }
        paths
    }

    pub fn resolve(&self, ctx: &RunContext) -> Result<PathBuf, FatratError> {
        let mut problems = Vec::new();
        for candidate in self.candidates(ctx) {
            if !candidate.exists() {
                continue;
            }
            match check_candidate(&candidate) {
                Ok(path) => return Ok(path),
                Err(problem) => problems.push(problem),
            }
        }
        Err(self.missing(ctx, problems))
    }

    fn missing(&self, ctx: &RunContext, problems: Vec<String>) -> FatratError {
        let pinned = ctx.thetustrat_home.join(&self.pinned_rel_path);
        let need = format!(
            "{} >= {} at {} or an allowlisted system path",
            self.name,
            self.min_version,
            pinned.display()
        );
        let need = if problems.is_empty() {
            need
        } else {
            format!("{need}; {}", problems.join("; "))
        };
        let fix = if problems.is_empty() {
            format!("thetustrat doctor --fix {}", self.name)
        } else {
            format!(
                "fix the reported problem (e.g. `chmod go-w <path>`), then re-run `thetustrat doctor`; \
                 `thetustrat doctor --fix {}` installs a pinned copy",
                self.name
            )
        };
        FatratError::MissingTool {
            tool: self.name.clone(),
            need,
            fix,
        }
    }
}

fn check_candidate(candidate: &Path) -> Result<PathBuf, String> {
    let path =
        std::fs::canonicalize(candidate).map_err(|e| format!("{}: {e}", candidate.display()))?;
    let md = std::fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !md.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        let mode = md.mode() & 0o777;
        if mode & 0o111 == 0 {
            return Err(format!(
                "{} is not executable (mode {mode:o})",
                path.display()
            ));
        }
        if mode & 0o022 != 0 {
            return Err(format!(
                "{} is writable by group/other (mode {mode:o})",
                path.display()
            ));
        }
        let uid = md.uid();
        let euid = Uid::effective().as_raw();
        if uid != 0 && uid != euid {
            return Err(format!(
                "{} is owned by uid {uid}, expected uid {euid} or root",
                path.display()
            ));
        }
    }
    Ok(path)
}

pub async fn detect_version(ctx: &RunContext, tool: &Tool) -> Result<Version, FatratError> {
    let argv: Vec<OsString> = tool.version_args.iter().map(OsString::from).collect();
    let secs = ctx.timeout_for(&tool.name).min(VERSION_PROBE_MAX_SECS);
    let out = exec::run_with_timeout(ctx, tool, &argv, secs)
        .await?
        .checked()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    parse_version(&text).ok_or_else(|| {
        FatratError::Tool(format!(
            "{}: no version found in the output of `{}`",
            tool.name,
            tool.version_args.join(" ")
        ))
    })
}

pub fn parse_version(text: &str) -> Option<Version> {
    text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find(|token| token.starts_with(|c: char| c.is_ascii_digit()) && token.contains('.'))
        .and_then(Version::parse)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let mut parts = s.split('.');
        let major = parts.next()?;
        if !major.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        let number = |s: &str| {
            s.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .unwrap_or(0)
        };
        Some(Version {
            major: number(major),
            minor: parts.next().map_or(0, number),
            patch: parts.next().map_or(0, number),
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for Version {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Version::parse(s).ok_or_else(|| format!("invalid version `{s}`"))
    }
}

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn v(major: u64, minor: u64, patch: u64) -> Option<Version> {
        Some(Version {
            major,
            minor,
            patch,
        })
    }

    #[test]
    fn embedded_manifest_is_well_formed() {
        let names: Vec<&str> = all().iter().map(|t| t.name.as_str()).collect();
        for expected in [
            "msfvenom",
            "msfconsole",
            "apktool",
            "apksigner",
            "aapt2",
            "java",
            "flutter",
            "x86_64-w64-mingw32-g++",
            "i686-w64-mingw32-g++",
        ] {
            assert!(names.contains(&expected), "missing {expected}");
        }
        for tool in all() {
            assert!(tool.pinned_rel_path.starts_with("tools/"), "{}", tool.name);
            assert!(!tool.version_args.is_empty(), "{}", tool.name);
            assert!(tool.normal_secs > 0, "{}", tool.name);
        }
    }

    #[test]
    fn parses_versions_from_real_tool_output() {
        assert_eq!(parse_version("Framework Version: 6.4.0-dev\n"), v(6, 4, 0));
        assert_eq!(
            parse_version("Flutter 3.50.1 • channel stable\n"),
            v(3, 50, 1)
        );
        assert_eq!(
            parse_version("openjdk version \"17.0.9\" 2023-10-17\n"),
            v(17, 0, 9)
        );
        assert_eq!(
            parse_version("x86_64-w64-mingw32-g++ (GCC) 12.2.0\n"),
            v(12, 2, 0)
        );
        assert_eq!(
            parse_version("Android Asset Packaging Tool, v2.19-11315970\n"),
            v(2, 19, 0)
        );
        assert_eq!(parse_version("0.9\n"), v(0, 9, 0));
        assert_eq!(parse_version("no version here"), None);
        assert_eq!(parse_version(".5 abc"), None);
    }

    #[test]
    fn compares_versions_component_wise() {
        assert!(Version::parse("6.4.0").unwrap() >= Version::parse("6.3").unwrap());
        assert!(Version::parse("6.10.0").unwrap() > Version::parse("6.9.9").unwrap());
        assert!(Version::parse("0.9").unwrap() < Version::parse("0.10").unwrap());
        assert!(Version::parse("x").is_none());
    }

    #[test]
    fn resolve_rejects_absent_and_group_writable_binaries() {
        let home = tempfile::tempdir().unwrap();
        let cfg = crate::config::Config {
            system_paths: false,
            ..crate::config::Config::defaults(home.path())
        };
        let ctx = RunContext::new(home.path(), &cfg).unwrap();
        let tool = find("msfvenom").unwrap();
        let bin_dir = home.path().join("tools/msfvenom/bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin = bin_dir.join("msfvenom");

        let err = tool.resolve(&ctx).unwrap_err();
        assert!(
            matches!(&err, FatratError::MissingTool { fix, .. } if fix == "thetustrat doctor --fix msfvenom"),
            "{err}"
        );

        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            tool.resolve(&ctx).unwrap(),
            std::fs::canonicalize(&bin).unwrap()
        );

        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775)).unwrap();
        let err = tool.resolve(&ctx).unwrap_err();
        assert!(
            matches!(&err, FatratError::MissingTool { ref need, .. } if need.contains("writable by group/other")),
            "{err}"
        );
    }
}
