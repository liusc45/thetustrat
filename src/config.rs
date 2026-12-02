use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::error::FatratError;

pub const DEFAULT_TIMEOUT_SECS: u64 = 300;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub output_dir: PathBuf,
    pub workspace: PathBuf,
    pub timeouts: BTreeMap<String, u64>,
    pub system_paths: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FileConfig {
    output_dir: Option<PathBuf>,
    workspace: Option<PathBuf>,
    timeouts: BTreeMap<String, u64>,
    system_paths: Option<bool>,
}

impl Config {
    pub fn defaults(home: &Path) -> Config {
        Config {
            output_dir: home.join("output"),
            workspace: home.join("workspace"),
            timeouts: default_timeouts(),
            system_paths: true,
        }
    }

    pub fn load(home: &Path) -> Result<Config, FatratError> {
        let mut cfg = Config::defaults(home);
        let path = home.join("config.toml");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(cfg),
            Err(e) => return Err(e.into()),
        };
        let file: FileConfig = toml::from_str(&text)
            .map_err(|e| FatratError::Tool(format!("{}: {e}", path.display())))?;
        if let Some(dir) = file.output_dir {
            cfg.output_dir = dir;
        }
        if let Some(dir) = file.workspace {
            cfg.workspace = dir;
        }
        cfg.timeouts.extend(file.timeouts);
        if let Some(flag) = file.system_paths {
            cfg.system_paths = flag;
        }
        for (name, dir) in [
            ("output_dir", &cfg.output_dir),
            ("workspace", &cfg.workspace),
        ] {
            if !dir.is_absolute() {
                return Err(FatratError::Tool(format!(
                    "{name} in {} must be an absolute path (got `{}`)",
                    path.display(),
                    dir.display()
                )));
            }
        }
        Ok(cfg)
    }

    pub fn timeout_for(&self, tool: &str) -> u64 {
        self.timeouts
            .get(tool)
            .copied()
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
    }
}

pub fn default_timeouts() -> BTreeMap<String, u64> {
    [
        ("msfvenom", 120),
        ("msfconsole", 120),
        ("apktool", 300),
        ("apksigner", 120),
        ("aapt2", 120),
        ("java", 300),
        ("flutter", 1800),
        ("x86_64-w64-mingw32-g++", 600),
        ("i686-w64-mingw32-g++", 600),
    ]
    .into_iter()
    .map(|(tool, secs)| (tool.to_owned(), secs))
    .collect()
}

pub fn thetustrat_home() -> Result<PathBuf, FatratError> {
    let home = match std::env::var_os("THETUSTRAT_HOME") {
        Some(home) => PathBuf::from(home),
        None => {
            if let Some(base) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
            {
                PathBuf::from(base).join(".local/share/thetustrat")
            } else if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                PathBuf::from(local).join("thetustrat")
            } else {
                return Err(FatratError::Tool(
                    "neither THETUSTRAT_HOME nor HOME/USERPROFILE/LOCALAPPDATA is set".into(),
                ));
            }
        }
    };
    if home.is_absolute() {
        return Ok(home);
    }
    Ok(std::env::current_dir()?.join(home))
}

pub struct RunContext {
    pub tempdir: TempDir,
    pub out_dir: PathBuf,
    pub thetustrat_home: PathBuf,
    pub timeouts: BTreeMap<String, u64>,
    pub system_paths: bool,
}

impl RunContext {
    pub fn new(home: &Path, cfg: &Config) -> Result<RunContext, FatratError> {
        std::fs::create_dir_all(home)?;
        std::fs::create_dir_all(&cfg.output_dir)?;
        let out_dir = std::fs::canonicalize(&cfg.output_dir)?;
        let tempdir = tempfile::Builder::new().prefix("thetustrat-").tempdir()?;
        Ok(RunContext {
            tempdir,
            out_dir,
            thetustrat_home: home.to_path_buf(),
            timeouts: cfg.timeouts.clone(),
            system_paths: cfg.system_paths,
        })
    }

    pub fn timeout_for(&self, tool: &str) -> u64 {
        self.timeouts
            .get(tool)
            .copied()
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home() -> TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn defaults_apply_without_file_and_file_merges_on_top() {
        let home = temp_home();
        let cfg = Config::load(home.path()).unwrap();
        assert_eq!(cfg.output_dir, home.path().join("output"));
        assert_eq!(cfg.timeout_for("msfvenom"), 120);
        assert_eq!(cfg.timeout_for("flutter"), 1800);
        assert_eq!(cfg.timeout_for("unknown"), DEFAULT_TIMEOUT_SECS);
        assert!(cfg.system_paths);

        std::fs::write(
            home.path().join("config.toml"),
            format!(
                "output_dir = \"{}\"\nsystem_paths = false\n[timeouts]\nmsfvenom = 5\n",
                home.path().join("elsewhere").display()
            ),
        )
        .unwrap();
        let cfg = Config::load(home.path()).unwrap();
        assert_eq!(cfg.output_dir, home.path().join("elsewhere"));
        assert_eq!(cfg.workspace, home.path().join("workspace"));
        assert_eq!(cfg.timeout_for("msfvenom"), 5);
        assert_eq!(cfg.timeout_for("flutter"), 1800);
        assert!(!cfg.system_paths);
    }

    #[test]
    fn relative_paths_and_unknown_keys_are_rejected() {
        let home = temp_home();
        let file = home.path().join("config.toml");
        std::fs::write(&file, "output_dir = \"rel\"\n").unwrap();
        let err = Config::load(home.path()).unwrap_err().to_string();
        assert!(err.contains("absolute"), "{err}");
        std::fs::write(&file, "bogus = true\n").unwrap();
        assert!(Config::load(home.path()).is_err());
    }

    #[test]
    fn run_context_prepares_out_dir_and_tempdir() {
        let home = temp_home();
        let cfg = Config::defaults(home.path());
        let ctx = RunContext::new(home.path(), &cfg).unwrap();
        assert_eq!(
            ctx.out_dir,
            std::fs::canonicalize(home.path().join("output")).unwrap()
        );
        assert!(ctx.tempdir.path().is_dir());
        assert_eq!(ctx.timeout_for("msfvenom"), 120);
    }
}
