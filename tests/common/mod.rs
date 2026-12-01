#![allow(dead_code)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

pub struct Home {
    _dir: TempDir,
    pub path: PathBuf,
    pub bin: PathBuf,
}

pub fn home() -> Home {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    fs::write(path.join("config.toml"), "system_paths = false\n").unwrap();
    let bin_dir = path.join("tools/msfvenom/bin");
    fs::create_dir_all(&bin_dir).unwrap();
    Home {
        _dir: dir,
        path,
        bin: bin_dir.join("msfvenom"),
    }
}

impl Home {
    pub fn stub(&self, body: &str) {
        fs::write(&self.bin, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&self.bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_thetustrat"));
        cmd.args(args)
            .args(["--json"])
            .env("THETUSTRAT_HOME", &self.path)
            .env("THETUSTRAT_TEST_CANARY", "must-not-leak")
            .env_remove("RUST_LOG")
            .current_dir(&self.path);
        cmd
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("thetustrat binary runs")
    }

    pub fn json(&self, args: &[&str]) -> (Output, Value) {
        let out = self.run(args);
        let raw = if out.stdout.is_empty() {
            &out.stderr
        } else {
            &out.stdout
        };
        let parsed = serde_json::from_slice(raw)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(raw)));
        (out, parsed)
    }

    pub fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path.join(name)).unwrap()
    }

    pub fn touch_stub(&self) {
        self.stub(&format!(
            "/usr/bin/touch '{}'",
            self.path.join("ran").display()
        ));
    }
}

pub fn pe_blob(home: &Home) -> PathBuf {
    let mut data = vec![0u8; 0x40];
    data[..2].copy_from_slice(b"MZ");
    data[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    data.extend_from_slice(b"PE\0\0");
    let blob = home.path.join("blob.bin");
    fs::write(&blob, data).unwrap();
    blob
}

pub fn recording_stub(home: &Home, blob: &Path) -> String {
    format!(
        r#"
if [ "$1" = "--version" ]; then echo "Framework Version: 6.4.0-dev"; exit 0; fi
printf '%s\n' "$@" > '{home}/argv.txt'
/usr/bin/env > '{home}/env.txt'
pwd > '{home}/cwd.txt'
out=""
while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done
/bin/cp '{blob}' "$out"
echo "Payload size: 68 bytes"
"#,
        home = home.path.display(),
        blob = blob.display()
    )
}

pub fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn payload_args(route: &'static str) -> Vec<&'static str> {
    vec!["payload", route, "--lhost", "10.0.0.5", "--lport", "4444"]
}
