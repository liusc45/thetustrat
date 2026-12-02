use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{json, Value};
use thetustrat::config::Config;
use thetustrat::doctor::{DoctorReport, Fix};
use thetustrat::encoder;
use thetustrat::error::{redact, FatratError};
use thetustrat::exec::{ExecOutput, TAIL_BYTES, TAIL_LINES};
use thetustrat::msfvenom::Artifact;
use thetustrat::verify::{self, ArtifactKind, Verified};

pub struct Run {
    pub artifact: Artifact,
    pub manifest: Option<PathBuf>,
    pub rc: Option<String>,
    pub launched: Option<ExecOutput>,
}

impl Run {
    fn to_json(&self) -> Value {
        let mut json = self.artifact.to_json();
        if let Some(rc) = &self.rc {
            json["rc"] = json!(rc);
        }
        if let Some(path) = &self.manifest {
            json["manifest"] = json!(path);
        }
        if let Some(out) = &self.launched {
            let (stdout, _) = thetustrat::exec::tail(&out.stdout, TAIL_LINES, TAIL_BYTES);
            let (stderr, _) = thetustrat::exec::tail(&out.stderr, TAIL_LINES, TAIL_BYTES);
            json["launched"] = json!({
                "exit": out.exit_code,
                "stdout_tail": redact(&stdout),
                "stderr_tail": redact(&stderr),
            });
        }
        json
    }
}

pub enum Outcome {
    Run(Run),
    Verify(Inspected),
    Doctor(DoctorReport),
    CarrierDoctor(thetustrat::flutter::CarrierDoctor),
    Config(Config),
    /// Raw text output (e.g. a YARA rule): printed as is, not as JSON.
    Text(String),
    /// Arbitrary JSON payload (e.g. `post --list`).
    Json(Value),
    /// Nothing to print: the subcommand owned stdout (MCP).
    #[cfg(feature = "mcp")]
    Silent,
}

impl Outcome {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::Doctor(report) if !report.ok => ExitCode::FAILURE,
            Self::CarrierDoctor(report) if !report.ok => ExitCode::FAILURE,
            _ => ExitCode::SUCCESS,
        }
    }

    pub fn to_json(&self) -> Result<Value, FatratError> {
        Ok(match self {
            Self::Run(run) => run.to_json(),
            Self::Verify(inspected) => inspected.to_json(),
            Self::Doctor(report) => serde_json::to_value(report).map_err(json_err)?,
            Self::CarrierDoctor(report) => serde_json::to_value(report).map_err(json_err)?,
            Self::Config(config) => serde_json::to_value(config).map_err(json_err)?,
            Self::Json(value) => value.clone(),
            Self::Text(text) => json!({ "text": text }),
            #[cfg(feature = "mcp")]
            Self::Silent => Value::Null,
        })
    }
}

pub fn json_err(e: serde_json::Error) -> FatratError {
    FatratError::Tool(format!("serializing output: {e}"))
}

pub struct Inspected {
    pub path: PathBuf,
    pub kind: ArtifactKind,
    pub verified: Verified,
    pub entropy: f64,
    pub pe: Option<PeHeader>,
    pub elf: Option<ElfHeader>,
    pub macho: Option<MachoHeader>,
}

pub struct ElfHeader {
    pub bits: u8,
    pub machine: u16,
}

impl ElfHeader {
    pub fn arch(&self) -> &'static str {
        match self.machine {
            0x03 => "x86",
            0x3e => "x86-64",
            0x28 => "ARM",
            0xb7 => "ARM64",
            0xf3 => "RISC-V",
            _ => "unknown",
        }
    }
}

pub struct MachoHeader {
    pub bits: u8,
    pub cputype: i32,
}

impl MachoHeader {
    pub fn arch(&self) -> &'static str {
        match self.cputype {
            7 => "x86",
            0x0100_0007 => "x86-64",
            12 => "ARM",
            0x0100_000c => "ARM64",
            _ => "unknown",
        }
    }
}

fn elf_header(data: &[u8]) -> Option<ElfHeader> {
    let bits = match data.get(4)? {
        1 => 32,
        2 => 64,
        _ => return None,
    };
    let raw: [u8; 2] = data.get(18..20)?.try_into().ok()?;
    // EI_DATA selects the byte order of e_machine.
    let machine = match data.get(5)? {
        2 => u16::from_be_bytes(raw),
        _ => u16::from_le_bytes(raw),
    };
    Some(ElfHeader { bits, machine })
}

fn macho_header(data: &[u8]) -> Option<MachoHeader> {
    let (bits, little) = match data.get(0..4)? {
        [0xcf, 0xfa, 0xed, 0xfe] => (64, true),
        [0xce, 0xfa, 0xed, 0xfe] => (32, true),
        [0xfe, 0xed, 0xfa, 0xcf] => (64, false),
        [0xfe, 0xed, 0xfa, 0xce] => (32, false),
        _ => return None,
    };
    let raw: [u8; 4] = data.get(4..8)?.try_into().ok()?;
    let cputype = if little {
        i32::from_le_bytes(raw)
    } else {
        i32::from_be_bytes(raw)
    };
    Some(MachoHeader { bits, cputype })
}

pub struct PeHeader {
    pub offset: usize,
    pub machine: u16,
}

impl PeHeader {
    pub fn arch(&self) -> &'static str {
        match self.machine {
            0x8664 => "x86-64",
            0x014c => "x86",
            0xaa64 => "ARM64",
            _ => "unknown",
        }
    }
}

impl Inspected {
    pub fn to_json(&self) -> Value {
        let mut json = json!({
            "path": self.path,
            "kind": self.kind,
            "bytes": self.verified.bytes,
            "sha256": self.verified.sha256,
            "entropy": self.entropy,
        });
        if let Some(pe) = &self.pe {
            json["pe"] = json!({
                "offset": pe.offset,
                "machine": format!("{:#06x}", pe.machine),
                "arch": pe.arch(),
            });
        }
        if let Some(elf) = &self.elf {
            json["elf"] = json!({
                "bits": elf.bits,
                "machine": format!("{:#06x}", elf.machine),
                "arch": elf.arch(),
            });
        }
        if let Some(macho) = &self.macho {
            json["macho"] = json!({
                "bits": macho.bits,
                "cputype": format!("{:#010x}", macho.cputype),
                "arch": macho.arch(),
            });
        }
        json
    }
}

pub fn inspect(path: &Path) -> Result<Inspected, FatratError> {
    let data = fs::read(path)?;
    let kind = identify(&data);
    let entropy = encoder::round4(encoder::shannon_entropy(&data));
    let pe = match (kind, e_lfanew(&data)) {
        (ArtifactKind::Pe, Some(offset)) => data
            .get(offset + 4..offset + 6)
            .and_then(|raw| raw.try_into().ok())
            .map(|raw| PeHeader {
                offset,
                machine: u16::from_le_bytes(raw),
            }),
        _ => None,
    };
    let elf = if kind == ArtifactKind::Elf {
        elf_header(&data)
    } else {
        None
    };
    let macho = if kind == ArtifactKind::MachO {
        macho_header(&data)
    } else {
        None
    };
    Ok(Inspected {
        verified: verify::verify_bytes(&data, kind).map_err(|err| match err {
            FatratError::VerificationFailed {
                expected, found, ..
            } => FatratError::VerificationFailed {
                artifact: path.display().to_string(),
                expected,
                found,
            },
            other => other,
        })?,
        path: path.to_path_buf(),
        kind,
        entropy,
        pe,
        elf,
        macho,
    })
}

pub fn identify(data: &[u8]) -> ArtifactKind {
    if data.starts_with(b"MZ")
        && e_lfanew(data).is_some_and(|off| data.get(off..off + 4) == Some(b"PE\0\0"))
    {
        ArtifactKind::Pe
    } else if data.starts_with(b"\x7fELF") {
        ArtifactKind::Elf
    } else if data.starts_with(b"PK\x03\x04") {
        ArtifactKind::Zip
    } else if data.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || data.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || data.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
        || data.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
    {
        ArtifactKind::MachO
    } else {
        ArtifactKind::Text
    }
}

fn e_lfanew(data: &[u8]) -> Option<usize> {
    data.get(0x3c..0x40)
        .and_then(|raw| u32::from_le_bytes(raw.try_into().ok()?).try_into().ok())
}

pub fn print_human(outcome: &Outcome) {
    match outcome {
        Outcome::Config(config) => {
            println!(
                "{}",
                toml::to_string_pretty(config).unwrap_or_else(|e| e.to_string())
            )
        }
        Outcome::Doctor(report) => print_doctor(report),
        Outcome::Text(text) => println!("{text}"),
        Outcome::CarrierDoctor(report) => {
            for tool in &report.tools {
                println!(
                    "{} {} ({})",
                    if tool.version_ok && tool.perms_ok {
                        "ok"
                    } else {
                        "FAIL"
                    },
                    tool.name,
                    tool.path.as_deref().unwrap_or("not found")
                );
            }
            for pin in &report.pins {
                println!(
                    "{} {} — {}",
                    if pin.ok { "ok" } else { "FAIL" },
                    pin.name,
                    pin.detail
                );
            }
        }
        Outcome::Verify(inspected) => {
            println!(
                "{} -> {} ({} bytes)\nsha256  {}\nentropy {:.4} bits/byte",
                inspected.kind,
                inspected.path.display(),
                inspected.verified.bytes,
                inspected.verified.sha256,
                inspected.entropy
            );
            if let Some(pe) = &inspected.pe {
                println!(
                    "pe header at 0x{:x}, machine {:#06x} ({})",
                    pe.offset,
                    pe.machine,
                    pe.arch()
                );
            }
            if let Some(elf) = &inspected.elf {
                println!(
                    "elf {}-bit, machine {:#06x} ({})",
                    elf.bits,
                    elf.machine,
                    elf.arch()
                );
            }
            if let Some(macho) = &inspected.macho {
                println!(
                    "mach-o {}-bit, cputype {:#010x} ({})",
                    macho.bits,
                    macho.cputype,
                    macho.arch()
                );
            }
        }
        Outcome::Run(run) => print_run(run),
        Outcome::Json(value) => {
            println!(
                "{}",
                serde_json::to_string_pretty(value).unwrap_or_else(|e| e.to_string())
            )
        }
        #[cfg(feature = "mcp")]
        Outcome::Silent => {}
    }
}

fn print_run(run: &Run) {
    if !run.artifact.argv.is_empty() {
        println!("{}", run.artifact.argv.join(" "));
    }
    if let Some(rc) = &run.rc {
        print!("{rc}");
    }
    match (&run.artifact.bytes, &run.artifact.sha256) {
        (Some(bytes), Some(sha256)) => println!(
            "{} -> {} ({bytes} bytes)\nsha256  {sha256}",
            run.artifact.kind,
            run.artifact.path.display()
        ),
        _ => println!(
            "dry-run: would write {} ({})",
            run.artifact.path.display(),
            run.artifact.kind
        ),
    }
    if let Some(path) = &run.manifest {
        println!("manifest {}", path.display());
    }
    if let Some(out) = &run.launched {
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        for line in stdout.lines().chain(stderr.lines()) {
            eprintln!("[msfconsole] {line}");
        }
        println!(
            "msfconsole exited with {}",
            out.exit_code
                .map_or("a signal".into(), |code| format!("code {code}"))
        );
    }
}

fn print_doctor(report: &DoctorReport) {
    for t in &report.tools {
        let status = if !t.found {
            "MISSING"
        } else if !t.perms_ok {
            "PERMS"
        } else if t.version.is_none() {
            "NOVER"
        } else if !t.version_ok {
            "OLD"
        } else {
            "ok"
        };
        let version = t
            .version
            .map_or_else(String::new, |v| format!(" {v} (>= {})", t.min_version));
        println!(
            "{:<26} {:<8} {}{}",
            t.name,
            status,
            t.path.clone().unwrap_or_default(),
            version
        );
        if let Some(fix) = &t.fix {
            println!("{:<26}         fix: {fix}", "");
        }
        if let Some(note) = &t.version_unknown {
            println!("{:<26}         note: version not enforced ({note})", "");
        }
    }
    for result in &report.fixes {
        let detail = match &result.fix {
            Fix::Instructions { detail } => format!("instructions: {detail}"),
            Fix::Installed { path } => format!("installed {}", path.display()),
            Fix::Failed { detail } => format!("FAILED: {detail}"),
        };
        println!("{:<26}         fix -> {detail}", result.tool);
    }
    println!(
        "{}",
        if report.ok {
            "all tools ok"
        } else {
            "some tools need attention"
        }
    );
}

pub fn print_error(err: &FatratError, json: bool) {
    if json {
        eprintln!("{}", err.to_json());
        return;
    }
    eprintln!("error[{}]: {err}", err.code());
    if let FatratError::ToolFailed {
        argv,
        stderr_tail,
        truncated,
        hint,
        ..
    } = err
    {
        eprintln!("argv: {}", argv.join(" "));
        for line in stderr_tail.lines() {
            eprintln!("  | {line}");
        }
        if *truncated {
            eprintln!(
                "  | ... (stderr truncated to the last {TAIL_LINES} lines / {TAIL_BYTES} bytes)"
            );
        }
        if let Some(hint) = hint {
            eprintln!("hint: {hint}");
        }
    }
}
