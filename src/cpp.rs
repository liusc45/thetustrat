use std::ffi::OsString;
use std::path::Path;

use clap::ValueEnum;
use serde::Serialize;

use crate::chainxor::ChainXorEncoder;
use crate::config::RunContext;
use crate::encoder::{self, BadCharSet, ByteEncoder};
use crate::error::{redact, FatratError};
use crate::exec;
use crate::mmx::{MmxEncoder, MmxError};
use crate::tools::{self, Tool};
use crate::verify::{self, ArtifactKind};

pub use crate::msfvenom::Artifact;

mod msvc;
mod pe;

pub use pe::pe_ids;

const BADCHARS: &[u8] = &[0x00];

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[value(rename_all = "kebab-case")]
#[serde(rename_all = "kebab-case")]
pub enum Target {
    WindowsX64Gnu,
    WindowsX86Gnu,
    WindowsX64Msvc,
}

impl Target {
    pub fn name(self) -> &'static str {
        match self {
            Self::WindowsX64Gnu => "windows-x64-gnu",
            Self::WindowsX86Gnu => "windows-x86-gnu",
            Self::WindowsX64Msvc => "windows-x64-msvc",
        }
    }

    fn pe_ids(self) -> (u16, u16) {
        match self {
            Self::WindowsX64Gnu | Self::WindowsX64Msvc => (0x8664, 0x20b),
            Self::WindowsX86Gnu => (0x014c, 0x10b),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EncoderKind {
    Mmx,
    #[value(name = "chainxor")]
    #[serde(rename = "chainxor")]
    ChainXor,
}

impl EncoderKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Mmx => "mmx",
            Self::ChainXor => "chainxor",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Template {
    Carrier,
    MmxDecoder,
    ChainXorDecoder,
}

impl Template {
    fn file_name(self) -> &'static str {
        match self {
            Self::Carrier => "carrier.cpp",
            Self::MmxDecoder => "mmx_decoder.cpp",
            Self::ChainXorDecoder => "chainxor_decoder.cpp",
        }
    }

    fn source(self) -> &'static str {
        match self {
            Self::Carrier => include_str!("../templates/cpp/carrier.cpp"),
            Self::MmxDecoder => include_str!("../templates/cpp/mmx_decoder.cpp"),
            Self::ChainXorDecoder => include_str!("../templates/cpp/chainxor_decoder.cpp"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildSpec {
    pub target: Target,
    pub template: Template,
    pub encoder: Option<EncoderKind>,
    pub out: Option<String>,
    /// Bytes the serialized blob must not contain (header and seed table included).
    pub badchars: Vec<u8>,
    /// Exact chainxor master seed; the chunk seeds are still searched.
    pub seed: Option<u64>,
}

impl BuildSpec {
    pub fn new(target: Target, encoder: Option<EncoderKind>, out: Option<String>) -> Self {
        let template = match encoder {
            Some(EncoderKind::Mmx) => Template::MmxDecoder,
            Some(EncoderKind::ChainXor) => Template::ChainXorDecoder,
            None => Template::Carrier,
        };
        Self {
            target,
            template,
            encoder,
            out,
            badchars: Vec::new(),
            seed: None,
        }
    }

    pub fn validate(&self) -> Result<(), FatratError> {
        // mmx decodes with 32-bit MMX inline asm; chainxor is portable C++ and needs no asm.
        if self.encoder == Some(EncoderKind::Mmx) && self.target != Target::WindowsX86Gnu {
            return Err(spec_error(
                "/encoder",
                EncoderKind::Mmx.name(),
                "encoder mmx requires target windows-x86-gnu (32-bit MMX decoder stub)",
            ));
        }
        if self.template == Template::MmxDecoder && self.encoder != Some(EncoderKind::Mmx) {
            return Err(spec_error(
                "/template",
                "mmx_decoder",
                "template mmx_decoder requires encoder mmx",
            ));
        }
        if self.template == Template::ChainXorDecoder && self.encoder != Some(EncoderKind::ChainXor)
        {
            return Err(spec_error(
                "/template",
                "chainxor_decoder",
                "template chainxor_decoder requires encoder chainxor",
            ));
        }
        if self.seed.is_some() && self.encoder != Some(EncoderKind::ChainXor) {
            return Err(spec_error(
                "/seed",
                "seed",
                "--seed only applies to --encoder chainxor",
            ));
        }
        if let Some(out) = &self.out {
            check_out_name(out)?;
        }
        if self.encoder.is_none() && !self.badchars.is_empty() {
            return Err(spec_error(
                "/badchars",
                "badchars",
                "--badchars needs --encoder mmx or chainxor; a raw copy cannot avoid bytes",
            ));
        }
        Ok(())
    }
}

fn spec_error(field: &str, value: &str, reason: &str) -> FatratError {
    FatratError::Spec {
        field: field.into(),
        value: value.into(),
        reason: reason.into(),
    }
}

// Mirrors spec.rs, whose checker is private: `out` is a file name inside the output directory.
fn check_out_name(name: &str) -> Result<(), FatratError> {
    let ok = !name.is_empty()
        && name.len() <= 255
        && !name.starts_with(['-', '.'])
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        return Ok(());
    }
    Err(spec_error(
        "/out",
        name,
        "1..=255 chars of [A-Za-z0-9._-], no leading dash or dot, no `..`",
    ))
}

pub fn out_name(spec: &BuildSpec) -> String {
    spec.out.clone().unwrap_or_else(|| {
        let encoder = spec
            .encoder
            .map_or(String::new(), |encoder| format!("-{}", encoder.name()));
        format!("{}{encoder}.exe", spec.target.name())
    })
}

pub fn deps(target: Target) -> Result<&'static Tool, FatratError> {
    match target {
        Target::WindowsX64Gnu => tools::find("x86_64-w64-mingw32-g++"),
        Target::WindowsX86Gnu => tools::find("i686-w64-mingw32-g++"),
        Target::WindowsX64Msvc => Err(msvc::missing()),
    }
}

pub fn to_argv(spec: &BuildSpec, src: &Path, out: &Path) -> Result<Vec<OsString>, FatratError> {
    spec.validate()?;
    let dir = src.parent().unwrap_or(Path::new("."));
    Ok(match spec.target {
        Target::WindowsX64Msvc => vec![
            "/nologo".into(),
            "/EHsc".into(),
            src.as_os_str().to_owned(),
            format!("/Fe{}", out.display()).into(),
        ],
        Target::WindowsX64Gnu | Target::WindowsX86Gnu => vec![
            src.as_os_str().to_owned(),
            "-o".into(),
            out.as_os_str().to_owned(),
            "-Os".into(),
            "-s".into(),
            "-ffunction-sections".into(),
            "-fdata-sections".into(),
            "-Wl,--gc-sections".into(),
            "-static-libgcc".into(),
            "-static-libstdc++".into(),
            "-Wl,--no-insert-timestamp".into(),
            format!("-ffile-prefix-map={}=.", dir.display()).into(),
        ],
    })
}

pub async fn build(
    ctx: &RunContext,
    spec: &BuildSpec,
    shellcode: &Path,
    dry_run: bool,
) -> Result<Artifact, FatratError> {
    spec.validate()?;
    let input = read_shellcode(shellcode)?;
    let name = out_name(spec);
    let src = ctx.tempdir.path().join(spec.template.file_name());
    let staged = ctx.tempdir.path().join(&name);
    let args = to_argv(spec, &src, &staged)?;
    let bin = match spec.target {
        Target::WindowsX64Msvc => {
            msvc::require_host()?;
            OsString::from(msvc::TOOL)
        }
        _ => deps(spec.target)?.resolve(ctx)?.into_os_string(),
    };
    let argv: Vec<String> = std::iter::once(bin)
        .chain(args.iter().cloned())
        .map(|arg| redact(&arg.to_string_lossy()))
        .collect();
    let path = ctx.out_dir.join(&name);
    // A dry run takes every decision a real build takes (spec, input, encoding, self-check,
    // badchars and template rendering); only the compiler and the publication are skipped.
    let rendered = render(spec.template, &encode(spec, &input)?)?;
    if dry_run {
        return Ok(Artifact {
            path,
            kind: ArtifactKind::Pe,
            argv,
            bytes: None,
            sha256: None,
        });
    }
    std::fs::write(&src, rendered)?;
    compile(ctx, spec.target, &args, &src, &staged).await?;
    let verified = verify::verify_or_retain(ctx, &staged, ArtifactKind::Pe)?;
    pe::check(&std::fs::read(&staged)?, spec.target, &staged)?;
    publish(&staged, &path)?;
    Ok(Artifact {
        path,
        kind: ArtifactKind::Pe,
        argv,
        bytes: Some(verified.bytes),
        sha256: Some(verified.sha256),
    })
}

fn read_shellcode(shellcode: &Path) -> Result<Vec<u8>, FatratError> {
    let input = std::fs::read(shellcode).map_err(|e| {
        spec_error(
            "/shellcode",
            &shellcode.display().to_string(),
            &format!("cannot read file ({e})"),
        )
    })?;
    if input.is_empty() {
        return Err(spec_error(
            "/shellcode",
            &shellcode.display().to_string(),
            "empty file",
        ));
    }
    Ok(input)
}

async fn compile(
    ctx: &RunContext,
    target: Target,
    args: &[OsString],
    src: &Path,
    out: &Path,
) -> Result<(), FatratError> {
    match target {
        Target::WindowsX64Msvc => msvc::compile(ctx, src, out).await,
        _ => {
            exec::run(ctx, deps(target)?, args).await?.checked()?;
            Ok(())
        }
    }
}

fn publish(staged: &Path, final_path: &Path) -> Result<(), FatratError> {
    crate::publish::publish(staged, final_path)
}

struct Encoded {
    real_len: usize,
    padded_len: usize,
    key: [u8; 8],
    data: Vec<u8>,
}

fn encode(spec: &BuildSpec, input: &[u8]) -> Result<Encoded, FatratError> {
    let real_len = input.len();
    let fail = |reason: String| spec_error("/shellcode", &format!("{real_len} bytes"), &reason);
    let padded_len = encoder::padded_len(real_len, 8)
        .ok_or_else(|| fail("input length overflows block alignment".into()))?;
    let badchars = if spec.badchars.is_empty() {
        BADCHARS
    } else {
        spec.badchars.as_slice()
    };
    let bad = BadCharSet::from_slice(badchars);
    let encoded = match spec.encoder {
        None => Encoded {
            real_len,
            padded_len: real_len,
            key: [0; 8],
            data: input.to_vec(),
        },
        Some(EncoderKind::Mmx) => {
            let enc = MmxEncoder::for_badchars(input, badchars).map_err(|e| match e {
                MmxError::EmptyInput => fail("empty file".into()),
                MmxError::NoKeyFound => fail(e.to_string()),
            })?;
            let data = enc.encode(input);
            let round_trip = enc
                .decode_with_len(&data, real_len)
                .map_err(|e| FatratError::Tool(format!("mmx self-check failed: {e}")))?;
            if round_trip != input {
                return Err(FatratError::Tool(
                    "mmx self-check mismatch after encode".into(),
                ));
            }
            let metrics = encoder::measure(enc.name(), input, &data, &bad);
            tracing::debug!(?metrics, "encoded shellcode");
            Encoded {
                real_len,
                padded_len,
                key: enc.key(),
                data,
            }
        }
        Some(EncoderKind::ChainXor) => {
            let enc = match spec.seed {
                Some(seed) => ChainXorEncoder::with_master_seed(input, badchars, seed),
                None => ChainXorEncoder::for_badchars(input, badchars),
            }
            .map_err(|e| fail(e.to_string()))?;
            let data = enc.encode(input);
            let round_trip = enc
                .decode_with_len(&data, real_len)
                .map_err(|e| FatratError::Tool(format!("chainxor self-check failed: {e}")))?;
            if round_trip != input {
                return Err(FatratError::Tool(
                    "chainxor self-check mismatch after encode".into(),
                ));
            }
            let metrics = encoder::measure(enc.name(), input, &data, &bad);
            tracing::debug!(?metrics, "encoded shellcode");
            Encoded {
                real_len,
                padded_len,
                key: enc.key_bytes(),
                data,
            }
        }
    };
    // Zero false successes: a blob that still carries badchars is a failed build,
    // not a metric to log. Covers the header and the seed table, not just the data.
    if spec.encoder.is_some() && !bad.is_clean(&encoded.data) {
        return Err(fail(format!(
            "the serialized blob still contains {} badchars",
            bad.occurrences(&encoded.data)
        )));
    }
    Ok(encoded)
}

fn render(template: Template, encoded: &Encoded) -> Result<String, FatratError> {
    let rendered = template
        .source()
        .replace("{{ real_len }}", &encoded.real_len.to_string())
        .replace("{{ padded_len }}", &encoded.padded_len.to_string())
        .replace("{{ key }}", &c_array(&encoded.key))
        .replace("{{ data }}", &c_array(&encoded.data));
    if rendered.contains("{{") {
        return Err(FatratError::Tool(format!(
            "{}: unsubstituted placeholder",
            template.file_name()
        )));
    }
    Ok(rendered)
}

fn c_array(bytes: &[u8]) -> String {
    bytes
        .iter()
        .enumerate()
        .map(|(i, b)| format!("0x{b:02x},{}", if (i + 1) % 16 == 0 { "\n" } else { " " }))
        .collect()
}
