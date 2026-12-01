#![forbid(unsafe_code)]

mod common;

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use common::{home, sha256, Home};
use thetustrat::config::{Config, RunContext};
use thetustrat::cpp::{self, BuildSpec, EncoderKind, Target, Template};
use thetustrat::error::FatratError;
use thetustrat::verify::ArtifactKind;

const GNU_FLAGS: [&str; 9] = [
    "-Os",
    "-s",
    "-ffunction-sections",
    "-fdata-sections",
    "-Wl,--gc-sections",
    "-static-libgcc",
    "-static-libstdc++",
    "-Wl,--no-insert-timestamp",
    "-ffile-prefix-map=/w=.",
];

fn strings(argv: Vec<OsString>) -> Vec<String> {
    argv.iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

fn pe(machine: u16, magic: u16) -> Vec<u8> {
    let mut data = vec![0u8; 0x40];
    data[..2].copy_from_slice(b"MZ");
    data[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    data.extend_from_slice(b"PE\0\0");
    data.extend_from_slice(&machine.to_le_bytes());
    data.extend(std::iter::repeat_n(0, 18));
    data.extend_from_slice(&magic.to_le_bytes());
    data
}

fn ctx(home: &Home) -> RunContext {
    RunContext::new(&home.path, &Config::load(&home.path).unwrap()).unwrap()
}

fn shellcode(home: &Home, raw: &[u8]) -> PathBuf {
    let path = home.path.join("shellcode.raw");
    fs::write(&path, raw).unwrap();
    path
}

fn gpp(home: &Home, name: &str, pe: &[u8]) -> PathBuf {
    let blob = home.path.join(format!("{name}.pe"));
    fs::write(&blob, pe).unwrap();
    let bin = home.path.join("tools/mingw-w64/bin").join(name);
    fs::create_dir_all(bin.parent().unwrap()).unwrap();
    fs::write(
        &bin,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$@" > "$HOME/cpp-argv.txt"
/bin/cp "$1" "$HOME/rendered.cpp"
out=""
while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done
/bin/cp '{}' "$out"
"#,
            blob.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::canonicalize(&bin).unwrap()
}

fn expected_argv(bin: &Path, ctx: &RunContext, src: &str, out: &str) -> Vec<String> {
    let dir = ctx.tempdir.path().display().to_string();
    let mut expected = vec![
        bin.to_str().unwrap().to_owned(),
        format!("{dir}/{src}"),
        "-o".into(),
        format!("{dir}/{out}"),
    ];
    expected.extend(GNU_FLAGS[..8].iter().map(ToString::to_string));
    expected.push(format!("-ffile-prefix-map={dir}=."));
    expected
}

fn array_after(rendered: &str, marker: &str) -> Vec<u8> {
    let rest = &rendered[rendered.find(marker).unwrap() + marker.len()..];
    rest.split('}')
        .next()
        .unwrap()
        .split(',')
        .filter(|token| !token.trim().is_empty())
        .map(|token| u8::from_str_radix(token.trim().trim_start_matches("0x"), 16).unwrap())
        .collect()
}

fn chainxor_decode(seed: u64, data: &[u8]) -> Vec<u8> {
    let (mut state, mut chain) = (seed, seed);
    data.iter()
        .map(|&cipher| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let plain = cipher ^ state.wrapping_mul(0x2545_F491_4F6C_DD1D) as u8 ^ (chain as u8);
            chain = (chain << 8) | u64::from(cipher);
            plain
        })
        .collect()
}

#[tokio::test]
async fn x64_gnu_build_publishes_a_verified_pe() {
    let home = home();
    let pe = pe(0x8664, 0x20b);
    let bin = gpp(&home, "x86_64-w64-mingw32-g++", &pe);
    let ctx = ctx(&home);
    let shellcode = shellcode(&home, &[0x90, 0xcc, 0x31, 0xc0, 0x50]);
    let spec = BuildSpec::new(Target::WindowsX64Gnu, None, None);

    let artifact = cpp::build(&ctx, &spec, &shellcode, false).await.unwrap();

    assert_eq!(artifact.kind, ArtifactKind::Pe);
    assert_eq!(
        artifact.path,
        fs::canonicalize(home.path.join("output/windows-x64-gnu.exe")).unwrap()
    );
    let data = fs::read(&artifact.path).unwrap();
    assert_eq!(data, pe);
    assert_eq!(artifact.bytes, Some(data.len() as u64));
    assert_eq!(artifact.sha256.as_deref(), Some(sha256(&data).as_str()));
    assert_eq!(cpp::pe_ids(&data), Some((0x8664, 0x20b)));
    assert_eq!(
        artifact.argv,
        expected_argv(&bin, &ctx, "carrier.cpp", "windows-x64-gnu.exe")
    );
    assert_eq!(
        home.read("cpp-argv.txt"),
        artifact.argv[1..].join("\n") + "\n"
    );

    let rendered = home.read("rendered.cpp");
    assert!(rendered.contains("kRealLen = 5;") && rendered.contains("kPaddedLen = 5;"));
    assert!(rendered.contains("{ 0x90, 0xcc, 0x31, 0xc0, 0x50,"));
    assert!(rendered.contains("TODO(laboratorio): integración con decoder"));
    assert!(!rendered.contains("{{"));
    assert_eq!(fs::read_dir(home.path.join("output")).unwrap().count(), 1);
}

#[test]
fn golden_argv_per_target() {
    let (src, out) = (Path::new("/w/carrier.cpp"), Path::new("/w/out.exe"));
    for target in [Target::WindowsX64Gnu, Target::WindowsX86Gnu] {
        let argv = strings(cpp::to_argv(&BuildSpec::new(target, None, None), src, out).unwrap());
        let mut expected = vec!["/w/carrier.cpp", "-o", "/w/out.exe"];
        expected.extend(GNU_FLAGS);
        assert_eq!(argv, expected, "{target:?}");
    }
    assert_eq!(
        strings(
            cpp::to_argv(
                &BuildSpec::new(Target::WindowsX64Msvc, None, None),
                src,
                out
            )
            .unwrap()
        ),
        ["/nologo", "/EHsc", "/w/carrier.cpp", "/Fe/w/out.exe"]
    );
    let spaced = cpp::to_argv(
        &BuildSpec::new(Target::WindowsX64Gnu, None, None),
        Path::new("/tmp/dir with space/x/carrier.cpp"),
        out,
    )
    .unwrap();
    assert_eq!(
        spaced.last().unwrap(),
        &OsString::from("-ffile-prefix-map=/tmp/dir with space/x=.")
    );
}

#[test]
fn encoders_are_x86_only_and_templates_stay_coherent() {
    let (src, out) = (Path::new("/w/carrier.cpp"), Path::new("/w/out.exe"));
    for encoder in [EncoderKind::Mmx, EncoderKind::ChainXor] {
        for target in [Target::WindowsX64Gnu, Target::WindowsX64Msvc] {
            let spec = BuildSpec::new(target, Some(encoder), None);
            let err = spec.validate().unwrap_err();
            assert!(
                matches!(&err, FatratError::Spec { field, reason, .. }
                    if field == "/encoder" && reason.contains("windows-x86-gnu") && reason.contains(encoder.name())),
                "{err}"
            );
            assert!(cpp::to_argv(&spec, src, out).is_err());
        }
    }
    for encoder in [None, Some(EncoderKind::ChainXor)] {
        let spec = BuildSpec {
            target: Target::WindowsX86Gnu,
            template: Template::MmxDecoder,
            encoder,
            out: None,
        };
        let err = spec.validate().unwrap_err();
        assert!(
            matches!(&err, FatratError::Spec { field, .. } if field == "/template"),
            "{err}"
        );
    }
    let mmx = BuildSpec::new(Target::WindowsX86Gnu, Some(EncoderKind::Mmx), None);
    assert_eq!(mmx.template, Template::MmxDecoder);
    assert!(mmx.validate().is_ok());
    assert_eq!(
        BuildSpec::new(Target::WindowsX86Gnu, Some(EncoderKind::ChainXor), None).template,
        Template::Carrier
    );
    for out in ["../evil", "-x", "a/b", "sp ace", "x\n"] {
        let spec = BuildSpec::new(Target::WindowsX64Gnu, None, Some(out.into()));
        let err = spec.validate().unwrap_err();
        assert!(
            matches!(&err, FatratError::Spec { ref field, .. } if field == "/out"),
            "{out:?}"
        );
    }
}

#[test]
fn cli_and_serde_names_agree() {
    for target in [
        Target::WindowsX64Gnu,
        Target::WindowsX86Gnu,
        Target::WindowsX64Msvc,
    ] {
        let name = target.name();
        assert_eq!(target.to_possible_value().unwrap().get_name(), name);
        assert_eq!(serde_json::to_value(target).unwrap(), name);
    }
    for (encoder, name) in [
        (EncoderKind::Mmx, "mmx"),
        (EncoderKind::ChainXor, "chainxor"),
    ] {
        assert_eq!(encoder.to_possible_value().unwrap().get_name(), name);
        assert_eq!(serde_json::to_value(encoder).unwrap(), name);
    }
    assert_eq!(
        cpp::out_name(&BuildSpec::new(
            Target::WindowsX86Gnu,
            Some(EncoderKind::ChainXor),
            None
        )),
        "windows-x86-gnu-chainxor.exe"
    );
    assert_eq!(
        cpp::out_name(&BuildSpec::new(
            Target::WindowsX64Msvc,
            None,
            Some("tool.exe".into())
        )),
        "tool.exe"
    );
    for (target, name) in [
        (Target::WindowsX64Gnu, "x86_64-w64-mingw32-g++"),
        (Target::WindowsX86Gnu, "i686-w64-mingw32-g++"),
    ] {
        assert_eq!(cpp::deps(target).unwrap().name, name);
    }
    assert!(matches!(
        cpp::deps(Target::WindowsX64Msvc).unwrap_err(),
        FatratError::MissingTool { ref tool, .. } if tool == "cl.exe"
    ));
}

#[cfg(not(windows))]
#[tokio::test]
async fn msvc_off_windows_needs_a_windows_host() {
    let home = home();
    let ctx = ctx(&home);
    let shellcode = shellcode(&home, &[0x90]);
    let spec = BuildSpec::new(Target::WindowsX64Msvc, None, None);

    for dry_run in [false, true] {
        let err = cpp::build(&ctx, &spec, &shellcode, dry_run)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, FatratError::MissingTool { tool, fix, .. }
                if tool == "cl.exe" && fix.contains("Windows host") && fix.contains("windows-x64-gnu")),
            "{err}"
        );
    }
    assert_eq!(fs::read_dir(&ctx.out_dir).unwrap().count(), 0);
}

#[tokio::test]
async fn chainxor_build_embeds_the_contract_blob() {
    let home = home();
    gpp(&home, "i686-w64-mingw32-g++", &pe(0x014c, 0x10b));
    let ctx = ctx(&home);
    let raw = [
        0x90, 0xcc, 0x31, 0xc0, 0x50, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    ];
    let shellcode = shellcode(&home, &raw);
    let spec = BuildSpec::new(Target::WindowsX86Gnu, Some(EncoderKind::ChainXor), None);

    let artifact = cpp::build(&ctx, &spec, &shellcode, false).await.unwrap();

    assert_eq!(
        artifact.path,
        fs::canonicalize(home.path.join("output/windows-x86-gnu-chainxor.exe")).unwrap()
    );
    assert_eq!(
        cpp::pe_ids(&fs::read(&artifact.path).unwrap()),
        Some((0x014c, 0x10b))
    );
    let rendered = home.read("rendered.cpp");
    assert!(
        rendered.contains("kRealLen = 13;") && rendered.contains("kPaddedLen = 16;"),
        "{rendered}"
    );
    let data = array_after(&rendered, "kData[] = {");
    assert_eq!(data.len(), 24 + 16);
    assert_ne!(&data[24..], &raw[..]);
    assert!(!data.contains(&0), "output must stay free of 0x00");
    let seed = u64::from_le_bytes(data[16..24].try_into().unwrap());
    assert_eq!(array_after(&rendered, "kKey[8] = {"), seed.to_le_bytes());
    let header = (
        u64::from_le_bytes(data[0..8].try_into().unwrap()),
        u64::from_le_bytes(data[8..16].try_into().unwrap()),
    );
    assert_eq!(
        (header.0 ^ seed, header.1 ^ seed),
        (13, 16),
        "header carries the lengths xored with the seed"
    );
    let mut decoded = chainxor_decode(seed, &data[24..]);
    decoded.truncate(13);
    assert_eq!(decoded, raw, "{data:02x?} seed {seed:x}");
}

#[tokio::test]
async fn mmx_decoder_build_keeps_the_decoder_and_the_mmx_contract() {
    let home = home();
    let bin = gpp(&home, "i686-w64-mingw32-g++", &pe(0x014c, 0x10b));
    let ctx = ctx(&home);
    let raw = [
        0xfc, 0xe8, 0x82, 0x00, 0x00, 0x00, 0x60, 0x89, 0xe5, 0x31, 0xc0, 0x64,
    ];
    let shellcode = shellcode(&home, &raw);
    let spec = BuildSpec::new(Target::WindowsX86Gnu, Some(EncoderKind::Mmx), None);

    let artifact = cpp::build(&ctx, &spec, &shellcode, false).await.unwrap();

    assert_eq!(
        artifact.path,
        fs::canonicalize(home.path.join("output/windows-x86-gnu-mmx.exe")).unwrap()
    );
    assert_eq!(
        artifact.argv,
        expected_argv(&bin, &ctx, "mmx_decoder.cpp", "windows-x86-gnu-mmx.exe")
    );
    let rendered = home.read("rendered.cpp");
    assert!(rendered.contains("pxor %%mm1, %%mm0") && rendered.contains("\"emms\""));
    assert!(rendered.contains("static_assert(sizeof(kEncoded) == kPaddedLen"));
    assert!(
        rendered.contains("kRealLen = 12;") && rendered.contains("kPaddedLen = 16;"),
        "{rendered}"
    );
    let key = array_after(&rendered, "kKey[8] = {");
    let data = array_after(&rendered, "kEncoded[] = {");
    assert_eq!((key.len(), data.len()), (8, 16));
    assert!(!data.contains(&0), "output must stay free of 0x00");
    let decoded: Vec<u8> = data
        .iter()
        .enumerate()
        .map(|(i, byte)| byte ^ key[i % 8])
        .collect();
    assert_eq!(decoded, [raw.as_slice(), &[0x90; 4][..]].concat());
}

#[tokio::test]
async fn dry_run_returns_argv_without_running_the_compiler() {
    let home = home();
    let bin = gpp(&home, "x86_64-w64-mingw32-g++", &pe(0x8664, 0x20b));
    let ctx = ctx(&home);
    let shellcode = shellcode(&home, &[0x90]);
    let spec = BuildSpec::new(Target::WindowsX64Gnu, None, None);

    let artifact = cpp::build(&ctx, &spec, &shellcode, true).await.unwrap();

    assert_eq!((artifact.bytes, artifact.sha256), (None, None));
    assert_eq!(artifact.kind, ArtifactKind::Pe);
    assert_eq!(
        artifact.argv,
        expected_argv(&bin, &ctx, "carrier.cpp", "windows-x64-gnu.exe")
    );
    assert!(
        !home.path.join("cpp-argv.txt").exists(),
        "compiler must not run"
    );
    assert!(!home.path.join("rendered.cpp").exists());
    assert_eq!(fs::read_dir(ctx.tempdir.path()).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&ctx.out_dir).unwrap().count(), 0);
}

#[tokio::test]
async fn wrong_machine_is_rejected_and_nothing_is_published() {
    let home = home();
    gpp(&home, "x86_64-w64-mingw32-g++", &pe(0x014c, 0x10b));
    let ctx = ctx(&home);
    let shellcode = shellcode(&home, &[0x90]);
    let spec = BuildSpec::new(Target::WindowsX64Gnu, None, None);

    let err = cpp::build(&ctx, &spec, &shellcode, false)
        .await
        .unwrap_err();

    assert!(
        matches!(&err, FatratError::VerificationFailed { expected, found, .. }
            if expected.contains("0x8664") && expected.contains("0x20b")
                && found.contains("0x014c") && found.contains("0x10b")),
        "{err}"
    );
    assert_eq!(fs::read_dir(&ctx.out_dir).unwrap().count(), 0);
}

#[tokio::test]
async fn bad_shellcode_files_are_spec_errors() {
    let home = home();
    gpp(&home, "x86_64-w64-mingw32-g++", &pe(0x8664, 0x20b));
    gpp(&home, "i686-w64-mingw32-g++", &pe(0x014c, 0x10b));
    let ctx = ctx(&home);
    let spec = BuildSpec::new(Target::WindowsX64Gnu, None, None);
    let x86 = BuildSpec::new(Target::WindowsX86Gnu, Some(EncoderKind::ChainXor), None);

    for (spec, path, reason) in [
        (&spec, home.path.join("missing.raw"), "cannot read file"),
        (&spec, shellcode(&home, &[]), "empty file"),
        (&spec, home.path.join("missing.raw"), "cannot read file"),
    ] {
        let err = cpp::build(&ctx, spec, &path, false).await.unwrap_err();
        assert!(
            matches!(&err, FatratError::Spec { field, reason: r, .. }
                if field == "/shellcode" && r.contains(reason)),
            "{err}"
        );
    }
    let long = home.path.join("long.raw");
    fs::write(&long, [0x41u8; 2049]).unwrap();
    let err = cpp::build(&ctx, &x86, &long, false).await.unwrap_err();
    assert!(
        matches!(&err, FatratError::Spec { field, reason, .. }
            if field == "/shellcode" && reason.contains("longer than 2048 bytes")),
        "{err}"
    );
    assert!(
        !home.path.join("cpp-argv.txt").exists(),
        "compiler must not run"
    );
}
