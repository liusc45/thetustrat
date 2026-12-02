#![forbid(unsafe_code)]

mod common;
#[path = "cpp/fixtures.rs"]
mod fixtures;

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use clap::ValueEnum;
use common::{home, sha256};
use fixtures::*;
use thetustrat::cpp::{self, BuildSpec, EncoderKind, Target, Template};
use thetustrat::error::FatratError;
use thetustrat::verify::ArtifactKind;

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
fn encoder_targets_and_templates_stay_coherent() {
    let (src, out) = (Path::new("/w/carrier.cpp"), Path::new("/w/out.exe"));
    for target in [Target::WindowsX64Gnu, Target::WindowsX64Msvc] {
        let spec = BuildSpec::new(target, Some(EncoderKind::Mmx), None);
        let err = spec.validate().unwrap_err();
        assert!(
            matches!(&err, FatratError::Spec { field, reason, .. }
                if field == "/encoder" && reason.contains("windows-x86-gnu") && reason.contains("mmx")),
            "{err}"
        );
        assert!(cpp::to_argv(&spec, src, out).is_err());
    }
    // chainxor is portable C++ (no inline asm): it also builds for the 64-bit targets.
    for target in [
        Target::WindowsX64Gnu,
        Target::WindowsX64Msvc,
        Target::WindowsX86Gnu,
    ] {
        assert!(BuildSpec::new(target, Some(EncoderKind::ChainXor), None)
            .validate()
            .is_ok());
    }
    for encoder in [None, Some(EncoderKind::ChainXor)] {
        let spec = BuildSpec {
            target: Target::WindowsX86Gnu,
            template: Template::MmxDecoder,
            encoder,
            out: None,
            badchars: vec![0x00],
            seed: None,
        };
        let err = spec.validate().unwrap_err();
        assert!(
            matches!(&err, FatratError::Spec { field, .. } if field == "/template"),
            "{err}"
        );
    }
    for encoder in [None, Some(EncoderKind::Mmx)] {
        let spec = BuildSpec {
            target: Target::WindowsX86Gnu,
            template: Template::ChainXorDecoder,
            encoder,
            out: None,
            badchars: vec![0x00],
            seed: None,
        };
        assert!(spec.validate().is_err());
    }
    let mmx = BuildSpec::new(Target::WindowsX86Gnu, Some(EncoderKind::Mmx), None);
    assert_eq!(mmx.template, Template::MmxDecoder);
    assert!(mmx.validate().is_ok());
    assert_eq!(
        BuildSpec::new(Target::WindowsX86Gnu, Some(EncoderKind::ChainXor), None).template,
        Template::ChainXorDecoder
    );
    // --badchars without an encoder would be silently ignored: a raw copy cannot avoid bytes.
    let mut raw = BuildSpec::new(Target::WindowsX64Gnu, None, None);
    raw.badchars = vec![0x00, 0x0a];
    assert!(
        matches!(raw.validate(), Err(FatratError::Spec { ref field, .. }) if field == "/badchars")
    );
    // --seed is chainxor-only: silently ignoring it would be a false success.
    let mut seeded = BuildSpec::new(Target::WindowsX64Gnu, None, None);
    seeded.seed = Some(7);
    assert!(
        matches!(seeded.validate(), Err(FatratError::Spec { ref field, .. }) if field == "/seed")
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
        rendered.contains("kRealLen = 13;") && !rendered.contains("kPaddedLen"),
        "{rendered}"
    );
    let data = array_after(&rendered, "kBlob[] = {");
    assert_eq!(
        data.len(),
        24 + 4 + 16,
        "header + one chunk seed + padded data"
    );
    assert!(!data.contains(&0), "output must stay free of 0x00");
    let seed = u64::from_le_bytes(data[16..24].try_into().unwrap());
    let header = (
        u64::from_le_bytes(data[0..8].try_into().unwrap()),
        u64::from_le_bytes(data[8..16].try_into().unwrap()),
    );
    assert_eq!(
        (header.0 ^ seed, header.1 ^ seed),
        (13, 2),
        "header carries the real length and the format version, xored with the seed"
    );
    assert_eq!(chainxor_decode(&data), raw, "{data:02x?} seed {seed:x}");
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
    ] {
        let err = cpp::build(&ctx, spec, &path, false).await.unwrap_err();
        assert!(
            matches!(&err, FatratError::Spec { field, reason: r, .. }
                if field == "/shellcode" && r.contains(reason)),
            "{err}"
        );
    }
    // v2 removed the 2048-byte cap: a 4 KiB input builds and round-trips through the
    // independent fixture decoder, with a badchar-free blob.
    let long = home.path.join("long.raw");
    fs::write(&long, [0x41u8; 4096]).unwrap();
    cpp::build(&ctx, &x86, &long, false).await.unwrap();
    let rendered = home.read("rendered.cpp");
    let blob = array_after(&rendered, "kBlob[] = {");
    assert!(!blob.contains(&0));
    assert_eq!(chainxor_decode(&blob), vec![0x41u8; 4096]);
}

#[tokio::test]
async fn chainxor_decoder_cpp_decodes_the_same_bytes_as_rust() {
    // The template compiles as portable C++17 with -DCHAINXOR_SELFTEST: it decodes and
    // compares against the original file. No Windows API and the payload never runs.
    if std::process::Command::new("c++")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skipping: no host c++ compiler available");
        return;
    }
    let home = home();
    gpp(&home, "i686-w64-mingw32-g++", &pe(0x014c, 0x10b));
    let ctx = ctx(&home);
    for (raw, seed) in [
        (
            (0..600)
                .map(|i| ((i * 37 + 11) % 256) as u8)
                .collect::<Vec<u8>>(),
            None,
        ),
        (vec![0x41, 0x42, 0x43], Some(0x0101_0101_0101_0101)),
    ] {
        let shellcode = shellcode(&home, &raw);
        let mut spec = BuildSpec::new(Target::WindowsX86Gnu, Some(EncoderKind::ChainXor), None);
        spec.seed = seed;
        cpp::build(&ctx, &spec, &shellcode, false).await.unwrap();

        let rendered = home.path.join("rendered.cpp");
        let binary = home.path.join("selftest");
        let status = std::process::Command::new("c++")
            .args(["-std=c++17", "-DCHAINXOR_SELFTEST", "-O1", "-o"])
            .arg(&binary)
            .arg(&rendered)
            .status()
            .unwrap();
        assert!(status.success(), "the decoder template must compile");
        let status = std::process::Command::new(&binary)
            .arg(&shellcode)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "the C++ decoder must reproduce the exact Rust input"
        );
    }
}

#[tokio::test]
async fn dry_run_takes_the_same_decisions_as_a_real_build() {
    let home = home();
    gpp(&home, "i686-w64-mingw32-g++", &pe(0x014c, 0x10b));
    let ctx = ctx(&home);
    let shellcode = shellcode(&home, &[0x41, 0x42, 0x43]);
    let mut spec = BuildSpec::new(Target::WindowsX86Gnu, Some(EncoderKind::ChainXor), None);
    // A zero master seed is invalid: the dry run must say so, like a real build does.
    spec.seed = Some(0);
    let err = cpp::build(&ctx, &spec, &shellcode, true).await.unwrap_err();
    assert!(
        matches!(&err, FatratError::Spec { reason, .. } if reason.contains("non-zero")),
        "{err}"
    );
    assert!(
        !home.path.join("cpp-argv.txt").exists(),
        "a dry run never invokes the compiler"
    );
    assert_eq!(fs::read_dir(&ctx.out_dir).unwrap().count(), 0);
}
