use super::common::Home;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use thetustrat::config::{Config, RunContext};

pub(super) const GNU_FLAGS: [&str; 9] = [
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

pub(super) fn strings(argv: Vec<OsString>) -> Vec<String> {
    argv.iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

pub(super) fn pe(machine: u16, magic: u16) -> Vec<u8> {
    let mut data = vec![0u8; 0x40];
    data[..2].copy_from_slice(b"MZ");
    data[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    data.extend_from_slice(b"PE\0\0");
    data.extend_from_slice(&machine.to_le_bytes());
    data.extend(std::iter::repeat_n(0, 18));
    data.extend_from_slice(&magic.to_le_bytes());
    data
}

pub(super) fn ctx(home: &Home) -> RunContext {
    RunContext::new(&home.path, &Config::load(&home.path).unwrap()).unwrap()
}

pub(super) fn shellcode(home: &Home, raw: &[u8]) -> PathBuf {
    let path = home.path.join("shellcode.raw");
    fs::write(&path, raw).unwrap();
    path
}

pub(super) fn gpp(home: &Home, name: &str, pe: &[u8]) -> PathBuf {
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

pub(super) fn expected_argv(bin: &Path, ctx: &RunContext, src: &str, out: &str) -> Vec<String> {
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

pub(super) fn array_after(rendered: &str, marker: &str) -> Vec<u8> {
    let rest = &rendered[rendered.find(marker).unwrap() + marker.len()..];
    rest.split('}')
        .next()
        .unwrap()
        .split(',')
        .filter(|token| !token.trim().is_empty())
        .map(|token| u8::from_str_radix(token.trim().trim_start_matches("0x"), 16).unwrap())
        .collect()
}

/// Independent v2 decoder, written from the format contract rather than shared with src:
/// header + per-chunk u32 seeds, eight keystream bytes per PRNG output, 1-byte feedback.
pub(super) fn chainxor_decode(blob: &[u8]) -> Vec<u8> {
    let seed = u64::from_le_bytes(blob[16..24].try_into().unwrap());
    let real_len = (u64::from_le_bytes(blob[0..8].try_into().unwrap()) ^ seed) as usize;
    let padded = (real_len + 7) & !7;
    let mut out = Vec::with_capacity(padded);
    let mut at = 24;
    for chunk_index in 0..padded.div_ceil(256) {
        let chunk_seed = u32::from_le_bytes(blob[at..at + 4].try_into().unwrap());
        at += 4;
        let len = (padded - chunk_index * 256).min(256);
        let mut state = u64::from(chunk_seed);
        let mut prev = chunk_seed as u8;
        let mut key = 0_u64;
        for i in 0..len {
            if i % 8 == 0 {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                key = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            }
            let cipher = blob[at + i];
            out.push(cipher ^ (key >> (8 * (i % 8))) as u8 ^ prev);
            prev = cipher;
        }
        at += len;
    }
    out.truncate(real_len);
    out
}
