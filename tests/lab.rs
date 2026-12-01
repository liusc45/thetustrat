//! Lab tests: they need the real toolchain and only run on an authorized lab host.
//!
//! Run them in the Kali VM (OrbStack) or any lab with msfvenom and a C compiler:
//!
//! ```text
//! cargo test -- --ignored --nocapture
//! ```
//!
//! The C decoders below are *independent* implementations of the documented
//! contracts (src/mmx.rs, src/chainxor.rs): they prove the format is decodable
//! by something other than the encoder that wrote it.

use std::path::{Path, PathBuf};
use std::process::Command;

use thetustrat::chainxor::ChainXorEncoder;
use thetustrat::config::{self, Config, RunContext};
use thetustrat::mmx::MmxEncoder;
use thetustrat::spec::{Lhost, PayloadSpec, RouteId};
use thetustrat::{msfvenom, verify};

const MMX_DECODER: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
/* Contract (src/mmx.rs): data[i] = plain[i] ^ key[i % 8], little-endian qword. */
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 3;
    fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
    unsigned char *buf = malloc((size_t)n);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) return 4;
    fclose(f);
    FILE *k = fopen(argv[2], "rb");
    if (!k) return 5;
    uint64_t key = 0;
    if (fread(&key, 8, 1, k) != 1) return 6;
    fclose(k);
    for (long i = 0; i + 8 <= n; i += 8) {
        uint64_t block;
        memcpy(&block, buf + i, 8);
        block ^= key;
        memcpy(buf + i, &block, 8);
    }
    fwrite(buf, 1, (size_t)n, stdout);
    return 0;
}
"#;

const CHAINXOR_DECODER: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
/* Contract (src/chainxor.rs): header of 24 bytes (real_len^seed, padded_len^seed,
   seed) then the data; per byte key = prng_byte ^ chain_byte and the chain is
   fed with the cipher byte. */
static uint64_t state;
static uint64_t next_state(void) {
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return state * 0x2545F4914F6CDD1DULL;
}
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 3;
    fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
    unsigned char *buf = malloc((size_t)n);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) return 4;
    fclose(f);
    uint64_t real_enc, padded_enc, seed;
    memcpy(&real_enc, buf, 8);
    memcpy(&padded_enc, buf + 8, 8);
    memcpy(&seed, buf + 16, 8);
    uint64_t real_len = real_enc ^ seed;
    uint64_t padded_len = padded_enc ^ seed;
    state = seed;
    uint64_t chain = seed;
    unsigned char *out = malloc((size_t)padded_len);
    unsigned char *data = buf + 24;
    for (uint64_t i = 0; i < padded_len; i++) {
        uint8_t key_byte = (uint8_t)(next_state() & 0xff) ^ (uint8_t)(chain & 0xff);
        uint8_t cipher = data[i];
        out[i] = cipher ^ key_byte;
        chain = (chain << 8) | cipher;
    }
    fwrite(out, 1, (size_t)real_len, stdout);
    return 0;
}
"#;

fn lab_home() -> PathBuf {
    config::thetustrat_home().expect("lab home")
}

fn context() -> RunContext {
    let home = lab_home();
    let config = Config::load(&home).expect("config");
    RunContext::new(&home, &config).expect("run context")
}

fn compile_decoder(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    let bin = dir.join(name);
    std::fs::write(&src, source).unwrap();
    let output = Command::new("cc")
        .args(["-O2", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("a C compiler is required for the lab tests");
    assert!(
        output.status.success(),
        "compiling {name} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    bin
}

fn shellcode() -> Vec<u8> {
    // A harmless byte pattern: the encoders are format contracts, not payloads.
    (0u8..64).collect()
}

#[test]
#[ignore = "lab test: needs a real toolchain"]
fn lab_environment_is_kali() {
    let release = std::fs::read_to_string("/etc/os-release").expect("/etc/os-release");
    assert!(
        release.contains("Kali"),
        "these tests expect the Kali lab host, got:\n{release}"
    );
}

#[test]
#[ignore = "lab test: needs a real toolchain"]
fn lab_real_msfvenom_produces_a_verified_pe() {
    let ctx = context();
    let spec = PayloadSpec {
        route: RouteId::WindowsX64Exe,
        lhost: Lhost::Ip("127.0.0.1".parse().unwrap()),
        lport: 4444,
        encoder: None,
        out: Some("lab_payload.exe".into()),
        injection: None,
        profile: None,
    };
    let artifact = block_on(msfvenom::generate(&ctx, &spec, false)).expect("msfvenom must succeed");
    assert_eq!(artifact.kind, verify::ArtifactKind::Pe);
    let verified = verify::verify_artifact(&artifact.path, verify::ArtifactKind::Pe)
        .expect("the published artifact must verify");
    assert!(verified.bytes > 0);
    assert_eq!(verified.sha256.len(), 64);
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

#[test]
#[ignore = "lab test: needs a C compiler"]
fn lab_mmx_roundtrip_against_an_independent_c_decoder() {
    let dir = tempfile::tempdir().unwrap();
    let decoder = compile_decoder(dir.path(), "mmx_decode", MMX_DECODER);
    let payload = shellcode();
    let encoder = MmxEncoder::for_badchars(&payload, &[0x00]).expect("a key without badchars");
    let encoded = encoder.encode(&payload);
    let data = dir.path().join("data.bin");
    let key = dir.path().join("key.bin");
    std::fs::write(&data, &encoded).unwrap();
    std::fs::write(&key, encoder.key()).unwrap();

    let output = Command::new(&decoder)
        .arg(&data)
        .arg(&key)
        .output()
        .expect("run the decoder");
    assert!(output.status.success());
    let decoded = output.stdout;
    assert_eq!(&decoded[..payload.len()], &payload[..]);
    // The padding is 0x90, exactly as the contract states.
    assert!(decoded[payload.len()..].iter().all(|b| *b == 0x90));
}

#[test]
#[ignore = "lab test: needs a C compiler"]
fn lab_chainxor_roundtrip_against_an_independent_c_decoder() {
    let dir = tempfile::tempdir().unwrap();
    let decoder = compile_decoder(dir.path(), "chainxor_decode", CHAINXOR_DECODER);
    let payload = shellcode();
    let encoder =
        ChainXorEncoder::for_badchars(&payload, &[0x00]).expect("a seed without badchars");
    let framed = encoder.encode(&payload);
    let blob = dir.path().join("framed.bin");
    std::fs::write(&blob, &framed).unwrap();

    let output = Command::new(&decoder)
        .arg(&blob)
        .output()
        .expect("run the decoder");
    assert!(output.status.success());
    assert_eq!(output.stdout, payload);
}
