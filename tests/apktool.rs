use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::json;
use tempfile::TempDir;
use thetustrat::apk::{self, KeystoreRef, Via};
use thetustrat::config::{Config, RunContext};
use thetustrat::error::FatratError;
use thetustrat::spec::{PayloadSpec, RouteId};
use thetustrat::verify::ArtifactKind;

const RELEASE_DIGEST: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const DEBUG_DIGEST: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
const OTHER_DIGEST: &str = "9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8";
const PACKAGE: &str = "com.lab.target";
const PAYLOAD: &[u8] = b"PK\x03\x04payload-jar-bytes";

struct Home {
    _dir: TempDir,
    path: PathBuf,
}

impl Home {
    fn new() -> Home {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        fs::write(path.join("config.toml"), "system_paths = false\n").unwrap();
        let home = Home { _dir: dir, path };
        home.install_stubs();
        home
    }

    fn stub(&self, tool: &str, body: &str) {
        self.stub_at(&format!("tools/{tool}/bin/{tool}"), body);
    }

    fn stub_at(&self, rel: &str, body: &str) {
        let bin = self.path.join(rel);
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path.join(name)).unwrap_or_default()
    }

    /// The stubs answer like the real tools: apktool decodes and rebuilds,
    /// msfvenom writes the payload and apksigner signs the result.
    fn install_stubs(&self) {
        let home = self.path.display().to_string();
        fs::write(self.path.join("payload.jar"), PAYLOAD).unwrap();
        let rebuilt = zip(&[
            ("assets/payload/android_apk_raw.jar", PAYLOAD),
            ("classes.dex", b"dex-bytes"),
        ]);
        fs::write(self.path.join("rebuilt.apk"), rebuilt).unwrap();

        self.stub(
            "apktool",
            &format!(
                r#"mode="$1"
shift
first="$1"
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
if [ "$mode" = "d" ] && [ -f '{home}/fail-decode' ]; then
  echo "apktool: cannot decode the archive" >&2
  exit 1
fi
if [ "$mode" = "b" ] && [ -f '{home}/fail-build' ]; then
  echo "apktool: build failed" >&2
  exit 1
fi
if [ "$mode" = "d" ]; then
  /bin/mkdir -p "$out/assets"
  /bin/cat > "$out/AndroidManifest.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}" android:versionCode="1" android:versionName="1.0">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
</manifest>
XML
  /bin/cat > "$out/apktool.yml" <<'YML'
!!brut.androlib.meta.MetaInfo
apkFileName: target.apk
doNotCompress:
- arsc
sdkInfo:
  minSdkVersion: '24'
  targetSdkVersion: '34'
YML
  exit 0
fi
if [ "$mode" = "b" ]; then
  /bin/cp "$first/apktool.yml" '{home}/apktool-yml.txt'
  /bin/cp '{home}/rebuilt.apk' "$out"
  exit 0
fi
exit 1"#,
                home = home,
                package = PACKAGE,
            ),
        );
        self.stub(
            "msfvenom",
            &format!(
                r#"out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
/bin/cp '{home}/payload.jar' "$out""#,
                home = home,
            ),
        );
        self.stub(
            "apksigner",
            &format!(
                r#"printf '%s\n' "$@" >> '{home}/apksigner-argv.txt'
if [ "$1" = "sign" ]; then
  out=""
  prev=""
  for a in "$@"; do
    if [ "$prev" = "--out" ]; then out="$a"; fi
    prev="$a"
  done
  /bin/cp '{home}/rebuilt.apk' "$out"
  exit 0
fi
printf 'Verifies\nVerified using v1 scheme (JAR signing): false\nVerified using v2 scheme (APK Signature Scheme v2): true\nVerified using v3 scheme (APK Signature Scheme v3): true\nSigner #1 certificate DN: CN=carrier\nSigner #1 certificate SHA-256 digest: {release}\n'"#,
                home = home,
                release = RELEASE_DIGEST,
            ),
        );
        self.stub(
            "zipalign",
            &format!(
                r#"printf '%s\n' "$@" >> '{home}/zipalign-argv.txt'
if [ "$1" = "-c" ]; then exit 0; fi
/bin/cp "$5" "$6""#,
                home = home,
            ),
        );
        self.stub(
            "aapt2",
            &format!(
                r#"printf '%s\n' "$@" >> '{home}/aapt2-argv.txt'
printf "package: name='{package}' versionCode='1' versionName='1.0'\nsdkVersion:'24'\ntargetSdkVersion:'34'\n""#,
                home = home,
                package = PACKAGE,
            ),
        );
        let release_keystore = self.path.join("carrier.jks");
        let debug_keystore = self.path.join("android/debug.keystore");
        fs::create_dir_all(debug_keystore.parent().unwrap()).unwrap();
        fs::write(&debug_keystore, b"stub-debug-keystore").unwrap();
        self.stub_at(
            "tools/java/bin/keytool",
            &format!(
                r#"printf '%s\n' "$@" >> '{home}/keytool-argv.txt'
case "$*" in
  *'{release}'*) printf 'SHA256: {release_colons}\n' ;;
  *'{debug}'*) printf 'SHA256: {debug_colons}\n' ;;
  *) printf 'SHA256: {other_colons}\n' ;;
esac"#,
                home = home,
                release = release_keystore.display(),
                debug = debug_keystore.display(),
                release_colons = colons(RELEASE_DIGEST),
                debug_colons = colons(DEBUG_DIGEST),
                other_colons = colons(OTHER_DIGEST),
            ),
        );
    }
}

fn colons(digest: &str) -> String {
    digest
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<String>>()
        .join(":")
}

fn context(home: &Home) -> RunContext {
    let config = Config::load(&home.path).unwrap();
    RunContext::new(&home.path, &config).unwrap()
}

fn keystore(home: &Home) -> KeystoreRef {
    let path = home.path.join("carrier.jks");
    fs::write(&path, b"stub-keystore").unwrap();
    KeystoreRef {
        path,
        alias: "carrier".into(),
        store_pass: "store-secret".into(),
        key_pass: "key-secret".into(),
    }
}

fn spec() -> PayloadSpec {
    PayloadSpec {
        route: RouteId::AndroidApkRaw,
        lhost: "10.0.0.5".parse().unwrap(),
        lport: 4444,
        encoder: None,
        out: None,
        injection: None,
        profile: None,
    }
}

/// A base APK: manifest and code, no splits.
fn base_apk(home: &Home) -> PathBuf {
    let path = home.path.join("target.apk");
    fs::write(
        &path,
        zip(&[
            ("AndroidManifest.xml", b"binary-manifest"),
            ("classes.dex", b"dex-bytes"),
        ]),
    )
    .unwrap();
    path
}

/// Builds a ZIP with stored entries: the verifier reads the archive by hand,
/// so the fixture has to be a real one.
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let size = data.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn sha256(data: &[u8]) -> String {
    thetustrat::apk::sha256_hex(data)
}

#[tokio::test]
async fn the_pipeline_publishes_a_signed_apk_with_the_payload_inside() {
    let home = Home::new();
    let ctx = context(&home);
    let input = base_apk(&home);

    let artifact = apk::build_apktool(&ctx, &spec(), keystore(&home), &input)
        .await
        .unwrap();

    assert_eq!(artifact.kind, ArtifactKind::Zip);
    assert_eq!(artifact.path, ctx.out_dir.join("target-apktool-signed.apk"));
    assert!(artifact.path.is_file());
    let published = fs::read(&artifact.path).unwrap();
    assert_eq!(
        artifact.sha256.as_deref(),
        Some(sha256(&published).as_str())
    );
    assert_eq!(artifact.bytes, Some(published.len() as u64));

    let json = artifact.to_inert_json();
    assert_eq!(json["artifact"]["inert"], json!(true));
    let note = json["artifact"]["note"].as_str().unwrap();
    assert!(note.contains("phase 2b"), "{note}");
    assert!(note.contains("nothing loads it"), "{note}");

    let apk = String::from_utf8_lossy(&published);
    assert!(apk.contains("assets/payload/android_apk_raw.jar"), "{apk}");
    let meta = home.read("apktool-yml.txt");
    assert!(meta.contains("- jar"), "{meta}");
}

#[tokio::test]
async fn the_passwords_never_reach_the_command_line() {
    let home = Home::new();
    let ctx = context(&home);
    let input = base_apk(&home);

    apk::build_apktool(&ctx, &spec(), keystore(&home), &input)
        .await
        .unwrap();

    let argv = home.read("apksigner-argv.txt");
    assert!(!argv.contains("store-secret"), "{argv}");
    assert!(!argv.contains("key-secret"), "{argv}");
    assert!(!argv.contains("pass:"), "{argv}");
    assert!(argv.contains("--ks-pass"), "{argv}");
    assert!(argv.contains("env:KS_PASS"), "{argv}");
    assert!(argv.contains("env:KEY_PASS"), "{argv}");

    let keytool_argv = home.read("keytool-argv.txt");
    assert!(!keytool_argv.contains("store-secret"), "{keytool_argv}");
    assert!(keytool_argv.contains("-storepass:env"), "{keytool_argv}");
}

#[tokio::test]
async fn a_decode_failure_reports_the_tool_output() {
    let home = Home::new();
    let ctx = context(&home);
    let input = base_apk(&home);
    fs::write(home.path.join("fail-decode"), b"go").unwrap();

    let err = apk::build_apktool(&ctx, &spec(), keystore(&home), &input)
        .await
        .unwrap_err();

    match err {
        FatratError::ToolFailed {
            ref tool,
            ref stderr_tail,
            ..
        } => {
            assert_eq!(tool, "apktool");
            assert!(
                stderr_tail.contains("cannot decode the archive"),
                "{stderr_tail}"
            );
        }
        other => panic!("expected a tool failure, got {other}"),
    }
}

#[tokio::test]
async fn a_rebuild_failure_reports_the_tool_output() {
    let home = Home::new();
    let ctx = context(&home);
    let input = base_apk(&home);
    fs::write(home.path.join("fail-build"), b"go").unwrap();

    let err = apk::build_apktool(&ctx, &spec(), keystore(&home), &input)
        .await
        .unwrap_err();

    match err {
        FatratError::ToolFailed {
            ref tool,
            ref stderr_tail,
            ..
        } => {
            assert_eq!(tool, "apktool");
            assert!(stderr_tail.contains("build failed"), "{stderr_tail}");
        }
        other => panic!("expected a tool failure, got {other}"),
    }
}

#[tokio::test]
async fn an_input_that_is_not_an_apk_is_rejected() {
    let home = Home::new();
    let ctx = context(&home);
    let input = home.path.join("not-an.apk");
    fs::write(&input, b"this is not an apk").unwrap();

    let err = apk::build_apktool(&ctx, &spec(), keystore(&home), &input)
        .await
        .unwrap_err();

    assert!(
        matches!(err, FatratError::VerificationFailed { .. }),
        "{err}"
    );
    assert!(err.to_string().contains("PK"), "{err}");
}

#[tokio::test]
async fn a_split_apk_is_rejected_with_an_actionable_hint() {
    let home = Home::new();
    let ctx = context(&home);
    let input = base_apk(&home);
    fs::write(
        home.path.join("split_config.arm64_v8a.apk"),
        zip(&[("resources.arsc", b"arsc")]),
    )
    .unwrap();

    let err = apk::build_apktool(&ctx, &spec(), keystore(&home), &input)
        .await
        .unwrap_err();

    match err {
        FatratError::Spec {
            ref field,
            ref reason,
            ..
        } => {
            assert_eq!(field, "/input");
            assert!(reason.contains("split"), "{reason}");
            assert!(reason.contains("split_config.arm64_v8a.apk"), "{reason}");
        }
        other => panic!("expected a spec error, got {other}"),
    }
}

#[tokio::test]
async fn the_route_requires_the_apk_to_inject_into() {
    let home = Home::new();
    let ctx = context(&home);

    let err = apk::build_carrier(&ctx, &spec(), Via::Apktool, keystore(&home))
        .await
        .unwrap_err();

    match err {
        FatratError::Spec {
            ref field,
            ref reason,
            ..
        } => {
            assert_eq!(field, "/input");
            assert!(reason.contains("--input <apk>"), "{reason}");
        }
        other => panic!("expected a spec error, got {other}"),
    }
}

#[tokio::test]
async fn the_input_apk_is_rejected_when_it_is_a_split_without_code() {
    let home = Home::new();
    let ctx = context(&home);
    let input = home.path.join("feature.apk");
    fs::write(
        &input,
        zip(&[
            ("AndroidManifest.xml", b"binary-manifest"),
            ("resources.arsc", b"arsc"),
        ]),
    )
    .unwrap();

    let err = apk::build_apktool(&ctx, &spec(), keystore(&home), &input)
        .await
        .unwrap_err();

    match err {
        FatratError::Spec { ref reason, .. } => {
            assert!(reason.contains("split"), "{reason}");
            assert!(reason.contains("classes.dex"), "{reason}");
        }
        other => panic!("expected a spec error, got {other}"),
    }
}

#[tokio::test]
async fn the_manifest_of_the_target_decides_the_package_and_the_sdk_levels() {
    let home = Home::new();
    let ctx = context(&home);
    let input = base_apk(&home);

    apk::build_apktool(&ctx, &spec(), keystore(&home), &input)
        .await
        .unwrap();

    let badging = home.read("aapt2-argv.txt");
    assert!(badging.contains("dump"), "{badging}");
    assert!(badging.contains("badging"), "{badging}");
    let align = home.read("zipalign-argv.txt");
    assert!(align.contains("-c"), "{align}");
    assert!(align.contains("-P"), "{align}");
    assert!(align.contains("16"), "{align}");
}

#[test]
fn the_payload_lands_in_the_assets_of_the_decoded_application() {
    let home = Home::new();
    let decoded = home.path.join("decoded");
    fs::create_dir_all(&decoded).unwrap();
    let payload = home.path.join("android_apk_raw.jar");
    fs::write(&payload, PAYLOAD).unwrap();

    let injected = thetustrat::apktool::inject(&decoded, &payload).unwrap();

    assert_eq!(injected, decoded.join("assets/payload/android_apk_raw.jar"));
    assert_eq!(fs::read(&injected).unwrap(), PAYLOAD);
}

#[test]
fn a_signed_input_keeps_its_signature_block_out_of_the_way() {
    let home = Home::new();
    let ctx = context(&home);
    let input = base_apk(&home);

    let info = thetustrat::apktool::validate_input(&ctx, &input).unwrap();

    assert_eq!(info.entries, 2);
    assert!(!info.signed_v2_or_v3);
}

#[test]
fn a_missing_input_is_a_spec_error() {
    let home = Home::new();
    let ctx = context(&home);
    let missing = home.path.join("nope.apk");

    let err = thetustrat::apktool::validate_input(&ctx, &missing).unwrap_err();

    assert!(matches!(err, FatratError::Spec { .. }), "{err}");
    assert!(err.to_string().contains("does not exist"), "{err}");
}

#[test]
fn the_apktool_tool_is_declared() {
    let tool = thetustrat::tools::find("apktool").unwrap();
    assert_eq!(tool.pinned_rel_path, "tools/apktool/bin/apktool");
    assert_eq!(tool.min_version.to_string(), "2.9.0");
}

#[test]
fn the_zipalign_and_apksigner_tools_are_reused() {
    for name in ["zipalign", "apksigner", "aapt2"] {
        assert!(thetustrat::tools::find(name).is_ok(), "{name}");
    }
    let _ = Path::new(".");
}
