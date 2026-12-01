use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use thetustrat::apk::{self, Via};
use thetustrat::config::{Config, RunContext};
use thetustrat::error::FatratError;
use thetustrat::flutter::{self, Abi, CarrierSpec, KeystoreRef};
use thetustrat::spec::{PayloadSpec, RouteId};
use thetustrat::verify::ArtifactKind;

const RELEASE_DIGEST: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const DEBUG_DIGEST: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
const OTHER_DIGEST: &str = "9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8";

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
        home.stub(
            "flutter",
            &format!(
                r#"printf '%s\n' "$@" > '{home}/flutter-argv.txt'"#,
                home = home.path.display()
            ),
        );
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

fn payload(home: &Home) -> PathBuf {
    let path = home.path.join("android_apk_raw.jar");
    fs::write(&path, b"PK\x03\x04payload-jar-bytes").unwrap();
    path
}

fn carrier_spec(home: &Home) -> CarrierSpec {
    CarrierSpec {
        project_name: "carrier".into(),
        org: "com.lab".into(),
        package: "com.lab.carrier".into(),
        abi: Abi::Arm64V8a,
        keystore: keystore(home),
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

fn fake_apk(home: &Home, payload: &[u8]) -> PathBuf {
    let path = home.path.join("fake.apk");
    let data = zip(&[
        ("assets/payload/android_apk_raw.jar", payload),
        ("classes.dex", b"dex-bytes"),
    ]);
    fs::write(&path, data).unwrap();
    path
}

/// Builds a ZIP with stored entries: the verifier reads the central directory
/// by hand, so the fixture has to be a real archive.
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

fn install_stubs(home: &Home, apk: &Path, signer: &str, release: &str, debug: &str) {
    let home_path = home.path.display().to_string();
    home.stub(
        "flutter",
        &format!(
            r#"printf '%s\n' "$@" > '{home_path}/flutter-argv.txt'
/bin/mkdir -p build/app/outputs/flutter-apk
/bin/cp '{apk}' build/app/outputs/flutter-apk/app-arm64-v8a-release.apk"#,
            apk = apk.display(),
        ),
    );
    home.stub(
        "apksigner",
        &format!(
            r#"printf '%s\n' "$@" >> '{home_path}/apksigner-argv.txt'
if [ "$1" = "sign" ]; then
  out=""
  prev=""
  for a in "$@"; do
    if [ "$prev" = "--out" ]; then out="$a"; fi
    prev="$a"
  done
  /bin/cp '{apk}' "$out"
  exit 0
fi
printf 'Verifies\nVerified using v1 scheme (JAR signing): false\nVerified using v2 scheme (APK Signature Scheme v2): true\nVerified using v3 scheme (APK Signature Scheme v3): true\nSigner #1 certificate DN: CN=carrier\nSigner #1 certificate SHA-256 digest: {signer}\n'"#,
            apk = apk.display(),
        ),
    );
    home.stub(
        "aapt2",
        &format!(
            r#"printf '%s\n' "$@" > '{home_path}/aapt2-argv.txt'
printf "package: name='com.lab.carrier' versionCode='1' versionName='1.0.0'\nsdkVersion:'24'\ntargetSdkVersion:'36'\n""#
        ),
    );
    home.stub(
        "zipalign",
        &format!(r#"printf '%s\n' "$@" > '{home_path}/zipalign-argv.txt'"#),
    );
    let release_keystore = home.path.join("carrier.jks");
    let debug_keystore = home.path.join("android/debug.keystore");
    fs::create_dir_all(debug_keystore.parent().unwrap()).unwrap();
    fs::write(&debug_keystore, b"stub-debug-keystore").unwrap();
    home.stub_at(
        "tools/java/bin/keytool",
        &format!(
            r#"printf '%s\n' "$@" >> '{home_path}/keytool-argv.txt'
case "$*" in
  *'{release}'*) printf 'SHA256: {release_colons}\n' ;;
  *'{debug}'*) printf 'SHA256: {debug_colons}\n' ;;
  *) printf 'SHA256: {other_colons}\n' ;;
esac"#,
            release = release_keystore.display(),
            debug = debug_keystore.display(),
            release_colons = colons(release),
            debug_colons = colons(debug),
            other_colons = colons(OTHER_DIGEST),
        ),
    );
}

#[test]
fn generate_project_materializes_the_carrier_and_patches_the_signing() {
    let home = Home::new();
    let ctx = context(&home);
    let payload = payload(&home);
    let spec = carrier_spec(&home);

    let project = flutter::generate_project(&ctx, &spec, &payload, ctx.tempdir.path()).unwrap();

    assert!(project.join("pubspec.yaml").is_file());
    assert!(project.join("lib/main.dart").is_file());
    assert!(project.join("android/app/build.gradle.kts").is_file());
    assert!(project
        .join("android/app/src/main/kotlin/com/lab/carrier/MainActivity.kt")
        .is_file());

    let gradle = fs::read_to_string(project.join("android/app/build.gradle.kts")).unwrap();
    assert!(!gradle.contains("signingConfigs.getByName(\"debug\")"));
    assert!(gradle.contains("signingConfigs.getByName(\"release\")"));
    assert!(gradle.contains("com.lab.carrier"));

    let properties = project.join("android/key.properties");
    let mode = fs::metadata(&properties).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let properties = fs::read_to_string(properties).unwrap();
    assert!(properties.contains("keyAlias=carrier"));
    assert!(properties.contains("storePassword=store-secret"));

    let asset = project.join("android/app/src/main/assets/payload/android_apk_raw.jar");
    assert_eq!(fs::read(asset).unwrap(), fs::read(&payload).unwrap());
}

#[test]
fn generate_project_refuses_names_that_could_break_out_of_the_template() {
    let home = Home::new();
    let ctx = context(&home);
    let mut spec = carrier_spec(&home);
    spec.project_name = "-evil".into();
    let err =
        flutter::generate_project(&ctx, &spec, &payload(&home), ctx.tempdir.path()).unwrap_err();
    assert!(matches!(err, FatratError::Spec { ref field, .. } if field == "/project_name"));
}

#[tokio::test]
async fn build_apk_runs_flutter_with_the_pinned_argv() {
    let home = Home::new();
    let ctx = context(&home);
    let apk = fake_apk(&home, &fs::read(payload(&home)).unwrap());
    install_stubs(&home, &apk, RELEASE_DIGEST, RELEASE_DIGEST, DEBUG_DIGEST);
    let project = flutter::generate_project(
        &ctx,
        &carrier_spec(&home),
        &payload(&home),
        ctx.tempdir.path(),
    )
    .unwrap();

    let built = flutter::build_apk(&ctx, &project).await.unwrap();

    assert_eq!(
        built,
        project.join("build/app/outputs/flutter-apk/app-arm64-v8a-release.apk")
    );
    let argv: Vec<String> = home
        .read("flutter-argv.txt")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(argv, ["build", "apk", "--release", "--split-per-abi"]);
}

#[tokio::test]
async fn sign_and_verify_publishes_the_apk_without_leaking_the_password() {
    let home = Home::new();
    let ctx = context(&home);
    let payload = payload(&home);
    let apk = fake_apk(&home, &fs::read(&payload).unwrap());
    install_stubs(&home, &apk, RELEASE_DIGEST, RELEASE_DIGEST, DEBUG_DIGEST);
    let keystore = keystore(&home);

    let artifact = flutter::sign_and_verify(&ctx, &apk, &keystore, &payload, "com.lab.carrier")
        .await
        .unwrap();

    assert_eq!(artifact.kind, ArtifactKind::Zip);
    assert_eq!(artifact.path, ctx.out_dir.join("fake.apk-signed.apk"));
    assert!(artifact.sha256.is_some());
    assert!(artifact.path.is_file());

    let argv = home.read("apksigner-argv.txt");
    assert!(!argv.contains("pass:"));
    assert!(!argv.contains("store-secret"));
    assert!(!argv.contains("key-secret"));
    assert!(argv.contains("--ks-pass"));
    assert!(argv.contains("env:KS_PASS"));
    assert!(argv.contains("env:KEY_PASS"));

    let keytool_argv = home.read("keytool-argv.txt");
    assert!(!keytool_argv.contains("store-secret"));
    assert!(keytool_argv.contains("-storepass:env"));
}

#[tokio::test]
async fn a_signer_equal_to_the_debug_key_is_rejected() {
    let home = Home::new();
    let ctx = context(&home);
    let payload = payload(&home);
    let apk = fake_apk(&home, &fs::read(&payload).unwrap());
    install_stubs(&home, &apk, DEBUG_DIGEST, DEBUG_DIGEST, DEBUG_DIGEST);

    let err = flutter::sign_and_verify(&ctx, &apk, &keystore(&home), &payload, "com.lab.carrier")
        .await
        .unwrap_err();

    assert!(
        matches!(err, FatratError::VerificationFailed { .. }),
        "{err}"
    );
    assert!(err.to_string().contains("debug key"), "{err}");
}

#[tokio::test]
async fn an_apk_without_the_payload_asset_is_rejected() {
    let home = Home::new();
    let ctx = context(&home);
    let payload = payload(&home);
    let apk = home.path.join("empty.apk");
    fs::write(&apk, zip(&[("classes.dex", b"dex-bytes")])).unwrap();
    install_stubs(&home, &apk, RELEASE_DIGEST, RELEASE_DIGEST, DEBUG_DIGEST);

    let err = flutter::sign_and_verify(&ctx, &apk, &keystore(&home), &payload, "com.lab.carrier")
        .await
        .unwrap_err();

    assert!(
        matches!(err, FatratError::VerificationFailed { .. }),
        "{err}"
    );
    assert!(err.to_string().contains("assets/payload"), "{err}");
}

#[tokio::test]
async fn the_apktool_route_requires_the_apk_to_inject_into() {
    let home = Home::new();
    let ctx = context(&home);
    let spec = PayloadSpec {
        route: RouteId::AndroidApkRaw,
        lhost: "10.0.0.5".parse().unwrap(),
        lport: 4444,
        encoder: None,
        out: None,
        injection: None,
        profile: None,
    };

    let err = apk::build_carrier(&ctx, &spec, Via::Apktool, keystore(&home))
        .await
        .unwrap_err();

    assert!(matches!(err, FatratError::Spec { .. }), "{err}");
    assert!(err.to_string().contains("--input <apk>"), "{err}");
}
