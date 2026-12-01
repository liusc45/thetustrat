mod common;

use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use serde_json::json;
use thetustrat::{
    apk::{self, KeystoreRef, Via},
    config::{Config, RunContext},
    doctor::{self, Fix},
    spec::{PayloadSpec, RouteId},
    tools::Tool,
};

fn keystore(path: &Path) -> KeystoreRef {
    KeystoreRef {
        path: path.into(),
        alias: "release".into(),
        store_pass: "store-secret".into(),
        key_pass: "key-secret".into(),
    }
}

#[test]
fn keystore_requires_absolute_paths_and_single_token_identifiers() {
    let valid = keystore(Path::new("/keys/lab.jks"));
    assert!(valid.validate().is_ok());
    assert!(keystore(Path::new("lab.jks")).validate().is_err());
    for ch in ['\r', '\n', '\0', ' '] {
        let mut ks = valid.clone();
        ks.path = format!("/keys/lab{ch}key.jks").into();
        assert!(ks.validate().is_err());
        ks = valid.clone();
        ks.alias.push(ch);
        assert!(ks.validate().is_err());
    }
    let debug = format!("{valid:?}");
    assert!(!debug.contains(&valid.store_pass) && !debug.contains(&valid.key_pass));
}

#[tokio::test]
async fn doctor_rejects_insecure_or_unpinned_downloads_before_network_access() {
    let home = common::home();
    let ctx = RunContext::new(&home.path, &Config::load(&home.path).unwrap()).unwrap();
    for (download, hint) in [
        (
            json!({"url": "http://example.invalid/bin", "sha256": "0".repeat(64)}),
            "https://",
        ),
        (
            json!({"url": "https://example.invalid/bin"}),
            "download.sha256",
        ),
        (
            json!({"url": "https://example.invalid/bin", "sha256": "invalid"}),
            "64 hex digits",
        ),
    ] {
        let tool: Tool = serde_json::from_value(json!({
            "name": "fixture", "min_version": "1.0", "pinned_rel_path": "tools/fixture/bin/tool",
            "system_paths": [], "version_args": [], "normal_secs": 1, "download": download,
        }))
        .unwrap();
        for dry_run in [true, false] {
            let result = doctor::fix(&ctx, std::slice::from_ref(&tool), dry_run).await;
            assert!(matches!(&result.fixes[0].fix, Fix::Failed {detail} if detail.contains(hint)));
            assert!(!home.path.join(&tool.pinned_rel_path).exists());
        }
    }
}

fn stub(home: &Path, relative: &str, body: &str) {
    let path = home.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn signing_cleans_private_files_on_success_and_on_tool_errors() {
    let home = common::home();
    let ctx = RunContext::new(&home.path, &Config::load(&home.path).unwrap()).unwrap();
    let payload = b"PK\x03\x04fixture";
    let asset = b"assets/payload/fixture.jar";
    let mut header = [0u8; 30];
    header[..4].copy_from_slice(b"PK\x03\x04");
    header[18..22].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    header[26..28].copy_from_slice(&(asset.len() as u16).to_le_bytes());
    fs::write(
        home.path.join("fixture.apk"),
        [&header[..], asset, payload].concat(),
    )
    .unwrap();
    fs::write(home.path.join("input"), payload).unwrap();
    home.stub(r#"/bin/cp "$HOME/input" fixture.jar"#);
    stub(
        &home.path,
        "tools/flutter/bin/flutter",
        r#"
test -n "$(/usr/bin/find android/key.properties -type f -perm 0600)"
test -n "$(/usr/bin/find "$TMPDIR/wrappers" -name 'flutter*.sh' -perm 0600)"
if [ -f "$HOME/fail-flutter" ]; then /bin/cat android/key.properties >&2; exit 7; fi
/bin/mkdir -p build/app/outputs/flutter-apk
/bin/cp "$HOME/fixture.apk" build/app/outputs/flutter-apk/app-arm64-v8a-release.apk"#,
    );
    stub(
        &home.path,
        "tools/apksigner/bin/apksigner",
        r#"
test -n "$(/usr/bin/find "$TMPDIR/wrappers" -name 'apksigner*.sh' -perm 0600)"
if [ "$1" = sign ]; then
    test -n "$KS_PASS" && test -n "$KEY_PASS"
    if [ -f "$HOME/fail-sign" ]; then echo "$KS_PASS $KEY_PASS" >&2; exit 7; fi
    while [ "$1" != --out ]; do shift; done
    /bin/cp "$HOME/fixture.apk" "$2"
else
    printf '%s\n' 'Verified using v2 scheme: true' 'Verified using v3 scheme: true' 'Signer #1 certificate SHA-256 digest: aa'
fi"#,
    );
    stub(
        &home.path,
        "tools/java/bin/keytool",
        r#"case "$*" in *debug.keystore*) echo 'SHA256: bb';; *) echo 'SHA256: aa';; esac"#,
    );
    stub(&home.path, "tools/zipalign/bin/zipalign", "exit 0");
    stub(
        &home.path,
        "tools/aapt2/bin/aapt2",
        r#"echo "package: name='com.lab.carrier' sdkVersion:'24' targetSdkVersion:'36'""#,
    );
    let spec = PayloadSpec {
        route: RouteId::AndroidApkRaw,
        lhost: "127.0.0.1".parse().unwrap(),
        lport: 1234,
        encoder: None,
        out: Some("fixture.jar".into()),
        injection: None,
        profile: None,
    };
    for failure in [None, Some("fail-flutter"), Some("fail-sign")] {
        if let Some(name) = failure {
            fs::write(home.path.join(name), []).unwrap();
        }
        let result = apk::build_carrier(
            &ctx,
            &spec,
            Via::Flutter,
            keystore(&home.path.join("test.jks")),
        )
        .await;
        if let Some(name) = failure {
            let error = result.unwrap_err().to_json();
            assert_eq!(error["exit"], 7, "{error}");
            assert!(!error.to_string().contains("secret"));
            fs::remove_file(home.path.join(name)).unwrap();
        } else {
            assert!(result.unwrap().path.exists());
        }
        assert!(!ctx
            .tempdir
            .path()
            .join("carrier/android/key.properties")
            .exists());
        assert_eq!(
            fs::read_dir(ctx.tempdir.path().join("wrappers"))
                .unwrap()
                .count(),
            0
        );
    }
}
