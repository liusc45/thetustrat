//! Post-conditions of an APK: signing and the checks that every published
//! carrier has to pass. Shared by the Flutter carrier and the apktool route.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::apk::KeystoreRef;
use crate::config::RunContext;
use crate::error::{redact, FatratError};
use crate::exec;
use crate::flutter;
use crate::tools;

pub async fn sign_apk(
    ctx: &RunContext,
    apk: &Path,
    keystore: &KeystoreRef,
) -> Result<(PathBuf, Vec<String>), FatratError> {
    sign_apk_min(ctx, apk, keystore, flutter::MIN_SDK).await
}

/// Signs with the minimum SDK of the application: apksigner drops the v1
/// signature when it is told that the application never runs below 24.
pub async fn sign_apk_min(
    ctx: &RunContext,
    apk: &Path,
    keystore: &KeystoreRef,
    min_sdk: u32,
) -> Result<(PathBuf, Vec<String>), FatratError> {
    let tool = tools::find("apksigner")?;
    let bin = tool.resolve(ctx)?;
    let out = ctx.tempdir.path().join("signed.apk");
    let mut args = vec![OsString::from("sign")];
    args.extend(flags(&[
        ("--ks", &keystore.path.display().to_string()),
        ("--ks-key-alias", &keystore.alias),
        ("--ks-pass", "env:KS_PASS"),
        ("--key-pass", "env:KEY_PASS"),
        ("--v2-signing-enabled", "true"),
        ("--v3-signing-enabled", "true"),
        ("--min-sdk-version", &min_sdk.to_string()),
        ("--out", &out.display().to_string()),
    ]));
    args.push(apk.into());
    let secrets = [
        ("KS_PASS", keystore.store_pass.as_str()),
        ("KEY_PASS", keystore.key_pass.as_str()),
    ];
    flutter::run_wrapped(ctx, tool, &bin, &secrets, None, &args).await?;
    let argv = std::iter::once(bin.into_os_string())
        .chain(args.iter().cloned())
        .map(|arg| redact(&arg.to_string_lossy()))
        .collect();
    Ok((out, argv))
}

pub async fn check_signature(
    ctx: &RunContext,
    apk: &Path,
    keystore: &KeystoreRef,
) -> Result<(), FatratError> {
    let tool = tools::find("apksigner")?;
    let bin = tool.resolve(ctx)?;
    let mut args = flags(&[("verify", ""), ("--verbose", ""), ("--print-certs", "")]);
    args.push(apk.into());
    let out = flutter::run_wrapped(ctx, tool, &bin, &[], None, &args).await?;
    let text = text_of(&out);
    for scheme in ["v2", "v3"] {
        let needle = format!("Verified using {scheme} scheme");
        let signed = text
            .lines()
            .any(|l| l.contains(&needle) && l.trim_end().ends_with(": true"));
        if !signed {
            return Err(mismatch(
                apk,
                format!("apksigner verify: {scheme} scheme true"),
                "not reported".into(),
            ));
        }
    }
    let signer = fingerprint(&text, "Signer #1 certificate SHA-256 digest:")
        .ok_or_else(|| mismatch(apk, "signer SHA-256 digest".into(), "not reported".into()))?;
    let expected = keytool_digest(
        ctx,
        &keystore.path,
        &keystore.alias,
        Some(&keystore.store_pass),
    )
    .await?;
    if signer != expected {
        return Err(mismatch(apk, format!("signer digest {expected}"), signer));
    }
    let debug = debug_digest(ctx).await;
    if debug.as_deref() == Some(signer.as_str()) {
        return Err(mismatch(
            apk,
            "a release certificate that is not the Android debug key".into(),
            signer,
        ));
    }
    Ok(())
}

pub async fn check_alignment(ctx: &RunContext, apk: &Path) -> Result<(), FatratError> {
    let tool = tools::find("zipalign")?;
    let mut args = flags(&[("-c", ""), ("-P", "16"), ("-v", ""), ("4", "")]);
    args.push(apk.into());
    exec::run(ctx, tool, &args).await?.checked()?;
    Ok(())
}

pub async fn check_badging(ctx: &RunContext, apk: &Path, package: &str) -> Result<(), FatratError> {
    check_badging_sdk(
        ctx,
        apk,
        package,
        Some(flutter::MIN_SDK),
        Some(flutter::TARGET_SDK),
    )
    .await
}

/// The injected APK keeps the SDK levels of the original application, so they
/// are parameters instead of the Flutter constants.
pub async fn check_badging_sdk(
    ctx: &RunContext,
    apk: &Path,
    package: &str,
    min_sdk: Option<u32>,
    target_sdk: Option<u32>,
) -> Result<(), FatratError> {
    let tool = tools::find("aapt2")?;
    let mut args = flags(&[("dump", ""), ("badging", "")]);
    args.push(apk.into());
    let out = exec::run(ctx, tool, &args).await?.checked()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut expected = vec![(
        format!("package: name='{package}'"),
        format!("package {package}"),
    )];
    if let Some(min) = min_sdk {
        expected.push((
            format!("sdkVersion:'{min}'"),
            format!("minSdkVersion {min}"),
        ));
    }
    if let Some(target) = target_sdk {
        expected.push((
            format!("targetSdkVersion:'{target}'"),
            format!("targetSdkVersion {target}"),
        ));
    }
    for (needle, expected) in expected {
        if !text.contains(&needle) {
            return Err(mismatch(apk, expected, "not reported".into()));
        }
    }
    Ok(())
}

pub fn check_payload(apk: &Path, payload: &Path) -> Result<(), FatratError> {
    let name = payload
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| FatratError::Tool("payload jar has no file name".into()))?;
    let wanted = format!("{}/{}", flutter::PAYLOAD_ASSET_DIR, name);
    let data = std::fs::read(apk)?;
    let (method, bytes) = zip_stored(&data, &wanted)
        .ok_or_else(|| mismatch(apk, format!("embedded asset {wanted}"), "absent".into()))?;
    if method != 0 {
        return Err(mismatch(
            apk,
            format!("{wanted} stored uncompressed"),
            format!("compression method {method}"),
        ));
    }
    let expected = sha256_hex(&std::fs::read(payload)?);
    let found = sha256_hex(bytes);
    if expected != found {
        return Err(mismatch(apk, format!("payload sha256 {expected}"), found));
    }
    Ok(())
}

pub async fn keytool_digest(
    ctx: &RunContext,
    keystore: &Path,
    alias: &str,
    pass: Option<&str>,
) -> Result<String, FatratError> {
    let tool = tools::find("keytool")?;
    let bin = tool.resolve(ctx)?;
    let mut args = flags(&[
        ("-list", ""),
        ("-v", ""),
        ("-keystore", &keystore.display().to_string()),
        ("-alias", alias),
    ]);
    let secrets: Vec<(&str, &str)> = match pass {
        Some(secret) => {
            args.extend(flags(&[("-storepass:env", "KS_PASS")]));
            vec![("KS_PASS", secret)]
        }
        None => {
            args.extend(flags(&[("-storepass", flutter::DEBUG_KEY_STORE_PASS)]));
            Vec::new()
        }
    };

    let out = flutter::run_wrapped(ctx, tool, &bin, &secrets, None, &args).await?;
    let text = text_of(&out);
    fingerprint(&text, "SHA256:").ok_or_else(|| {
        FatratError::Tool(format!(
            "keytool: no SHA256 fingerprint for {}",
            keystore.display()
        ))
    })
}

/// The debug key is generated per machine, so its digest is read from the local
/// debug keystore instead of being hardcoded.
async fn debug_digest(ctx: &RunContext) -> Option<String> {
    let mut candidates = vec![ctx.thetustrat_home.join("android/debug.keystore")];
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".android/debug.keystore"));
    }
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        let digest = keytool_digest(ctx, &candidate, flutter::DEBUG_KEY_ALIAS, None).await;
        if let Ok(digest) = digest {
            return Some(digest);
        }
    }
    None
}

fn mismatch(apk: &Path, expected: String, found: String) -> FatratError {
    FatratError::VerificationFailed {
        artifact: apk.display().to_string(),
        expected,
        found,
    }
}

pub fn fingerprint(text: &str, prefix: &str) -> Option<String> {
    text.lines().find_map(|line| {
        line.trim()
            .strip_prefix(prefix)
            .map(|value| value.trim().replace(':', "").to_ascii_lowercase())
    })
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn flags(items: &[(&str, &str)]) -> Vec<OsString> {
    items
        .iter()
        .flat_map(|(flag, value)| {
            Some(OsString::from(*flag))
                .into_iter()
                .chain((!value.is_empty()).then(|| OsString::from(*value)))
        })
        .collect()
}

fn text_of(out: &crate::exec::ExecOutput) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Finds a stored ZIP entry by scanning the local file headers: no `zip` crate is
/// available and the payload asset is stored uncompressed, so the entry bytes can
/// be hashed without inflating them.
fn zip_stored<'a>(data: &'a [u8], name: &str) -> Option<(u16, &'a [u8])> {
    let mut at = 0usize;
    while let Some(offset) = data
        .get(at..)?
        .windows(4)
        .position(|window| window == b"PK\x03\x04")
        .map(|found| found + at)
    {
        at = offset + 4;
        let name_len =
            u16::from_le_bytes(data.get(offset + 26..offset + 28)?.try_into().ok()?) as usize;
        let extra_len =
            u16::from_le_bytes(data.get(offset + 28..offset + 30)?.try_into().ok()?) as usize;
        // Every offset is attacker-controlled: checked arithmetic, never a wrapping slice.
        let header_end = offset.checked_add(30)?;
        let name_end = header_end.checked_add(name_len)?;
        let entry = data.get(header_end..name_end)?;
        if entry != name.as_bytes() {
            continue;
        }
        let method = u16::from_le_bytes(data.get(offset + 8..offset + 10)?.try_into().ok()?);
        let size =
            u32::from_le_bytes(data.get(offset + 18..offset + 22)?.try_into().ok()?) as usize;
        let start = name_end.checked_add(extra_len)?;
        let end = start.checked_add(size)?;
        return Some((method, data.get(start..end)?));
    }
    None
}
