use std::fmt;
use std::path::{Path, PathBuf};

use crate::config::RunContext;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::FatratError;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum ArtifactKind {
    Pe,
    Elf,
    Zip,
    MachO,
    Text,
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Pe => "PE",
            Self::Elf => "ELF",
            Self::Zip => "ZIP",
            Self::MachO => "Mach-O",
            Self::Text => "Text",
        };
        f.write_str(name)
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Verified {
    pub bytes: u64,
    pub sha256: String,
}

impl ArtifactKind {
    fn expected(self) -> &'static str {
        match self {
            Self::Pe => "MZ header with PE\\0\\0 at e_lfanew",
            Self::Elf => "\\x7fELF magic",
            Self::Zip => "PK\\x03\\x04 magic",
            Self::MachO => "Mach-O magic (cf fa ed fe, ce fa ed fe, fe ed fa cf, fe ed fa ce)",
            Self::Text => "non-empty text",
        }
    }

    fn matches(self, data: &[u8]) -> bool {
        match self {
            Self::Text => !data.is_empty(),
            Self::Elf => data.starts_with(b"\x7fELF"),
            Self::Zip => data.starts_with(b"PK\x03\x04"),
            Self::MachO => {
                data.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
                    || data.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
                    || data.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
                    || data.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
            }
            Self::Pe => {
                data.starts_with(b"MZ")
                    && e_lfanew(data).is_some_and(|off| data.get(off..off + 4) == Some(b"PE\0\0"))
            }
        }
    }
}

fn e_lfanew(data: &[u8]) -> Option<usize> {
    let raw = data.get(0x3c..0x40)?;
    u32::from_le_bytes(raw.try_into().ok()?).try_into().ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn head_hex(data: &[u8]) -> String {
    if data.is_empty() {
        return "empty".into();
    }
    format!(
        "{} (first {} bytes)",
        hex(&data[..data.len().min(8)]),
        data.len().min(8)
    )
}

pub fn verify_bytes(data: &[u8], kind: ArtifactKind) -> Result<Verified, FatratError> {
    let fail = |expected: &str, found: String| FatratError::VerificationFailed {
        artifact: String::new(),
        expected: expected.into(),
        found,
    };
    if data.is_empty() {
        return Err(fail("len > 0", "0 bytes".into()));
    }
    if !kind.matches(data) {
        return Err(fail(kind.expected(), head_hex(data)));
    }
    Ok(Verified {
        bytes: data.len() as u64,
        sha256: hex(&Sha256::digest(data)),
    })
}

pub fn verify_artifact(path: &Path, kind: ArtifactKind) -> Result<Verified, FatratError> {
    use std::io::Read;
    let artifact = path.display().to_string();
    let fail = |expected: &str, found: String| FatratError::VerificationFailed {
        artifact: artifact.clone(),
        expected: expected.into(),
        found,
    };
    let mut file = std::fs::File::open(path).map_err(|_| fail("file exists", "missing".into()))?;
    let mut hasher = Sha256::new();
    let mut head = Vec::with_capacity(4096);
    let mut buf = [0u8; 64 * 1024];
    let mut bytes = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(FatratError::Io)?;
        if n == 0 {
            break;
        }
        if head.len() < 4096 {
            let take = (4096 - head.len()).min(n);
            head.extend_from_slice(&buf[..take]);
        }
        hasher.update(&buf[..n]);
        bytes += n as u64;
    }
    if bytes == 0 {
        return Err(fail("len > 0", "0 bytes".into()));
    }
    let ok = match kind {
        ArtifactKind::Pe => {
            ArtifactKind::Pe.matches(&head) || pe_magic_stream(path).unwrap_or(false)
        }
        _ => kind.matches(&head),
    };
    if !ok {
        return Err(fail(kind.expected(), head_hex(&head)));
    }
    Ok(Verified {
        bytes,
        sha256: hex(&hasher.finalize()),
    })
}

fn pe_magic_stream(path: &Path) -> Result<bool, FatratError> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)?;
    let mut mz = [0u8; 2];
    if file.read(&mut mz)? != 2 || &mz != b"MZ" {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(0x3c))?;
    let mut raw = [0u8; 4];
    if file.read(&mut raw)? != 4 {
        return Ok(false);
    }
    let off = u32::from_le_bytes(raw) as u64;
    file.seek(SeekFrom::Start(off))?;
    let mut sig = [0u8; 4];
    Ok(file.read(&mut sig)? == 4 && &sig == b"PE\0\0")
}

/// Verifies a staged artifact; on failure keeps a copy under `output/failures/` so the
/// most expensive bugs to diagnose do not disappear with the run's tempdir.
pub fn verify_or_retain(
    ctx: &RunContext,
    staged: &Path,
    kind: ArtifactKind,
) -> Result<Verified, FatratError> {
    match verify_artifact(staged, kind) {
        Ok(verified) => Ok(verified),
        Err(err) => {
            if let Some(path) = retain_failed(ctx, staged) {
                tracing::debug!(path = %path.display(), "failed artifact retained for diagnosis");
            }
            Err(err)
        }
    }
}

fn retain_failed(ctx: &RunContext, staged: &Path) -> Option<PathBuf> {
    if !staged.is_file() {
        return None;
    }
    let dir = ctx.out_dir.join("failures");
    std::fs::create_dir_all(&dir).ok()?;
    let name = staged.file_name()?.to_string_lossy();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let dest = dir.join(format!("{stamp}-{name}"));
    std::fs::copy(staged, &dest).ok().map(|_| dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(name: &str, data: &[u8], kind: ArtifactKind) -> Result<Verified, FatratError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        std::fs::write(&path, data).unwrap();
        verify_artifact(&path, kind)
    }

    fn pe() -> Vec<u8> {
        let mut data = vec![0u8; 0x40];
        data[..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        data.extend_from_slice(b"PE\0\0");
        data
    }

    #[test]
    fn accepts_matching_magic_per_kind() {
        assert_eq!(check("a.exe", &pe(), ArtifactKind::Pe).unwrap().bytes, 68);
        check("a.elf", b"\x7fELF\x02\x01\x01", ArtifactKind::Elf).unwrap();
        check("a.zip", b"PK\x03\x04rest", ArtifactKind::Zip).unwrap();
        check("a.jar", b"PK\x03\x04rest", ArtifactKind::Zip).unwrap();
        check("a.dylib", b"\xcf\xfa\xed\xfe\x0c", ArtifactKind::MachO).unwrap();
        check("a.dylib", b"\xfe\xed\xfa\xcf\x0c", ArtifactKind::MachO).unwrap();
        check("a.php", b"<?php echo 1;", ArtifactKind::Text).unwrap();
    }

    #[test]
    fn rejects_missing_empty_and_wrong_magic() {
        let dir = tempfile::tempdir().unwrap();
        let err = verify_artifact(&dir.path().join("nope"), ArtifactKind::Pe).unwrap_err();
        assert!(
            matches!(err, FatratError::VerificationFailed { ref found, .. } if found == "missing")
        );

        let err = check("empty", b"", ArtifactKind::Text).unwrap_err();
        assert!(err.to_string().contains("len > 0"), "{err}");

        let err = check("elf", b"\x7fELF", ArtifactKind::Pe).unwrap_err();
        assert!(err.to_string().contains("MZ"), "{err}");
        assert!(err.to_string().contains("7f454c46"), "{err}");

        let mut data = b"MZ".to_vec();
        data.extend(std::iter::repeat_n(0, 0x100));
        assert!(check("mz-only", &data, ArtifactKind::Pe).is_err());
        assert!(check("fat", b"\xca\xfe\xba\xbe", ArtifactKind::MachO).is_err());
        assert!(check("zip", b"PK\x05\x06", ArtifactKind::Zip).is_err());
    }

    #[test]
    fn sha256_is_of_the_whole_file() {
        let verified = check("t", b"abc", ArtifactKind::Text).unwrap();
        assert_eq!(
            verified.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(verified.bytes, 3);
    }
}
