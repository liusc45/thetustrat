//! File pumper: grows a file to an exact target size by appending zero padding.
//! Pure std, no process spawning. Output is written to a sibling `.part` file
//! and renamed into place, so a failure never leaves a half-pumped artifact.

use std::{
    fmt,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

pub const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;

#[derive(Debug)]
pub enum PumpError {
    NotFound(PathBuf),
    NotAFile(PathBuf),
    TargetSmaller { input: u64, target: u64 },
    TargetTooLarge { target: u64, max: u64 },
    Io(PathBuf, io::Error),
}

impl fmt::Display for PumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(p) => write!(f, "input not found: {}", p.display()),
            Self::NotAFile(p) => write!(f, "input is not a regular file: {}", p.display()),
            Self::TargetSmaller { input, target } => {
                write!(f, "target size {target} is smaller than input size {input}")
            }
            Self::TargetTooLarge { target, max } => {
                write!(f, "target size {target} exceeds limit {max}")
            }
            Self::Io(p, e) => write!(f, "{e}: {}", p.display()),
        }
    }
}

impl std::error::Error for PumpError {}

#[derive(Debug, PartialEq, Eq)]
pub struct Pumped {
    pub path: PathBuf,
    pub bytes: u64,
}

/// Metadata-only preflight shared by `pump` and `--dry-run`: decides whether the
/// request is satisfiable without opening the input.
pub fn validate(input: &Path, target: u64, max: u64) -> Result<u64, PumpError> {
    let meta = fs::metadata(input).map_err(|_| PumpError::NotFound(input.to_path_buf()))?;
    if !meta.is_file() {
        return Err(PumpError::NotAFile(input.to_path_buf()));
    }
    let input_len = meta.len();
    if target < input_len {
        return Err(PumpError::TargetSmaller {
            input: input_len,
            target,
        });
    }
    if target > max {
        return Err(PumpError::TargetTooLarge { target, max });
    }
    Ok(input_len)
}

pub fn pump(input: &Path, target: u64, out: &Path, max: u64) -> Result<Pumped, PumpError> {
    let input_len = validate(input, target, max)?;

    let part = sibling_part(out);
    let result = write_pumped(input, &part, input_len, target);
    if let Err(e) = result {
        let _ = fs::remove_file(&part);
        return Err(e);
    }
    fs::rename(&part, out).map_err(|e| {
        let _ = fs::remove_file(&part);
        PumpError::Io(out.to_path_buf(), e)
    })?;
    Ok(Pumped {
        path: out.to_path_buf(),
        bytes: target,
    })
}

fn sibling_part(out: &Path) -> PathBuf {
    let mut name = out.file_name().unwrap_or_default().to_os_string();
    name.push(".part");
    out.with_file_name(name)
}

fn write_pumped(input: &Path, part: &Path, input_len: u64, target: u64) -> Result<(), PumpError> {
    fs::copy(input, part).map_err(|e| PumpError::Io(part.to_path_buf(), e))?;
    let mut file = OpenOptions::new()
        .append(true)
        .open(part)
        .map_err(|e| PumpError::Io(part.to_path_buf(), e))?;
    let zeros = vec![0u8; CHUNK];
    let mut remaining = target - input_len;
    while remaining > 0 {
        let n = remaining.min(CHUNK as u64) as usize;
        file.write_all(&zeros[..n])
            .map_err(|e| PumpError::Io(part.to_path_buf(), e))?;
        remaining -= n as u64;
    }
    file.sync_all()
        .map_err(|e| PumpError::Io(part.to_path_buf(), e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch(name: &str) -> PathBuf {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!(
            "thetustrat-pump-{}-{uniq}-{}",
            std::process::id(),
            name
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample(dir: &Path, len: usize) -> PathBuf {
        let p = dir.join("in.bin");
        fs::write(&p, vec![0x41u8; len]).unwrap();
        p
    }

    #[test]
    fn grows_to_exact_target() {
        let dir = scratch("exact");
        let input = sample(&dir, 100);
        let out = dir.join("out.bin");
        let pumped = pump(&input, 5000, &out, DEFAULT_MAX_BYTES).unwrap();
        assert_eq!(pumped.bytes, 5000);
        assert_eq!(fs::metadata(&out).unwrap().len(), 5000);
        let data = fs::read(&out).unwrap();
        assert!(data[..100].iter().all(|&b| b == 0x41));
        assert!(data[100..].iter().all(|&b| b == 0));
        assert!(!sibling_part(&out).exists());
    }

    #[test]
    fn target_equal_to_input_is_a_copy() {
        let dir = scratch("equal");
        let input = sample(&dir, 64);
        let out = dir.join("out.bin");
        pump(&input, 64, &out, DEFAULT_MAX_BYTES).unwrap();
        assert_eq!(fs::read(&input).unwrap(), fs::read(&out).unwrap());
    }

    #[test]
    fn spans_multiple_chunks() {
        let dir = scratch("chunks");
        let input = sample(&dir, 10);
        let out = dir.join("out.bin");
        let target = (CHUNK as u64) * 3 + 7;
        pump(&input, target, &out, DEFAULT_MAX_BYTES).unwrap();
        assert_eq!(fs::metadata(&out).unwrap().len(), target);
    }

    #[test]
    fn rejects_target_smaller_than_input() {
        let dir = scratch("smaller");
        let input = sample(&dir, 200);
        assert!(matches!(
            pump(&input, 199, &dir.join("o"), DEFAULT_MAX_BYTES),
            Err(PumpError::TargetSmaller { .. })
        ));
    }

    #[test]
    fn rejects_target_over_limit() {
        let dir = scratch("limit");
        let input = sample(&dir, 1);
        assert!(matches!(
            pump(&input, 1001, &dir.join("o"), 1000),
            Err(PumpError::TargetTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_missing_input_and_directory() {
        let dir = scratch("missing");
        assert!(matches!(
            pump(&dir.join("nope"), 10, &dir.join("o"), DEFAULT_MAX_BYTES),
            Err(PumpError::NotFound(_))
        ));
        assert!(matches!(
            pump(&dir, 10, &dir.join("o"), DEFAULT_MAX_BYTES),
            Err(PumpError::NotAFile(_))
        ));
    }

    #[test]
    fn writes_through_sibling_part_only_during_run() {
        let dir = scratch("part");
        let input = sample(&dir, 5);
        let out = dir.join("out.bin");
        assert_eq!(sibling_part(&out), dir.join("out.bin.part"));
        let _ = pump(&input, 20, &out, DEFAULT_MAX_BYTES);
        assert!(out.exists());
    }
}
