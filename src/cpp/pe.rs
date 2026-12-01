use std::path::Path;

use crate::error::FatratError;

use super::Target;

pub fn pe_ids(data: &[u8]) -> Option<(u16, u16)> {
    let off = usize::try_from(u32::from_le_bytes(data.get(0x3c..0x40)?.try_into().ok()?)).ok()?;
    if data.get(off..off + 4)? != b"PE\0\0" {
        return None;
    }
    let u16_at = |at| Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?));
    Some((u16_at(off + 4)?, u16_at(off + 24)?))
}

pub fn check(data: &[u8], target: Target, artifact: &Path) -> Result<(), FatratError> {
    let (machine, magic) = target.pe_ids();
    let found = match pe_ids(data) {
        Some(ids) if ids == (machine, magic) => return Ok(()),
        Some((machine, magic)) => format!("Machine 0x{machine:04x} / Magic 0x{magic:x}"),
        None => "truncated COFF or optional header".into(),
    };
    Err(FatratError::VerificationFailed {
        artifact: artifact.display().to_string(),
        expected: format!(
            "Machine 0x{machine:04x} / Magic 0x{magic:x} for {}",
            target.name()
        ),
        found,
    })
}
