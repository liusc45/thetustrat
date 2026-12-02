//! Atomic publish: stage beside the destination, then rename into place.

use std::path::Path;

use crate::error::FatratError;

pub fn publish(staged: &Path, final_path: &Path) -> Result<(), FatratError> {
    let parent = final_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    std::io::copy(&mut std::fs::File::open(staged)?, tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    tmp.persist(final_path)
        .map_err(|e| FatratError::Io(e.error))?;
    Ok(())
}
