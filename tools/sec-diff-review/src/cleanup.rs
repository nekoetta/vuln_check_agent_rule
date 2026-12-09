use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::error::AppResult;
use crate::fs_util::set_writable_recursive;

#[derive(Debug, Serialize)]
pub struct CleanupSummary {
    pub removed_source_dir: bool,
    pub work_dir: String,
}

/// Remove sensitive source copies (work_dir/source/{full,diff,context}) while
/// preserving audit artifacts (manifest, stage outputs, merged findings, reports).
pub fn run_cleanup(work_dir: &Path) -> AppResult<CleanupSummary> {
    let source_dir = work_dir.join("source");
    let removed = if source_dir.exists() {
        set_writable_recursive(&source_dir)?;
        fs::remove_dir_all(&source_dir)?;
        true
    } else {
        false
    };

    Ok(CleanupSummary {
        removed_source_dir: removed,
        work_dir: work_dir.display().to_string(),
    })
}
