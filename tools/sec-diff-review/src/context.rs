use std::fs;
use std::path::Path;

use encoding_rs::Encoding;
use serde::Serialize;

use crate::config::ReviewConfig;
use crate::error::{AppError, AppResult, log_stderr};
use crate::fs_util::{
    atomic_write_bytes, atomic_write_json, safe_join, set_readonly_recursive,
    set_writable_recursive,
};
use crate::git;
use crate::model::{Manifest, RunState, StageStatus};
use crate::prepare::decode_and_normalize;

#[derive(Debug, Serialize)]
pub struct ContextSummary {
    pub exported_files: usize,
    pub skipped_files: usize,
    pub context_root: String,
}

/// Execute stage 3: export configured context directories from the fixed release revision
/// as UTF-8 / LF normalized read-only copies.
pub fn run_context(
    config: &ReviewConfig,
    repo: &Path,
    work_dir: &Path,
) -> AppResult<ContextSummary> {
    let manifest_path = work_dir.join("manifest.json");
    let manifest: Manifest = serde_json::from_slice(&fs::read(&manifest_path).map_err(|err| {
        AppError::Manifest(format!(
            "failed to read manifest '{}': {err}",
            manifest_path.display()
        ))
    })?)?;

    let encoding = Encoding::for_label(config.repository.encoding.as_bytes()).ok_or_else(|| {
        AppError::Config(format!(
            "unsupported encoding '{}'",
            config.repository.encoding
        ))
    })?;
    let excludes = config.build_exclude_matcher()?;

    let context_root = work_dir.join("source").join("context");
    if context_root.exists() {
        set_writable_recursive(&context_root)?;
        fs::remove_dir_all(&context_root)?;
    }
    fs::create_dir_all(&context_root)?;

    let mut exported_files = 0usize;
    let mut skipped_files = 0usize;

    for dir in &config.scope.context_dirs {
        let paths = match git::list_tree_files(repo, &manifest.revisions.release_sha, dir) {
            Ok(paths) => paths,
            Err(err) => {
                log_stderr(
                    "Warning",
                    &format!("Context directory '{dir}' could not be listed: {err}"),
                );
                continue;
            }
        };

        for rel_path in paths {
            if excludes.matching_reason(&rel_path).is_some() || !config.matches_extension(&rel_path)
            {
                skipped_files += 1;
                continue;
            }

            let bytes = match git::show_blob(repo, &manifest.revisions.release_sha, &rel_path) {
                Ok(b) => b,
                Err(err) => {
                    log_stderr(
                        "Warning",
                        &format!("Failed to read context blob '{rel_path}': {err}"),
                    );
                    skipped_files += 1;
                    continue;
                }
            };

            let normalized = match decode_and_normalize(&bytes, encoding) {
                Ok(text) => text,
                Err(_) => {
                    skipped_files += 1;
                    continue;
                }
            };

            let dest = safe_join(&context_root, &rel_path)?;
            atomic_write_bytes(&dest, normalized.as_bytes())?;
            exported_files += 1;
        }
    }

    set_readonly_recursive(&context_root)?;

    let state_path = work_dir.join("state.json");
    if state_path.exists() {
        let mut state: RunState = serde_json::from_slice(&fs::read(&state_path)?)?;
        state.stage_context = StageStatus::Completed;
        atomic_write_json(&state_path, &state)?;
    }

    Ok(ContextSummary {
        exported_files,
        skipped_files,
        context_root: context_root.display().to_string(),
    })
}
