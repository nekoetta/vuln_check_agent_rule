use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chrono::Utc;
use encoding_rs::Encoding;

use crate::config::ReviewConfig;
use crate::error::{AppError, AppResult, EXIT_OK, EXIT_UNREADABLE_FILES, log_stderr};
use crate::fs_util::{atomic_write_bytes, atomic_write_json, ensure_private_dir, safe_join};
use crate::git;
use crate::model::{
    ChangeType, EstimateSummary, ExcludedFileEntry, Manifest, ManifestExecution, ManifestFiles,
    ManifestRepository, ManifestRevisions, ManifestStandards, RunState, SCHEMA_VERSION,
    StageStatus, TargetFileEntry, UnreadableFileEntry,
};

const BINARY_SNIFF_BYTES: usize = 8192;

pub struct PrepareOutcome {
    pub exit_code: u8,
    pub manifest: Manifest,
}

/// Execute stages 1 and 2: fix revisions, normalize release files and diffs,
/// exclude line-ending-only changes, and record unreadable files.
pub fn run_prepare(
    config: &ReviewConfig,
    repo: &Path,
    work_dir: &Path,
    base_ref: &str,
    release_ref: &str,
    run_id: Option<&str>,
) -> AppResult<PrepareOutcome> {
    if !config.repository.enabled {
        return Err(AppError::RepositoryDisabled);
    }

    let base_sha = git::resolve_commit(repo, base_ref)?;
    let release_sha = git::resolve_commit(repo, release_ref)?;

    ensure_private_dir(work_dir)?;
    let full_root = work_dir.join("source").join("full");
    let diff_root = work_dir.join("source").join("diff");
    if full_root.exists() {
        fs::remove_dir_all(&full_root)?;
    }
    if diff_root.exists() {
        fs::remove_dir_all(&diff_root)?;
    }
    fs::create_dir_all(&full_root)?;
    fs::create_dir_all(&diff_root)?;

    let encoding = Encoding::for_label(config.repository.encoding.as_bytes()).ok_or_else(|| {
        AppError::Config(format!(
            "unsupported encoding '{}'",
            config.repository.encoding
        ))
    })?;
    let excludes = config.build_exclude_matcher()?;

    let changed = git::list_changed_files(repo, &base_sha, &release_sha)?;

    let mut target_files = Vec::new();
    let mut excluded_files = Vec::new();
    let mut unreadable_files = Vec::new();

    for entry in changed {
        if let Some(reason) = excludes.matching_reason(&entry.path) {
            excluded_files.push(ExcludedFileEntry {
                path: entry.path,
                reason: reason.to_string(),
            });
            continue;
        }

        if !config.matches_extension(&entry.path) {
            excluded_files.push(ExcludedFileEntry {
                path: entry.path,
                reason: "Extension not in scope.include_extensions".to_string(),
            });
            continue;
        }

        let release_text = if entry.change_type != ChangeType::Deleted {
            match git::show_blob(repo, &release_sha, &entry.path)
                .and_then(|bytes| decode_and_normalize(&bytes, encoding))
            {
                Ok(text) => Some(text),
                Err(err) => {
                    log_stderr(
                        "Warning",
                        &format!("Unreadable release file '{}': {err}", entry.path),
                    );
                    unreadable_files.push(UnreadableFileEntry {
                        path: entry.path,
                        error: err.to_string(),
                    });
                    continue;
                }
            }
        } else {
            None
        };

        // Exclude files where only line endings changed after LF normalization.
        if entry.change_type == ChangeType::Modified
            && let Some(ref rel_norm) = release_text
            && let Ok(base_bytes) = git::show_blob(repo, &base_sha, &entry.path)
            && let Ok(base_norm) = decode_and_normalize(&base_bytes, encoding)
            && base_norm == *rel_norm
        {
            excluded_files.push(ExcludedFileEntry {
                path: entry.path,
                reason: "Line-ending only change".to_string(),
            });
            continue;
        }

        let raw_diff = match git::file_diff(repo, &base_sha, &release_sha, &entry.path) {
            Ok(bytes) => bytes,
            Err(err) => {
                log_stderr(
                    "Warning",
                    &format!("Failed to extract diff for '{}': {err}", entry.path),
                );
                unreadable_files.push(UnreadableFileEntry {
                    path: entry.path,
                    error: err.to_string(),
                });
                continue;
            }
        };

        let normalized_diff = match decode_and_normalize(&raw_diff, encoding) {
            Ok(text) => text,
            Err(err) => {
                log_stderr(
                    "Warning",
                    &format!("Unreadable diff for '{}': {err}", entry.path),
                );
                unreadable_files.push(UnreadableFileEntry {
                    path: entry.path,
                    error: err.to_string(),
                });
                continue;
            }
        };

        if let Some(text) = release_text {
            let dest_full = safe_join(&full_root, &entry.path)?;
            atomic_write_bytes(&dest_full, text.as_bytes())?;
        }

        let diff_rel = format!("{}.patch", entry.path);
        let dest_diff = safe_join(&diff_root, &diff_rel)?;
        atomic_write_bytes(&dest_diff, normalized_diff.as_bytes())?;

        let (added_lines, deleted_lines) = count_diff_lines(&normalized_diff);
        let diff_bytes = normalized_diff.len();

        target_files.push(TargetFileEntry {
            path: entry.path,
            change_type: entry.change_type,
            diff_bytes,
            added_lines,
            deleted_lines,
        });
    }

    let resolved_run_id = run_id
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("run-{}", Utc::now().format("%Y%m%dT%H%M%SZ")));

    let total_diff_lines: usize = target_files
        .iter()
        .map(|f| f.added_lines + f.deleted_lines)
        .sum();
    let total_diff_bytes: usize = target_files.iter().map(|f| f.diff_bytes).sum();

    let canonical_repo = fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: resolved_run_id.clone(),
        created_at: Utc::now().to_rfc3339(),
        repository: ManifestRepository {
            name: config.repository.name.clone(),
            stack: config.repository.stack.clone(),
            root_path: canonical_repo.display().to_string(),
        },
        revisions: ManifestRevisions {
            base_ref: base_ref.to_string(),
            base_sha,
            release_ref: release_ref.to_string(),
            release_sha,
        },
        standards: ManifestStandards {
            owasp_top10_version: config.standards.owasp_top10_version.clone(),
            cwe_version: config.standards.cwe_version.clone(),
            asvs_version: config.standards.asvs_version.clone(),
            severity_scale: config.standards.severity_scale.clone(),
        },
        execution: ManifestExecution {
            max_parallel_reviewers: config.execution.max_parallel_reviewers,
            max_parallel_verifiers: config.execution.max_parallel_verifiers,
            model_tier: config.execution.model_tier.clone(),
            data_egress_scope: config.execution.data_egress_scope.clone(),
        },
        files: ManifestFiles {
            target_files,
            excluded_files,
            unreadable_files,
        },
        batches: Vec::new(),
        estimate: EstimateSummary {
            target_file_count: 0,
            excluded_file_count: 0,
            unreadable_file_count: 0,
            total_diff_lines,
            total_diff_bytes,
            batch_count: 0,
            estimated_stage1_agents: 0,
            estimated_stage2_agents_max: 0,
        },
    };

    let mut manifest = manifest;
    manifest.estimate.target_file_count = manifest.files.target_files.len();
    manifest.estimate.excluded_file_count = manifest.files.excluded_files.len();
    manifest.estimate.unreadable_file_count = manifest.files.unreadable_files.len();

    atomic_write_json(&work_dir.join("manifest.json"), &manifest)?;

    let state = RunState {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: resolved_run_id,
        stage_prepare: StageStatus::Completed,
        stage_context: StageStatus::Pending,
        stage_split: StageStatus::Pending,
        stage1_batches: BTreeMap::new(),
        stage2_findings: BTreeMap::new(),
    };
    atomic_write_json(&work_dir.join("state.json"), &state)?;

    let exit_code = if manifest.files.unreadable_files.is_empty() {
        EXIT_OK
    } else {
        EXIT_UNREADABLE_FILES
    };

    Ok(PrepareOutcome {
        exit_code,
        manifest,
    })
}

/// Decode bytes using the configured encoding (rejecting binary NUL bytes and invalid sequences)
/// and normalize all line endings (CRLF / CR) to LF.
pub fn decode_and_normalize(bytes: &[u8], encoding: &'static Encoding) -> AppResult<String> {
    let sniff_len = bytes.len().min(BINARY_SNIFF_BYTES);
    if bytes[..sniff_len].contains(&0) {
        return Err(AppError::Manifest("binary content detected (NUL byte)".into()));
    }

    let (decoded, _, had_errors) = encoding.decode(bytes);
    if had_errors {
        return Err(AppError::Manifest(format!(
            "failed to decode content using encoding '{}'",
            encoding.name()
        )));
    }

    // Strip UTF-8 BOM if present, then normalize CRLF and standalone CR to LF.
    let without_bom = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded);
    let normalized = without_bom.replace("\r\n", "\n").replace('\r', "\n");
    Ok(normalized)
}

fn count_diff_lines(diff_text: &str) -> (usize, usize) {
    let mut added = 0usize;
    let mut deleted = 0usize;
    for line in diff_text.lines() {
        if line.starts_with("+++") || line.starts_with("---") {
            continue;
        }
        if line.starts_with('+') {
            added += 1;
        } else if line.starts_with('-') {
            deleted += 1;
        }
    }
    (added, deleted)
}
