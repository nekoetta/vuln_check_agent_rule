use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::error::AppResult;
use crate::fs_util::{atomic_write_json, safe_join};
use crate::git;
use crate::model::{ChangeType, Manifest, MergedFindingsReport};
use crate::verify::find_nearest_matching_line;

#[derive(Debug, Serialize)]
pub struct BlameSummary {
    pub total_findings: usize,
    pub attributed_new: usize,
    pub attributed_existing: usize,
    pub attributed_deleted: usize,
    pub attributed_unknown: usize,
    pub output_path: String,
}

/// Execute stage 9: attribute each merged finding to the commit that introduced the line,
/// ignoring whitespace/line-ending changes and correcting line drift via `original_line`.
pub fn run_blame(repo: &Path, work_dir: &Path) -> AppResult<BlameSummary> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(work_dir.join("manifest.json"))?)?;
    let mut merged: MergedFindingsReport =
        serde_json::from_slice(&fs::read(work_dir.join("merged/findings.merged.json"))?)?;

    let deleted_files: BTreeSet<&str> = manifest
        .files
        .target_files
        .iter()
        .filter(|f| f.change_type == ChangeType::Deleted)
        .map(|f| f.path.as_str())
        .collect();

    let full_root = work_dir.join("source").join("full");

    let mut attributed_new = 0usize;
    let mut attributed_existing = 0usize;
    let mut attributed_deleted = 0usize;
    let mut attributed_unknown = 0usize;

    for finding in &mut merged.findings {
        if deleted_files.contains(finding.file.as_str()) {
            finding.introduced_revision = "削除".to_string();
            attributed_deleted += 1;
            continue;
        }

        let effective_line = resolve_effective_line(
            &full_root,
            &finding.file,
            finding.line,
            &finding.original_line,
        );
        finding.line = effective_line;

        match git::blame_line(
            repo,
            &manifest.revisions.release_sha,
            &finding.file,
            effective_line,
        ) {
            Ok(sha) => {
                let is_existing =
                    git::is_ancestor(repo, &sha, &manifest.revisions.base_sha).unwrap_or(false);
                if is_existing {
                    finding.introduced_revision = "既存".to_string();
                    attributed_existing += 1;
                } else {
                    finding.introduced_revision = sha;
                    attributed_new += 1;
                }
            }
            Err(_) => {
                finding.introduced_revision = "不明".to_string();
                attributed_unknown += 1;
            }
        }
    }

    let rel_out = "merged/findings.blamed.json".to_string();
    atomic_write_json(&work_dir.join(&rel_out), &merged)?;

    Ok(BlameSummary {
        total_findings: merged.findings.len(),
        attributed_new,
        attributed_existing,
        attributed_deleted,
        attributed_unknown,
        output_path: rel_out,
    })
}

fn resolve_effective_line(
    full_root: &Path,
    rel_file: &str,
    reported_line: usize,
    original_line: &str,
) -> usize {
    let Ok(abs_path) = safe_join(full_root, rel_file) else {
        return reported_line;
    };
    let Ok(content) = fs::read_to_string(&abs_path) else {
        return reported_line;
    };
    let lines: Vec<&str> = content.lines().collect();
    let expected = original_line.trim();
    if let Some(actual) = reported_line.checked_sub(1).and_then(|i| lines.get(i))
        && actual.trim() == expected
    {
        return reported_line;
    }
    find_nearest_matching_line(&lines, expected, reported_line).unwrap_or(reported_line)
}
