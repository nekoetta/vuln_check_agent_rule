use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::Serialize;

use crate::error::{
    AppResult, EXIT_COVERAGE_MISSING, EXIT_LINE_MISMATCH, EXIT_OK, EXIT_SECRET_DETECTED,
};
use crate::fs_util::safe_join;
use crate::model::{ChangeType, Manifest, Stage1BatchOutput};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode {
    Stage1,
    Final,
}

#[derive(Debug, Serialize)]
pub struct VerifyReport {
    pub exit_code: u8,
    pub mode: String,
    pub missing_coverage_files: Vec<String>,
    pub line_mismatches: Vec<LineMismatch>,
    pub secret_hits: Vec<SecretHit>,
}

#[derive(Debug, Serialize)]
pub struct LineMismatch {
    pub finding_id: String,
    pub file: String,
    pub reported_line: usize,
    pub suggested_line: Option<usize>,
    pub reason: String,
}

/// Secret scan hit metadata (never contains the secret value itself: Principle 8).
#[derive(Debug, Serialize)]
pub struct SecretHit {
    pub file: String,
    pub line: usize,
    pub rule_name: String,
}

/// Run mechanical verification for Stage 1 outputs or final reports.
pub fn run_verify(work_dir: &Path, mode: VerifyMode) -> AppResult<VerifyReport> {
    match mode {
        VerifyMode::Stage1 => verify_stage1(work_dir),
        VerifyMode::Final => verify_final(work_dir),
    }
}

fn verify_stage1(work_dir: &Path) -> AppResult<VerifyReport> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(work_dir.join("manifest.json"))?)?;
    let stage1_dir = work_dir.join("stage1");
    let full_root = work_dir.join("source").join("full");

    let mut reviewed_set = BTreeSet::new();
    let mut line_mismatches = Vec::new();
    let mut secret_hits = Vec::new();

    let deleted_files: BTreeSet<&str> = manifest
        .files
        .target_files
        .iter()
        .filter(|f| f.change_type == ChangeType::Deleted)
        .map(|f| f.path.as_str())
        .collect();

    if stage1_dir.exists() {
        let mut files = collect_files_sorted(&stage1_dir)?;
        files.retain(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".findings.json"))
        });

        for path in files {
            let raw = fs::read_to_string(&path)?;
            let rel = path
                .strip_prefix(work_dir)
                .unwrap_or(&path)
                .display()
                .to_string();
            secret_hits.extend(scan_secrets_in_text(&rel, &raw));

            let batch: Stage1BatchOutput = serde_json::from_str(&raw)?;
            for f in &batch.coverage.reviewed_files {
                reviewed_set.insert(f.clone());
            }

            for finding in &batch.findings {
                // Deleted files do not exist in source/full/, so skip line check against release source.
                if deleted_files.contains(finding.file.as_str()) {
                    continue;
                }
                let abs_src = match safe_join(&full_root, &finding.file) {
                    Ok(p) => p,
                    Err(err) => {
                        line_mismatches.push(LineMismatch {
                            finding_id: finding.id.clone(),
                            file: finding.file.clone(),
                            reported_line: finding.line,
                            suggested_line: None,
                            reason: err.to_string(),
                        });
                        continue;
                    }
                };
                if !abs_src.exists() {
                    line_mismatches.push(LineMismatch {
                        finding_id: finding.id.clone(),
                        file: finding.file.clone(),
                        reported_line: finding.line,
                        suggested_line: None,
                        reason: "release-version file not found in source/full/".into(),
                    });
                    continue;
                }

                let content = fs::read_to_string(&abs_src)?;
                let lines: Vec<&str> = content.lines().collect();
                let expected_trimmed = finding.original_line.trim();
                let actual = finding
                    .line
                    .checked_sub(1)
                    .and_then(|idx| lines.get(idx))
                    .copied();

                let matched = actual.is_some_and(|line_str| line_str.trim() == expected_trimmed);
                if !matched {
                    let suggested = find_nearest_matching_line(&lines, expected_trimmed, finding.line);
                    line_mismatches.push(LineMismatch {
                        finding_id: finding.id.clone(),
                        file: finding.file.clone(),
                        reported_line: finding.line,
                        suggested_line: suggested,
                        reason: match actual {
                            Some(_) => "original_line does not match source at reported line".into(),
                            None => format!(
                                "reported line {} exceeds file line count ({})",
                                finding.line,
                                lines.len()
                            ),
                        },
                    });
                }
            }
        }
    }

    let missing_coverage_files: Vec<String> = manifest
        .files
        .target_files
        .iter()
        .map(|f| f.path.clone())
        .filter(|p| !reviewed_set.contains(p))
        .collect();

    // Priority: secret leak (22) > coverage missing (20) > line mismatch (21) > ok (0).
    let exit_code = if !secret_hits.is_empty() {
        EXIT_SECRET_DETECTED
    } else if !missing_coverage_files.is_empty() {
        EXIT_COVERAGE_MISSING
    } else if !line_mismatches.is_empty() {
        EXIT_LINE_MISMATCH
    } else {
        EXIT_OK
    };

    Ok(VerifyReport {
        exit_code,
        mode: "stage1".to_string(),
        missing_coverage_files,
        line_mismatches,
        secret_hits,
    })
}

fn verify_final(work_dir: &Path) -> AppResult<VerifyReport> {
    let mut secret_hits = Vec::new();
    for subdir in ["stage1", "stage2", "merged", "report"] {
        let dir = work_dir.join(subdir);
        if !dir.exists() {
            continue;
        }
        for path in collect_files_sorted(&dir)? {
            if let Ok(raw) = fs::read_to_string(&path) {
                let rel = path
                    .strip_prefix(work_dir)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                secret_hits.extend(scan_secrets_in_text(&rel, &raw));
            }
        }
    }

    let exit_code = if secret_hits.is_empty() {
        EXIT_OK
    } else {
        EXIT_SECRET_DETECTED
    };

    Ok(VerifyReport {
        exit_code,
        mode: "final".to_string(),
        missing_coverage_files: Vec::new(),
        line_mismatches: Vec::new(),
        secret_hits,
    })
}

/// Find the 1-based line number closest to `reported_line` whose trimmed text matches `expected_trimmed`.
pub fn find_nearest_matching_line(
    lines: &[&str],
    expected_trimmed: &str,
    reported_line: usize,
) -> Option<usize> {
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.trim() == expected_trimmed)
        .map(|(idx, _)| idx + 1)
        .min_by_key(|&line_no| line_no.abs_diff(reported_line))
}

/// Scan text for known secret/credential patterns without exposing the matched secret values.
pub fn scan_secrets_in_text(rel_file: &str, text: &str) -> Vec<SecretHit> {
    let patterns: [(&str, &str); 6] = [
        ("aws-access-key-id", r"\bAKIA[0-9A-Z]{16}\b"),
        ("github-token", r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
        ("api-secret-key-sk", r"\bsk-(?:live|test|proj|ant-)?[A-Za-z0-9_-]{20,}\b"),
        ("private-key-pem", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        (
            "jwt-token",
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        ),
        ("slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ];

    let compiled: Vec<(&str, Regex)> = patterns
        .iter()
        .map(|(name, pat)| (*name, Regex::new(pat).expect("valid secret regex")))
        .collect();

    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        for (rule_name, re) in &compiled {
            if re.is_match(line) {
                hits.push(SecretHit {
                    file: rel_file.to_string(),
                    line: idx + 1,
                    rule_name: (*rule_name).to_string(),
                });
            }
        }
    }
    hits
}

fn collect_files_sorted(dir: &Path) -> AppResult<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}
