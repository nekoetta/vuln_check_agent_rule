use std::path::Path;
use std::process::Command;

use crate::error::{AppError, AppResult};
use crate::model::ChangeType;

#[derive(Debug, Clone)]
pub struct DiffNameStatus {
    pub path: String,
    pub change_type: ChangeType,
}

/// Run a git command in the specified repository and return stdout bytes.
fn run_git_bytes(repo: &Path, args: &[&str]) -> AppResult<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|err| AppError::Git(format!("failed to spawn git: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Git(format!(
            "git {} exited with {}: {}",
            args.join(" "),
            output.status,
            stderr.trim()
        )));
    }
    Ok(output.stdout)
}

/// Resolve a git ref to its 40-character commit SHA.
pub fn resolve_commit(repo: &Path, git_ref: &str) -> AppResult<String> {
    let out = run_git_bytes(repo, &["rev-parse", "--verify", &format!("{git_ref}^{{commit}}")])?;
    let sha = String::from_utf8_lossy(&out).trim().to_string();
    if sha.len() != 40 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::Git(format!(
            "unexpected commit sha '{sha}' for ref '{git_ref}'"
        )));
    }
    Ok(sha)
}

/// List changed files between base_sha and release_sha deterministically (sorted by path).
pub fn list_changed_files(
    repo: &Path,
    base_sha: &str,
    release_sha: &str,
) -> AppResult<Vec<DiffNameStatus>> {
    let range = format!("{base_sha}..{release_sha}");
    let out = run_git_bytes(repo, &["diff", "--name-status", "-z", "-M", &range])?;
    let mut entries = parse_name_status_z(&out)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

/// Parse `git diff --name-status -z` NUL-delimited output.
fn parse_name_status_z(bytes: &[u8]) -> AppResult<Vec<DiffNameStatus>> {
    let mut tokens = bytes
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned());

    let mut result = Vec::new();
    while let Some(status) = tokens.next() {
        let code = status.chars().next().ok_or_else(|| {
            AppError::Git("empty status token in git diff --name-status".into())
        })?;
        match code {
            'A' => {
                let path = tokens.next().ok_or_else(|| {
                    AppError::Git("missing path for Added entry".into())
                })?;
                result.push(DiffNameStatus {
                    path,
                    change_type: ChangeType::Added,
                });
            }
            'M' | 'T' => {
                let path = tokens.next().ok_or_else(|| {
                    AppError::Git("missing path for Modified entry".into())
                })?;
                result.push(DiffNameStatus {
                    path,
                    change_type: ChangeType::Modified,
                });
            }
            'D' => {
                let path = tokens.next().ok_or_else(|| {
                    AppError::Git("missing path for Deleted entry".into())
                })?;
                result.push(DiffNameStatus {
                    path,
                    change_type: ChangeType::Deleted,
                });
            }
            'R' | 'C' => {
                let _old_path = tokens.next().ok_or_else(|| {
                    AppError::Git("missing old path for Renamed/Copied entry".into())
                })?;
                let new_path = tokens.next().ok_or_else(|| {
                    AppError::Git("missing new path for Renamed/Copied entry".into())
                })?;
                result.push(DiffNameStatus {
                    path: new_path,
                    change_type: ChangeType::Renamed,
                });
            }
            _ => {
                // Skip unknown status tokens defensively by consuming one path.
                let _ = tokens.next();
            }
        }
    }
    Ok(result)
}

/// Read raw blob bytes at `<sha>:<path>`.
pub fn show_blob(repo: &Path, sha: &str, rel_path: &str) -> AppResult<Vec<u8>> {
    let spec = format!("{sha}:{rel_path}");
    run_git_bytes(repo, &["show", &spec])
}

/// Get unified diff bytes for a single file between base_sha and release_sha.
pub fn file_diff(repo: &Path, base_sha: &str, release_sha: &str, rel_path: &str) -> AppResult<Vec<u8>> {
    let range = format!("{base_sha}..{release_sha}");
    run_git_bytes(repo, &["diff", "--no-color", "-U3", &range, "--", rel_path])
}

/// List all tracked blob paths under a directory at the given commit SHA.
pub fn list_tree_files(repo: &Path, sha: &str, dir: &str) -> AppResult<Vec<String>> {
    let out = run_git_bytes(repo, &["ls-tree", "-r", "-z", "--name-only", sha, "--", dir])?;
    let mut paths: Vec<String> = out
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect();
    paths.sort();
    Ok(paths)
}

/// Run whitespace-ignoring `git blame -w --porcelain` on a single 1-based line
/// at `release_sha` and return the introducing 40-char commit SHA.
pub fn blame_line(repo: &Path, release_sha: &str, rel_path: &str, line: usize) -> AppResult<String> {
    let line_spec = format!("{line},{line}");
    let out = run_git_bytes(
        repo,
        &[
            "blame",
            "-w",
            "--porcelain",
            "-L",
            &line_spec,
            release_sha,
            "--",
            rel_path,
        ],
    )?;
    let text = String::from_utf8_lossy(&out);
    let first_line = text
        .lines()
        .next()
        .ok_or_else(|| AppError::Git("empty git blame output".into()))?;
    let sha = first_line
        .split_whitespace()
        .next()
        .ok_or_else(|| AppError::Git("missing commit sha in git blame output".into()))?;
    if sha.len() != 40 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::Git(format!(
            "unexpected blame commit sha '{sha}'"
        )));
    }
    Ok(sha.to_string())
}

/// Return true if `ancestor_sha` is an ancestor of (or equal to) `descendant_sha`.
pub fn is_ancestor(repo: &Path, ancestor_sha: &str, descendant_sha: &str) -> AppResult<bool> {
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["merge-base", "--is-ancestor", ancestor_sha, descendant_sha])
        .status()
        .map_err(|err| AppError::Git(format!("failed to spawn git merge-base: {err}")))?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(AppError::Git(format!(
            "git merge-base --is-ancestor exited with {status}"
        ))),
    }
}

