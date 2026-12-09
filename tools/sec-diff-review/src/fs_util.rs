use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;

use crate::error::{AppError, AppResult};

/// Validate a repository-relative path and join it safely onto a base directory.
/// Rejects absolute paths, parent traversal (`..`), and NUL bytes.
pub fn safe_join(base: &Path, rel_path: &str) -> AppResult<PathBuf> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(AppError::InvalidPath {
            path: rel_path.to_string(),
            reason: "path must be non-empty and contain no NUL bytes".into(),
        });
    }
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(AppError::InvalidPath {
            path: rel_path.to_string(),
            reason: "absolute paths are not permitted".into(),
        });
    }
    let mut normalized = PathBuf::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AppError::InvalidPath {
                    path: rel_path.to_string(),
                    reason: "path traversal or root component is not permitted".into(),
                });
            }
        }
    }
    Ok(base.join(normalized))
}

/// Ensure directory exists with owner-only permissions (0700) for sensitive work areas.
pub fn ensure_private_dir(path: &Path) -> AppResult<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Write bytes atomically by writing to a sibling temp file and renaming.
pub fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> AppResult<()> {
    let parent = target.parent().ok_or_else(|| AppError::InvalidPath {
        path: target.display().to_string(),
        reason: "target path has no parent directory".into(),
    })?;
    fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp_path, target)?;
    Ok(())
}

/// Serialize a value as pretty JSON and write it atomically.
pub fn atomic_write_json<T: Serialize>(target: &Path, value: &T) -> AppResult<()> {
    let json = serde_json::to_vec_pretty(value)?;
    atomic_write_bytes(target, &json)
}

/// Recursively set read-only permissions (0444 for files, 0555 for directories).
pub fn set_readonly_recursive(root: &Path) -> AppResult<()> {
    if !root.exists() {
        return Ok(());
    }
    if root.is_dir() {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            set_readonly_recursive(&entry.path())?;
        }
        fs::set_permissions(root, fs::Permissions::from_mode(0o555))?;
    } else {
        fs::set_permissions(root, fs::Permissions::from_mode(0o444))?;
    }
    Ok(())
}

/// Recursively restore owner write permissions so a read-only tree can be removed cleanly.
pub fn set_writable_recursive(root: &Path) -> AppResult<()> {
    if !root.exists() {
        return Ok(());
    }
    if root.is_dir() {
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            set_writable_recursive(&entry.path())?;
        }
    } else {
        fs::set_permissions(root, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
