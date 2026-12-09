use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

use sec_diff_review::config::ReviewConfig;
use sec_diff_review::context::run_context;
use sec_diff_review::error::{AppError, EXIT_OK, EXIT_UNREADABLE_FILES};
use sec_diff_review::fs_util::{safe_join, set_writable_recursive};
use sec_diff_review::model::{BatchDetail, CallIndex, Manifest};
use sec_diff_review::prepare::run_prepare;
use sec_diff_review::split::run_split;

fn git(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {:?} failed", args);
}

fn write_config(path: &Path, enabled: bool, max_diff_bytes: usize) -> ReviewConfig {
    let toml_text = format!(
        r#"
[repository]
name = "pilot-rust-app"
enabled = {enabled}
stack = "rust"
default_base_ref = "main"
encoding = "utf-8"

[scope]
include_extensions = [".rs"]
context_dirs = ["src"]

[[scope.exclude]]
glob = "tests/**"
reason = "Test files excluded"

[batching]
max_diff_bytes = {max_diff_bytes}
max_files_per_batch = 10

[execution]
max_parallel_reviewers = 2
max_parallel_verifiers = 2
model_tier = "inherit"
data_egress_scope = "Diffs and read-only src/ context"

[standards]
owasp_top10_version = "2021"
cwe_version = "4.16"
asvs_version = "4.0.3"
severity_scale = "cvss-v3.1-3tier"
"#
    );
    fs::write(path, toml_text).expect("write config");
    ReviewConfig::load(path).expect("load config")
}

fn setup_sample_repo() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    let repo = dir.path();

    git(repo, &["init", "-b", "main"]);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    // Unchanged context file with a helper function.
    fs::write(
        repo.join("src/auth.rs"),
        "pub fn verify_token(token: &str) -> bool {\n    !token.is_empty()\n}\n",
    )
    .unwrap();

    // File that will only have CRLF line ending change.
    fs::write(repo.join("src/eol_only.rs"), "pub fn stable() -> u32 {\n    42\n}\n").unwrap();

    // Files that will have real changes of different sizes.
    fs::write(repo.join("src/handler.rs"), "pub fn handle() {}\n").unwrap();
    fs::write(repo.join("src/query.rs"), "pub fn query() {}\n").unwrap();
    fs::write(repo.join("README.md"), "# Sample\n").unwrap();

    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "base commit"]);
    git(repo, &["checkout", "-b", "release"]);

    // Modify eol_only.rs with CRLF only.
    fs::write(
        repo.join("src/eol_only.rs"),
        "pub fn stable() -> u32 {\r\n    42\r\n}\r\n",
    )
    .unwrap();

    // Modify handler.rs to reference verify_token from unchanged src/auth.rs.
    fs::write(
        repo.join("src/handler.rs"),
        "use crate::auth::verify_token;\n\npub fn handle(tok: &str) -> bool {\n    verify_token(tok)\n}\n",
    )
    .unwrap();

    // Make query.rs a larger diff to test size-based batching.
    let mut query_src = String::from("pub fn query(input: &str) -> String {\n");
    for i in 0..25 {
        query_src.push_str(&format!("    let _step_{i} = format!(\"SELECT * FROM t WHERE id = '{{}}'\", input);\n"));
    }
    query_src.push_str("    input.to_string()\n}\n");
    fs::write(repo.join("src/query.rs"), query_src).unwrap();

    // Excluded by glob and excluded by extension.
    fs::write(repo.join("tests/basic.rs"), "#[test]\nfn it_works() {}\n").unwrap();
    fs::write(repo.join("README.md"), "# Sample updated\n").unwrap();

    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "release commit"]);

    dir
}

#[test]
fn prepare_context_split_is_deterministic_and_builds_call_index() {
    let repo_dir = setup_sample_repo();
    let cfg_dir = TempDir::new().unwrap();
    // Small max_diff_bytes forces handler.rs and query.rs into separate batches.
    let config = write_config(&cfg_dir.path().join("sec-review.toml"), true, 500);

    let work1 = TempDir::new().unwrap();
    let work2 = TempDir::new().unwrap();

    let out1 = run_prepare(&config, repo_dir.path(), work1.path(), "main", "release", Some("run-1")).unwrap();
    assert_eq!(out1.exit_code, EXIT_OK);
    let ctx1 = run_context(&config, repo_dir.path(), work1.path()).unwrap();
    assert!(ctx1.exported_files >= 3);
    let est1 = run_split(&config, work1.path()).unwrap();

    let out2 = run_prepare(&config, repo_dir.path(), work2.path(), "main", "release", Some("run-1")).unwrap();
    assert_eq!(out2.exit_code, EXIT_OK);
    run_context(&config, repo_dir.path(), work2.path()).unwrap();
    let est2 = run_split(&config, work2.path()).unwrap();

    // Target files: only handler.rs and query.rs (eol_only, tests/basic.rs, README.md excluded).
    assert_eq!(est1.target_file_count, 2);
    assert_eq!(est1.excluded_file_count, 3);
    assert_eq!(est1.unreadable_file_count, 0);
    assert_eq!(est1.batch_count, 2);
    assert_eq!(est1.batch_count, est2.batch_count);

    let m1: Manifest = serde_json::from_slice(&fs::read(work1.path().join("manifest.json")).unwrap()).unwrap();
    let m2: Manifest = serde_json::from_slice(&fs::read(work2.path().join("manifest.json")).unwrap()).unwrap();
    assert_eq!(
        serde_json::to_string(&m1.batches).unwrap(),
        serde_json::to_string(&m2.batches).unwrap()
    );

    // Verify excluded reasons are recorded explicitly.
    assert!(m1.files.excluded_files.iter().any(|e| e.path == "src/eol_only.rs" && e.reason == "Line-ending only change"));
    assert!(m1.files.excluded_files.iter().any(|e| e.path == "tests/basic.rs" && e.reason == "Test files excluded"));
    assert!(m1.files.excluded_files.iter().any(|e| e.path == "README.md"));

    // Verify context files are read-only (0444).
    let auth_ctx = work1.path().join("source/context/src/auth.rs");
    let mode = fs::metadata(&auth_ctx).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o444);

    // Verify Rust call index resolved verify_token from unchanged src/auth.rs.
    let call_index: CallIndex = serde_json::from_slice(
        &fs::read(work1.path().join("batches/call-index.json")).unwrap(),
    )
    .unwrap();
    let handler_refs = call_index.file_references.get("src/handler.rs").expect("handler refs");
    assert!(handler_refs.iter().any(|r| r.symbol == "verify_token" && r.defined_in == "src/auth.rs"));

    // Verify batch detail includes the reference.
    let handler_batch_summary = m1
        .batches
        .iter()
        .find(|b| b.files.contains(&"src/handler.rs".to_string()))
        .unwrap();
    let batch_detail: BatchDetail = serde_json::from_slice(
        &fs::read(work1.path().join(&handler_batch_summary.batch_file)).unwrap(),
    )
    .unwrap();
    assert!(batch_detail.files[0]
        .referenced_definitions
        .iter()
        .any(|r| r.symbol == "verify_token"));

    // Restore write permissions so TempDir drop cleans up cleanly on Linux.
    set_writable_recursive(&work1.path().join("source/context")).unwrap();
    set_writable_recursive(&work2.path().join("source/context")).unwrap();
}

#[test]
fn prepare_reports_unreadable_binary_file_with_exit_code_10() {
    let repo_dir = setup_sample_repo();
    // Add a binary-looking .rs file containing NUL bytes.
    fs::write(repo_dir.path().join("src/corrupt.rs"), b"fn bad() {\0\xff}\n").unwrap();
    git(repo_dir.path(), &["add", "src/corrupt.rs"]);
    git(repo_dir.path(), &["commit", "-m", "add corrupt file"]);

    let cfg_dir = TempDir::new().unwrap();
    let config = write_config(&cfg_dir.path().join("sec-review.toml"), true, 24000);
    let work = TempDir::new().unwrap();

    let outcome = run_prepare(&config, repo_dir.path(), work.path(), "main", "release", None).unwrap();
    assert_eq!(outcome.exit_code, EXIT_UNREADABLE_FILES);
    assert_eq!(outcome.manifest.files.unreadable_files.len(), 1);
    assert_eq!(outcome.manifest.files.unreadable_files[0].path, "src/corrupt.rs");
    // Other valid target files must still be processed.
    assert_eq!(outcome.manifest.files.target_files.len(), 2);
}

#[test]
fn prepare_returns_disabled_error_when_repo_disabled() {
    let repo_dir = setup_sample_repo();
    let cfg_dir = TempDir::new().unwrap();
    let config = write_config(&cfg_dir.path().join("sec-review.toml"), false, 24000);
    let work = TempDir::new().unwrap();

    let err = run_prepare(&config, repo_dir.path(), work.path(), "main", "release", None)
        .err()
        .expect("should fail when disabled");
    assert!(matches!(err, AppError::RepositoryDisabled));
}

#[test]
fn safe_join_rejects_traversal_and_absolute_paths() {
    let base = Path::new("/tmp/work");
    assert!(safe_join(base, "../etc/passwd").is_err());
    assert!(safe_join(base, "/etc/passwd").is_err());
    assert!(safe_join(base, "").is_err());
    assert!(safe_join(base, "src/\0bad.rs").is_err());
    assert_eq!(
        safe_join(base, "src/lib.rs").unwrap(),
        Path::new("/tmp/work/src/lib.rs")
    );
}
