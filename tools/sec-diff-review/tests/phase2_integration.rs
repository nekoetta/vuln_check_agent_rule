use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

use sec_diff_review::blame::run_blame;
use sec_diff_review::cleanup::run_cleanup;
use sec_diff_review::config::ReviewConfig;
use sec_diff_review::context::run_context;
use sec_diff_review::dispatch::{run_dispatch, run_ingest};
use sec_diff_review::error::{
    EXIT_COVERAGE_MISSING, EXIT_INGEST_INVALID, EXIT_LINE_MISMATCH, EXIT_OK, EXIT_SECRET_DETECTED,
};
use sec_diff_review::merge::run_merge;
use sec_diff_review::model::{
    Citation, Manifest, MergedFindingsReport, Severity, Stage1BatchOutput, Stage1Coverage,
    Stage1Finding, Stage2VerifyOutput, VerificationStatus,
};
use sec_diff_review::prepare::run_prepare;
use sec_diff_review::report::run_report;
use sec_diff_review::split::run_split;
use sec_diff_review::verify::{VerifyMode, run_verify};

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

fn setup_repo_and_config() -> (TempDir, TempDir, ReviewConfig) {
    let repo_dir = TempDir::new().unwrap();
    let repo = repo_dir.path();
    git(repo, &["init", "-b", "main"]);
    fs::create_dir_all(repo.join("src")).unwrap();

    fs::write(
        repo.join("src/auth.rs"),
        "pub fn require_admin(is_admin: bool) -> bool {\n    is_admin\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/query.rs"),
        "pub fn existing_helper() -> &'static str {\n    \"ok\"\n}\n",
    )
    .unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "base"]);

    git(repo, &["checkout", "-b", "release"]);
    fs::write(
        repo.join("src/query.rs"),
        "pub fn existing_helper() -> &'static str {\n    \"ok\"\n}\n\npub fn run_sql(user_id: &str) -> String {\n    format!(\"SELECT * FROM users WHERE id = '{}'\", user_id)\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/admin.rs"),
        "use crate::auth::require_admin;\n\npub fn delete_user(is_admin: bool) -> bool {\n    require_admin(is_admin)\n}\n",
    )
    .unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", "release"]);

    let cfg_dir = TempDir::new().unwrap();
    let cfg_path = cfg_dir.path().join("sec-review.toml");
    fs::write(
        &cfg_path,
        r#"
[repository]
name = "phase2-rust-app"
enabled = true
stack = "rust"
default_base_ref = "main"
encoding = "utf-8"

[scope]
include_extensions = [".rs"]
context_dirs = ["src"]

[batching]
max_diff_bytes = 24000
max_files_per_batch = 10

[execution]
max_parallel_reviewers = 4
max_parallel_verifiers = 4
model_tier = "inherit"
data_egress_scope = "Diffs and read-only src/ context"

[standards]
owasp_top10_version = "2021"
cwe_version = "4.16"
asvs_version = "4.0.3"
severity_scale = "cvss-v3.1-3tier"
"#,
    )
    .unwrap();
    let config = ReviewConfig::load(&cfg_path).unwrap();
    (repo_dir, cfg_dir, config)
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    id: &str,
    file: &str,
    line: usize,
    original_line: &str,
    cwe_id: &str,
    severity: Severity,
    confidence: f64,
    needs_verify: bool,
) -> Stage1Finding {
    Stage1Finding {
        id: id.to_string(),
        file: file.to_string(),
        line,
        original_line: original_line.to_string(),
        category: "injection".to_string(),
        cwe_id: cwe_id.to_string(),
        severity,
        confidence,
        needs_upper_layer_verification: needs_verify,
        verification_target: needs_verify.then(|| "src/auth.rs::require_admin".to_string()),
        verification_question: needs_verify
            .then(|| "Does require_admin enforce authorization before deletion?".to_string()),
        claim: "Potential security issue".to_string(),
        root_cause: "Detailed reviewer reasoning that must not leak to Stage 2".to_string(),
        data_flow: "user_id -> format!".to_string(),
        verified_facts: vec!["format! used directly".to_string()],
        unverified_points: vec![],
        exploit_scenario: "Attacker supplies SQL payload".to_string(),
        recommendation: "Use parameterized queries".to_string(),
    }
}

#[test]
fn full_phase2_pipeline_dispatch_ingest_verify_merge_blame_report_cleanup() {
    let (repo_dir, _cfg_dir, config) = setup_repo_and_config();
    let work_dir = TempDir::new().unwrap();

    run_prepare(&config, repo_dir.path(), work_dir.path(), "main", "release", Some("run-p2")).unwrap();
    run_context(&config, repo_dir.path(), work_dir.path()).unwrap();
    run_split(&config, work_dir.path()).unwrap();

    let manifest: Manifest =
        serde_json::from_slice(&fs::read(work_dir.path().join("manifest.json")).unwrap()).unwrap();

    // Stage 1 dispatch.
    let d1 = run_dispatch(&config, work_dir.path(), 1).unwrap();
    assert_eq!(d1.tasks.len(), 1);
    assert_eq!(d1.tasks[0].task_id, "batch-001");

    // Simulate Stage 1 reviewer output:
    // - B001-F001 (Medium) and B001-F002 (High) on same line/CWE -> should merge with High severity.
    // - B001-F003 on existing line in query.rs -> blame should attribute "既存".
    // - B001-F004 on admin.rs needing Stage 2 verification -> Stage 2 refutes it.
    let stage1_out = Stage1BatchOutput {
        batch_id: "batch-001".to_string(),
        findings: vec![
            make_finding(
                "B001-F001",
                "src/query.rs",
                6,
                "    format!(\"SELECT * FROM users WHERE id = '{}'\", user_id)",
                "CWE-89",
                Severity::Medium,
                0.7,
                false,
            ),
            make_finding(
                "B001-F002",
                "src/query.rs",
                6,
                "    format!(\"SELECT * FROM users WHERE id = '{}'\", user_id)",
                "CWE-89",
                Severity::High,
                0.9,
                false,
            ),
            make_finding(
                "B001-F003",
                "src/query.rs",
                2,
                "    \"ok\"",
                "CWE-200",
                Severity::Low,
                0.4,
                false,
            ),
            make_finding(
                "B001-F004",
                "src/admin.rs",
                4,
                "    require_admin(is_admin)",
                "CWE-862",
                Severity::High,
                0.6,
                true,
            ),
        ],
        coverage: Stage1Coverage {
            reviewed_files: vec!["src/admin.rs".to_string(), "src/query.rs".to_string()],
            incomplete_files: vec![],
        },
    };

    let tmp_s1 = work_dir.path().join("stage1_tmp.json");
    fs::write(&tmp_s1, serde_json::to_vec_pretty(&stage1_out).unwrap()).unwrap();
    let ing1 = run_ingest(work_dir.path(), 1, "batch-001", &tmp_s1).unwrap();
    assert_eq!(ing1.exit_code, EXIT_OK);
    assert!(ing1.accepted);

    // Stage 1 mechanical verification passes.
    let v1 = run_verify(work_dir.path(), VerifyMode::Stage1).unwrap();
    assert_eq!(v1.exit_code, EXIT_OK);
    assert!(v1.missing_coverage_files.is_empty());
    assert!(v1.line_mismatches.is_empty());
    assert!(v1.secret_hits.is_empty());

    // Stage 2 dispatch: must emit isolated payload without Stage 1 reasoning fields.
    let d2 = run_dispatch(&config, work_dir.path(), 2).unwrap();
    assert_eq!(d2.tasks.len(), 1);
    assert_eq!(d2.tasks[0].task_id, "B001-F004");

    let isolated_raw = fs::read_to_string(work_dir.path().join(&d2.tasks[0].input_file)).unwrap();
    assert!(!isolated_raw.contains("root_cause"));
    assert!(!isolated_raw.contains("exploit_scenario"));
    assert!(!isolated_raw.contains("Detailed reviewer reasoning"));

    // Simulate Stage 2 verifier refuting B001-F004.
    let stage2_out = Stage2VerifyOutput {
        finding_id: "B001-F004".to_string(),
        status: VerificationStatus::Refuted,
        evidence: "Caller checks require_admin(is_admin) properly.".to_string(),
        citations: vec![Citation {
            file: "src/auth.rs".to_string(),
            line: 1,
            snippet: "pub fn require_admin(is_admin: bool) -> bool {".to_string(),
        }],
        suppression_rule_id: None,
        remaining_checks: vec![],
    };
    let tmp_s2 = work_dir.path().join("stage2_tmp.json");
    fs::write(&tmp_s2, serde_json::to_vec_pretty(&stage2_out).unwrap()).unwrap();
    let ing2 = run_ingest(work_dir.path(), 2, "B001-F004", &tmp_s2).unwrap();
    assert_eq!(ing2.exit_code, EXIT_OK);

    // Merge: 4 raw -> 3 merged; B001-F002 represents B001-F001 with High severity.
    let merge_sum = run_merge(work_dir.path()).unwrap();
    assert_eq!(merge_sum.raw_findings, 4);
    assert_eq!(merge_sum.merged_findings, 3);

    // Blame: new line gets release_sha, pre-existing line gets "既存".
    let blame_sum = run_blame(repo_dir.path(), work_dir.path()).unwrap();
    assert_eq!(blame_sum.attributed_new, 2);
    assert_eq!(blame_sum.attributed_existing, 1);

    let blamed: MergedFindingsReport = serde_json::from_slice(
        &fs::read(work_dir.path().join("merged/findings.blamed.json")).unwrap(),
    )
    .unwrap();
    let sqli = blamed.findings.iter().find(|f| f.id == "B001-F002").unwrap();
    assert_eq!(sqli.severity, Severity::High);
    assert_eq!(sqli.merge_info.children.len(), 1);
    assert_eq!(sqli.introduced_revision, manifest.revisions.release_sha);

    let existing = blamed.findings.iter().find(|f| f.id == "B001-F003").unwrap();
    assert_eq!(existing.introduced_revision, "既存");

    // Report: HTML has folded refuted section and CSV has all rows.
    let rep_sum = run_report(work_dir.path()).unwrap();
    assert_eq!(rep_sum.active_findings, 2);
    assert_eq!(rep_sum.high_count, 1);
    assert_eq!(rep_sum.refuted_findings, 1);

    let html = fs::read_to_string(work_dir.path().join(&rep_sum.html_path)).unwrap();
    assert!(html.contains("<details><summary>反証済みの指摘（1 件）</summary>"));
    assert!(html.contains("B001-F002"));

    let csv = fs::read_to_string(work_dir.path().join(&rep_sum.csv_path)).unwrap();
    assert_eq!(csv.lines().count(), 4); // header + 3 findings

    // Final secret scan passes with 0 hits.
    let v_final = run_verify(work_dir.path(), VerifyMode::Final).unwrap();
    assert_eq!(v_final.exit_code, EXIT_OK);
    assert!(v_final.secret_hits.is_empty());

    // Cleanup removes source/ (including read-only context/) while preserving report & manifest.
    let clean = run_cleanup(work_dir.path()).unwrap();
    assert!(clean.removed_source_dir);
    assert!(!work_dir.path().join("source").exists());
    assert!(work_dir.path().join("manifest.json").exists());
    assert!(work_dir.path().join("report/report.html").exists());
}

#[test]
fn verify_detects_missing_coverage_line_mismatch_and_secret_leak() {
    let (repo_dir, _cfg_dir, config) = setup_repo_and_config();
    let work_dir = TempDir::new().unwrap();

    run_prepare(&config, repo_dir.path(), work_dir.path(), "main", "release", Some("run-err")).unwrap();
    run_split(&config, work_dir.path()).unwrap();

    // 1. Missing coverage -> exit code 20.
    let missing_cov = Stage1BatchOutput {
        batch_id: "batch-001".to_string(),
        findings: vec![],
        coverage: Stage1Coverage {
            reviewed_files: vec!["src/query.rs".to_string()], // missing src/admin.rs
            incomplete_files: vec![],
        },
    };
    let tmp = work_dir.path().join("tmp.json");
    fs::write(&tmp, serde_json::to_vec(&missing_cov).unwrap()).unwrap();
    run_ingest(work_dir.path(), 1, "batch-001", &tmp).unwrap();

    let v_cov = run_verify(work_dir.path(), VerifyMode::Stage1).unwrap();
    assert_eq!(v_cov.exit_code, EXIT_COVERAGE_MISSING);
    assert_eq!(v_cov.missing_coverage_files, vec!["src/admin.rs"]);

    // 2. Line mismatch with suggested line -> exit code 21.
    let bad_line = Stage1BatchOutput {
        batch_id: "batch-001".to_string(),
        findings: vec![make_finding(
            "B001-F001",
            "src/query.rs",
            2, // wrong line; actual line is 6
            "    format!(\"SELECT * FROM users WHERE id = '{}'\", user_id)",
            "CWE-89",
            Severity::High,
            0.9,
            false,
        )],
        coverage: Stage1Coverage {
            reviewed_files: vec!["src/admin.rs".to_string(), "src/query.rs".to_string()],
            incomplete_files: vec![],
        },
    };
    fs::write(&tmp, serde_json::to_vec(&bad_line).unwrap()).unwrap();
    run_ingest(work_dir.path(), 1, "batch-001", &tmp).unwrap();

    let v_line = run_verify(work_dir.path(), VerifyMode::Stage1).unwrap();
    assert_eq!(v_line.exit_code, EXIT_LINE_MISMATCH);
    assert_eq!(v_line.line_mismatches.len(), 1);
    assert_eq!(v_line.line_mismatches[0].suggested_line, Some(6));

    // 3. Secret leak -> exit code 22, and secret value is never echoed in VerifyReport.
    let fake_secret = "AKIAIOSFODNN7EXAMPLE";
    let mut leaked_finding = make_finding(
        "B001-F001",
        "src/query.rs",
        6,
        "    format!(\"SELECT * FROM users WHERE id = '{}'\", user_id)",
        "CWE-798",
        Severity::High,
        0.9,
        false,
    );
    leaked_finding.root_cause = format!("Found key {fake_secret} in code");
    let leaked_batch = Stage1BatchOutput {
        batch_id: "batch-001".to_string(),
        findings: vec![leaked_finding],
        coverage: Stage1Coverage {
            reviewed_files: vec!["src/admin.rs".to_string(), "src/query.rs".to_string()],
            incomplete_files: vec![],
        },
    };
    fs::write(&tmp, serde_json::to_vec(&leaked_batch).unwrap()).unwrap();
    run_ingest(work_dir.path(), 1, "batch-001", &tmp).unwrap();

    let v_sec = run_verify(work_dir.path(), VerifyMode::Stage1).unwrap();
    assert_eq!(v_sec.exit_code, EXIT_SECRET_DETECTED);
    assert!(!v_sec.secret_hits.is_empty());
    let serialized = serde_json::to_string(&v_sec).unwrap();
    assert!(!serialized.contains(fake_secret));
}

#[test]
fn ingest_rejects_invalid_stage1_and_stage2_payloads_with_exit_code_23() {
    let (repo_dir, _cfg_dir, config) = setup_repo_and_config();
    let work_dir = TempDir::new().unwrap();
    run_prepare(&config, repo_dir.path(), work_dir.path(), "main", "release", Some("run-ing")).unwrap();
    run_split(&config, work_dir.path()).unwrap();

    // Invalid CWE format in Stage 1.
    let bad_s1 = Stage1BatchOutput {
        batch_id: "batch-001".to_string(),
        findings: vec![make_finding(
            "B001-F001",
            "src/query.rs",
            6,
            "code",
            "INVALID-CWE",
            Severity::High,
            0.9,
            false,
        )],
        coverage: Stage1Coverage {
            reviewed_files: vec!["src/query.rs".to_string()],
            incomplete_files: vec![],
        },
    };
    let tmp1 = work_dir.path().join("bad_s1.json");
    fs::write(&tmp1, serde_json::to_vec(&bad_s1).unwrap()).unwrap();
    let res1 = run_ingest(work_dir.path(), 1, "batch-001", &tmp1).unwrap();
    assert_eq!(res1.exit_code, EXIT_INGEST_INVALID);
    assert!(!res1.accepted);

    // Uncertain Stage 2 without remaining_checks.
    let bad_s2 = Stage2VerifyOutput {
        finding_id: "B001-F001".to_string(),
        status: VerificationStatus::Uncertain,
        evidence: "Could not determine".to_string(),
        citations: vec![],
        suppression_rule_id: None,
        remaining_checks: vec![],
    };
    let tmp2 = work_dir.path().join("bad_s2.json");
    fs::write(&tmp2, serde_json::to_vec(&bad_s2).unwrap()).unwrap();
    let res2 = run_ingest(work_dir.path(), 2, "B001-F001", &tmp2).unwrap();
    assert_eq!(res2.exit_code, EXIT_INGEST_INVALID);
    assert!(!res2.accepted);
}
