use std::fs;
use std::process::ExitCode;

use tempfile::TempDir;

use sec_exec_verify::config::{
    DetectorConfig, DetectorKind, DynamicTargetConfig, RuntimeConfig, TargetConfig,
    validate_strong_runtime,
};
use sec_exec_verify::detector::{RunObservation, aggregate_status, evaluate_detector};
use sec_exec_verify::error::{EXIT_ISOLATION_REJECTED, ExecError};
use sec_exec_verify::model::ExecStatus;
use sec_exec_verify::runner::run_extract_targets;

fn sample_config(runtime: &str) -> DynamicTargetConfig {
    DynamicTargetConfig {
        runtime: RuntimeConfig {
            containerd_runtime: runtime.to_string(),
            namespace: "default".to_string(),
            use_sudo: true,
            preflight_image: "localhost/sec-sandbox-base:latest".to_string(),
        },
        target: TargetConfig {
            name: "sample-target".to_string(),
            image: "localhost/sample-target:latest".to_string(),
            command: vec!["/usr/local/bin/app".to_string()],
            memory_limit_bytes: 256 * 1024 * 1024,
            timeout_secs: 10,
            verify_repeats: 3,
        },
        detector: DetectorConfig {
            kind: DetectorKind::PanicOrSanitizer,
            pattern: Some("panicked at|root:x:0:0".to_string()),
        },
    }
}

#[test]
fn strong_runtime_allowlist_rejects_runc_and_crun() {
    assert!(validate_strong_runtime("io.containerd.kata.v2").is_ok());
    assert!(validate_strong_runtime("io.containerd.kata-clh.v2").is_ok());
    assert!(validate_strong_runtime("io.containerd.runsc.v1").is_ok());

    for weak in ["io.containerd.runc.v2", "runc", "crun", ""] {
        let err = validate_strong_runtime(weak).unwrap_err();
        assert!(matches!(err, ExecError::IsolationRejected(_)));
        assert_eq!(err.exit_code(), ExitCode::from(EXIT_ISOLATION_REJECTED));
    }

    let cfg = sample_config("io.containerd.runc.v2");
    assert!(matches!(cfg.validate(), Err(ExecError::IsolationRejected(_))));
}

#[test]
fn detector_gates_panic_matches_and_rejects_timeouts() {
    let det = DetectorConfig {
        kind: DetectorKind::PanicOrSanitizer,
        pattern: Some("panicked at|AddressSanitizer".to_string()),
    };

    let panic_obs = RunObservation {
        exit_code: Some(101),
        timed_out: false,
        stdout: String::new(),
        stderr: "thread 'main' panicked at src/main.rs:12:5: index out of bounds".to_string(),
    };
    let v1 = evaluate_detector(&det, &panic_obs).unwrap();
    assert!(v1.triggered);

    // Timeout must never count as a confirmed reproduction.
    let timeout_obs = RunObservation {
        exit_code: None,
        timed_out: true,
        stdout: String::new(),
        stderr: "panicked at".to_string(),
    };
    let v2 = evaluate_detector(&det, &timeout_obs).unwrap();
    assert!(!v2.triggered);

    assert_eq!(aggregate_status(3, 3), ExecStatus::Confirmed);
    assert_eq!(aggregate_status(3, 1), ExecStatus::Flaky);
    assert_eq!(aggregate_status(3, 0), ExecStatus::NotReproduced);
}

#[test]
fn extract_targets_selects_only_high_and_unrefuted_findings() {
    let work = TempDir::new().unwrap();
    fs::create_dir_all(work.path().join("merged")).unwrap();
    let static_json = serde_json::json!({
        "run_id": "e2e-001",
        "findings": [
            {
                "id": "B001-F001",
                "file": "src/admin.rs",
                "line": 5,
                "cwe_id": "CWE-862",
                "category": "access-control",
                "severity": "high",
                "claim": "missing auth",
                "exploit_scenario": "direct call",
                "verification": { "status": "refuted" }
            },
            {
                "id": "B001-F002",
                "file": "src/files.rs",
                "line": 9,
                "cwe_id": "CWE-22",
                "category": "path-traversal",
                "severity": "high",
                "claim": "path join traversal",
                "exploit_scenario": "pass /etc/passwd",
                "verification": { "status": "not_required" }
            },
            {
                "id": "B001-F003",
                "file": "src/log.rs",
                "line": 12,
                "cwe_id": "CWE-209",
                "category": "logging",
                "severity": "medium",
                "claim": "verbose error",
                "exploit_scenario": "trigger error",
                "verification": { "status": "confirmed" }
            }
        ]
    });
    fs::write(
        work.path().join("merged/findings.blamed.json"),
        serde_json::to_vec_pretty(&static_json).unwrap(),
    )
    .unwrap();

    let cfg = sample_config("io.containerd.kata.v2");
    let extracted = run_extract_targets(&cfg, work.path()).unwrap();
    assert_eq!(extracted.candidate_count, 1);
    assert_eq!(extracted.candidates[0].finding_id, "B001-F002");
    assert_eq!(extracted.estimated_microvm_runs, 4); // 1 investigate + 3 verify
}
