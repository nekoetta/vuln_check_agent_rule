use std::fs;
use std::io::Write;
use std::path::Path;

use chrono::Utc;
use serde::Serialize;

use crate::config::{DynamicTargetConfig, validate_strong_runtime};
use crate::ctr::{
    CtrRunSpec, MountMode, cleanup_by_prefix, container_prefix, host_kernel_release,
    run_isolated_microvm, sanitize_id_part,
};
use crate::detector::{aggregate_status, evaluate_detector};
use crate::error::{ExecError, ExecResult};
use crate::model::{
    ExecStatus, ExecutionResultEntry, ExecutionResultsFile, ExtractedTargets, SCHEMA_VERSION,
    StaticMergedFile, TargetCandidate,
};

#[derive(Debug, Serialize)]
pub struct PreflightReport {
    pub ok: bool,
    pub runtime: String,
    pub host_kernel: String,
    pub guest_kernel: String,
    pub guest_id: String,
}

#[derive(Debug, Serialize)]
pub struct InvestigateReport {
    pub finding_id: String,
    pub poc_dir: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout_preview: String,
    pub stderr_preview: String,
}

#[derive(Debug, Serialize)]
pub struct CleanupReport {
    pub prefix: String,
    pub removed_containers: Vec<String>,
}

/// Verify strong isolation by launching an ephemeral preflight microVM and asserting
/// that the guest kernel differs from the host kernel and runs as non-root.
pub fn run_preflight(cfg: &DynamicTargetConfig) -> ExecResult<PreflightReport> {
    validate_strong_runtime(&cfg.runtime.containerd_runtime)?;
    let host_kernel = host_kernel_release()?;

    let cid = format!("sec-exec-preflight-{}", std::process::id());
    let obs = run_isolated_microvm(
        &cfg.runtime,
        &CtrRunSpec {
            container_id: &cid,
            image: &cfg.runtime.preflight_image,
            memory_limit_bytes: Some(256 * 1024 * 1024),
            poc_host_dir: None,
            poc_mount_mode: MountMode::ReadOnly,
            command: &[],
            timeout_secs: 30,
        },
    )?;

    if obs.timed_out || obs.exit_code != Some(0) {
        return Err(ExecError::IsolationRejected(format!(
            "preflight microVM failed (timed_out={}, exit_code={:?}): {}",
            obs.timed_out,
            obs.exit_code,
            obs.stderr.trim()
        )));
    }

    let mut lines = obs.stdout.lines().map(str::trim);
    let guest_kernel = lines.next().unwrap_or("").to_string();
    let guest_id = lines.next().unwrap_or("").to_string();

    if guest_kernel.is_empty() || guest_kernel == host_kernel {
        return Err(ExecError::IsolationRejected(format!(
            "guest kernel '{guest_kernel}' matches host kernel '{host_kernel}'; strong microVM isolation is not active"
        )));
    }
    if guest_id.starts_with("uid=0(") {
        return Err(ExecError::IsolationRejected(
            "preflight container ran as uid=0 (root); non-root guest user is required".into(),
        ));
    }

    Ok(PreflightReport {
        ok: true,
        runtime: cfg.runtime.containerd_runtime.clone(),
        host_kernel,
        guest_kernel,
        guest_id,
    })
}

/// Extract only high-severity, unrefuted findings from static review output
/// without modifying any static review artifacts (Chapter 6.1 & 6.6).
pub fn run_extract_targets(
    cfg: &DynamicTargetConfig,
    work_dir: &Path,
) -> ExecResult<ExtractedTargets> {
    let blamed_path = work_dir.join("merged/findings.blamed.json");
    let merged_path = work_dir.join("merged/findings.merged.json");
    let src_path = if blamed_path.exists() {
        blamed_path
    } else {
        merged_path
    };

    let static_file: StaticMergedFile = serde_json::from_slice(&fs::read(&src_path)?)?;

    let candidates: Vec<TargetCandidate> = static_file
        .findings
        .into_iter()
        .filter(|f| f.severity == "high" && f.verification.status != "refuted")
        .map(|f| TargetCandidate {
            finding_id: f.id,
            file: f.file,
            line: f.line,
            cwe_id: f.cwe_id,
            category: f.category,
            claim: f.claim,
            exploit_scenario: f.exploit_scenario,
        })
        .collect();

    let candidate_count = candidates.len();
    let verify_repeats = cfg.target.verify_repeats;
    // 1 investigation microVM + N fresh verification microVMs per target.
    let estimated_microvm_runs = candidate_count * (1 + verify_repeats);

    Ok(ExtractedTargets {
        run_id: static_file.run_id,
        runtime: cfg.runtime.containerd_runtime.clone(),
        candidate_count,
        verify_repeats_per_target: verify_repeats,
        estimated_microvm_runs,
        candidates,
    })
}

/// Run an isolated investigation microVM with `dynamic/poc/<finding_id>/` mounted RW.
/// Only the artifact directory crosses the boundary to the verification environment.
pub fn run_investigate(
    cfg: &DynamicTargetConfig,
    work_dir: &Path,
    run_id: &str,
    finding_id: &str,
    override_cmd: &[String],
) -> ExecResult<InvestigateReport> {
    validate_strong_runtime(&cfg.runtime.containerd_runtime)?;
    let poc_rel = format!("dynamic/poc/{}", sanitize_id_part(finding_id));
    let poc_abs = work_dir.join(&poc_rel);
    fs::create_dir_all(&poc_abs)?;

    let cid = format!(
        "{}inv-{}-{}",
        container_prefix(run_id),
        sanitize_id_part(finding_id),
        std::process::id()
    );
    let cmd = if override_cmd.is_empty() {
        &cfg.target.command
    } else {
        override_cmd
    };

    let obs = run_isolated_microvm(
        &cfg.runtime,
        &CtrRunSpec {
            container_id: &cid,
            image: &cfg.target.image,
            memory_limit_bytes: Some(cfg.target.memory_limit_bytes),
            poc_host_dir: Some(&poc_abs),
            poc_mount_mode: MountMode::ReadWrite,
            command: cmd,
            timeout_secs: cfg.target.timeout_secs,
        },
    )?;

    Ok(InvestigateReport {
        finding_id: finding_id.to_string(),
        poc_dir: poc_rel,
        exit_code: obs.exit_code,
        timed_out: obs.timed_out,
        stdout_preview: preview_text(&obs.stdout),
        stderr_preview: preview_text(&obs.stderr),
    })
}

/// Verify reproduction across `verify_repeats` completely fresh microVMs,
/// mounting only the artifact directory read-only (`/poc:ro`), and record the
/// deterministic outcome in `dynamic/execution-results.json`.
pub fn run_verify(
    cfg: &DynamicTargetConfig,
    work_dir: &Path,
    run_id: &str,
    finding_id: &str,
) -> ExecResult<ExecutionResultEntry> {
    validate_strong_runtime(&cfg.runtime.containerd_runtime)?;

    let poc_rel = format!("dynamic/poc/{}", sanitize_id_part(finding_id));
    let poc_abs = work_dir.join(&poc_rel);
    if !poc_abs.exists() {
        return Err(ExecError::InvalidPath {
            path: poc_abs.display().to_string(),
            reason: "PoC artifact directory does not exist".into(),
        });
    }

    let attempts = cfg.target.verify_repeats;
    let mut reproductions = 0usize;
    let mut last_signal = String::new();

    for attempt in 1..=attempts {
        let cid = format!(
            "{}ver-{}-{}-{}",
            container_prefix(run_id),
            sanitize_id_part(finding_id),
            attempt,
            std::process::id()
        );

        let obs = run_isolated_microvm(
            &cfg.runtime,
            &CtrRunSpec {
                container_id: &cid,
                image: &cfg.target.image,
                memory_limit_bytes: Some(cfg.target.memory_limit_bytes),
                poc_host_dir: Some(&poc_abs),
                poc_mount_mode: MountMode::ReadOnly,
                command: &cfg.target.command,
                timeout_secs: cfg.target.timeout_secs,
            },
        )?;

        let verdict = evaluate_detector(&cfg.detector, &obs)?;
        if verdict.triggered {
            reproductions += 1;
        }
        last_signal = verdict.signal;
    }

    let status = aggregate_status(attempts, reproductions);
    let summary = match status {
        ExecStatus::Confirmed => format!(
            "Reproduced deterministically in {reproductions}/{attempts} fresh microVMs ({last_signal})"
        ),
        ExecStatus::Flaky => format!(
            "Reproduced intermittently in {reproductions}/{attempts} fresh microVMs ({last_signal})"
        ),
        ExecStatus::NotReproduced => format!(
            "Did not reproduce in {attempts} fresh microVMs ({last_signal})"
        ),
    };

    let entry = ExecutionResultEntry {
        finding_id: finding_id.to_string(),
        status,
        attempts,
        reproductions,
        detector_kind: cfg.detector.kind.as_str().to_string(),
        detector_signal: last_signal,
        artifact_dir: poc_rel,
        summary,
        executed_at: Utc::now().to_rfc3339(),
    };

    upsert_execution_result(work_dir, run_id, &cfg.runtime.containerd_runtime, &entry)?;
    Ok(entry)
}

/// Force-remove any lingering containers/tasks matching `sec-exec-<run_id>-`.
pub fn run_cleanup(cfg: &DynamicTargetConfig, run_id: &str) -> ExecResult<CleanupReport> {
    let prefix = container_prefix(run_id);
    let removed = cleanup_by_prefix(&cfg.runtime, &prefix)?;
    Ok(CleanupReport {
        prefix,
        removed_containers: removed,
    })
}

fn upsert_execution_result(
    work_dir: &Path,
    run_id: &str,
    runtime: &str,
    entry: &ExecutionResultEntry,
) -> ExecResult<()> {
    let results_path = work_dir.join("dynamic/execution-results.json");
    let mut file = if results_path.exists() {
        serde_json::from_slice(&fs::read(&results_path)?)?
    } else {
        ExecutionResultsFile {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: run_id.to_string(),
            runtime: runtime.to_string(),
            results: Vec::new(),
        }
    };

    if let Some(existing) = file
        .results
        .iter_mut()
        .find(|r| r.finding_id == entry.finding_id)
    {
        *existing = entry.clone();
    } else {
        file.results.push(entry.clone());
    }
    file.results.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));

    let parent = results_path.parent().expect("dynamic parent dir");
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".execution-results.tmp.{}", std::process::id()));
    let json = serde_json::to_vec_pretty(&file)?;
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&json)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &results_path)?;
    Ok(())
}

fn preview_text(s: &str) -> String {
    const MAX_LEN: usize = 400;
    if s.len() <= MAX_LEN {
        s.to_string()
    } else {
        format!("{}... (truncated)", &s[..MAX_LEN])
    }
}
