use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use regex::Regex;
use serde::Serialize;

use crate::config::ReviewConfig;
use crate::error::{AppError, AppResult, EXIT_INGEST_INVALID, EXIT_OK};
use crate::fs_util::{atomic_write_json, safe_join};
use crate::model::{
    Manifest, RunState, Stage1BatchOutput, Stage2InputPayload, Stage2VerifyOutput, TaskStatus,
    VerificationStatus,
};

#[derive(Debug, Serialize)]
pub struct DispatchResponse {
    pub stage: u8,
    pub remaining_total: usize,
    pub tasks: Vec<DispatchedTask>,
}

#[derive(Debug, Serialize)]
pub struct DispatchedTask {
    pub task_id: String,
    pub input_file: String,
    pub suggested_output_tmp: String,
}

#[derive(Debug, Serialize)]
pub struct IngestOutcome {
    pub exit_code: u8,
    pub stage: u8,
    pub task_id: String,
    pub accepted: bool,
    pub saved_path: Option<String>,
    pub errors: Vec<String>,
}

/// Dispatch pending tasks for Stage 1 or Stage 2, bounded by configured max parallelism.
/// For Stage 2, extracts only location and claim into isolated input files (Principle 9).
pub fn run_dispatch(
    config: &ReviewConfig,
    work_dir: &Path,
    stage: u8,
) -> AppResult<DispatchResponse> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(work_dir.join("manifest.json"))?)?;
    let mut state: RunState = serde_json::from_slice(&fs::read(work_dir.join("state.json"))?)?;

    match stage {
        1 => {
            let mut pending = Vec::new();
            for batch in &manifest.batches {
                let status = state
                    .stage1_batches
                    .get(&batch.batch_id)
                    .cloned()
                    .unwrap_or(TaskStatus::Pending);
                if status != TaskStatus::Completed {
                    pending.push(batch);
                }
            }
            let remaining_total = pending.len();
            let limit = config.execution.max_parallel_reviewers;
            let tasks = pending
                .into_iter()
                .take(limit)
                .map(|b| DispatchedTask {
                    task_id: b.batch_id.clone(),
                    input_file: b.batch_file.clone(),
                    suggested_output_tmp: format!("stage1/{}.tmp.json", b.batch_id),
                })
                .collect();

            Ok(DispatchResponse {
                stage: 1,
                remaining_total,
                tasks,
            })
        }
        2 => {
            let stage1_dir = work_dir.join("stage1");
            let stage2_inputs_dir = work_dir.join("stage2").join("inputs");
            fs::create_dir_all(&stage2_inputs_dir)?;

            // Collect findings from all completed Stage 1 batches deterministically.
            let mut candidates: Vec<Stage2InputPayload> = Vec::new();
            let mut seen_ids = BTreeSet::new();

            for (batch_id, status) in &state.stage1_batches {
                if *status != TaskStatus::Completed {
                    continue;
                }
                let path = stage1_dir.join(format!("{batch_id}.findings.json"));
                if !path.exists() {
                    continue;
                }
                let batch_out: Stage1BatchOutput = serde_json::from_slice(&fs::read(&path)?)?;
                for finding in batch_out.findings {
                    if !finding.needs_upper_layer_verification {
                        continue;
                    }
                    if seen_ids.insert(finding.id.clone()) {
                        candidates.push(Stage2InputPayload {
                            finding_id: finding.id,
                            file: finding.file,
                            line: finding.line,
                            original_line: finding.original_line,
                            category: finding.category,
                            cwe_id: finding.cwe_id,
                            claim: finding.claim,
                            verification_target: finding.verification_target,
                            verification_question: finding.verification_question,
                        });
                    }
                }
            }

            candidates.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));

            // Ensure state.json tracks all discovered Stage 2 findings.
            for payload in &candidates {
                state
                    .stage2_findings
                    .entry(payload.finding_id.clone())
                    .or_insert(TaskStatus::Pending);
            }
            atomic_write_json(&work_dir.join("state.json"), &state)?;

            let pending: Vec<Stage2InputPayload> = candidates
                .into_iter()
                .filter(|p| {
                    state
                        .stage2_findings
                        .get(&p.finding_id)
                        .copied()
                        .unwrap_or(TaskStatus::Pending)
                        != TaskStatus::Completed
                })
                .collect();

            let remaining_total = pending.len();
            let limit = config.execution.max_parallel_verifiers;
            let mut tasks = Vec::with_capacity(remaining_total.min(limit));

            for payload in pending.into_iter().take(limit) {
                let rel_input = format!("stage2/inputs/{}.input.json", payload.finding_id);
                let abs_input = safe_join(work_dir, &rel_input)?;
                atomic_write_json(&abs_input, &payload)?;
                tasks.push(DispatchedTask {
                    task_id: payload.finding_id.clone(),
                    input_file: rel_input,
                    suggested_output_tmp: format!("stage2/{}.tmp.json", payload.finding_id),
                });
            }

            Ok(DispatchResponse {
                stage: 2,
                remaining_total,
                tasks,
            })
        }
        _ => Err(AppError::Config(format!(
            "unsupported stage '{stage}': expected 1 or 2"
        ))),
    }
}

/// Strictly validate a subagent JSON output for Stage 1 or Stage 2, persist it atomically
/// on success, and update state.json.
pub fn run_ingest(
    work_dir: &Path,
    stage: u8,
    task_id: &str,
    input_path: &Path,
) -> AppResult<IngestOutcome> {
    let raw = fs::read_to_string(input_path).map_err(|err| {
        AppError::Manifest(format!(
            "failed to read ingest input '{}': {err}",
            input_path.display()
        ))
    })?;

    match stage {
        1 => {
            let parsed: Stage1BatchOutput = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(err) => {
                    return Ok(IngestOutcome {
                        exit_code: EXIT_INGEST_INVALID,
                        stage: 1,
                        task_id: task_id.to_string(),
                        accepted: false,
                        saved_path: None,
                        errors: vec![format!("JSON schema mismatch: {err}")],
                    });
                }
            };

            let errors = validate_stage1(&parsed, task_id);
            if !errors.is_empty() {
                return Ok(IngestOutcome {
                    exit_code: EXIT_INGEST_INVALID,
                    stage: 1,
                    task_id: task_id.to_string(),
                    accepted: false,
                    saved_path: None,
                    errors,
                });
            }

            let rel_dest = format!("stage1/{task_id}.findings.json");
            let abs_dest = safe_join(work_dir, &rel_dest)?;
            atomic_write_json(&abs_dest, &parsed)?;

            let state_path = work_dir.join("state.json");
            let mut state: RunState = serde_json::from_slice(&fs::read(&state_path)?)?;
            state
                .stage1_batches
                .insert(task_id.to_string(), TaskStatus::Completed);
            atomic_write_json(&state_path, &state)?;

            Ok(IngestOutcome {
                exit_code: EXIT_OK,
                stage: 1,
                task_id: task_id.to_string(),
                accepted: true,
                saved_path: Some(rel_dest),
                errors: Vec::new(),
            })
        }
        2 => {
            let parsed: Stage2VerifyOutput = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(err) => {
                    return Ok(IngestOutcome {
                        exit_code: EXIT_INGEST_INVALID,
                        stage: 2,
                        task_id: task_id.to_string(),
                        accepted: false,
                        saved_path: None,
                        errors: vec![format!("JSON schema mismatch: {err}")],
                    });
                }
            };

            let errors = validate_stage2(&parsed, task_id);
            if !errors.is_empty() {
                return Ok(IngestOutcome {
                    exit_code: EXIT_INGEST_INVALID,
                    stage: 2,
                    task_id: task_id.to_string(),
                    accepted: false,
                    saved_path: None,
                    errors,
                });
            }

            let rel_dest = format!("stage2/{task_id}.verify.json");
            let abs_dest = safe_join(work_dir, &rel_dest)?;
            atomic_write_json(&abs_dest, &parsed)?;

            let state_path = work_dir.join("state.json");
            let mut state: RunState = serde_json::from_slice(&fs::read(&state_path)?)?;
            state
                .stage2_findings
                .insert(task_id.to_string(), TaskStatus::Completed);
            atomic_write_json(&state_path, &state)?;

            Ok(IngestOutcome {
                exit_code: EXIT_OK,
                stage: 2,
                task_id: task_id.to_string(),
                accepted: true,
                saved_path: Some(rel_dest),
                errors: Vec::new(),
            })
        }
        _ => Err(AppError::Config(format!(
            "unsupported stage '{stage}': expected 1 or 2"
        ))),
    }
}

fn validate_stage1(output: &Stage1BatchOutput, expected_batch_id: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let batch_re = Regex::new(r"^batch-[0-9]{3}$").expect("valid regex");
    let finding_id_re = Regex::new(r"^B[0-9]{3}-F[0-9]{3}$").expect("valid regex");
    let cwe_re = Regex::new(r"^CWE-[0-9]+$").expect("valid regex");

    if output.batch_id != expected_batch_id {
        errors.push(format!(
            "batch_id '{}' does not match expected task_id '{}'",
            output.batch_id, expected_batch_id
        ));
    }
    if !batch_re.is_match(&output.batch_id) {
        errors.push(format!("invalid batch_id format '{}'", output.batch_id));
    }

    let mut seen_ids = BTreeSet::new();
    for f in &output.findings {
        if !finding_id_re.is_match(&f.id) {
            errors.push(format!("invalid finding id format '{}'", f.id));
        }
        if !seen_ids.insert(&f.id) {
            errors.push(format!("duplicate finding id '{}'", f.id));
        }
        if f.file.trim().is_empty() {
            errors.push(format!("finding '{}' has empty file path", f.id));
        }
        if f.line == 0 {
            errors.push(format!("finding '{}' has invalid line 0", f.id));
        }
        if f.original_line.trim().is_empty() {
            errors.push(format!("finding '{}' has empty original_line", f.id));
        }
        if !cwe_re.is_match(&f.cwe_id) {
            errors.push(format!("finding '{}' has invalid cwe_id '{}'", f.id, f.cwe_id));
        }
        if !(0.0..=1.0).contains(&f.confidence) || f.confidence.is_nan() {
            errors.push(format!(
                "finding '{}' has out-of-range confidence {}",
                f.id, f.confidence
            ));
        }
        if f.claim.trim().is_empty()
            || f.root_cause.trim().is_empty()
            || f.exploit_scenario.trim().is_empty()
            || f.recommendation.trim().is_empty()
        {
            errors.push(format!(
                "finding '{}' has empty required narrative field",
                f.id
            ));
        }
    }

    for inc in &output.coverage.incomplete_files {
        if inc.path.trim().is_empty() || inc.reason.trim().is_empty() {
            errors.push("incomplete_files entry must have non-empty path and reason".into());
        }
    }

    errors
}

fn validate_stage2(output: &Stage2VerifyOutput, expected_finding_id: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let finding_id_re = Regex::new(r"^B[0-9]{3}-F[0-9]{3}$").expect("valid regex");

    if output.finding_id != expected_finding_id {
        errors.push(format!(
            "finding_id '{}' does not match expected task_id '{}'",
            output.finding_id, expected_finding_id
        ));
    }
    if !finding_id_re.is_match(&output.finding_id) {
        errors.push(format!("invalid finding_id format '{}'", output.finding_id));
    }
    if output.status == VerificationStatus::NotRequired {
        errors.push("stage2 status must be confirmed, refuted, or uncertain".into());
    }
    if output.evidence.trim().is_empty() {
        errors.push("evidence must not be empty".into());
    }
    if output.status == VerificationStatus::Uncertain && output.remaining_checks.is_empty() {
        errors.push("uncertain verdict must include at least one item in remaining_checks".into());
    }
    for c in &output.citations {
        if c.file.trim().is_empty() || c.line == 0 || c.snippet.trim().is_empty() {
            errors.push("citation must have non-empty file, line >= 1, and non-empty snippet".into());
        }
    }

    errors
}
