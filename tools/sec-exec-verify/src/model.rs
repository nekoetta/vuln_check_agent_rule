use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "1.0.0";

/// Minimal projection of merged/findings.blamed.json read by sec-exec-verify.
#[derive(Debug, Clone, Deserialize)]
pub struct StaticMergedFile {
    pub run_id: String,
    pub findings: Vec<StaticFinding>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StaticFinding {
    pub id: String,
    pub file: String,
    pub line: usize,
    pub cwe_id: String,
    pub category: String,
    pub severity: String,
    pub claim: String,
    pub exploit_scenario: String,
    pub verification: StaticVerification,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StaticVerification {
    pub status: String,
}

/// High-severity unrefuted target candidate extracted for Stage 11 approval and execution.
#[derive(Debug, Clone, Serialize)]
pub struct ExtractedTargets {
    pub run_id: String,
    pub runtime: String,
    pub candidate_count: usize,
    pub verify_repeats_per_target: usize,
    pub estimated_microvm_runs: usize,
    pub candidates: Vec<TargetCandidate>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetCandidate {
    pub finding_id: String,
    pub file: String,
    pub line: usize,
    pub cwe_id: String,
    pub category: String,
    pub claim: String,
    pub exploit_scenario: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecStatus {
    Confirmed,
    NotReproduced,
    Flaky,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionResultsFile {
    pub schema_version: String,
    pub run_id: String,
    pub runtime: String,
    pub results: Vec<ExecutionResultEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionResultEntry {
    pub finding_id: String,
    pub status: ExecStatus,
    pub attempts: usize,
    pub reproductions: usize,
    pub detector_kind: String,
    pub detector_signal: String,
    pub artifact_dir: String,
    pub summary: String,
    pub executed_at: String,
}
