use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: String,
    pub run_id: String,
    pub created_at: String,
    pub repository: ManifestRepository,
    pub revisions: ManifestRevisions,
    pub standards: ManifestStandards,
    pub execution: ManifestExecution,
    pub files: ManifestFiles,
    pub batches: Vec<BatchSummary>,
    pub estimate: EstimateSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestRepository {
    pub name: String,
    pub stack: String,
    pub root_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestRevisions {
    pub base_ref: String,
    pub base_sha: String,
    pub release_ref: String,
    pub release_sha: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestStandards {
    pub owasp_top10_version: String,
    pub cwe_version: String,
    pub asvs_version: String,
    pub severity_scale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestExecution {
    pub max_parallel_reviewers: usize,
    pub max_parallel_verifiers: usize,
    pub model_tier: String,
    pub data_egress_scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFiles {
    pub target_files: Vec<TargetFileEntry>,
    pub excluded_files: Vec<ExcludedFileEntry>,
    pub unreadable_files: Vec<UnreadableFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChangeType {
    Added,
    Modified,
    Deleted,
    Renamed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetFileEntry {
    pub path: String,
    pub change_type: ChangeType,
    pub diff_bytes: usize,
    pub added_lines: usize,
    pub deleted_lines: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExcludedFileEntry {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnreadableFileEntry {
    pub path: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchSummary {
    pub batch_id: String,
    pub files: Vec<String>,
    pub total_diff_bytes: usize,
    pub batch_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EstimateSummary {
    pub target_file_count: usize,
    pub excluded_file_count: usize,
    pub unreadable_file_count: usize,
    pub total_diff_lines: usize,
    pub total_diff_bytes: usize,
    pub batch_count: usize,
    pub estimated_stage1_agents: usize,
    pub estimated_stage2_agents_max: usize,
}

/// Detailed payload stored per batch in batches/batch-NNN.json.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchDetail {
    pub batch_id: String,
    pub total_diff_bytes: usize,
    pub files: Vec<BatchFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchFileEntry {
    pub path: String,
    pub change_type: ChangeType,
    pub full_path: Option<String>,
    pub diff_path: String,
    pub diff_bytes: usize,
    pub added_lines: usize,
    pub deleted_lines: usize,
    pub referenced_definitions: Vec<SymbolLocation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SymbolLocation {
    pub symbol: String,
    pub defined_in: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallIndex {
    pub definitions: BTreeMap<String, Vec<SymbolLocation>>,
    pub file_references: BTreeMap<String, Vec<SymbolLocation>>,
}

/// Resumable state file (work_dir/state.json) updated atomically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunState {
    pub schema_version: String,
    pub run_id: String,
    pub stage_prepare: StageStatus,
    pub stage_context: StageStatus,
    pub stage_split: StageStatus,
    pub stage1_batches: BTreeMap<String, TaskStatus>,
    pub stage2_findings: BTreeMap<String, TaskStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum StageStatus {
    Pending,
    Completed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Pending,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

/// Output schema for a single Stage 1 batch reviewer (stage1-batch.schema.json).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage1BatchOutput {
    pub batch_id: String,
    pub findings: Vec<Stage1Finding>,
    pub coverage: Stage1Coverage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage1Finding {
    pub id: String,
    pub file: String,
    pub line: usize,
    pub original_line: String,
    pub category: String,
    pub cwe_id: String,
    pub severity: Severity,
    pub confidence: f64,
    pub needs_upper_layer_verification: bool,
    pub verification_target: Option<String>,
    pub verification_question: Option<String>,
    pub claim: String,
    pub root_cause: String,
    pub data_flow: String,
    pub verified_facts: Vec<String>,
    pub unverified_points: Vec<String>,
    pub exploit_scenario: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage1Coverage {
    pub reviewed_files: Vec<String>,
    pub incomplete_files: Vec<IncompleteFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncompleteFile {
    pub path: String,
    pub reason: String,
}

/// Minimal isolated input passed to a Stage 2 verifier agent (Principle 9).
/// Intentionally omits Stage 1 reasoning, root_cause, exploit_scenario, and confidence.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage2InputPayload {
    pub finding_id: String,
    pub file: String,
    pub line: usize,
    pub original_line: String,
    pub category: String,
    pub cwe_id: String,
    pub claim: String,
    pub verification_target: Option<String>,
    pub verification_question: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    NotRequired,
    Confirmed,
    Refuted,
    Uncertain,
}

impl VerificationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            VerificationStatus::NotRequired => "not_required",
            VerificationStatus::Confirmed => "confirmed",
            VerificationStatus::Refuted => "refuted",
            VerificationStatus::Uncertain => "uncertain",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Citation {
    pub file: String,
    pub line: usize,
    pub snippet: String,
}

/// Output schema for a single Stage 2 verifier (stage2-verify.schema.json).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage2VerifyOutput {
    pub finding_id: String,
    pub status: VerificationStatus,
    pub evidence: String,
    pub citations: Vec<Citation>,
    pub suppression_rule_id: Option<String>,
    pub remaining_checks: Vec<String>,
}

/// Consolidated output after merge and blame (merged-findings.schema.json).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergedFindingsReport {
    pub schema_version: String,
    pub run_id: String,
    pub findings: Vec<MergedFinding>,
    pub unverified_files: Vec<IncompleteFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergedFinding {
    pub id: String,
    pub file: String,
    pub line: usize,
    pub original_line: String,
    pub category: String,
    pub cwe_id: String,
    pub severity: Severity,
    pub confidence: f64,
    pub claim: String,
    pub root_cause: String,
    pub data_flow: String,
    pub verified_facts: Vec<String>,
    pub unverified_points: Vec<String>,
    pub exploit_scenario: String,
    pub recommendation: String,
    pub verification: VerificationSummary,
    pub merge_info: MergeInfo,
    pub introduced_revision: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationSummary {
    pub status: VerificationStatus,
    pub evidence: String,
    pub citations: Vec<Citation>,
    pub suppression_rule_id: Option<String>,
    pub remaining_checks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeInfo {
    pub representative_id: String,
    pub merge_reason: Option<String>,
    pub children: Vec<ChildFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChildFinding {
    pub id: String,
    pub file: String,
    pub line: usize,
    pub original_line: String,
    pub severity: Severity,
    pub confidence: f64,
    pub claim: String,
}

/// Optional human review record for high-severity findings (Stage 8).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanReviewEntry {
    pub finding_id: String,
    pub reviewer: String,
    pub decision: String,
    pub note: String,
    pub reviewed_at: String,
}

/// Optional supplemental Stage 11 dynamic execution verification results
/// stored in dynamic/execution-results.json without mutating static findings.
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
    pub status: String,
    pub attempts: usize,
    pub reproductions: usize,
    pub detector_kind: String,
    pub detector_signal: String,
    pub artifact_dir: String,
    pub summary: String,
    pub executed_at: String,
}

