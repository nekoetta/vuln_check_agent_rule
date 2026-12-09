use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::error::AppResult;
use crate::fs_util::atomic_write_json;
use crate::model::{
    ChildFinding, IncompleteFile, Manifest, MergeInfo, MergedFinding, MergedFindingsReport,
    SCHEMA_VERSION, Stage1BatchOutput, Stage1Finding, Stage2VerifyOutput, VerificationStatus,
    VerificationSummary,
};

const NEARBY_LINE_THRESHOLD: usize = 2;

#[derive(Debug, Serialize)]
pub struct MergeSummary {
    pub raw_findings: usize,
    pub merged_findings: usize,
    pub unverified_files: usize,
    pub output_path: String,
}

/// Execute stage 7 (mechanical merge): attach Stage 2 verdicts, deduplicate findings
/// at the same/nearby location with the same CWE (preserving children and taking max severity),
/// and collect unverified files.
pub fn run_merge(work_dir: &Path) -> AppResult<MergeSummary> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(work_dir.join("manifest.json"))?)?;
    let stage1_dir = work_dir.join("stage1");
    let stage2_dir = work_dir.join("stage2");

    let mut raw_findings: Vec<Stage1Finding> = Vec::new();
    let mut reviewed_files = BTreeSet::new();
    let mut unverified_map: BTreeMap<String, String> = BTreeMap::new();

    if stage1_dir.exists() {
        let mut entries: Vec<_> = fs::read_dir(&stage1_dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".findings.json"))
            })
            .collect();
        entries.sort();

        for path in entries {
            let batch: Stage1BatchOutput = serde_json::from_slice(&fs::read(&path)?)?;
            for f in batch.coverage.reviewed_files {
                reviewed_files.insert(f);
            }
            for inc in batch.coverage.incomplete_files {
                unverified_map.entry(inc.path).or_insert(inc.reason);
            }
            raw_findings.extend(batch.findings);
        }
    }

    // Any target file missing from reviewed_files must never be silently dropped (Principle 4 & 10).
    for target in &manifest.files.target_files {
        if !reviewed_files.contains(&target.path) {
            unverified_map
                .entry(target.path.clone())
                .or_insert_with(|| "Missing from Stage 1 coverage".to_string());
        }
    }

    let mut stage2_map: BTreeMap<String, Stage2VerifyOutput> = BTreeMap::new();
    if stage2_dir.exists() {
        let mut entries: Vec<_> = fs::read_dir(&stage2_dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".verify.json"))
            })
            .collect();
        entries.sort();

        for path in entries {
            let verify: Stage2VerifyOutput = serde_json::from_slice(&fs::read(&path)?)?;
            stage2_map.insert(verify.finding_id.clone(), verify);
        }
    }

    let raw_count = raw_findings.len();
    raw_findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.cwe_id.cmp(&b.cwe_id))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.id.cmp(&b.id))
    });

    // Group findings sharing the same file, same CWE, and within NEARBY_LINE_THRESHOLD lines.
    let mut groups: Vec<Vec<Stage1Finding>> = Vec::new();
    for finding in raw_findings {
        let matched_group = groups.iter_mut().find(|group| {
            group.iter().any(|existing| {
                existing.file == finding.file
                    && existing.cwe_id == finding.cwe_id
                    && existing.line.abs_diff(finding.line) <= NEARBY_LINE_THRESHOLD
            })
        });
        match matched_group {
            Some(group) => group.push(finding),
            None => groups.push(vec![finding]),
        }
    }

    let mut merged: Vec<MergedFinding> = Vec::with_capacity(groups.len());
    for mut group in groups {
        // Choose representative: highest severity -> highest confidence -> smallest ID.
        group.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| {
                    b.confidence
                        .partial_cmp(&a.confidence)
                        .unwrap_or(Ordering::Equal)
                })
                .then_with(|| a.id.cmp(&b.id))
        });

        let rep = group.remove(0);
        let verification = build_verification_summary(&rep, &stage2_map);
        let merge_reason = if group.is_empty() {
            None
        } else {
            Some("Auto-merged duplicate location and CWE".to_string())
        };
        let children: Vec<ChildFinding> = group
            .into_iter()
            .map(|c| ChildFinding {
                id: c.id,
                file: c.file,
                line: c.line,
                original_line: c.original_line,
                severity: c.severity,
                confidence: c.confidence,
                claim: c.claim,
            })
            .collect();

        merged.push(MergedFinding {
            id: rep.id.clone(),
            file: rep.file,
            line: rep.line,
            original_line: rep.original_line,
            category: rep.category,
            cwe_id: rep.cwe_id,
            severity: rep.severity,
            confidence: rep.confidence,
            claim: rep.claim,
            root_cause: rep.root_cause,
            data_flow: rep.data_flow,
            verified_facts: rep.verified_facts,
            unverified_points: rep.unverified_points,
            exploit_scenario: rep.exploit_scenario,
            recommendation: rep.recommendation,
            verification,
            merge_info: MergeInfo {
                representative_id: rep.id,
                merge_reason,
                children,
            },
            introduced_revision: "不明".to_string(),
        });
    }

    // Final deterministic display ordering: highest severity -> file -> line -> id.
    merged.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.id.cmp(&b.id))
    });

    let unverified_files: Vec<IncompleteFile> = unverified_map
        .into_iter()
        .map(|(path, reason)| IncompleteFile { path, reason })
        .collect();

    let report = MergedFindingsReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: manifest.run_id,
        findings: merged,
        unverified_files,
    };

    let rel_out = "merged/findings.merged.json".to_string();
    atomic_write_json(&work_dir.join(&rel_out), &report)?;

    Ok(MergeSummary {
        raw_findings: raw_count,
        merged_findings: report.findings.len(),
        unverified_files: report.unverified_files.len(),
        output_path: rel_out,
    })
}

fn build_verification_summary(
    finding: &Stage1Finding,
    stage2_map: &BTreeMap<String, Stage2VerifyOutput>,
) -> VerificationSummary {
    if !finding.needs_upper_layer_verification {
        return VerificationSummary {
            status: VerificationStatus::NotRequired,
            evidence: "Upper-layer verification not required".to_string(),
            citations: Vec::new(),
            suppression_rule_id: None,
            remaining_checks: Vec::new(),
        };
    }

    if let Some(v) = stage2_map.get(&finding.id) {
        return VerificationSummary {
            status: v.status,
            evidence: v.evidence.clone(),
            citations: v.citations.clone(),
            suppression_rule_id: v.suppression_rule_id.clone(),
            remaining_checks: v.remaining_checks.clone(),
        };
    }

    // Principle 10: missing verification result defaults to uncertain rather than dropping.
    VerificationSummary {
        status: VerificationStatus::Uncertain,
        evidence: "Stage 2 verification result was not produced".to_string(),
        citations: Vec::new(),
        suppression_rule_id: None,
        remaining_checks: vec![finding
            .verification_question
            .clone()
            .unwrap_or_else(|| "Manually verify upper-layer caller and defenses".to_string())],
    }
}
