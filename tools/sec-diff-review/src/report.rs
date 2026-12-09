use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::error::AppResult;
use crate::fs_util::atomic_write_bytes;
use crate::model::{
    ExecutionResultEntry, ExecutionResultsFile, HumanReviewEntry, Manifest, MergedFinding,
    MergedFindingsReport, Severity, VerificationStatus,
};

#[derive(Debug, Serialize)]
pub struct ReportSummary {
    pub active_findings: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub refuted_findings: usize,
    pub excluded_files: usize,
    pub unverified_files: usize,
    pub html_path: String,
    pub csv_path: String,
}

/// Execute stage 10: render a single self-contained HTML report (with refuted findings
/// collapsed and excluded/unverified files listed) plus an RFC 4180 CSV summary.
pub fn run_report(work_dir: &Path) -> AppResult<ReportSummary> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(work_dir.join("manifest.json"))?)?;

    let blamed_path = work_dir.join("merged/findings.blamed.json");
    let merged_path = work_dir.join("merged/findings.merged.json");
    let source_path = if blamed_path.exists() {
        blamed_path
    } else {
        merged_path
    };
    let merged: MergedFindingsReport = serde_json::from_slice(&fs::read(&source_path)?)?;

    let human_review_path = work_dir.join("report/human-review.json");
    let human_reviews: BTreeMap<String, HumanReviewEntry> = if human_review_path.exists() {
        let entries: Vec<HumanReviewEntry> =
            serde_json::from_slice(&fs::read(&human_review_path)?)?;
        entries
            .into_iter()
            .map(|e| (e.finding_id.clone(), e))
            .collect()
    } else {
        BTreeMap::new()
    };

    let exec_results_path = work_dir.join("dynamic/execution-results.json");
    let exec_results: BTreeMap<String, ExecutionResultEntry> = if exec_results_path.exists() {
        let file: ExecutionResultsFile = serde_json::from_slice(&fs::read(&exec_results_path)?)?;
        file.results
            .into_iter()
            .map(|r| (r.finding_id.clone(), r))
            .collect()
    } else {
        BTreeMap::new()
    };

    let (refuted, active): (Vec<&MergedFinding>, Vec<&MergedFinding>) = merged
        .findings
        .iter()
        .partition(|f| f.verification.status == VerificationStatus::Refuted);

    let high_count = active.iter().filter(|f| f.severity == Severity::High).count();
    let medium_count = active
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let low_count = active.iter().filter(|f| f.severity == Severity::Low).count();

    let html = render_html(
        &manifest,
        &merged,
        &active,
        &refuted,
        &human_reviews,
        &exec_results,
    );
    let csv = render_csv(&merged.findings, &human_reviews, &exec_results);

    let html_rel = "report/report.html".to_string();
    let csv_rel = "report/findings.csv".to_string();
    atomic_write_bytes(&work_dir.join(&html_rel), html.as_bytes())?;
    atomic_write_bytes(&work_dir.join(&csv_rel), csv.as_bytes())?;

    Ok(ReportSummary {
        active_findings: active.len(),
        high_count,
        medium_count,
        low_count,
        refuted_findings: refuted.len(),
        excluded_files: manifest.files.excluded_files.len(),
        unverified_files: merged.unverified_files.len() + manifest.files.unreadable_files.len(),
        html_path: html_rel,
        csv_path: csv_rel,
    })
}

fn render_html(
    manifest: &Manifest,
    merged: &MergedFindingsReport,
    active: &[&MergedFinding],
    refuted: &[&MergedFinding],
    human_reviews: &BTreeMap<String, HumanReviewEntry>,
    exec_results: &BTreeMap<String, ExecutionResultEntry>,
) -> String {
    let high_count = active.iter().filter(|f| f.severity == Severity::High).count();
    let medium_count = active
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let low_count = active.iter().filter(|f| f.severity == Severity::Low).count();
    let unverified_total = merged.unverified_files.len() + manifest.files.unreadable_files.len();

    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"ja\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str(&format!(
        "<title>Security Diff Review - {}</title>\n",
        escape_html(&manifest.repository.name)
    ));
    out.push_str(
        r#"<style>
:root { --bg:#ffffff; --fg:#1f2328; --muted:#57606a; --border:#d0d7de; --card:#f6f8fa; --high:#cf222e; --med:#9a6700; --low:#0969da; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#0d1117; --fg:#e6edf3; --muted:#8b949e; --border:#30363d; --card:#161b22; --high:#f85149; --med:#d29922; --low:#58a6ff; }
}
body { font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--fg); margin:24px; line-height:1.5; }
h1, h2 { border-bottom:1px solid var(--border); padding-bottom:6px; }
.summary { display:grid; grid-template-columns:repeat(auto-fit, minmax(140px, 1fr)); gap:12px; margin:16px 0; }
.card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:12px; }
.card .label { font-size:12px; color:var(--muted); }
.card .value { font-size:24px; font-weight:700; }
table { width:100%; border-collapse:collapse; margin:12px 0; table-layout:fixed; }
th, td { border:1px solid var(--border); padding:8px; text-align:left; vertical-align:top; overflow-wrap:anywhere; }
th { background:var(--card); }
code, pre { font-family: ui-monospace, SFMono-Regular, monospace; font-size:12px; overflow-wrap:anywhere; white-space:pre-wrap; }
.badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:600; border:1px solid currentColor; }
.sev-high { color:var(--high); }
.sev-medium { color:var(--med); }
.sev-low { color:var(--low); }
details { border:1px solid var(--border); border-radius:6px; padding:10px 14px; margin:12px 0; background:var(--card); }
summary { cursor:pointer; font-weight:600; }
</style>
</head>
<body>
"#,
    );

    out.push_str(&format!(
        "<h1>リリース差分セキュリティレビュー: {}</h1>\n",
        escape_html(&manifest.repository.name)
    ));
    out.push_str("<p>本レポートは静的解析による候補一覧です。高重大度の指摘は必ず人がコードを確認してください。</p>\n");

    // Summary cards (post-merge counts).
    out.push_str("<section class=\"summary\" aria-label=\"Summary\">\n");
    out.push_str(&summary_card("有効指摘（統合後）", &active.len().to_string(), ""));
    out.push_str(&summary_card("High", &high_count.to_string(), "sev-high"));
    out.push_str(&summary_card("Medium", &medium_count.to_string(), "sev-medium"));
    out.push_str(&summary_card("Low", &low_count.to_string(), "sev-low"));
    out.push_str(&summary_card("反証済み（折畳み）", &refuted.len().to_string(), ""));
    out.push_str(&summary_card(
        "対象外ファイル",
        &manifest.files.excluded_files.len().to_string(),
        "",
    ));
    out.push_str(&summary_card("未確認・読込不可", &unverified_total.to_string(), ""));
    out.push_str("</section>\n");

    // Audit metadata table.
    out.push_str("<h2>実行メタデータ（監査記録）</h2>\n<table><tbody>\n");
    out.push_str(&meta_row("Run ID", &manifest.run_id));
    out.push_str(&meta_row("Created At", &manifest.created_at));
    out.push_str(&meta_row("Stack", &manifest.repository.stack));
    out.push_str(&meta_row(
        "Base Revision",
        &format!("{} ({})", manifest.revisions.base_ref, manifest.revisions.base_sha),
    ));
    out.push_str(&meta_row(
        "Release Revision",
        &format!(
            "{} ({})",
            manifest.revisions.release_ref, manifest.revisions.release_sha
        ),
    ));
    out.push_str(&meta_row(
        "Standards",
        &format!(
            "OWASP Top 10 {}, CWE {}, ASVS {}, Scale: {}",
            manifest.standards.owasp_top10_version,
            manifest.standards.cwe_version,
            manifest.standards.asvs_version,
            manifest.standards.severity_scale
        ),
    ));
    out.push_str(&meta_row("Model Tier", &manifest.execution.model_tier));
    out.push_str(&meta_row("Data Egress Scope", &manifest.execution.data_egress_scope));
    out.push_str("</tbody></table>\n");

    // Active findings section.
    out.push_str("<h2>指摘一覧（有効・未確定）</h2>\n");
    if active.is_empty() {
        out.push_str("<p>有効な指摘はありません。</p>\n");
    } else {
        out.push_str(&render_findings_table(active, human_reviews, exec_results));
    }

    // Refuted findings folded in <details> (Principle 4: never silently drop).
    out.push_str(&format!(
        "<details><summary>反証済みの指摘（{} 件）</summary>\n",
        refuted.len()
    ));
    if refuted.is_empty() {
        out.push_str("<p>反証済みの指摘はありません。</p>\n");
    } else {
        out.push_str(&render_findings_table(refuted, human_reviews, exec_results));
    }
    out.push_str("</details>\n");

    // Unverified and unreadable files.
    out.push_str("<h2>未確認・読込不可ファイル</h2>\n");
    if unverified_total == 0 {
        out.push_str("<p>未確認・読込不可ファイルはありません。</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>ファイル</th><th>種別</th><th>理由</th></tr></thead><tbody>\n");
        for f in &manifest.files.unreadable_files {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>読込不可</td><td>{}</td></tr>\n",
                escape_html(&f.path),
                escape_html(&f.error)
            ));
        }
        for f in &merged.unverified_files {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>未確認</td><td>{}</td></tr>\n",
                escape_html(&f.path),
                escape_html(&f.reason)
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    // Excluded files.
    out.push_str(&format!(
        "<details><summary>対象外ファイル（{} 件）</summary>\n",
        manifest.files.excluded_files.len()
    ));
    if manifest.files.excluded_files.is_empty() {
        out.push_str("<p>対象外ファイルはありません。</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>ファイル</th><th>除外理由</th></tr></thead><tbody>\n");
        for f in &manifest.files.excluded_files {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td></tr>\n",
                escape_html(&f.path),
                escape_html(&f.reason)
            ));
        }
        out.push_str("</tbody></table>\n");
    }
    out.push_str("</details>\n");

    out.push_str("</body>\n</html>\n");
    out
}

fn render_findings_table(
    findings: &[&MergedFinding],
    human_reviews: &BTreeMap<String, HumanReviewEntry>,
    exec_results: &BTreeMap<String, ExecutionResultEntry>,
) -> String {
    let mut out = String::new();
    out.push_str("<table><thead><tr>");
    out.push_str("<th style=\"width:9%\">ID / 重大度</th>");
    out.push_str("<th style=\"width:18%\">場所 / 導入リビジョン</th>");
    out.push_str("<th style=\"width:13%\">分類 / 検証</th>");
    out.push_str("<th style=\"width:35%\">主張・根拠・悪用シナリオ</th>");
    out.push_str("<th style=\"width:25%\">推奨対応 / 人間確認</th>");
    out.push_str("</tr></thead><tbody>\n");

    for f in findings {
        let sev_class = match f.severity {
            Severity::High => "sev-high",
            Severity::Medium => "sev-medium",
            Severity::Low => "sev-low",
        };
        let human_note = human_reviews
            .get(&f.id)
            .map(|h| {
                format!(
                    "<br><strong>人間確認:</strong> {} ({}) - {}",
                    escape_html(&h.decision),
                    escape_html(&h.reviewer),
                    escape_html(&h.note)
                )
            })
            .unwrap_or_default();

        let children_note = if f.merge_info.children.is_empty() {
            String::new()
        } else {
            let ids: Vec<&str> = f
                .merge_info
                .children
                .iter()
                .map(|c| c.id.as_str())
                .collect();
            format!(
                "<br><small>統合元: {}</small>",
                escape_html(&ids.join(", "))
            )
        };

        let exec_note = exec_results
            .get(&f.id)
            .map(|e| {
                format!(
                    "<br><span class=\"badge sev-high\">実行検証: {} ({}/{})</span><br><small>成果物: <code>{}</code></small>",
                    escape_html(&e.status),
                    e.reproductions,
                    e.attempts,
                    escape_html(&e.artifact_dir)
                )
            })
            .unwrap_or_default();

        out.push_str("<tr>");
        out.push_str(&format!(
            "<td><code>{}</code><br><span class=\"badge {}\">{}</span><br><small>conf: {:.2}</small>{}</td>",
            escape_html(&f.id),
            sev_class,
            escape_html(f.severity.as_str()),
            f.confidence,
            children_note
        ));
        out.push_str(&format!(
            "<td><code>{}:{}</code><pre>{}</pre><small>由来: <code>{}</code></small></td>",
            escape_html(&f.file),
            f.line,
            escape_html(&f.original_line),
            escape_html(&f.introduced_revision)
        ));
        out.push_str(&format!(
            "<td><strong>{}</strong><br><code>{}</code><br>検証: <code>{}</code><br><small>{}</small>{}</td>",
            escape_html(&f.category),
            escape_html(&f.cwe_id),
            escape_html(f.verification.status.as_str()),
            escape_html(&f.verification.evidence),
            exec_note
        ));
        out.push_str(&format!(
            "<td><strong>{}</strong><br>原因: {}<br>悪用: {}</td>",
            escape_html(&f.claim),
            escape_html(&f.root_cause),
            escape_html(&f.exploit_scenario)
        ));
        out.push_str(&format!(
            "<td>{}{}</td>",
            escape_html(&f.recommendation),
            human_note
        ));
        out.push_str("</tr>\n");
    }

    out.push_str("</tbody></table>\n");
    out
}

fn summary_card(label: &str, value: &str, extra_class: &str) -> String {
    format!(
        "<div class=\"card\"><div class=\"label\">{}</div><div class=\"value {}\">{}</div></div>\n",
        escape_html(label),
        extra_class,
        escape_html(value)
    )
}

fn meta_row(key: &str, value: &str) -> String {
    format!(
        "<tr><th style=\"width:22%\">{}</th><td>{}</td></tr>\n",
        escape_html(key),
        escape_html(value)
    )
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_csv(
    findings: &[MergedFinding],
    human_reviews: &BTreeMap<String, HumanReviewEntry>,
    exec_results: &BTreeMap<String, ExecutionResultEntry>,
) -> String {
    let mut out = String::from(
        "id,severity,confidence,verification_status,exec_verification_status,file,line,introduced_revision,category,cwe_id,claim,recommendation,human_decision\n",
    );
    for f in findings {
        let human_decision = human_reviews
            .get(&f.id)
            .map(|h| h.decision.as_str())
            .unwrap_or("");
        let exec_status = exec_results
            .get(&f.id)
            .map(|e| e.status.as_str())
            .unwrap_or("");
        let cols = [
            f.id.as_str(),
            f.severity.as_str(),
            &format!("{:.2}", f.confidence),
            f.verification.status.as_str(),
            exec_status,
            f.file.as_str(),
            &f.line.to_string(),
            f.introduced_revision.as_str(),
            f.category.as_str(),
            f.cwe_id.as_str(),
            f.claim.as_str(),
            f.recommendation.as_str(),
            human_decision,
        ];
        let line: Vec<String> = cols.iter().map(|c| escape_csv(c)).collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    out
}

fn escape_csv(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}
