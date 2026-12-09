---
name: security-diff-review
description: >-
  Run a deterministic two-stage static security review on a Git release diff
  (base ref -> release ref) using the `sec-diff-review` Rust CLI and isolated
  reviewer/verifier subagents. Use when asked to perform a release diff security
  review, estimate review cost/batches, or resume an interrupted review run.
---

# Release Diff Security Review Runbook

This skill executes stages ①–⑩ of the static release diff security review using the single-binary Rust CLI (`sec-diff-review`) and isolated subagents (`define_subagent` + `invoke_subagent`). No Python or external script runtime is required.

> **Reference files (relative to this skill directory)**:
> - Rust review criteria & CWE/OWASP map: `references/cwe-owasp-map.md`
> - JSON Schemas: `references/schemas/{manifest,stage1-batch,stage2-verify,merged-findings}.schema.json`
> - Subagent prompt templates: `references/prompts/{stage1-rust-reviewer,stage2-verifier}.md`

---

## Prerequisites

1. Locate or build the Linux binary:
   - Default path in this repository: `tools/sec-diff-review/target/release/sec-diff-review`
   - If missing, build with `cargo build --release --manifest-path tools/sec-diff-review/Cargo.toml`.
2. Confirm inputs with the user (if not already provided):
   - Target Git repository path (`--repo`)
   - Config file (`--config`, e.g., `sec-review.toml`; see `config/sec-review.example.toml`)
   - Base ref (`--base`, optional if `default_base_ref` is set in config) and Release ref (`--release`)
   - Private work directory outside VCS (`--work-dir`, e.g., `/tmp/sec-diff-review/<run_id>`). For resuming an interrupted run, reuse the existing `work_dir` and skip directly to Step 3 or Step 5 based on `state.json`.

---

## Step 1: Deterministic Preprocessing & Estimate (①–④)

Run the three preprocessing subcommands in order:

```bash
SEC_CLI="<path-to-sec-diff-review>"
"$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" --repo "$REPO" prepare --base "$BASE" --release "$RELEASE"
"$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" --repo "$REPO" context
"$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" --repo "$REPO" split
```

Handle exit codes explicitly:
- `2`: Repository has `enabled = false` in config -> stop and inform the user that this repository is out of scope.
- `10`: `prepare` found unreadable/binary files (recorded in `manifest.json` -> `files.unreadable_files`). Continue to `context` and `split`, and highlight the unreadable count in the approval prompt.
- `1`: Fatal error -> stop and report the stderr JSON error.

---

## Step 2: Pre-Execution Approval Gate (Mandatory)

Read `<work_dir>/manifest.json` and present a concise approval summary to the user:
- Repository name, stack, fixed `base_sha` -> `release_sha`
- File counts: `target_file_count`, `excluded_file_count`, `unreadable_file_count`
- Diff size: `total_diff_lines`, `total_diff_bytes`
- Batch count & estimated agent runs: `batch_count` (Stage 1), `estimated_stage2_agents_max` (Stage 2 upper bound)
- `execution.model_tier` and `execution.data_egress_scope`

**STOP and wait for explicit user approval before launching any subagents.**
If `target_file_count == 0`, skip Stages 1–2 and proceed directly to `merge` -> `report` -> `cleanup` if the user still wants an audit record.

---

## Step 3: Stage 1 — Parallel Batch Review (⑤)

1. Define the Stage 1 reviewer subagent once per conversation using `define_subagent`:
   - `Name`: `sec-stage1-reviewer`
   - `EnableWriteTools`: `true` (restricted by system prompt to writing only its assigned output JSON file; never execute target code)
   - `SystemPrompt`: contents of `references/prompts/stage1-rust-reviewer.md` (System Prompt section)
2. Loop until `dispatch --stage 1` returns `tasks: []`:
   - Run:
     ```bash
     "$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" dispatch --stage 1
     ```
   - Launch all returned tasks in parallel via `invoke_subagent` (`TypeName: "sec-stage1-reviewer"`, `Model: <manifest.execution.model_tier>`, distinct `Role` such as `"Stage 1 Reviewer batch-001"`), filling in the Task Prompt Template from `references/prompts/stage1-rust-reviewer.md`.
   - Wait for subagents to finish.
   - For each finished task, validate and persist its output via Rust CLI:
     ```bash
     "$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" ingest --stage 1 --task-id "<batch_id>" --input "$WORK_DIR/<suggested_output_tmp>"
     ```
   - If `ingest` exits with `23` (schema/constraint violation), retry that single batch once with the returned validation error list. If it fails a second time, do not silently drop it — leave it uncompleted so `merge` records its files under `unverified_files`.

---

## Step 4: Stage 1 Mechanical Verification

Run:
```bash
"$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" verify --mode stage1
```

Handle exit codes:
- `0`: All coverage, `original_line`, and 0-secret checks passed -> proceed to Step 5.
- `22` (**Secret detected**): **STOP immediately.** Do not proceed to Stage 2 or report publication. Identify the file/line/rule from `secret_hits`, sanitize the offending output without echoing the raw secret, and re-run `verify`.
- `20` (Coverage missing): Re-review only `missing_coverage_files` once (update the corresponding batch output and re-`ingest`). Remaining gaps stay in `unverified_files`.
- `21` (Line mismatch): Inspect `line_mismatches` (note `suggested_line`). Correct verified line numbers or re-run the affected batch once; unresolved items remain flagged for human review.

---

## Step 5: Stage 2 — Independent Verification (⑥)

1. Define the Stage 2 verifier subagent once per conversation using `define_subagent`:
   - `Name`: `sec-stage2-verifier`
   - `EnableWriteTools`: `true` (restricted by system prompt to writing only its assigned output JSON file)
   - `SystemPrompt`: contents of `references/prompts/stage2-verifier.md` (System Prompt section)
2. Loop until `dispatch --stage 2` returns `tasks: []`:
   - Run:
     ```bash
     "$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" dispatch --stage 2
     ```
     *(Rust CLI automatically extracts only location + claim into `stage2/inputs/<finding_id>.input.json`, structurally enforcing Principle 9.)*
   - Launch a **fresh** `invoke_subagent` per returned task (`TypeName: "sec-stage2-verifier"`, `Model: <manifest.execution.model_tier>`, `Role: "Stage 2 Verifier <finding_id>"`) using the Task Prompt Template from `references/prompts/stage2-verifier.md`. Never reuse a Stage 1 reviewer subagent.
   - For each finished task, run:
     ```bash
     "$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" ingest --stage 2 --task-id "<finding_id>" --input "$WORK_DIR/<suggested_output_tmp>"
     ```
   - On exit code `23`, retry once with the validation error details. If still failing, leave uningested so `merge` records `status: "uncertain"` (Principle 10).

---

## Step 6: Merge, Blame, Report & Final Secret Scan (⑦, ⑨, ⑩)

Run the deterministic post-processing pipeline:

```bash
"$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" merge
"$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" --repo "$REPO" blame
"$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" report
"$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" verify --mode final
```

- If `verify --mode final` exits with `22`, **STOP immediately**, sanitize the leaked secret, regenerate the report, and re-verify until exit code `0`.

---

## Step 7: Human Confirmation (⑧) & Mandatory Cleanup

1. Summarize the final counts (`active_findings`, `high`, `medium`, `low`, `refuted`, `excluded`, `unverified`) and provide clickable links to `report/report.html` and `report/findings.csv`.
2. For all unrefuted `high` severity findings, present each finding's location, `original_line`, `introduced_revision`, and claim so the user can perform Stage 8 human code review (optionally recording decisions in `report/human-review.json` and re-running `report`).
3. Once the user confirms the report is complete (or immediately if no further source inspection is needed), run mandatory cleanup to remove copied source trees while preserving audit artifacts and reports:
   ```bash
   "$SEC_CLI" --config "$CONFIG" --work-dir "$WORK_DIR" cleanup
   ```
