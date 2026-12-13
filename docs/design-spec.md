> Japanese translation: [design-spec.ja.md](./design-spec.ja.md)

# Release Diff Security Review — Architecture & Interface Specification (Phase 0)

This specification defines the Phase 0 contracts translating [security_check_concept.md](../security_check_concept.md) into an Antigravity Plugin + `invoke_subagent` + single-binary Rust CLI (`sec-diff-review`) with zero Python or external scripting runtime dependencies.

- **Pilot target stack**: Rust
- **Target platform**: Linux (single binary)
- **Distribution model**: Repository layout directly bundleable as an Antigravity Plugin

---

## 1. Repository & Plugin Layout

```text
vuln_check/
├── plugin.json                                      # Antigravity plugin manifest
├── rules/
│   └── AGENTS.md                                    # Layer 1: thin always-on rule (approval gate, zero secrets, cleanup)
├── skills/
│   └── security-diff-review/
│       ├── SKILL.md                                 # Layer 2: runbook, estimate approval, parallel subagents, human review
│       └── references/
│           ├── cwe-owasp-map.md                     # Chapter 7: public standards mapping & Rust review categories (versioned)
│           ├── prompts/                             # Stage 1 / Stage 2 prompt templates
│           └── schemas/                             # Chapter 8: JSON Schemas
│               ├── manifest.schema.json
│               ├── stage1-batch.schema.json
│               ├── stage2-verify.schema.json
│               └── merged-findings.schema.json
├── tools/
│   └── sec-diff-review/                             # Layer 3: single-binary Rust CLI crate
├── config/
│   └── sec-review.example.toml                      # Layer 4: repository config template
└── docs/
    └── design-spec.md                               # This specification
```

---

## 2. Work Directory (`work_dir`) Layout & Confidentiality

Per Principle 11 (confidential handling of work artifacts) and Chapters 9–10 (resumability and auditability), each review run uses a dedicated private work directory.

- **Location**: Outside the target repository's version control (default example: `/tmp/sec-diff-review/<run_id>`), with owner-only permissions (`0700`).
- **Separation of deleted vs. retained artifacts**:

```text
<work_dir>/
├── state.json                    # [Retained] Progress & resume checkpoint (atomic writes)
├── manifest.json                 # [Retained] Fixed revisions, batch definitions, excluded/unreadable lists, estimate, audit metadata
├── source/                       # [Deleted by cleanup] Sensitive source copies
│   ├── full/                     #   Release-version full files (UTF-8 / LF normalized)
│   ├── diff/                     #   Per-file unified diffs (UTF-8 / LF normalized)
│   └── context/                  #   Read-only copy of unchanged context directories (0444/0555)
├── batches/                      # [Retained] Deterministic size-based batches & call index
│   ├── call-index.json
│   └── batch-001.json
├── stage1/                       # [Retained] Stage 1 batch outputs (batch-001.findings.json ...)
├── stage2/                       # [Retained] Stage 2 isolated inputs & verification outputs
├── merged/                       # [Retained] Merged and git-blamed findings
│   ├── findings.merged.json
│   └── findings.blamed.json
└── report/                       # [Retained] Final deliverables
    ├── report.html               #   Single-file self-contained HTML report
    ├── findings.csv              #   RFC 4180 CSV summary
    └── human-review.json         #   Optional Stage 8 human review records
```

### Atomic Writes & Resume Contract
- `state.json` and all stage JSON outputs are written to a sibling temporary file (`*.tmp.<pid>`), fsynced, and atomically replaced via `rename(2)`.
- On resume, **only units marked `completed` in `state.json`** are skipped; unrecorded stale files are never trusted and are re-executed.

---

## 3. Configuration File Specification (`sec-review.toml`)

One file per target repository, passed via `--config`.

| Section | Key | Type | Required | Description |
| --- | --- | --- | --- | --- |
| `[repository]` | `name` | string | Yes | Repository identifier for reports and audit records |
| `[repository]` | `enabled` | bool | Yes | If `false`, exit explicitly with code `2` (out of scope) |
| `[repository]` | `stack` | string | Yes | Target stack (`"rust"` for pilot) |
| `[repository]` | `default_base_ref` | string | No | Default base ref (e.g., `"origin/main"`) |
| `[repository]` | `encoding` | string | No | Input encoding label (default: `"utf-8"`, e.g., `"shift_jis"`) |
| `[scope]` | `include_extensions` | string[] | Yes | Included file extensions (e.g., `[".rs", ".toml"]`) |
| `[scope]` | `context_dirs` | string[] | Yes | Unchanged directories exported as read-only context |
| `[[scope.exclude]]` | `glob` | string | No | Glob pattern to exclude |
| `[[scope.exclude]]` | `reason` | string | No | Explicit exclusion reason (shown in report) |
| `[batching]` | `max_diff_bytes` | integer | Yes | Max diff bytes per batch (deterministic size-based split) |
| `[batching]` | `max_files_per_batch` | integer | Yes | Max files per batch |
| `[execution]` | `max_parallel_reviewers` | integer | Yes | Max concurrent Stage 1 reviewers |
| `[execution]` | `max_parallel_verifiers` | integer | Yes | Max concurrent Stage 2 verifiers |
| `[execution]` | `model_tier` | string | No | Model tier for `invoke_subagent` (`"inherit"`, `"pro"`, `"flash"`, `"flash_lite"`) |
| `[execution]` | `data_egress_scope` | string | Yes | Disclosure of what is sent to the model (shown at approval gate) |
| `[standards]` | `owasp_top10_version` | string | Yes | OWASP Top 10 version (e.g., `"2021"`) |
| `[standards]` | `cwe_version` | string | Yes | CWE version (e.g., `"4.16"`) |
| `[standards]` | `asvs_version` | string | Yes | OWASP ASVS version (e.g., `"4.0.3"`) |
| `[standards]` | `severity_scale` | string | Yes | Severity scale identifier (e.g., `"cvss-v3.1-3tier"`) |
| `[[suppression_rules]]` | `id` | string | No | Numbered organization suppression rule ID (e.g., `"SUP-001"`) |
| `[[suppression_rules]]` | `description` | string | No | Rule scope description |
| `[[suppression_rules]]` | `reason` | string | No | Rationale cited by Stage 2 verifiers |

---

## 4. Rust CLI (`sec-diff-review`) Subcommand Specification

All subcommands emit structured JSON logs to `stderr` and machine-readable JSON summaries to `stdout`.

### 4.1 Global Options
- `--config <PATH>`: Path to `sec-review.toml`
- `--work-dir <PATH>`: Private work directory
- `--repo <PATH>`: Target Git repository path (default: `.`)

### 4.2 Subcommands

| Subcommand | Stage | Key Arguments | Behavior & Outputs |
| --- | --- | --- | --- |
| `prepare` | ①–② | `--base <REF> --release <REF>` | Fix `base_sha` / `release_sha`, extract release full text & diffs normalized to UTF-8/LF, exclude line-ending-only changes with reason, record unreadable/binary files (exit `10`), write `manifest.json` & `state.json`. |
| `context` | ③ | *(global only)* | Export `scope.context_dirs` from `release_sha` to `source/context/` as UTF-8/LF and apply recursive read-only permissions (`0444`/`0555`). |
| `split` | ④ | *(global only)* | Build Rust symbol call index (`batches/call-index.json`), partition targets deterministically by diff size (First-Fit Decreasing) into `batches/batch-NNN.json`, update `manifest.json` with pre-execution estimate. |
| `dispatch` | ⑤–⑥ | `--stage <1\|2>` | Return up to `max_parallel_*` pending tasks from `state.json`. For `--stage 2`, mechanically extract **only location + 1-sentence claim** into `stage2/inputs/<finding_id>.input.json`, stripping Stage 1 reasoning (Principle 9). |
| `ingest` | ⑤–⑥ | `--stage <1\|2> --task-id <ID> --input <PATH>` | Strictly validate subagent JSON via Rust `serde` types & constraints; atomically persist and mark `completed` in `state.json`, or return structured errors with exit code `23`. |
| `verify` | Mechanical Check | `--mode <stage1\|final>` | **`stage1`**: 100% file coverage check (`20`), `file`/`line`/`original_line` verification with nearest-line suggestion (`21`), and secret scan (`22`).<br>**`final`**: 0-secret scan across `stage1/`, `stage2/`, `merged/`, `report/` (`22`). |
| `merge` | ⑦ | *(global only)* | Attach Stage 2 verdicts (missing verdicts default to `uncertain`), deduplicate same-file / nearby-line (≤ 2) / same-CWE findings preserving `children` and taking max severity, collect unverified files into `merged/findings.merged.json`. |
| `blame` | ⑨ | *(global only)* | Run `git blame -w` with `original_line` drift correction; attribute introducing commit SHA, `"既存"` (pre-existing at `base_sha`), or `"削除"` (deleted file) into `merged/findings.blamed.json`. |
| `report` | ⑩ | *(global only)* | Render self-contained HTML (`report/report.html` with refuted findings folded in `<details>`, excluded/unverified tables, audit metadata, optional Stage 11 execution badges) and RFC 4180 CSV (`report/findings.csv`). |
| `cleanup` | Cleanup | *(global only)* | Restore owner write bits on `source/context` and remove `work_dir/source/` while retaining `manifest.json`, `state.json`, `stage1/`, `stage2/`, `merged/`, and `report/`. |

### 4.3 Exit Code Contract

| Code | Meaning | Orchestrator Handling |
| --- | --- | --- |
| `0` | Success / checks passed | Proceed to next stage |
| `1` | General error (args, config, Git failure) | Stop and report error |
| `2` | Repository disabled (`enabled = false`) | Exit cleanly as out of scope |
| `10` | `prepare` found unreadable files (recorded in `manifest.json`) | Warn user; list under Unverified in report |
| `20` | `verify` failed: missing file coverage | Re-review missing files once |
| `21` | `verify` failed: `line` / `original_line` mismatch | Correct or re-run affected batch once |
| `22` | `verify` failed: **secret leak detected** | **Immediate hard stop**; sanitize before publishing |
| `23` | `ingest` failed: schema or constraint violation | Retry task once; leave unverified/uncertain if still failing |

---

## 5. Pure Rust CLI + `invoke_subagent` Orchestration

All deterministic control, state transitions, independence filtering, and schema validation live in `sec-diff-review`. The parent agent drives parallel execution via `define_subagent` and `invoke_subagent` following `skills/security-diff-review/SKILL.md`:

1. **Approval gate**: Run `prepare -> context -> split` and present the estimate and `data_egress_scope`; never launch subagents without explicit user approval.
2. **Stage 1 (Parallel Review)**: Loop `dispatch --stage 1` -> parallel `invoke_subagent` (`sec-stage1-reviewer`) -> `ingest --stage 1`. Subagents write JSON to their assigned temporary path and return only a one-line status to keep parent context lean.
3. **Mechanical Verification**: Run `verify --mode stage1`. Hard-stop on `22`; re-review missing files on `20`; resolve line drift on `21`.
4. **Stage 2 (Independent Verification)**: Loop `dispatch --stage 2` (which generates isolated claim-only inputs) -> fresh `invoke_subagent` (`sec-stage2-verifier`) -> `ingest --stage 2`.
5. **Consolidation & Cleanup**: Run `merge -> blame -> report -> verify --mode final`, present unrefuted `high` findings for Stage 8 human confirmation, and run `cleanup`.

---

## 6. Boundary with Chapter 6 (Isolated Dynamic Execution)

Stage 11 is implemented as a separate binary (`tools/sec-exec-verify/`) and separate skill (`skills/security-exec-verify/SKILL.md`), connected strictly via file contracts:

- **Input**: Reads only `severity == "high"` and `verification.status != "refuted"` findings from `merged/findings.blamed.json`.
- **Output**: Never mutates static findings; writes supplemental results to `dynamic/execution-results.json`, which `sec-diff-review report` optionally merges for display.
- **Isolation**: Enforces strong isolation runtimes (`io.containerd.kata.v2` / `runsc`) in code (exit code `30` on rejection); see [isolation-setup.md](./isolation-setup.md).
