> Japanese translation: [README.ja.md](./README.ja.md)

# Release Diff Security Review (`vuln_check`)

A deterministic, two-stage static security review system for Git release diffs (`base ref -> release ref`), paired with an optional, strongly isolated microVM dynamic verification harness (Stage 11).

Designed as a **Python-free, Rust-first** Antigravity Plugin bundle: all deterministic preprocessing, mechanical verification, state management, independence enforcement, and reporting live in single-binary Rust CLIs, while LLM agents focus strictly on wide-recall discovery and independent adversarial verification.

---

## Architecture

The system separates responsibilities across four layers to guarantee determinism, auditability, and low context overhead:

| Layer | Location | Responsibility |
| --- | --- | --- |
| **1. Always-On Guardrails Rule** | `rules/AGENTS.md` | Default-off execution, mandatory pre-execution cost/scope approval gate, static-only enforcement for Stages 1–2, zero-secret output policy, and mandatory source-copy cleanup. |
| **2. Agent Skills & Prompts** | `skills/security-diff-review/`<br>`skills/security-exec-verify/` | Step-by-step runbooks, CWE/OWASP/CVSS review criteria (Rust pilot stack), JSON Schemas, and isolated Stage 1 / Stage 2 subagent prompt templates. |
| **3. Single-Binary Rust CLIs** | `tools/sec-diff-review/`<br>`tools/sec-exec-verify/` | Deterministic Git preprocessing, size-based batching, isolated task dispatch, strict schema ingestion, mechanical verification, merge, `git blame`, HTML/CSV reporting, and Kata microVM execution harness. |
| **4. Repository & Target Config** | `config/*.toml` | Per-repository scope, exclusion rules with reasons, context directories, parallelism, model/data-egress disclosure, public standard versions, and dynamic target detector limits. |

### End-to-End Flow

```mermaid
flowchart TD
    Refs["Git base ref .. release ref"] --> Prep["sec-diff-review: prepare / context / split\nFix SHAs, UTF-8/LF normalize, RO context, size-based batches"]
    Prep --> Gate{"Pre-Execution Approval Gate\n(Default Off)"}
    Gate -->|Approved| S1["Stage 1: Parallel Batch Reviewers\n(Wide recall, exact original_line)"]
    S1 --> Ing1["sec-diff-review: ingest & verify (stage1)\nSchema check, 100% coverage, line match, 0-secret scan"]
    Ing1 --> Disp2["sec-diff-review: dispatch (stage2)\nStrip reasoning; emit location + 1-sentence claim only"]
    Disp2 --> S2["Stage 2: Independent Verifiers\n(Fresh context, read-only source lookup)"]
    S2 --> Post["sec-diff-review: merge / blame / report / verify (final) / cleanup\nSelf-contained HTML + CSV, delete source copies"]
    Post --> High["High-Severity Unrefuted Findings"]
    High -.->|Optional Stage 11| Dyn["sec-exec-verify (Kata 4.4.0 microVMs)\nIsolated reproduction -> dynamic/execution-results.json"]
    Dyn -.->|Merge badges without mutating static findings| Post
```

---

## Repository Structure

```text
.
├── plugin.json                                     # Antigravity plugin manifest
├── rules/
│   └── AGENTS.md                                   # Thin always-on security guardrails
├── skills/
│   ├── security-diff-review/                       # Stages 1-10 static diff review skill
│   │   ├── SKILL.md
│   │   └── references/
│   │       ├── cwe-owasp-map.md                    # Rust review categories & CWE/OWASP/CVSS map
│   │       ├── prompts/                            # Stage 1 & Stage 2 subagent templates
│   │       └── schemas/                            # JSON Schemas (manifest, stage1, stage2, merged)
│   └── security-exec-verify/                       # Optional Stage 11 isolated execution skill
│       ├── SKILL.md
│       └── references/schemas/
│           └── execution-results.schema.json
├── tools/
│   ├── sec-diff-review/                            # Static review CLI (10 subcommands)
│   └── sec-exec-verify/                            # Isolated microVM verification CLI (5 subcommands)
├── config/
│   ├── sec-review.example.toml                     # Static review repository config template
│   └── dynamic-target.example.toml                 # Stage 11 dynamic target config template
├── sandbox/
│   ├── base/Dockerfile                             # Minimal non-root preflight image (uid 10001)
│   └── pilot-target/                               # Minimal Rust QA target for microVM tests
└── docs/
    ├── design-spec.md                              # CLI contracts, work_dir layout, exit codes
    └── isolation-setup.md                          # WSL2 + containerd + Kata 4.4.0 (CLH) setup guide
```

---

## Prerequisites & Building

### Static Review (`sec-diff-review`)
- Linux
- Rust toolchain (`cargo` / `rustc`, Rust 2024 edition)
- `git`

### Optional Dynamic Verification (`sec-exec-verify`, Stage 11)
- KVM (`/dev/kvm`, user in `kvm` group or rootful `ctr`)
- `containerd` (with `ctr`)
- Kata Containers 4.4.0 (`runtime-rs` `containerd-shim-kata-v2` + Cloud Hypervisor) — see `docs/isolation-setup.md`

### Build Both Release Binaries

```bash
cargo build --release --manifest-path tools/sec-diff-review/Cargo.toml
cargo build --release --manifest-path tools/sec-exec-verify/Cargo.toml
```

Binaries are produced at:
- `tools/sec-diff-review/target/release/sec-diff-review`
- `tools/sec-exec-verify/target/release/sec-exec-verify`

---

## Quick Start: Static Release Diff Review

1. Copy `config/sec-review.example.toml` and customize extensions, `context_dirs`, `exclude` rules, and `data_egress_scope` for your target repository.
2. Run deterministic preprocessing and estimate generation into a private work directory outside version control:

```bash
CLI="./tools/sec-diff-review/target/release/sec-diff-review"
CFG="./sec-review.toml"
WORK="/tmp/sec-diff-review/run-001"
REPO="/path/to/target-repo"

"$CLI" --config "$CFG" --work-dir "$WORK" --repo "$REPO" prepare --base main --release release
"$CLI" --config "$CFG" --work-dir "$WORK" --repo "$REPO" context
"$CLI" --config "$CFG" --work-dir "$WORK" --repo "$REPO" split
```

3. Review the printed estimate and `manifest.json`, then run the full agent workflow via the `security-diff-review` skill (`skills/security-diff-review/SKILL.md`):
   - `dispatch --stage 1` -> parallel Stage 1 reviewers -> `ingest --stage 1`
   - `verify --mode stage1` (coverage, `original_line`, 0-secret check)
   - `dispatch --stage 2` -> isolated Stage 2 verifiers -> `ingest --stage 2`
   - `merge` -> `blame` -> `report` -> `verify --mode final` -> `cleanup`

### `sec-diff-review` Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Success / all mechanical checks passed |
| `1` | General error (invalid arguments, config error, Git failure) |
| `2` | Repository is disabled (`repository.enabled = false`) |
| `10` | `prepare` encountered unreadable/binary files (recorded in `manifest.json`) |
| `20` | `verify` failed: missing file coverage |
| `21` | `verify` failed: finding `line` / `original_line` mismatch |
| `22` | `verify` failed: **secret leak detected** (hard stop; raw secrets are never echoed) |
| `23` | `ingest` failed: subagent JSON schema or constraint violation |

---

## Optional Stage 11: Isolated Dynamic Verification

`sec-exec-verify` verifies high-severity, unrefuted findings inside ephemeral microVMs with no external network and no mounted host secrets. Standard containers (`runc` / `crun`) are **rejected in code** (exit code `30`).

```mermaid
flowchart LR
    Static["merged/findings.blamed.json\n(high & unrefuted only)"] --> Pre["preflight\nAssert guest kernel != host kernel\n& non-root uid 10001"]
    Pre --> Inv["MicroVM #1: investigate\nKata CLH, no network, no secrets\n/poc mounted RW"]
    Inv -->|"Artifact-only boundary (poc/)"| Ver["MicroVM #2..N: verify (x N)\nFresh identical image, no network\n/poc mounted RO"]
    Ver --> Gate["Cheap Deterministic Gate\nDetector + multi-run aggregation\nconfirmed / flaky / not_reproduced"]
    Gate --> Out["dynamic/execution-results.json"]
    Out --> Rep["sec-diff-review report\n(supplemental badges)"]
```

```bash
EXEC_CLI="./tools/sec-exec-verify/target/release/sec-exec-verify"
DYN_CFG="./config/dynamic-target.example.toml"

# 1. Verify strong microVM isolation (guest kernel != host kernel, non-root)
"$EXEC_CLI" --config "$DYN_CFG" preflight

# 2. Extract high-severity, unrefuted candidates and estimate microVM runs
"$EXEC_CLI" --config "$DYN_CFG" extract-targets --work-dir "$WORK"

# 3. Investigate in microVM #1 (/poc:rw) and verify in N fresh microVMs (/poc:ro)
"$EXEC_CLI" --config "$DYN_CFG" investigate --work-dir "$WORK" --run-id run-001 --finding-id B001-F002
"$EXEC_CLI" --config "$DYN_CFG" verify --work-dir "$WORK" --run-id run-001 --finding-id B001-F002

# 4. Re-render static report to display execution verification badges & sweep containers
"$CLI" --config "$CFG" --work-dir "$WORK" report
"$EXEC_CLI" --config "$DYN_CFG" cleanup --run-id run-001
```

---

## Testing & Linting

```bash
(cd tools/sec-diff-review && cargo test && cargo clippy --all-targets -- -D warnings)
(cd tools/sec-exec-verify && cargo test && cargo clippy --all-targets -- -D warnings)
```

---

## Documentation

English documents are canonical; Japanese translations are provided alongside each file (`*.ja.md`).

- [Design & CLI Interface Specification](docs/design-spec.md) ([日本語](docs/design-spec.ja.md))
- [Kata Containers 4.4.0 + Cloud Hypervisor Setup Guide](docs/isolation-setup.md) ([日本語](docs/isolation-setup.ja.md))
- [Conceptual Design](security_check_concept.md) ([日本語](security_check_concept.ja.md))
- [Related OSS & Reference Implementations](security_review_agent_references.md) ([日本語](security_review_agent_references.ja.md))
- [Container Isolation Notes](container_isolation_notes.md) ([日本語](container_isolation_notes.ja.md))
- [Rust Review Categories & CWE / OWASP Mapping](skills/security-diff-review/references/cwe-owasp-map.md) ([日本語](skills/security-diff-review/references/cwe-owasp-map.ja.md))
