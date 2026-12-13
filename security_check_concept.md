> Japanese translation: [security_check_concept.ja.md](./security_check_concept.ja.md)

# Release Diff Security Review — Conceptual Design

## 1. Purpose

- Perform a static security review of code changed in a release (diff between a base branch and a release branch) **in a single run**, producing a candidate list for human review.
- Results are **static candidates**, not runtime-confirmed vulnerabilities. Final judgment always belongs to humans.
- By scoping strictly to the diff, keep cost and runtime practical even on large codebases.

## 2. Scope

| Item | Description |
| --- | --- |
| Input | Diff between two VCS references (base and release) plus unchanged code (for tracing callees/callers) |
| Output | Findings list (severity, confidence, rationale, introducing revision), verification results, explicit excluded/unverified lists, HTML report |
| Out of Scope | Exhaustive audit of unchanged legacy code. Stages 1–2 perform no building, execution, or dynamic testing (execution-based verification is an optional separate stage: Chapter 6) |
| Prerequisite | Present a cost estimate before execution and obtain explicit user approval (default is **off**) |
| Relationship to Higher-Level Checks | Targets the same release diff as pre-release checks (e.g., performance) as an optional module; runs independently and outputs into the same report set |
| Target Repositories | Configured per repository (with explicit opt-out); each repository defines base/release ref resolution, target file types, read-only context directories, language/stack, and templates |

## 3. Design Principles

1. **Focus on the diff; inspect surrounding code read-only**: Review changed lines while exposing unchanged callees/callers in a separate read-only tree.
2. **Stages 1–2 are strictly static and reproducible**: Pin a single revision for the entire run and make preprocessing deterministic (identical input yields identical output). Executing target code is restricted to an isolated separate stage (Chapter 6).
3. **Separate discovery from verification**: Stage 1 prioritizes recall (when unsure, report with lower confidence); Stage 2 attempts to refute.
4. **Never silently drop anything**: Fold refuted findings rather than deleting them. Always list excluded, unverified, and unreadable files.
5. **Maintain traceable evidence**: Every finding carries location (`file` and `line`), exact `original_line`, and the introducing revision.
6. **Mechanically verify everything that can be mechanically verified**: Use deterministic tools to verify file coverage, line-number validity, and absence of leaked secrets.
7. **Humans perform final confirmation**: High-severity findings must always be code-reviewed by a human with a recorded decision.
8. **Never include secrets in output**: Reference keys and credentials by variable/key name only.
9. **Enforce verifier independence**: Pass only the finding's location and claim to Stage 2 verifiers—never Stage 1 reasoning or other verifiers' judgments—and run each verifier in a fresh context to avoid persuasion bias.
10. **Never silence failures; default to keeping**: Unparseable outputs, inconclusive verdicts, or incomplete files are retained as "uncertain" or "unverified" rather than dropped. Prefer review effort over missed vulnerabilities.
11. **Treat work artifacts as confidential**: Source copies, diffs, and context trees may contain secrets or PII. Restrict storage permissions and delete source copies once finalized.

## 4. End-to-End Overview

```mermaid
flowchart TD
    Refs["Base ref / Release ref"] --> S1["1. Pin revisions to single commit SHAs"]
    S1 --> S2["2. Prepare changed files (release full text + normalized UTF-8/LF diffs)"]
    S2 --> S3["3. Export read-only context tree of unchanged layers"]
    S3 --> S4["4. Build call index + deterministic size-based batches"]
    S4 --> S5["5. Stage 1: Parallel batch review -> Findings + Coverage"]
    S5 --> S6["6. Stage 2: Verify upper-layer-dependent findings -> Confirmed / Refuted / Uncertain"]
    S6 --> S7["7. Merge duplicate and same-root-cause findings"]
    S7 --> S8["8. Human review of high-severity findings"]
    S8 --> S9["9. Attribute introducing revision via git blame"]
    S9 --> S10["10. Render HTML + CSV reports"]
    S10 -.->|Optional separate stage: Chapter 6| S11["11. Isolated execution verification of high-severity findings"]
```

## 5. Components

| Component | Responsibility | Key Design Points |
| --- | --- | --- |
| Preparation tool | Diff/full-text extraction, encoding unification, LF normalization | Exclude line-ending-only changes (record in excluded list); report unreadable files via explicit exit code |
| Context exporter | Create UTF-8 read-only copy of unchanged layers | Read-only permissions; export only configured directories |
| Splitter | Build call index and batches | **Split by diff size, not filename** (shared code across layers does not map by filename); deterministic output |
| Reviewers (Stage 1) | Statically review one batch; output findings + coverage | Language-specific templates; 1 agent per batch in parallel |
| Verifiers (Stage 2) | Resolve cross-layer findings by reading dependencies | Read-only access to pinned revision only |
| Merger | Auto-merge same-location/same-type; evidence-backed manual merge for shared root cause | Keep original findings under representative; adopt maximum severity |
| Attribution tool | Find introducing revision per finding line | Ignore whitespace/EOL-only changes; correct line drift via `original_line` |
| Report generator | Consolidate findings, verdicts, excluded, and unverified into single HTML | Collapse refuted findings; report post-merge counts |

## 6. Execution-Based Verification (Optional Separate Stage)

### 6.1 Purpose & Positioning

- For high-severity static findings worth testing dynamically, verify whether they **actually reproduce** to promote candidates to "execution-confirmed findings."
- Narrow scope (high severity only), placed strictly downstream of static review. Never mutate static review outputs; store promotion records separately.
- **Safety of executing untrusted target code** is the primary design concern—prioritize isolation over verification accuracy.

### 6.2 Conceptual Flow

```mermaid
flowchart TD
    In["High-severity static finding\n(location, category, exploit scenario)"] --> Inv["Investigation Environment (isolated)\nProduce reproduction artifact (input + steps)"]
    Inv -->|"Artifact only crosses boundary"| Ver["Verification Environment (clean identical image)\nIndependent verifier tests reproduction"]
    Ver --> Res["Confirmed / Not reproduced / Flaky\nAttach as supplemental execution result"]
    Res -.->|Optional| Patch["Patch generation & verification -> Human review before adoption"]
```

### 6.3 Design Principles

1. **Separate environments**: Investigation and verification run in distinct clean environments created from the same pre-built image so investigation state never leaks into verification. **Only the reproduction artifact crosses the boundary.**
2. **Adversarial verification**: Assume "it should not reproduce" and attempt to refute; do not expose investigator reasoning.
3. **Prefer executable evidence**: Use concrete runtime signals (exceptions, sanitizers, leaked values) over prose arguments; exclude unrelated failures or resource exhaustion.
4. **Cheap deterministic gates first**: Evaluate programmatic signals and multi-run repeatability before any LLM judgment.
5. **Match detectors to vulnerability classes**: Sanitizer builds for memory corruption; response/side-effect observation for injection or authorization flaws. Keep logic-only issues (e.g., complex authz policy) in human review.
6. **Deduplicate by root cause**: Compare semantic root cause rather than raw line numbers.
7. **Verify patches dynamically, then review by human**: Check build, reproduction elimination, existing tests, and variant inputs—humans still review for out-of-scope edits, symptom suppression, or new attack surface.
8. **Never auto-apply patches**: Never automatically apply generated patches to the target repository.

### 6.4 Isolation & Safety (Critical)

| Aspect | Policy |
| --- | --- |
| Isolation strength | Standard containers are insufficient. Require strong isolation that does not share the host kernel or mediates syscalls (lightweight microVMs or user-space kernels). |
| Network | Target environments must have **no external network egress**; only the orchestrator may access external networks. |
| Resources | Enforce memory/CPU/PID/time caps; start every run from a clean environment. |
| Secrets | Never mount credentials or keys (cloud, SSH, VCS, env secrets) into target or agent execution environments. |
| Tools | Grant minimal tools (read, write, execute); do not connect external write tools or untrusted extensions. |
| Permission bypass | Never bypass approval prompts outside strong isolation. |
| Untrusted target output | Traces, symbol names, and build logs are prompt-injection vectors. Explicitly delimit as untrusted data; human review remains the final defense. |
| Cleanup | Ensure forced termination leaves zero lingering processes or VMs; enforce naming conventions for bulk cleanup. |

### 6.5 Reproducibility & Operations

- Pair each target with its build definition and config (build steps, binary path, regression tests, resource caps) while keeping orchestrator code target-agnostic.
- Persist each stage incrementally so interrupted runs skip completed work and retry only failed units.
- Treat runs as stochastic; take the union across runs, start small to calibrate cost, and bound parallelism by API limits.
- Retain agent transcripts to refine prompts over time.

### 6.6 Integration Considerations

| Topic | Notes |
| --- | --- |
| Detectors | Match target language/stack (responses, exceptions, side effects); memory sanitizers do not apply directly to memory-safe web logic. |
| Reproduction environment | App servers, DBs, and external integrations require stubs or test fixtures—never production configs or secrets. |
| Scope | Restrict to high-severity findings surviving Stage 2. |
| Cost | Present pre-execution estimates and obtain approval before running long investigation sessions. |
| Result handling | Attach execution results alongside static findings, preserving reproduction input and steps. |

## 7. Review Criteria & Public Standards

Define review criteria mapped to **public taxonomies and standards**, adding custom text only for stack-specific nuances and organization policy.

### 7.1 Referenced Public Standards

| Purpose | Standard | Usage |
| --- | --- | --- |
| Classification | CWE | Assign CWE IDs and follow CWE definitions |
| High-level taxonomy | OWASP Top 10 | Category backbone; record edition year |
| Verification baseline | OWASP ASVS | Check coverage across auth, session, access control, input, crypto |
| Remediation guidance | OWASP Cheat Sheet Series | Basis for concrete recommendations |
| Language-specific rules | SEI CERT Secure Coding Standards | Memory safety, integers, concurrency, exceptions |
| Severity | CVSS | Reference scale mapped to 3-tier severity |
| Threat modeling | STRIDE / OWASP Threat Modeling | Optional threat model input framing |

### 7.2 Category-to-Standard Mapping (Examples)

| Category | OWASP Top 10 (2021) | Representative CWEs |
| --- | --- | --- |
| Access control / authz | A01 Broken Access Control | CWE-862, CWE-639, CWE-285 |
| Cryptography / PRNG / TLS | A02 Cryptographic Failures | CWE-327, CWE-330, CWE-295, CWE-916 |
| Injection (SQL, OS, XSS, template, XPath, LDAP) | A03 Injection | CWE-89, CWE-78, CWE-79, CWE-90, CWE-643 |
| Insecure design / business logic | A04 Insecure Design | CWE-840, CWE-367 |
| Misconfiguration & secrets | A05 / A02 | CWE-798, CWE-611, CWE-16 |
| Authentication & session | A07 Identification and Authentication Failures | CWE-287, CWE-384, CWE-613 |
| Integrity & deserialization | A08 Software and Data Integrity Failures | CWE-502 |
| Logging, errors, info exposure | A09 / A04 | CWE-200, CWE-209, CWE-532 |
| SSRF | A10 Server-Side Request Forgery | CWE-918 |
| File & path handling | A01 / A03 | CWE-22, CWE-434 |
| Input validation / mass assignment | A03 / A04 | CWE-20, CWE-915 |
| Concurrency & shared state | *(Outside Top 10)* | CWE-362, CWE-567 |
| Memory safety (C / C++ / unsafe Rust) | *(Outside Top 10)* | CWE-787, CWE-125, CWE-416, CWE-415, CWE-190, CWE-134 |
| Complexity & resources | A04 | CWE-1333, CWE-770, CWE-674 |
| CSRF & open redirect | A01 | CWE-352, CWE-601 |

### 7.3 General Knowledge vs. Organization Policy

- Follow public definitions closely; document framework-specific pitfalls against official docs.
- **"Do-not-report" suppression criteria** must be defined by the organization per repository with explicit rationale (attacker control, reachability, impact, concrete exploit path).
- Record standard versions (OWASP Top 10 year, CWE version, ASVS version) in config and run metadata, and track revision history when updating criteria.

## 8. Finding Data Model

| Field | Meaning |
| --- | --- |
| ID | Stable batch-scoped identifier |
| Location | `file`, `line`, and exact `original_line` (for verification and drift correction) |
| Category / CWE | Public taxonomy classification |
| Severity / Confidence | 3-tier severity; self-reported confidence (`0.0–1.0`) |
| Upper-layer verification | Whether required, target symbol/file, and neutral verification question |
| Explanation | Root cause, source-to-sink data flow, verified facts, unverified points |
| Exploit scenario / Recommendation | Concrete scenario and remediation |
| Verification result | `confirmed` / `refuted` / `uncertain`, evidence citations, remaining checks |
| Merge info | Representative ID, merge reason, preserved child findings |
| Introducing revision | Commit SHA, `"既存"` (pre-existing), or `"削除"` (deleted) |

Each batch also outputs **coverage** (`reviewed_files` and `incomplete_files` with reasons).

## 9. Quality Attributes

| Attribute | Design Mechanism |
| --- | --- |
| Completeness | Mechanical coverage verification; explicit excluded/unverified lists |
| Reproducibility | Pinned revisions; deterministic preprocessing |
| False-positive control | Two-stage review (wide recall -> adversarial refutation), human review, folded refuted items |
| False-negative control | Report uncertain candidates with low confidence in Stage 1 |
| Traceability | `original_line`, introducing revision, merge provenance |
| Cost predictability | Pre-execution estimates & approval gate; size-based batching for even load |
| Portability | Minimal-dependency single binary CLI |
| Safety | No target code execution in Stages 1–2; zero secrets in output; restricted write paths |
| Resumability | Per-stage atomic persistence; skip completed work on resume |
| Data protection | Explicit model/data-egress approval; private `0700` work area; mandatory source cleanup |
| Auditability | Record revisions, config, and standard versions in run metadata |

## 10. Operations

- **Pre-run**: Present target repo, refs, pinned SHAs, file/diff scale, and cost estimate for approval.
- **During run**: Detect unreadable files, missing coverage, and line mismatches immediately and remediate.
- **Post-run**: Human review of high-severity findings with recorded decisions; verify 0 secret hits; delete source copies while retaining findings and reports.
- **Failure handling**: Re-review missing coverage files; retry invalid batch formats; default inconclusive verifications to `uncertain` with explicit remaining checks.

## 11. Planned Extensions

- Additional language/stack templates and call-index rules
- Optional Stage 11 isolated dynamic execution (Chapter 6)
- Majority-vote Stage 2 verification panels for high-impact findings
- Precondition-based severity derivation
- Numbered suppression rules for cross-release false-positive analytics
- Issue-tracker integration and historical release benchmarking

## 12. Open Items

- Per-stack review criteria & CWE mappings beyond the initial Rust pilot
- Target-specific stubs/fixtures (DB, external services) for Stage 11 execution verification
- Ongoing calibration of cost estimation formulas from run history

## 13. Glossary

| Term | Definition |
| --- | --- |
| Batch | Size-bounded review unit assigned to one Stage 1 reviewer |
| Call index | Index mapping changed files to referenced symbols and their definition locations |
| Coverage | Record of files fully reviewed vs. incomplete (with reasons) per batch |
| Stage 1 / Stage 2 | Wide-recall static discovery vs. independent adversarial verification |
| Introducing revision | Commit that originally introduced the flagged line |
