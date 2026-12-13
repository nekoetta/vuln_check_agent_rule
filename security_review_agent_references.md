> Japanese translation: [security_review_agent_references.ja.md](./security_review_agent_references.ja.md)

# Release Diff Security Review — Related OSS & Reference Implementations

This document surveys public GitHub repositories and reference implementations relevant to translating [security_check_concept.md](./security_check_concept.md) into Agent Rules, Skills, and deterministic CLI tools.

---

## 1. Executive Summary

Patterns such as separating static LLM discovery from independent adversarial verification, scoping to Git diffs, and isolating dynamic reproduction inside sandboxes have been published by major AI vendors and security audit firms.

However, most public tools focus either on **lightweight PR-level reviews** or **autonomous full-repository bug hunting**, and rarely cover all of the operational guarantees required by [security_check_concept.md](./security_check_concept.md):

- Deterministic size-based batching (even cost and agent load across large diffs)
- Exact `original_line` verification, `git blame` attribution, and mechanical file-coverage checks
- Auditability that never silently drops refuted, excluded, or unverified items
- Pre-execution cost estimation/approval gates and per-stage resumability

Consequently, the most practical architecture combines **Skill/prompt and isolation patterns inspired by these references** with **dedicated deterministic Rust CLIs** for preprocessing, mechanical verification, and reporting.

---

## 2. Public Repositories by Category

### 2.1 Closest End-to-End References (Static + Independent Verification + Isolated Execution)

| Repository | Maintainer / Summary | Key Takeaways for This Design |
| --- | --- | --- |
| [anthropics/defending-code-reference-harness](https://github.com/anthropics/defending-code-reference-harness) | Anthropic's official defensive security research reference harness | - Skill progression (`/threat-model` -> `/vuln-scan` -> `/triage` -> `/patch`)<br>- Strictly separates autonomous execution pipelines and **refuses execution outside a gVisor sandbox**<br>- Zero-secret mount policy and design guides (`docs/best-practices.md`, `docs/security.md`, `docs/agent-sandbox.md`) |
| [CMUL8/spotlight](https://github.com/CMUL8/spotlight) | Apache 2.0 multi-agent security engineer | - 7-stage pipeline: `Recon -> Investigate (parallel) -> Reduce (CWE/OWASP dedup) -> Reproduce (egress-blocked sandbox) -> Remediate -> Verify (fresh independent agent) -> Attest (Ed25519 signed report)`<br>- Strong patterns for secret masking (Warden) and signed audit trails |

### 2.2 Diff / PR Security Review Specialists

| Repository | Maintainer / Summary | Key Takeaways for This Design |
| --- | --- | --- |
| [trailofbits/skills](https://github.com/trailofbits/skills) | Trail of Bits security skills for coding agents | - `plugins/differential-review` targets diff-scoped reviews<br>- Modular triage patterns: `fp-check`, `cvss-scoring`, `variant-analysis`, `sharp-edges` |
| [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) | Anthropic's official PR diff GitHub Action | - Changed-files-only semantic analysis + false-positive filtering<br>- Explicitly warns against running on untrusted external PRs due to prompt-injection risk |
| [openai/codex-security](https://github.com/openai/codex-security) | OpenAI CLI / TypeScript SDK / GitHub Action | - `--diff` Git scanning, candidate verification, patch suggestions, SARIF/JSON/CSV output<br>- `AGENTS.md` / `SECURITY.md` policy integration and container isolation configs |

### 2.3 Discovery/Verification Separation & Mechanical Checks

| Repository | Maintainer / Summary | Key Takeaways for This Design |
| --- | --- | --- |
| [Consensys/repo-security-review](https://github.com/Consensys/repo-security-review) | Consensys security review skill (`--pr` diff mode) | - Isolated subagents per phase with a **Finder -> Judgment trust boundary**<br>- Clean split between non-executing `--poc` and `--runtime` dynamic verification |
| [zhixuli0406/vettalon](https://github.com/zhixuli0406/vettalon) | Local-first multi-model security audit CLI | - Combines deterministic tools + LLM review followed by an **adversarial refutation pass**<br>- **Non-LLM deterministic file/line verification** to eliminate LLM line-number hallucinations (Principle 6) |

### 2.4 Additional Related Projects & Indexes

| Repository | Summary | Relevance |
| --- | --- | --- |
| [gadievron/raptor](https://github.com/gadievron/raptor) | CodeQL/Semgrep + multi-stage LLM exploitability validation | Static analyzer + LLM validation integration |
| [visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness) | 12-stage Discover / Remediate / Validate harness | Adversarial validation & independent review panels |
| [google/oss-fuzz-gen](https://github.com/google/oss-fuzz-gen) | LLM fuzz-target generation framework | Reducing false positives in dynamic reproduction |
| [huhusmang/Awesome-LLMs-for-Vulnerability-Detection](https://github.com/huhusmang/Awesome-LLMs-for-Vulnerability-Detection) | Curated index of papers and OSS agents | Ongoing tracking of benchmarks and tools |

---

## 3. Architectural Implications

1. **Draw a hard boundary between static review (Stages 1–10) and dynamic execution (Stage 11)**: Keep static review read-only and ship dynamic reproduction as a separate binary and skill enforcing strong isolation.
2. **Offload determinism, mechanical checks, and audit logs to non-LLM Rust CLIs**: Coverage verification, `original_line` checks, 0-secret scans, and deterministic size-based batching are far cheaper and more reliable in compiled code.
3. **Enforce verifier independence structurally**: Strip Stage 1 reasoning in code before invoking a fresh Stage 2 subagent context rather than relying solely on prompt instructions.
