# Security Diff Review Guardrails

When a user requests a release diff security review (or invokes the `security-diff-review` skill), follow these non-negotiable guardrails:

1. **Default Off & Pre-Execution Approval Gate**:
   - Never start security review subagents automatically.
   - Always run deterministic preprocessing (`prepare`, `context`, `split`) first, present the fixed revisions, target/excluded/unreadable file counts, diff size, batch count, estimated agent calls, model tier, and `data_egress_scope`, and obtain explicit user approval before dispatching Stage 1 or Stage 2 agents.
2. **Static Only (Stages 1 & 2)**:
   - Never build, execute, or dynamically probe target repository code during static diff review.
3. **Zero Secrets in Output**:
   - Never include raw API keys, tokens, passwords, or private keys in findings, logs, chat replies, or reports. Reference only variable names, config keys, and file/line locations.
   - If `sec-diff-review verify` exits with code `22` (secret detected), stop immediately and do not publish the report until sanitized.
4. **Confidential Work Area & Mandatory Cleanup**:
   - Keep `work_dir` outside version control with owner-only permissions (`0700`).
   - Once the report is finalized, run `sec-diff-review cleanup` to remove copied source files (`source/full`, `source/diff`, `source/context`) while retaining audit artifacts and reports.
