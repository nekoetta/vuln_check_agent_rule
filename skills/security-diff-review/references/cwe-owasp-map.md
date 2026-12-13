> Japanese translation: [cwe-owasp-map.ja.md](./cwe-owasp-map.ja.md)

# Rust Security Review Categories — CWE / OWASP Mapping

Following Chapter 7 of [security_check_concept.md](../../../../security_check_concept.md), this reference defines the taxonomy, severity scale, and Rust-specific review categories for the pilot release diff security review.

---

## 1. Public Standards & Versions

| Purpose | Standard | Adopted Version |
| --- | --- | --- |
| Weakness classification | CWE (Common Weakness Enumeration) | 4.16 |
| High-level web/service taxonomy | OWASP Top 10 | 2021 |
| Verification coverage baseline | OWASP ASVS | 4.0.3 |
| Remediation guidance | OWASP Cheat Sheet Series | Current (date recorded per run) |
| Severity scale reference | CVSS | v3.1 |

---

## 2. 3-Tier Severity Mapping (CVSS v3.1)

| Tool `severity` | CVSS v3.1 Range | Static Candidate Triage Criteria |
| --- | --- | --- |
| `high` | 7.0 – 10.0 (High / Critical) | Authentication bypass, unauthorized read/write of other users' data (IDOR/missing authz), RCE / SQL or OS command injection, `unsafe` memory corruption, exposed secrets/private keys |
| `medium` | 4.0 – 6.9 (Medium) | Scoped information disclosure, conditional SSRF / path traversal, weak crypto/PRNG, attacker-reachable panic DoS or resource exhaustion, missing CSRF protection |
| `low` | 0.1 – 3.9 (Low) | Defense-in-depth gaps, minor error detail leakage, boundary check omissions with narrow reachability |

---

## 3. Rust Review Categories & CWE / OWASP Mapping

| `category` | OWASP Top 10 (2021) | Primary CWEs | Rust-Specific Pitfalls & Focus Areas |
| --- | --- | --- | --- |
| `access-control` | A01 Broken Access Control | CWE-862, CWE-639, CWE-285 | Missing authz checks in Axum / Actix / Tonic handlers or middleware, IDOR (unverified resource ownership), privilege escalation |
| `path-traversal` | A01 / A03 | CWE-22, CWE-434 | **`Path::join` discarding the base path when passed an attacker-controlled absolute path**, unnormalized `..` or symlinks, missing prefix check after `canonicalize` |
| `injection` | A03 Injection | CWE-89, CWE-78, CWE-79, CWE-94 | Raw SQL built via `format!` instead of bind parameters (`sqlx::query` / `diesel::sql_query`), untrusted input passed to `Command::new("sh").arg("-c")`, unescaped HTML/template rendering |
| `unsafe-memory-safety` | *(Outside Top 10)* | CWE-787, CWE-125, CWE-416, CWE-415, CWE-704 | Pointer bounds/alignment/lifetime violations across `unsafe` or FFI boundaries, unvalidated length in `slice::from_raw_parts`, invalid values via `mem::transmute`, unsound manual `Send`/`Sync` impls |
| `integer-overflow` | *(Outside Top 10)* | CWE-190, CWE-681 | Silent wrap-around in release builds, **sign flips or truncation via `as` casts** (especially buffer sizes, slice lengths, financial/quota arithmetic between `usize`/`i64`/`u32`) |
| `crypto-random-tls` | A02 Cryptographic Failures | CWE-327, CWE-330, CWE-295, CWE-208, CWE-916 | Non-CSPRNG (`SmallRng`, fixed seeds) used for tokens/keys, disabled TLS validation (`danger_accept_invalid_certs(true)`), non-constant-time `==` secret comparisons, weak password hashes |
| `auth-session` | A07 Identification and Authentication Failures | CWE-287, CWE-347, CWE-384, CWE-613 | Missing JWT algorithm pinning (`alg: none`) or unvalidated `aud`/`iss`/`exp` claims, session fixation, missing expiration/revocation |
| `secrets-misconfig` | A05 Security Misconfiguration / A02 | CWE-798, CWE-16, CWE-942 | Hardcoded API keys/tokens/private keys, overly permissive CORS (`*` with credentials), debug endpoints enabled in release |
| `logging-info-exposure` | A09 / A04 | CWE-532, CWE-200, CWE-209 | **Credentials or PII leaked via `#[derive(Debug)]` structs logged through `tracing`/`log`**, internal error details or stack traces returned to clients |
| `ssrf` | A10 Server-Side Request Forgery | CWE-918 | Untrusted URLs passed directly to `reqwest` or HTTP clients, redirects to private IPs or cloud metadata endpoints (`169.254.169.254`) not blocked |
| `deserialization-integrity` | A08 Software and Data Integrity Failures | CWE-502, CWE-915 | Unconstrained `serde` deserialization allowing mass assignment of privileged fields, unverified signed payloads |
| `dos-panic-resource` | A04 Insecure Design | CWE-248, CWE-770, CWE-1333, CWE-674 | Attacker-reachable `unwrap()`/`expect()`/direct slice indexing panics, unbounded `Vec::with_capacity` or body reads, unbounded `tokio::spawn`, ReDoS or uncontrolled recursion |
| `concurrency-race` | *(Outside Top 10)* | CWE-362, CWE-367, CWE-833 | TOCTOU file checks, holding `std::sync::Mutex` across `.await` points (deadlocks/thread starvation), inconsistent lock ordering |
| `csrf-redirect` | A01 Broken Access Control | CWE-352, CWE-601 | Missing CSRF protection on state-changing routes, open redirects to unvalidated URLs |

---

## 4. Shared Review & Verification Rules

- **Stage 1 (Discovery)**: When uncertain, report with lower `confidence` (e.g., `0.3–0.5`) rather than dropping, and set `needs_upper_layer_verification: true`.
- **Stage 2 (Verification)**: Inspect callers, type definitions, and middleware in fixed-revision read-only source trees and cite exact `file:line` snippets in `citations`. Record matching organization policy IDs in `suppression_rule_id`.
- **Zero Secrets**: Report only variable/key names and `file:line`; never copy raw secret values into output.

---

## 5. Revision History

| Version | Date | Change | References |
| --- | --- | --- | --- |
| 1.0.0 | 2026-12-09 | Initial Rust pilot mapping | CWE 4.16, OWASP Top 10 (2021), OWASP ASVS 4.0.3, CVSS v3.1 |
