# A22 — Formal Acceptance Review

**Acceptance date:** 28 November 2026  
**Milestone:** A22 — Container and Pipeline Security Gates  
**Result:** ACCEPTED

## Detailed acceptance gates

| Gate | Result | Implementation and evidence |
|---|---|---|
| A22.1 — Scan built container images | PASS | Two real images inspected and scanned. Retained inspection and Trivy JSON reports are in this directory. |
| A22.2 — Enforce critical vulnerability policy | PASS | CRITICAL, HIGH and UNKNOWN findings block; MEDIUM and LOW findings warn. Current scans: zero blockers, 22 warnings, zero pipeline errors. |
| A22.3 — Verify artifact provenance and signatures | PASS | A20 provenance subject matched the local image identity. Cosign signature verification and the A20 provenance verification CLI both passed using the trusted public key. |
| A22.4 — Protect pipeline secrets and permissions | PASS — local scope | Required build-context exclusions are checked; sensitive image environment-variable names are rejected; subprocess execution does not invoke a shell; verification uses the public key. Hosted CI runner permissions, remote secret-manager integration and federated identity are not implemented or claimed. |
| A22.5 — Test blocked and successful pipeline scenarios | PASS | Focused tests cover successful execution, policy blocking and scanner execution failure, including report generation and exit outcomes. |
| A22.6 — Document exceptions and remediation workflow | PASS | The A22 implementation document defines exception records, risk ownership, compensating controls, remediation ownership and expiry, approval evidence and remediation procedure. |

## Validation results

- Focused A22 tests: 27 passed.
- Full Project A test suite: 379 passed.
- Ruff lint: passed.
- Ruff formatting: passed; 48 files already formatted.
- Python compilation: passed.
- `git diff --check`: passed.
- Two real images scanned: zero CRITICAL, zero HIGH, 22 MEDIUM/LOW warnings, zero UNKNOWN findings.
- A20 Cosign signature verification: passed.
- A20 provenance verification: passed.
- Pipeline execution: zero errors; release allowed under the configured policy.
- All 15 retained evidence files verified successfully using `sha256sum -c SHA256SUMS`.
- No private-key files were found in the A22 evidence directory.

## Scope and limitations

This is a local pipeline implementation and validation. It does not claim hosted CI runner enforcement, remote secret-manager integration, registry manifest signing, comprehensive image-layer/history secret scanning, or production runtime enforcement of controls such as read-only root filesystems, dropped capabilities, no-new-privileges and seccomp. The scan results are a point-in-time observation; warnings remain visible and are not represented as zero vulnerabilities.

## Evidence

The `validation-evidence/a22/` directory retains image inspections, Trivy reports, pipeline report and log, provenance and signature verification logs, focused and full test logs, lint/format/compile/whitespace logs, tool versions and the SHA-256 manifest.

## Formal decision

All six A22 detailed acceptance gates are marked complete. The implementation, tests, documentation and retained evidence satisfy the recorded A22 acceptance scope. A22 is formally accepted and closed on 28 November 2026.

No commit, push, tag or intermediate release was created. The programme remains one continuous track with one consolidated release deferred until all 73 milestones and final acceptance are complete.
