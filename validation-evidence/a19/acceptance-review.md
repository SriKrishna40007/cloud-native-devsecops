# A19 — Formal Acceptance Review

Date: 28 November 2026
Milestone: A19 — Dependency verification
Status: ACCEPTED

## Acceptance gates

- [x] A19.1 Exact dependency versions reviewed and pinned in `requirements.lock`.
- [x] A19.2 Dependency vulnerability scanning retained initial, remediated and final audit results.
- [x] A19.3 Outdated packages reviewed; pip was upgraded to 26.2 to remediate the reported advisories. Other updates were not adopted without a compatibility/security reason.
- [x] A19.4 Approved HTTPS PyPI index policy, exact pins, SHA-256 lock hashes and local wheel artifact integrity verified. Historical publisher/download origin is not independently attested by pip inspection.
- [x] A19.5 Machine-readable severity thresholds, remediation SLAs and fail-closed unknown-severity handling defined.
- [x] A19.6 Positive, acceptable, high/critical, unknown and malformed-input scenarios covered by automated tests and retained scenario evidence.

## Validation results

- Initial pip-audit: 9 distributions, 12 vulnerability records, 6 unique advisory IDs.
- Remediated pip-audit: 9 distributions, zero findings.
- Final pip-audit: 9 distributions, zero findings.
- Dependency lock: nine exact pins with SHA-256 hashes.
- Wheelhouse: nine wheel artifacts; each SHA-256 matched its lock entry.
- Offline hash-enforced pip dry-run: passed.
- Dependency validator: acceptable findings passed; vulnerable and unknown-severity scenarios returned the expected blocking exit code.
- UTF-8 pip inspection: valid JSON, nine installed distributions.
- Full Project A test suite: 326 passed.
- Ruff lint: passed.
- Ruff format check: 42 files already formatted.
- Python compilation: passed.
- pip check: no broken requirements.
- A19 evidence checksums: verified.

## Scope and limitations

The dependency lock represents the Windows CPython 3.13 development/test toolchain, not a universal multi-platform runtime lock. SHA-256 hashes establish artifact integrity against the recorded lock; they do not independently prove publisher identity or historical download origin. The approved index policy and pip configuration review are documented separately.

The earlier `pip-inspect.json` output had an encoding issue. It is retained as historical evidence; the valid UTF-8 replacement is `pip-inspect-utf8.json`.

## Evidence

See `validation-evidence/a19/` and `docs/A19-DEPENDENCY-VERIFICATION.md`.

No intermediate commit, push or tag was created. The consolidated Git release remains deferred.
