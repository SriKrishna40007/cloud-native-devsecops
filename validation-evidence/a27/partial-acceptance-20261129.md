# A27 — Comprehensive Automated Testing
## Partial acceptance evidence — 29 November 2026

### Accepted detailed gates

- [x] A27.1 — Unit tests for analysis and policy logic are present in the existing Project A test suite.
- [x] A27.2 — Cross-component integration tests added in `tests/test_workflow_integration.py`. Four tests cover drift-to-recovery success, tampered approval, stale observed state and snapshot type mismatch.
- [x] A27.3 — Negative and misuse tests are present across the existing policy, analysis, approval, recovery, access-control and pipeline test modules.
- [x] A27.4 — Security regression coverage includes approval hash binding, tamper rejection, destructive-risk acknowledgement, stale-state rejection, non-mutation of input snapshots and simulation-only recovery.
- [x] A27.5 — Repeatable full-suite execution and branch coverage verified twice.

### Validation results

- Full suite, run 1: 411 passed in 12.61 seconds.
- Full suite, run 2: 411 passed in 12.21 seconds.
- Branch coverage: 84% on both runs.
- Enforced local coverage threshold: 80%.
- Hash-locked dependency installation: passed.
- Coverage version: 7.17.5.
- Coverage wheel SHA-256:
  `7f3dbd41a1e3bb34c9124538b529f8eb2c58d41db75e9dec02a2a552475183af`
- Ruff lint: passed.
- Ruff formatting check: passed (58 files).
- Python compilation: passed.
- `git diff --check`: passed.

### Pending gate

- [ ] A27.6 — GitHub Actions workflow configured in `.github/workflows/tests.yml` for Python 3.13, hash-locked dependencies, the full pytest suite, the 80% coverage gate, Ruff lint and formatting. A successful hosted GitHub Actions run has not yet been observed; this gate remains pending.

### Acceptance status

A27 remains IN PROGRESS / BLUE. The parent milestone is not accepted. No intermediate commit, push, tag or release was created. The single consolidated Git release remains deferred until final programme acceptance.
