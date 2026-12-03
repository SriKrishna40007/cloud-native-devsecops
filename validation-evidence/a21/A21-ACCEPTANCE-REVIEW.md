# A21 Acceptance Review — SAST, SCA and IaC CI Checks

Date: 28 November 2026
Decision: ACCEPTED — all six child gates passed; evidence checksums verified.

## Acceptance gates

| Gate | Requirement | Result |
|---|---|---|
| A21.1 | Integrate source-code security scanning | PASS |
| A21.2 | Integrate software composition analysis | PASS |
| A21.3 | Integrate IaC scanning and validation | PASS |
| A21.4 | Configure severity-based CI outcomes | PASS |
| A21.5 | Test pipeline behaviour for vulnerable changes | PASS |
| A21.6 | Retain machine-readable CI evidence | PASS |

## Validation results

- Focused A21 tests: 22 passed.
- Full Project A suite: 352 passed.
- Ruff lint: passed.
- Ruff format check: 43 files already formatted.
- Python compilation: passed.
- Dependency lock validation: nine exact pins and SHA-256 hashes validated.
- Final security gate: SAST, SCA and IaC scanners completed successfully.
- Final findings, blockers, warnings and scanner errors: zero.
- SCA: nine dependencies audited; zero vulnerabilities.
- Git whitespace validation: passed.

## Toolchain

- Python 3.13.5
- Ruff 0.15.22
- pytest 9.2.0
- Trivy 0.76.2
- pip-audit 2.10.1 (system Python installation; scanner executable supplied explicitly)

## Evidence retained

Raw SAST, SCA and IaC reports, combined security report, scanner provenance,
tool versions and validation logs are retained in this directory.

## Scope limitations

This is a locally executed CI-style security gate. Hosted CI execution or
remote CI enforcement is not claimed. SAST coverage is intentionally scoped.
SCA and Trivy results depend on available advisory and scanner databases.

## Acceptance rationale

The six child gates are supported by the implementation, regression tests,
final scanner results and retained machine-readable evidence. The documented
scope limitations are explicit. A21 is ready for formal tracker closure.
