# A27 Hosted CI Readiness

Date: 3 December 2026

## Acceptance status
- A27.1 unit tests: accepted.
- A27.2 integration tests: accepted.
- A27.3 negative and misuse tests: accepted.
- A27.4 security regression tests: accepted.
- A27.5 repeatable execution and coverage: accepted.
- A27.6 hosted CI execution: PENDING.

## Workflow configuration
- Workflow: .github/workflows/tests.yml
- Triggers: push, pull_request and workflow_dispatch.
- Runner: windows-latest.
- Python: 3.13.
- Dependencies: requirements.lock installed with hash verification.
- Project installation: editable, no build isolation and no dependency changes.
- Validation: complete pytest suite with branch coverage.
- Coverage threshold: 80 percent.
- Quality gates: Ruff lint and formatting check.

## Local validation evidence
- Latest recorded full Project A suite: 415 tests passed.
- Recorded branch coverage: 84 percent.
- A30 captured validation: tests, lint, formatting, compile, dependency check and whitespace check all exited with code 0.

## Outstanding requirement
The Project A GitHub repository has not yet received the consolidated programme publication. Therefore no hosted GitHub Actions run exists for this workflow. A27.6 must remain unchecked until the workflow completes successfully on GitHub. This record is readiness evidence, not hosted CI acceptance.
