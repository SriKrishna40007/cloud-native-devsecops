# A27.6 — Hosted CI Acceptance Evidence

Date: 3 December 2026
Status: PASS

Repository: SriKrishna40007/cloud-native-devsecops
Branch: main
Commit: 1ca1d99aa74bda0bd8fc966342c79b57192023bf

GitHub Actions workflow: Project A validation
Run ID: 47130081416
Run URL: https://github.com/SriKrishna40007/cloud-native-devsecops/actions/runs/47130081416

## Hosted validation results

- OpenTofu setup: PASS
- Python executable discovery: PASS
- OpenTofu version: 1.13.11
- Hash-locked dependency installation: PASS
- Project editable installation: PASS
- Full pytest suite: 415 passed
- Branch coverage: 84%
- Required coverage threshold: 80% — PASS
- Ruff lint: PASS
- Ruff formatting: PASS (61 files)
- GitHub Actions job: SUCCESS

## Acceptance decision

A27.6 is accepted. Hosted CI successfully executed the complete required test suite, coverage enforcement, lint and formatting checks.

A27.1–A27.6 are complete. A27 is formally accepted.

A30.1 is satisfied because A01–A29 are accepted.
A30.2 is satisfied because the full hosted CI run succeeded.

A30.5 independent UAT remains pending.
A30.6 and A30.7 remain deferred until the consolidated final release.

No intermediate release, tag or release commit is created.
