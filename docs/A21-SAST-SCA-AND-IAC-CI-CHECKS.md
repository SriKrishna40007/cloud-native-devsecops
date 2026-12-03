# A21 — SAST, SCA and IaC CI Checks

## Objective

Provide a repeatable local CI-style security gate covering source-code
security analysis, dependency vulnerability analysis and infrastructure-as-code
configuration scanning. Retain machine-readable scanner output and apply
consistent severity-based release decisions.

## Scanner integration

| Control | Tool | Scope |
|---|---|---|
| SAST | Ruff security-focused Bandit-compatible `S` rules | `src/` |
| SCA | pip-audit | Exact dependencies in `requirements.lock` |
| IaC scanning | Trivy config scanner | `infra/opentofu/` |

The SAST configuration uses Ruff's security-focused rules. It is a deliberately
scoped static-analysis control and is not represented as a complete Semgrep or
Bandit replacement.

SCA audits the exact dependency set in `requirements.lock`. The validated
toolchain uses pip-audit 2.10.1 from the system Python 3.13.5 installation.
The executable is discovered through PATH or supplied explicitly with
`--pip-audit-bin`. pip-audit is a scanner tool, not an application dependency
added to the project lock.

Trivy scans the OpenTofu configuration under `infra/opentofu/`. Its vulnerability
and misconfiguration database is externally maintained and must be refreshed
according to the scanner's normal operating requirements.

## Severity policy

- CRITICAL: blocks.
- HIGH: blocks.
- UNKNOWN or missing severity: blocks until triaged.
- MEDIUM: warning; remediation is required according to project risk handling.
- LOW: warning; remediation is required according to project risk handling.

The policy is defined in `policies/a21-security-policy.json`. Unknown severity
is treated as blocking so incomplete scanner metadata cannot silently allow
release.

## Pipeline outcomes

The pipeline returns:

- `0` when the policy allows release.
- `1` when policy findings block release.
- `2` for scanner or operational errors.

Scanner invocation uses argument lists rather than shell command strings,
with bounded execution time and machine-readable output handling.

## Run locally

From the repository root, activate the project environment and run:

```bash
python scripts/a21_security_pipeline.py \
  --root . \
  --output-dir validation-evidence/a21

```
