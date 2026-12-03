# A19 — Dependency Verification

## Objective

Pin and review project dependencies, scan for known vulnerabilities, identify
outdated or risky packages, validate dependency source and artifact integrity,
define vulnerability severity and remediation policy, and test vulnerable and
acceptable dependency scenarios.

## Dependency scope

`requirements.lock` captures the local Windows CPython 3.13 development and
test toolchain. It contains exact versions and SHA-256 hashes for downloaded
wheel artifacts. The editable local project is intentionally excluded.

The lock includes the currently installed versions of pytest, Ruff, pip,
setuptools, and their installed supporting distributions. `pip` is included
as a bootstrap/tooling package; it is not an application runtime dependency.

The lock is platform-specific: the Ruff artifact is a Windows x86-64 wheel.
It is not a universal multi-platform lock.

## Source and integrity controls

- Approved package index: `https://pypi.org/simple`.
- HTTPS is mandatory.
- Exact `==` pins are mandatory.
- At least one SHA-256 artifact hash is mandatory for every locked package.
- Unapproved indexes, direct URLs, VCS references, editable third-party
  installs, unpinned requirements, and unhashed packages are not accepted by
  the lock validator.
- Use `--require-hashes` when installing from the lock.
- Wheel hashes establish artifact integrity against the captured hashes.
  They do not independently prove publisher identity or attest build
  provenance.

The wheel artifacts were downloaded with an explicit PyPI index selection.
The package environment had no configured PIP_INDEX_URL, PIP_EXTRA_INDEX_URL,
or PIP_FIND_LINKS override in the captured inspection. Pip configuration
inspection did not expose an alternate index setting. Ordinary index-installed
distributions do not expose a `direct_url` record, so their historical source
cannot be reconstructed from `pip inspect` alone.

## Vulnerability policy

Severity is based on a CVSS base score supplied by the vulnerability
intelligence source. The validator does not invent scores from advisory IDs.

| Severity | CVSS score | Release decision | Remediation SLA |
|---|---:|---|---:|
| Critical | 9.0–10.0 | Block | Immediate |
| High | 7.0–8.9 | Block | 7 days |
| Medium | 4.0–6.9 | Allowed with tracked remediation | 30 days |
| Low | Greater than 0 and below 4.0 | Allowed with tracked remediation | 90 days |
| None | 0.0 | Allowed | Not applicable |
| Unknown | Missing or invalid score | Block pending triage | Triage before release |

The machine-readable policy is `validation-evidence/a19/vulnerability-policy.json`.

The validator accepts normalized findings containing `package`, `version`,
`id`, and `cvss_score`. Advisory feeds that do not provide a usable CVSS score
must be triaged; unknown severity blocks release. The policy validator is
separate from `pip-audit`, whose advisory output is retained as independent
scanner evidence.

## Outdated and risky package review

The captured outdated-package report identified:
- `packaging` 26.3 → 26.4
- `pip` 26.2 → 26.3
- `ruff` 0.15.22 → 0.17.6

Only pip was upgraded during A19 remediation because the initial audit
identified six unique advisory IDs affecting pip 25.1.1. Pip 26.2 satisfied
the highest fixed-version requirement reported by that audit. The later
pip 26.3 release was not adopted as part of this remediation. Packaging and
Ruff were not upgraded solely to chase newer versions; the selected versions
remain pinned and subject to future compatibility and security review.

## Validation commands

Run from the repository root in Git Bash:

```bash
.venv/Scripts/python.exe scripts/verify_dependencies.py
.venv/Scripts/python.exe scripts/verify_dependencies.py \
  --index-url https://pypi.org/simple \
  --findings validation-evidence/a19/acceptable-findings.json

.venv/Scripts/python.exe -m pip install \
  --dry-run --no-deps --require-hashes \
  --index-url https://pypi.org/simple \
  -r requirements.lock

.venv/Scripts/python.exe -m pytest -q tests/test_dependency_verification.py
