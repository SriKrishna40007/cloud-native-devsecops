# A14 Acceptance Review — 28 November 2026

## Decision
**ACCEPTED** — all six detailed acceptance gates passed.

| Gate | Acceptance requirement | Result |
|---|---|---|
| A14.1 | Isolated namespaces and service accounts | PASS |
| A14.2 | Least-privilege Role and ClusterRole bindings | PASS |
| A14.3 | Pod security controls | PASS |
| A14.4 | Unnecessary workload privileges restricted | PASS |
| A14.5 | Authorised and unauthorised API operations tested | PASS |
| A14.6 | Deployment and access-validation evidence retained | PASS |

## Validation results
- Server-side Kubernetes manifest validation: PASS.
- Live deployment rollout: PASS.
- RBAC authorization checks: 13/13 expected outcomes.
- Runtime identity: UID/GID 10001.
- Runtime security: zero effective capabilities, NoNewPrivs enabled,
  seccomp enabled, read-only application filesystem.
- Writable `/tmp` verified; service-account token absent.
- Full Project A suite: 298 passed.
- Ruff lint: PASS.
- Ruff format: 35 files already formatted.
- `git diff --check`: PASS.

## Evidence locations
- `validation-evidence/a14/apply.log`
- `validation-evidence/a14/rollout.log`
- `validation-evidence/a14/rbac-results.txt`
- `validation-evidence/a14/workload-identity.txt`
- `validation-evidence/a14/workload-security-status.txt`
- `validation-evidence/a14/filesystem-tests.txt`
- `validation-evidence/a14/namespace-security-labels.txt`
- `validation-evidence/a14/cluster-rbac-snapshot.yaml`
- `validation-evidence/a14/app-resources.txt`
- `validation-evidence/a14/read-only-write-attempt.txt`
- `validation-evidence/a14/result.txt`
- `validation-evidence/a14/SHA256SUMS`

## Scope
Local Docker Desktop Kubernetes validation only. No production cluster,
cloud provisioning or external identity integration is claimed.

No intermediate Git commit or push was created. The consolidated release
remains deferred as agreed.
