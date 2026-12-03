# A15 Acceptance Review

## Scope and acceptance gates

| Gate | Acceptance requirement | Result |
|---|---|---|
| A15.1 | Define default-deny network policy | PASS |
| A15.2 | Permit only required workload communication | PASS |
| A15.3 | Test allowed and blocked traffic paths | PASS |
| A15.4 | Prevent secrets from being committed to Git | PASS |
| A15.5 | Apply secure secret injection and access restrictions | PASS |
| A15.6 | Document local secret-management limitations | PASS |

## Evidence

- `network-policies.yaml`: applied NetworkPolicy resources.
- `pod-inventory.txt`: cluster pod inventory captured during validation.
- `network-policy-test-results.txt`: observed baseline, allowed, and blocked
  network paths.
- `secret-consumer-pod.txt`: secret consumer workload status.
- `secret-consumer-result.txt`: successful read-only secret mount test.
- `secret-access-controls.txt`: denied Secret API permissions and disabled
  service-account token automount.

## Quality checks

- Project A tests: 298 passed.
- Ruff lint: passed.
- Ruff format check: passed; 35 files already formatted.
- `git diff --check`: passed, with a Git line-ending warning for `.gitignore`.

## Environment and security limitations

NetworkPolicy enforcement was validated using Calico in the dedicated kind
cluster. Docker Desktop's cluster did not enforce the tested policies.
The local lab does not demonstrate etcd encryption at rest or integration
with an external secrets manager. Only a synthetic credential was used.

## Decision

A15 implementation and all six acceptance requirements are formally
accepted on 28 November 2026. Final least-privilege network-policy tests,
secret-handling checks, full Project A tests, lint, formatting, whitespace
validation and evidence checksums passed. No milestone commit or push was
created; the consolidated Git release remains deferred.
