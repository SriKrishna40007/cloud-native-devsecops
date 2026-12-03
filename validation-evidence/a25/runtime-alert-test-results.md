# A25 Runtime Alert Test Results

Date: 29 November 2026
Namespace: devsecops-a25-observability

## Controlled alert scenarios

| Alert | Test stimulus | Observed result |
|---|---|---|
| A25HighErrorRate | Degraded mode and HTTP 503 traffic | Firing confirmed |
| A25DeploymentReplicasLow | Fewer than two available replicas | Firing confirmed |
| A25WorkloadUnavailable | Workload scaled to zero replicas | Firing confirmed |
| A25ServiceNotReady | Application configured as unready | Firing confirmed |
| A25HighP95Latency | 700 ms injected latency and sustained workload traffic | Firing confirmed |

All five alerts were observed in the firing state during their respective
controlled scenarios. The workload was restored after testing.

## Recovery and dashboard verification

- Workload restored to two replicas.
- Both Prometheus workload targets reported up.
- Both application readiness values returned to 1.
- Prometheus returned no firing alerts after recovery.
- Grafana health endpoint returned successfully.
- Dashboard A25 - Service Observability was provisioned with five panels.
- Manual browser verification confirmed four Prometheus scrape targets
  reporting up and two workload readiness values equal to 1.
- Grafana browser verification confirmed all five dashboard panels.

## Consolidated validation

- Focused A25 tests: 6 passed.
- Full Project A suite: 391 passed.
- Ruff lint: passed.
- Ruff format check: passed (52 files already formatted).
- Python compilation: passed.
- A25 Kustomize/static validation: passed.
- Git whitespace check: passed; only a .gitignore line-ending warning.

Detailed machine-readable evidence is retained in
final-acceptance-20261129-152849/.

No production SLO compliance, external notification integration, or
production high-availability claim is made.
