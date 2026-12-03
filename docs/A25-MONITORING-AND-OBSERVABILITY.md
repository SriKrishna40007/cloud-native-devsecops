# A25 — Monitoring and Observability

## Objective and architecture

A25 provides local workload and application observability through Prometheus,
Grafana and kube-state-metrics. The stack is isolated in the
`devsecops-a25-observability` namespace and does not modify the A24 Argo CD
application.

Components:

- Application workload: two replicas exposing HTTP service and Prometheus metrics.
- Prometheus: 15-second scrape interval, 15-second rule evaluation interval,
  and 24-hour local retention.
- Grafana: provisioned Prometheus data source and A25 overview dashboard.
- kube-state-metrics: Kubernetes object-state metrics used for deployment
  availability monitoring.

Prometheus discovers individual workload pods through Kubernetes pod service
discovery. Discovery is restricted to the A25 namespace and uses a dedicated
service account with namespaced get/list/watch permissions for pods.
Grafana does not require a Kubernetes API service-account token.

Resources are rendered from `platform/kubernetes/a25/kustomization.yaml`.

## Service-level indicators

| SLI | Measurement | Initial objective |
|---|---|---|
| Availability | Successful HTTP requests divided by all HTTP requests | At least 99.5% over 30 days |
| Latency | HTTP request duration p95 | Below 500 ms |
| Readiness | Application readiness gauge | 1 while healthy |
| Capacity | Available workload replicas | 2 of 2 |

These are initial engineering objectives. They are not claims of production
SLO compliance or measurements over a representative 30-day period.

## Application metrics and endpoints

| Metric | Type | Meaning |
|---|---|---|
| `a25_http_requests_total` | Counter | HTTP requests, labelled by bounded path and status |
| `a25_http_request_duration_seconds` | Histogram | Observed HTTP request duration |
| `a25_service_ready` | Gauge | Application readiness state |
| `a25_process_uptime_seconds` | Gauge | Application process uptime |

The application exposes:

- `/metrics` — Prometheus exposition.
- `/healthz` — process health.
- `/readyz` — service readiness.
- `/version` — application version information.
- `/work` — workload endpoint used for request and degradation tests.

The request metric uses bounded path and status labels to avoid introducing
unbounded request-specific label values.

## Prometheus alert rules

| Alert | Condition | Pending duration | Severity |
|---|---|---:|---|
| `A25WorkloadUnavailable` | Workload scrape target absent or `up == 0` | 1 minute | Critical |
| `A25ServiceNotReady` | `a25_service_ready == 0` | 30 seconds | Critical |
| `A25HighErrorRate` | HTTP 5xx ratio above 5%, using a 2-minute rate window | 30 seconds | Warning |
| `A25HighP95Latency` | Histogram-derived p95 above 500 ms, using a 5-minute rate window | 2 minutes | Warning |
| `A25DeploymentReplicasLow` | Available workload replicas below 2 | 1 minute | Warning |

The unavailable rule handles both an absent workload target and a discovered
target reporting down. Pod-level discovery allows readiness to be evaluated
for individual workload replicas.

Alerts are evaluated locally by Prometheus. No external paging or notification
receiver is configured.

## Grafana dashboard

The provisioned dashboard is titled **A25 - Service Observability** and
contains five panels:

1. HTTP request rate.
2. HTTP 5xx error ratio.
3. p95 request latency.
4. Application readiness.
5. Available workload replicas.

The dashboard uses the provisioned Prometheus data source.

## Controlled degradation and alert validation

The workload supports local test controls:

- `A25_FAIL_MODE=degraded` makes the workload endpoint return HTTP 503.
- `A25_FAIL_MODE=unready` makes the application report not ready.
- `A25_FAIL_MODE=none` restores normal behavior.
- `A25_LATENCY_MS` injects bounded delay into `/work`; the application caps
  the configured delay at 5,000 ms.

The controlled modes are test mechanisms, not production fault-injection
controls. Restore normal settings after each test.

Runtime validation confirmed each of the five configured alerts entered the
firing state under its corresponding controlled scenario:

- HTTP 5xx error ratio exceeded the configured threshold.
- Available replicas fell below two.
- The workload target became unavailable when replicas were scaled to zero.
- Application readiness became false.
- p95 latency exceeded 500 ms under injected latency and generated traffic.

After testing, the workload was restored to two replicas with normal failure
mode and zero injected latency. Prometheus showed both workload targets up,
both readiness values equal to 1, and no firing alerts. Grafana health returned
successfully and the provisioned dashboard was present.

The runtime test observations are summarized in
`validation-evidence/a25/runtime-alert-test-results.md`.

## Reproduction

Create the namespace and local Grafana credential secret before applying:

```bash
A25_GRAFANA_PASSWORD="$(openssl rand -hex 24)"

kubectl create namespace devsecops-a25-observability \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n devsecops-a25-observability create secret generic \
  a25-grafana-credentials \
  --from-literal=admin-password="$A25_GRAFANA_PASSWORD" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl apply -k platform/kubernetes/a25

kubectl -n devsecops-a25-observability rollout status \
  deployment --timeout=180s
