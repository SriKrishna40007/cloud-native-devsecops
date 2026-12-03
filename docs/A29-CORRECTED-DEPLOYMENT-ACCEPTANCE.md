# A29 — Corrected Deployment Acceptance

**Milestone:** A29 — Corrected deployment acceptance
**Validation date:** 3 December 2026
**Environment:** Local Docker Desktop Kubernetes
**Namespace:** devsecops-a29-acceptance
**Status:** Evidence review completed; formal checklist reconciliation pending

## 1. Objective

Demonstrate that the insecure workload identified during A28 can be
replaced by a corrected, policy-compliant workload, deployed locally,
verified through health and readiness checks, and observed through
Prometheus metrics.

## 2. Acceptance criteria and evidence

### A29.1 — Correct the insecure configuration

**Result: PASS**

The corrected workload configuration is retained in:

- `validation-evidence/a29/run-20261201-211415/rendered-corrected-workload.yaml`
- `validation-evidence/a29/run-20261201-211415/secure-policy-report.json`

The rendered workload uses non-root execution, a RuntimeDefault
seccomp profile, disabled service-account token automount,
disabled privilege escalation, a read-only root filesystem,
dropped capabilities and resource requests/limits.

The existing A24 Helm chart was reused to deploy the corrected
workload. Its resource and application identifiers retain A24
naming. This reuse is intentional and is not represented as a
new A29-specific application identity.

### A29.2 — Verify policy and security checks pass

**Result: PASS**

The retained policy report records:

- `release_allowed: true`
- `status: PASS`
- Zero policy findings
- Zero policy errors

Evidence:

- `validation-evidence/a29/run-20261201-211415/secure-policy-report.json`
- `validation-evidence/a29/run-20261201-211415/secure-policy.log`
- `validation-evidence/a29/run-20261201-211415/helm-lint.log`

The policy evaluation reuses the A23 policy engine. This is
reuse of the existing policy implementation, not a claim that
A29 introduced a separate policy engine.

### A29.3 — Deploy the corrected workload locally

**Result: PASS**

The corrected workload was deployed to Docker Desktop Kubernetes
in the isolated namespace `devsecops-a29-acceptance`.

The Helm release is `a29-acceptance`. The successful upgrade
reached revision 2. The workload rollout completed successfully
with two running replicas.

Evidence:

- `validation-evidence/a29/runtime-20261203-170934/`
- `validation-evidence/a29/runtime-20261203-monitoring/helm-status.txt`
- `validation-evidence/a29/runtime-20261203-monitoring/pods.txt`
- `validation-evidence/a29/runtime-20261203-monitoring/resources.txt`

### A29.4 — Verify health checks and service behaviour

**Result: PASS**

The live workload endpoints returned HTTP 200:

- `/healthz` — `{"status": "healthy"}`
- `/readyz` — `{"status": "ready"}`
- `/version` — version `1.0.0`, fail mode `none`
- `/metrics` — Prometheus text exposition format, version 0.0.4

The workload metrics include request counters, request-duration
histogram data, service readiness and process uptime.

Evidence:

- `validation-evidence/a29/runtime-20261203-170934/healthz.json`
- `validation-evidence/a29/runtime-20261203-170934/readyz.json`
- `validation-evidence/a29/runtime-20261203-170934/version.json`
- `validation-evidence/a29/runtime-20261203-monitoring/workload-metrics.txt`
- `validation-evidence/a29/runtime-20261203-monitoring/healthz.json`
- `validation-evidence/a29/runtime-20261203-monitoring/readyz.json`
- `validation-evidence/a29/runtime-20261203-monitoring/version.json`

### A29.5 — Verify monitoring and security evidence

**Result: PASS**

A separate Prometheus 3.5.0 deployment was installed in the
A29 namespace. Its image is pinned by SHA-256 digest.

Prometheus successfully scraped:

`a24-gitops-workload.devsecops-a29-acceptance.svc.cluster.local:8080`

The `a29-workload` target reported:

- Health: `up`
- Last scrape error: empty
- Scrape interval: 15 seconds
- Request counter query: non-empty result
- Readiness gauge: `1`

The Prometheus deployment security context was verified:
non-root UID/GID 65534, RuntimeDefault seccomp, service-account
token automount disabled, privilege escalation disabled,
read-only root filesystem and all capabilities dropped.

The workload runtime security evidence is retained separately.

Evidence:

- `validation-evidence/a29/runtime-20261203-monitoring/monitoring.yaml`
- `validation-evidence/a29/runtime-20261203-monitoring/prometheus-deployment.yaml`
- `validation-evidence/a29/runtime-20261203-monitoring/prometheus-health.txt`
- `validation-evidence/a29/runtime-20261203-monitoring/prometheus-targets.json`
- `validation-evidence/a29/runtime-20261203-monitoring/request-counter.json`
- `validation-evidence/a29/runtime-20261203-monitoring/readiness-gauge.json`
- `validation-evidence/a29/runtime-20261203-monitoring/prometheus.log`
- `validation-evidence/a29/runtime-20261203-170934/pod-security.txt`

### A29.6 — Retain before-and-after evidence and reproducible instructions

**Result: PASS**

Before-state evidence is retained from A28:

`validation-evidence/a28/run-20261201-211243/`

It records an intentionally insecure workload blocked by the
policy gate. The report recorded `release_allowed: false`,
status `BLOCKED`, and policy findings.

Corrected policy and deployment evidence is retained in:

- `validation-evidence/a29/run-20261201-211415/`
- `validation-evidence/a29/runtime-20261203-170934/`
- `validation-evidence/a29/runtime-20261203-monitoring/`

The following commands reproduce the local deployment and
monitoring validation, assuming Docker Desktop Kubernetes,
Helm, kubectl and the required local image are available.

Deploy or upgrade the corrected workload:

```bash
helm upgrade --install a29-acceptance \
  platform/helm/a24-gitops-workload \
  --kube-context docker-desktop \
  --namespace devsecops-a29-acceptance \
  --create-namespace \
  --wait --timeout 180s

  # Check deployment and application health
  kubectl rollout status deployment/a24-gitops-workload \
    --namespace devsecops-a29-acceptance --timeout=120s

  kubectl get pods,services \
    --namespace devsecops-a29-acceptance

  # In a separate terminal, forward the workload service:
  kubectl port-forward \
    service/a24-gitops-workload 18080:8080 \
    --namespace devsecops-a29-acceptance

  # In another terminal, verify application endpoints:
  curl http://127.0.0.1:18080/healthz
  curl http://127.0.0.1:18080/readyz
  curl http://127.0.0.1:18080/version
  curl http://127.0.0.1:18080/metrics
```

### Monitoring reproduction

Apply the retained monitoring configuration and verify its rollout:

```bash
kubectl --context docker-desktop -n devsecops-a29-acceptance apply -f platform/kubernetes/a29/monitoring.yaml
kubectl --context docker-desktop -n devsecops-a29-acceptance rollout status deployment/a29-prometheus --timeout=120s
kubectl --context docker-desktop -n devsecops-a29-acceptance get deployments,pods,services
kubectl --context docker-desktop -n devsecops-a29-acceptance port-forward service/a29-prometheus 19090:9090
```

With the port-forward active, query `/-/healthy`, `/api/v1/targets`, and the `workload_service_ready` and `workload_http_requests_total` Prometheus metrics through the HTTP API. The expected target health is `up`, readiness is `1`, and request counters are non-empty. This is local monitoring, not hosted monitoring or external alert delivery.

## 3. Implementation reuse

A29 reuses the A24 Helm chart and A23 policy-gate implementation. A29-specific metrics instrumentation and Prometheus resources are maintained separately. Existing A24 and A25 milestone artifacts were not changed for this acceptance record.

## 4. Scope and limitations

Validation was performed locally using Docker Desktop Kubernetes. This evidence does not establish hosted-cloud production deployment, high availability, durable monitoring storage, external alert delivery, production ingress or TLS, hosted CI execution, or independent UAT.

## 5. Acceptance conclusion

The retained evidence records corrected policy validation, local deployment, application health and readiness, metrics exposition, Prometheus scraping, and before-and-after evidence.

**A29 evidence review: PASS for the six documented A29 criteria, subject to final checklist reconciliation.**

This document does not authorize an intermediate commit, tag, push, or release. The programme retains its single consolidated final release rule.
