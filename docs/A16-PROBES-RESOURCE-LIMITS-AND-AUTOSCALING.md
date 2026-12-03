# A16 — Probes, Resource Limits and Autoscaling

## 1. Objective and scope

A16 implements and validates Kubernetes startup, readiness and liveness
probes, CPU and memory requests and limits, and Horizontal Pod Autoscaling
in a local kind cluster.

The workload is an isolated lab application. It reuses the hardened
A13 Alpine image and does not modify the A15 security lab resources.

Cluster context: `kind-a15-security-lab`
Namespace: `devsecops-a16-autoscaling`
Kubernetes version: `v1.34.11`
Node: `a15-security-lab-control-plane`

## 2. Workload architecture

The workload is defined under `platform/kubernetes/a16/base/`.

- Deployment: `a16-probe-workload`
- Service: `a16-probe-service`, ClusterIP, TCP 8080
- ConfigMap: `a16-probe-app`
- HorizontalPodAutoscaler: `a16-probe-workload`
- Minimum replicas: 1
- Maximum replicas: 3

The application exposes:
- `/startupz` — startup completion
- `/readyz` — readiness state
- `/healthz` — liveness state
- `/burn?seconds=N` — bounded CPU workload for controlled scaling tests

The failure switches and startup delay are lab-only environment variables.
They are disabled in the accepted steady state.

## 3. Probe configuration

| Probe | HTTP path | Period | Failure threshold |
|---|---|---:|---:|
| Startup | `/startupz` | 2 seconds | 30 |
| Readiness | `/readyz` | 2 seconds | 2 |
| Liveness | `/healthz` | 5 seconds | 3 |

The startup probe allows the process time to initialize before normal
liveness and readiness evaluation. Readiness failure removes an unready
Pod from eligible Service endpoints after endpoint reconciliation.
Liveness failure causes kubelet to restart the affected container.

## 4. Resource configuration

Application container:

| Resource | Request | Limit |
|---|---:|---:|
| CPU | 100m | 500m |
| Memory | 64Mi | 128Mi |

The CPU request is also the denominator used by HPA CPU utilization
calculations. The requests and limits are explicit and bounded.

The disposable load generator used a 50m CPU / 32Mi memory request and
250m CPU / 64Mi memory limit.

The separate memory-pressure test Pod used a 16Mi memory request and
32Mi memory limit. It attempted to allocate and touch 96Mi and was
terminated with `OOMKilled`, exit code 137. This test Pod was deleted
after its result was inspected.

## 5. Autoscaling configuration

The HPA uses `autoscaling/v2` and the Metrics API.

- Metric: CPU resource utilization
- Target average utilization: 50% of requested CPU
- Minimum replicas: 1
- Maximum replicas: 3
- Scale-up stabilization: 0 seconds
- Scale-up policy: up to 100% per 30 seconds
- Scale-down stabilization: 60 seconds
- Scale-down policy: up to 50% per 30 seconds

Metrics Server `v0.9.1` provides the resource metrics API. The
`v1beta1.metrics.k8s.io` APIService was observed as Available.

The local kind overlay uses `--kubelet-insecure-tls` to accommodate the
lab kubelet certificate configuration. The upstream APIService manifest
also has `insecureSkipTLSVerify: true`. These are local lab compromises,
not production TLS recommendations.

## 6. Validation results

### Probe behaviour

- Baseline workload reached 1/1 Ready with zero restarts.
- Startup delay was enabled; startup probe HTTP 503 failures were observed
  while initialization was deliberately delayed.
- Readiness failure was enabled; the affected replacement Pod remained
  Running but unready, with HTTP 503 readiness failures.
- Readiness was restored and the Deployment returned to a healthy state.
- Liveness failure was enabled; HTTP 500 failures were observed and kubelet
  restarted the container. A restart count of one was observed.
- Liveness was restored and the Deployment returned to a healthy state.

Initial connection-refused events during container startup are expected
before the application begins listening; they are not treated as a
steady-state application failure.

### CPU pressure and autoscaling

A restricted, disposable load-generator Pod sent concurrent requests to
the bounded `/burn` endpoint.

Observed HPA progression:
- Baseline: 1 replica, approximately 2% CPU against a 50% target.
- Under load: 499% CPU against the 50% target; HPA reached 3 replicas.
- Sustained load was observed while all three application Pods were Ready.
- After the load generator completed, CPU utilization returned to 1%.
- HPA reduced the Deployment to 1 replica.
- The final Deployment was 1/1 available, with zero application restarts.

The load generator completed normally and was deleted after validation.

### Memory pressure

The separate memory-pressure Pod attempted a 96Mi allocation under a
32Mi memory limit. Kubernetes reported `OOMKilled`, exit code 137.
The result was inspected with `kubectl describe pod`. The test Pod was
deleted afterwards. The application Deployment's 128Mi memory limit was
not modified.

### Final observed health

- Deployment: 1/1 available.
- Application Pod: 1/1 Ready, zero restarts.
- HPA: 1 replica, approximately 2% CPU / 50% target.
- Metrics APIService: Available.
- Node usage at evidence capture: 312m CPU (3%), 1,381Mi memory (17%).

## 7. Cluster capacity and limitations

The local kind environment has one control-plane node.

| Capacity | Observed |
|---|---:|
| Nodes | 1 |
| CPU capacity / allocatable | 8 / 8 |
| Memory capacity / allocatable | 8,016,092 KiB / 8,016,092 KiB |
| Pod capacity / allocatable | 110 / 110 |
| Kubernetes | v1.34.11 |
| Container runtime | containerd 2.3.4 |

The node is a local Docker Desktop / WSL2-backed environment. Capacity
figures are the Kubernetes node's reported values, not a guarantee of
dedicated physical host resources.

HPA scales application Pods only. No Cluster Autoscaler or additional
worker-node provisioning is configured. The maximum of three replicas
is a lab safety bound, not a production capacity recommendation.

The test validates resource requests and limits, kubelet probe behaviour,
Metrics API integration and Pod autoscaling in this local environment.
It does not establish multi-node availability, production workload
capacity, production TLS configuration, or production-grade monitoring.

## 8. Reproduction and cleanup

Apply the application:

```bash
kubectl --context kind-a15-security-lab apply -k platform/kubernetes/a16/base
```

Remove disposable test workloads after inspecting their outcomes:

```bash
kubectl --context kind-a15-security-lab delete pod a16-load-generator a16-memory-pressure -n devsecops-a16-autoscaling --ignore-not-found

```

## 9. Evidence

Direct cluster captures are stored in `validation-evidence/a16/`, including the Kubernetes version, node capacity and metrics, namespace, Deployment, HPA, EndpointSlices, Metrics Server Deployment, API status and workload events. The upstream Metrics Server manifest checksum is retained.

Interactive probe fault-injection, CPU scaling and memory-pressure outcomes are recorded in `validation-evidence/a16/test-results.md`.
