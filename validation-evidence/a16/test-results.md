# A16 Interactive Validation Results

Date: 28 November 2026
Cluster: kind-a15-security-lab
Namespace: devsecops-a16-autoscaling

## Probe tests

- Baseline application: 1/1 Ready, zero restarts.
- Startup delay: HTTP 503 startup probe failures observed while delay was
  active; startup subsequently succeeded.
- Readiness fault: HTTP 503 readiness failures observed; affected Pod
  remained Running but unready. Restoring readiness returned Deployment
  to healthy state.
- Liveness fault: HTTP 500 liveness failures observed; kubelet restarted
  the container. Restart count 1 was observed. Restoring liveness returned
  Deployment to healthy state.

## CPU pressure and HPA

- Baseline HPA: 1 replica, approximately 2% CPU / 50% target.
- Load generator: restricted Pod, 8 concurrent workers, bounded HTTP
  requests to the workload CPU endpoint.
- Under load: 499% CPU / 50% target; HPA reached 3 replicas.
- All three application Pods were observed Ready during scale-up.
- Load generator completed.
- After load: CPU returned to 1% / 50% target; HPA returned to 1 replica.
- Final application Deployment: 1/1 available, zero restarts.

## Memory pressure

- Disposable Pod memory request: 16Mi.
- Disposable Pod memory limit: 32Mi.
- Process attempted to allocate and touch 96Mi.
- Observed container termination: OOMKilled, exit code 137.
- Result was inspected using `kubectl describe pod`.
- Disposable Pod deleted after inspection.

## Final state

- Application Deployment: 1/1 available.
- Application Pod: 1/1 Ready, zero restarts.
- HPA: 1 replica, approximately 2% CPU / 50% target.
- Metrics APIService: Available.
- Load-generator and memory-pressure Pods: deleted.

## Evidence distinction

The Kubernetes YAML, node, APIService, metrics and event files in this
directory are direct cluster captures. CPU scale-up/scale-down and the
memory-pressure termination details above were observed interactively
during the tests and recorded here; the disposable test Pods were removed
after their outcomes were inspected.
