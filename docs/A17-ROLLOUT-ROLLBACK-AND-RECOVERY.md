# A17 — Controlled Rollout, Rollback and Recovery

## 1. Objective

Demonstrate a controlled Kubernetes Deployment rollout, a failed workload update, rollback to a known-good revision, and recovery of application and Service health.

## 2. Environment

- Cluster context: kind-a15-security-lab
- Namespace: devsecops-a17-recovery
- Deployment: a17-recovery-workload
- Service: a17-recovery-service
- Replicas: 2
- Strategy: RollingUpdate
- maxSurge: 1
- maxUnavailable: 0
- Image: career-projects/devsecops:a13-alpine-hardened

## 3. Workload behaviour

The application exposes:
- /version — reports the configured workload version
- /healthz — reports process health
- /readyz — reports readiness

A17_APP_VERSION identifies the test workload version.
A17_FAIL_MODE=crash intentionally exits during startup.
A17_FAIL_MODE=unready can simulate readiness failure.

## 4. Rollout and recovery exercise

1. Deploy v1 and verify two Ready replicas and healthy Service endpoints.
2. Verify v1, health and readiness through the ClusterIP Service.
3. Update the Deployment to v2 with failure mode disabled.
4. Wait for the controlled rollout and verify both v2 replicas.
5. Update the Deployment to v3 with crash failure mode enabled.
6. Observe CrashLoopBackOff, restart count and startup failure logs.
7. Verify the existing v2 replicas continue serving healthy traffic.
8. Execute kubectl rollout undo to restore the preceding known-good revision.
9. Verify the restored v2 environment, two Ready replicas, zero restarts and two Service endpoints.

## 5. Observed results

- v1 baseline returned version=v1, health=healthy and ready=ready.
- v1 to v2 controlled rollout completed successfully.
- v3 entered CrashLoopBackOff with two observed restarts.
- Previous container logs reported: A17 intentional startup failure.
- The two v2 replicas remained available during the failed rollout.
- The Service continued returning v2, healthy and ready during the failure.
- Kubernetes rollout undo completed successfully.
- Final deployment returned v2, healthy and ready.
- Final state: 2/2 replicas Ready, zero restarts and two Service endpoints.

## 6. Evidence

Evidence is retained in validation-evidence/a17/:
- Final Deployment, Pods, Service and EndpointSlice state
- Namespace and node inventory
- ReplicaSets and rollout history
- Deployment description and workload events
- Application source and deployment manifest
- Failure log and test-results.md

## 7. Recovery procedure

Inspect rollout history:

kubectl rollout history deployment/a17-recovery-workload -n devsecops-a17-recovery

Rollback to the preceding known-good revision:

kubectl rollout undo deployment/a17-recovery-workload -n devsecops-a17-recovery

Wait for recovery:

kubectl rollout status deployment/a17-recovery-workload -n devsecops-a17-recovery

Verify Deployment, Pods and Service endpoints before returning the workload to service.

## 8. Failure boundaries and limitations

- The failure exercise simulates an application process startup failure, not a Kubernetes node failure.
- The test uses a local single-node kind cluster; it does not demonstrate multi-node resilience.
- No persistent application data or stateful workload recovery is claimed.
- The rollback restores the previous Deployment Pod template; it is not a database or external dependency rollback.
- The test does not establish production availability, disaster recovery objectives, cross-region recovery or external traffic behaviour.
- The application is a controlled validation workload, not a production service.

## 9. Acceptance outcome

The live rollout, intentional failure, preservation of the known-good v2 workload, rollback and final Service health checks were demonstrated. Formal milestone acceptance remains subject to evidence checksum verification and master-control checklist updates.
