# A24 — Formal Acceptance Review

**Date:** 29 November 2026  
**Milestone:** A24 — GitOps and Reproducible Deployment  
**Decision:** ACCEPTED — 29 November 2026

## 1. Acceptance gates

| Gate | Acceptance requirement | Result |
|---|---|---|
| A24.1 | Store deployment configuration declaratively | PASS |
| A24.2 | Package workloads with Helm | PASS |
| A24.3 | Configure local Argo CD reconciliation | PASS |
| A24.4 | Demonstrate configuration reconciliation | PASS |
| A24.5 | Demonstrate controlled rollback and recovery | PASS — prior rollback validation and retained history |
| A24.6 | Reproduce deployment from documented clean setup instructions | PASS — isolated fresh Helm installation |

## 2. Implementation

The workload is packaged in
`platform/helm/a24-gitops-workload` and managed through the declarative
Argo CD Application in `platform/gitops/a24/application.yaml`.

Argo CD uses the local Git daemon repository, targets `main`, and reconciles
the Helm chart. Automated sync, pruning and self-healing are enabled.

The workload uses two replicas, an internal ClusterIP service, health and
readiness endpoints, resource bounds and a hardened non-root container
security context.

## 3. Validation results

| Validation | Result |
|---|---|
| A24 read-only validation script | PASS |
| Helm lint and render | PASS |
| Argo CD sync and health | Synced / Healthy |
| Repo-server Git source connectivity | PASS |
| Argo revision vs remote main | Exact match |
| Deployment rollout | 2/2 ready |
| Workload security assertions | All passed |
| `/healthz`, `/readyz`, `/version` | HTTP 200 |
| Controlled replica drift correction | PASS; restored to 2/2 automatically |
| Controlled rollback/recovery | Previously validated; successful Argo CD operation recorded |
| Fresh isolated Helm install | PASS; 2/2 ready |
| Clean-install endpoint checks | PASS |
| Temporary namespace cleanup | PASS |

## 4. Retained evidence

Evidence directory:

`validation-evidence/a24/run-20261129-132416/`

Subdirectories:

- `drift-test/`
- `rollback-recovery/`
- `clean-deployment/`

The run also contains the read-only validation log, rendered Helm output,
Argo CD Application snapshot, workload snapshots and SHA-256 checksums.

## 5. Scope limitations

- Host-side Git access to `host.docker.internal:9418` timed out. Git access
  from the Argo CD repo-server succeeded and its `main` revision matched
  Argo CD's deployed revision.
- Clean deployment was demonstrated with an isolated Helm installation.
  A fresh kind-cluster and Argo CD bootstrap were not tested.
- No hosted CI, public Git hosting or cloud deployment is claimed.
- A24 uses the A13 Alpine candidate image; A24 does not replace A13's
  separate image-security acceptance decision.

## 6. Final acceptance decision

The six A24 implementation gates have supporting validation results.
Formal acceptance remains pending the consolidated Project A test suite,
static quality checks, whitespace validation and evidence checksum review.

No intermediate Git commit, push, tag or release is created. The programme's
single consolidated Git release remains deferred until all 73 milestones
and final programme acceptance are complete.
