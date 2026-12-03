# A17 Acceptance Review — Rollout, Rollback and Recovery

Date: 28 November 2026
Result: ACCEPTED — all six acceptance gates demonstrated

## Acceptance gates

| Gate | Requirement | Result |
|---|---|---|
| A17.1 | Implement controlled deployment rollout | PASS — v1 to v2 RollingUpdate completed |
| A17.2 | Demonstrate rollback to a known-good version | PASS — rollout undo restored v2 |
| A17.3 | Simulate workload failure | PASS — v3 entered CrashLoopBackOff |
| A17.4 | Verify recovery and service health | PASS — v2, healthy, ready; 2/2 replicas |
| A17.5 | Retain deployment and recovery evidence | PASS — Kubernetes state, events, history and test results retained |
| A17.6 | Document recovery steps and failure boundaries | PASS — A17 recovery document created |

## Validation

- Project A full test suite: 298 passed.
- Ruff lint: passed.
- Ruff format check: passed; 38 files already formatted.
- Python compileall: passed.
- Kustomize rendering: passed.
- Kubernetes server-side dry run: passed.
- Git diff whitespace check: passed; existing .gitignore line-ending warning only.
- Evidence SHA-256 manifest regenerated after the acceptance review was added; all retained evidence checksums verified.

## Recovery outcome

The v3 startup failure did not remove the two healthy v2 replicas.
The Service continued returning v2, healthy and ready.
Kubernetes rollback completed successfully.
Final Deployment: 2/2 Ready; both Pods Running with zero restarts; two Service endpoints.

## Limitations

Validation used a local single-node kind cluster and a controlled stateless application.
This does not demonstrate node-level, multi-node, persistent-data, cross-region or production disaster recovery.

## Decision

A17 is accepted. All six child acceptance gates may be marked complete.
No intermediate commit, push, tag or product release was created.
The programme retains one consolidated final Git release tagged v1.
