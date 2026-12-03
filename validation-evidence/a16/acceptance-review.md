# A16 Acceptance Review

Date: 28 November 2026
Milestone: A16 — Probes, resources and autoscaling
Environment: kind-a15-security-lab; namespace devsecops-a16-autoscaling

## Acceptance gates

- [x] A16.1 Readiness and liveness probes implemented; startup probe also configured.
- [x] A16.2 CPU and memory requests and limits defined.
- [x] A16.3 HPA configured and validated with Metrics Server.
- [x] A16.4 Startup, readiness and liveness fault detection tested; liveness restart observed.
- [x] A16.5 CPU pressure scaled workload to three replicas and back; memory limit caused expected OOMKilled termination.
- [x] A16.6 Single-node cluster capacity, autoscaling bounds and production limitations documented.

## Consolidated validation

- Project A tests: 298 passed.
- Ruff lint: passed.
- Ruff formatting: passed; 36 files already formatted.
- Python compileall: passed.
- Both Kustomize builds rendered successfully.
- Both Kubernetes server-side dry runs passed.
- `git diff --check`: passed; only the existing .gitignore line-ending warning.
- Final Deployment: 1/1 available; Pod 1/1 Ready; zero restarts.
- HPA: 1 replica; CPU approximately 2% of 50% target.
- Metrics APIService: Available=True.

## Evidence and limitations

See the adjacent cluster captures and `test-results.md`. CPU scale behaviour
and memory OOM details were observed interactively and recorded separately.
The cluster is a single-node Docker Desktop/WSL2-backed kind environment;
production multi-node availability, node autoscaling and production TLS are
not claimed.

Decision: A16 accepted. No commit or push created; consolidated release
remains deferred.
