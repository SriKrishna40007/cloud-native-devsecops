# A24 — GitOps and Reproducible Deployment

## 1. Objective

Demonstrate declarative workload configuration, Helm packaging, local
Argo CD reconciliation, controlled rollback and repeatable local deployment.

The implementation is local-first. It requires no cloud account, paid
service, public Git hosting or externally exposed Kubernetes service.

## 2. Architecture

- Kubernetes: local kind cluster.
- Workload namespace: `devsecops-a24-gitops`.
- GitOps controller: Argo CD v3.6.3.
- Package manager: Helm v3.22.1.
- Helm chart: `platform/helm/a24-gitops-workload`.
- Argo CD Application: `platform/gitops/a24/application.yaml`.
- Local Git transport: Git daemon on TCP port 9418.
- Repository URL: `git://host.docker.internal:9418/a24.git`.
- Target branch: `main`.
- Workload image: `career-projects/devsecops:a13-alpine-hardened`.
- Service: internal ClusterIP on port 8080.

The A24 workload is isolated from the A17 recovery workload.

## 3. Prerequisites

Prepare the following on the Windows host:

- Docker Desktop and the local kind cluster.
- kubectl compatible with the cluster.
- kind.
- Git for Windows and Git Bash.
- Helm v3.22.1.
- The local image `career-projects/devsecops:a13-alpine-hardened`.
- The local Git daemon reachable by the Argo CD repo-server.

Verify the local image:

```bash
docker image inspect career-projects/devsecops:a13-alpine-hardened
```

Verify the chart:

```bash
helm lint platform/helm/a24-gitops-workload
helm template a24-gitops platform/helm/a24-gitops-workload \
  --namespace devsecops-a24-gitops
```

## 4. GitOps deployment

Apply the declarative Argo CD Application:

```bash
kubectl apply -f platform/gitops/a24/application.yaml
```

Inspect reconciliation:

```bash
kubectl get application a24-gitops -n argocd
kubectl get deployment,service,configmap -n devsecops-a24-gitops
kubectl get pods -n devsecops-a24-gitops
```

The Application targets the `main` branch and the Helm chart path above.
Automated sync, pruning and self-healing are enabled. The workload is
expected to run two replicas.

Verify source connectivity from the same network context used by Argo CD:

```bash
kubectl exec -n argocd deploy/argocd-repo-server -- \
  git ls-remote git://host.docker.internal:9418/a24.git refs/heads/main
```

A host-side `git ls-remote` attempt timed out during validation, while the
repo-server query succeeded and matched Argo CD's deployed revision.
Host-side connectivity is therefore not claimed.

## 5. Workload security and application checks

The chart configures:

- UID/GID 10001 and non-root execution.
- RuntimeDefault seccomp.
- Service-account token automount disabled.
- Privilege escalation disabled.
- Read-only root filesystem.
- All Linux capabilities dropped.
- CPU and memory requests and limits.
- Readiness and liveness probes.

The application exposes `/healthz`, `/readyz` and `/version` on port 8080.
The service is ClusterIP and is not externally exposed.

## 6. Reproducible isolated Helm deployment

A fresh Helm installation was tested in the temporary namespace
`devsecops-a24-repro-check`, using release `a24-repro-check`.

The clean installation produced two ready replicas. All three application
endpoints passed. The installed manifest and workload configuration were
captured. The temporary release and namespace were removed afterward.

This demonstrates clean local Helm deployment. It does not claim a fresh
kind-cluster bootstrap or a fresh Argo CD installation.

## 7. Drift correction and rollback

A controlled live drift test scaled the GitOps-managed deployment from two
replicas to one. Argo CD self-healing restored two ready replicas without
a manual sync. Final Application status was Synced and Healthy.

The earlier controlled rollback/recovery exercise restored the workload
to version 1.0.0 with two ready replicas. Argo CD recorded a successful
sync operation. Argo CD history and Kubernetes rollout history are retained
with the A24 evidence.

## 8. Validation procedure

Run the read-only validation:

```bash
bash scripts/validate_a24.sh
```

The script checks required files and tools, Helm lint/render, Argo CD source
and health, repo-server Git connectivity, deployment state, security
configuration and application endpoints. It creates timestamped evidence.

The separate controlled drift and clean-install tests are recorded in the
A24 evidence directory. They are not performed by the read-only script.

## 9. Retained evidence

The run evidence is stored under:

`validation-evidence/a24/run-20261129-132416/`

It includes:

- Read-only validation log and checksums.
- Argo CD and workload snapshots.
- Controlled drift baseline, drift and restored state.
- Git source revision verification.
- Helm rendered output and checksum.
- Rollback/recovery history and final workload state.
- Isolated clean Helm deployment, endpoint results and installed manifest.

`SHA256SUMS` files record evidence integrity hashes.

## 10. Scope limitations

- The implementation is a local kind/Argo CD demonstration, not a
  production multi-cluster GitOps platform.
- Host-side Git transport connectivity timed out; repo-server connectivity
  was verified successfully.
- Clean reproducibility was demonstrated using an isolated Helm install,
  not a fresh cluster or Argo CD bootstrap.
- No hosted Git service, hosted CI runner or cloud deployment is claimed.
- The image used is the A13 Alpine candidate. A24 does not independently
  change or supersede A13's image-security acceptance.

## 11. Operational cleanup

The temporary clean-install namespace was removed after validation.
The primary Argo CD Application and its healthy workload remain deployed
in `devsecops-a24-gitops`.
