# A14 — Kubernetes RBAC and Workload Security

## Objective
Deploy an isolated Kubernetes workload with restricted pod security settings
and least-privilege access for a separate observer service account.

## Implementation
- Namespaces: `devsecops-a14-app` and `devsecops-a14-observer`.
- Both namespaces enforce, audit and warn on the Kubernetes Restricted
  Pod Security Standard.
- Dedicated service accounts are used; automatic token mounting is disabled.
- The observer receives namespaced pod read access, namespaced service and
  endpoint read access, and read-only namespace metadata access.
- No secret access, pod mutation, node access or cross-namespace pod access
  is granted.
- The workload uses the locally available A13 hardened Alpine image.
- The workload runs as UID/GID 10001, drops all Linux capabilities,
  disables privilege escalation, uses RuntimeDefault seccomp, has a
  read-only root filesystem, and has bounded CPU/memory resources.
- A memory-backed, size-limited `/tmp` is the only writable workload path.

## Validation
- Kubernetes server-side dry-run of the Kustomize base passed.
- Live deployment rollout succeeded.
- All 13 positive and negative RBAC authorization checks matched expectations.
- Runtime identity: UID 10001, GID 10001.
- Runtime security: CapEff zero, NoNewPrivs enabled, seccomp enabled.
- Filesystem test confirmed `/tmp` writable and application filesystem
  read-only; service-account token absent.
- Full Project A test suite: 298 passed.
- Ruff lint passed; 35 files passed Ruff format check.
- `git diff --check` passed.

## Evidence
The `validation-evidence/a14/` directory retains deployment, rollout,
authorization, namespace, workload identity, runtime security and filesystem
validation output. `SHA256SUMS` records checksums for the retained evidence.

## Scope and limitations
Validation was performed on the local Docker Desktop Kubernetes cluster.
This milestone does not claim production-cluster deployment, managed
Kubernetes enforcement, external identity integration or cloud provisioning.
