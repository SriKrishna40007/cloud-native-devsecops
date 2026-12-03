# A15 — Network Policies and Secret Handling

## Objective

Enforce workload network boundaries using Kubernetes NetworkPolicy and reduce
the risk of accidental secret disclosure through repository, build-context,
workload, and service-account controls.

## Network policy implementation

The A15 enforcement lab uses a dedicated kind cluster:

- Cluster: `a15-security-lab`
- Context: `kind-a15-security-lab`
- Kubernetes: v1.34.11
- CNI: Calico v3.32.0
- Pod network: `10.240.0.0/16`
- Namespace: `devsecops-a15-netpol-probe`

The kind cluster was created with its default CNI disabled and Calico installed
as the network plugin. Calico components became Ready before policy testing.

Three policies are applied in the probe namespace:

1. `a15-default-deny-all` selects all pods and denies ingress and egress unless
   another policy explicitly allows the traffic.
2. `a15-allow-client-egress-to-server` allows the selected client pods to
   connect to the server pod on TCP port 8080.
3. `a15-allow-trusted-client-ingress` allows ingress to the server only from
   the trusted client label on TCP port 8080.

### Observed network validation

| Scenario | Observed result |
|---|---|
| Client to external-namespace sink before policies | Connected |
| Trusted client to server TCP 8080 with policies | Allowed |
| Untrusted client to server TCP 8080 with policies | Blocked |
| Trusted client to server TCP 8081 with policies | Blocked |
| Client to external-namespace sink after policies restored | Blocked |

The baseline connection was tested after temporarily deleting the probe
namespace policies. All three policies were then successfully reapplied before
the default-deny egress test.

Docker Desktop's cluster did not enforce the tested NetworkPolicy. Therefore,
policy enforcement claims for A15 are based on the dedicated kind and Calico
lab, not Docker Desktop's cluster.

## Secret handling controls

- `.gitignore` excludes local `.env` files, secret manifests, secret files,
  local kubeconfig files, and the local `secrets/` and `credentials/` paths.
- `.env.example` remains trackable.
- `.dockerignore` excludes local secret material from Docker build contexts.
- A synthetic 64-character token was stored in a Kubernetes Opaque Secret.
- The `a15-secret-consumer` workload mounted the Secret read-only at
  `/run/secrets/app/token`, with mode `0440`.
- The workload runs as non-root UID/GID 10001, drops all Linux capabilities,
  disallows privilege escalation, uses a read-only root filesystem and
  RuntimeDefault seccomp, and does not automount a service-account token.
- The dedicated `a15-workload` service account was denied `get`, `list`, and
  `create` access to Secrets in the namespace.
- The consumer completed and reported `SECRET_MOUNT=PASS; LENGTH=64`.
  Secret contents were not printed or included in evidence.

## Local secret-management limitations

This is a local development lab, not a production secret-management service.

- The lab does not configure or demonstrate Kubernetes etcd encryption at rest.
- Kubernetes Secret API data is base64-encoded; base64 is not encryption.
- No external vault, cloud secret manager, KMS, or external-secrets integration
  is configured or claimed.
- The test credential is synthetic and must not be reused.
- Ignore rules reduce accidental inclusion but are not a security boundary:
  users can bypass them with force-add or other tooling. Secret scanning and
  release-time checks remain necessary.
- Production deployments require an approved secret provisioning process,
  encryption-at-rest configuration, access review, rotation, and audit controls.

## Validation

- Project A test suite: 298 passed.
- Ruff lint: passed.
- Ruff format check: 35 files already formatted.
- `git diff --check`: passed; Git emitted a line-ending warning for `.gitignore`.
- Network policy and secret-handling evidence is stored in
  `validation-evidence/a15/`.
