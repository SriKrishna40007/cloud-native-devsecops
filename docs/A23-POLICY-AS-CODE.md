# A23 — Policy as Code

**Status:** Implementation in progress
**Policy version:** 1.0.0
**Engine:** Open Policy Agent (OPA) Rego v1
**Integration:** Conftest
**Scope:** Local Kubernetes workload YAML policy validation

## 1. Objective

A23 introduces reusable, versioned policy-as-code checks for Kubernetes
workload configuration. OPA evaluates security rules written in Rego v1,
while Conftest applies those rules to YAML resources. A Python policy-gate
runner converts results into a machine-readable report and blocks workloads
with CRITICAL or HIGH findings.

A successful result means the configured local policy checks passed. It
does not claim that a Kubernetes cluster, admission controller, hosted
CI/CD platform or remote deployment environment is secured.

## 2. Architecture

The implementation consists of:

- `policies/a23/kubernetes.rego`: reusable Kubernetes workload rules.
- `policies/a23/kubernetes_test.rego`: OPA behavioral and boundary tests.
- `policies/a23/policy-metadata.json`: versioned rule catalogue and
  remediation metadata.
- `scripts/a23_policy_gate.py`: Conftest invocation, result validation,
  severity aggregation and fail-closed release decision.
- `tests/fixtures/a23/`: secure and intentionally insecure YAML examples.
- `tests/test_a23_policy_gate.py`: automated runner tests.

OPA evaluates policy decisions. Conftest supplies file-oriented YAML
evaluation. The Python runner validates the structured output and makes
the release decision. The runner does not replace the policy engine.

## 3. Policy catalogue

| Rule | Severity | Control |
|---|---|---|
| A23-K8S-000 | CRITICAL | Invalid or missing pod specification; workload without regular containers |
| A23-K8S-001 | CRITICAL | Privileged container execution |
| A23-K8S-002 | HIGH | Non-root execution not enforced or effective UID is zero |
| A23-K8S-003 | HIGH | Privilege escalation is not explicitly disabled |
| A23-K8S-004 | HIGH | CPU or memory limit missing |
| A23-K8S-005 | HIGH | Host network, PID or IPC namespace sharing enabled |
| A23-K8S-006 | HIGH | Container image is not pinned to a 64-character SHA-256 digest |

The workload types covered are Pod, Deployment, StatefulSet, DaemonSet,
Job and CronJob.

Security checks cover regular, init and ephemeral containers. Resource
limit checks apply to regular and init containers. Ephemeral containers
are excluded from resource-limit checks because Kubernetes does not allow
resource requirements to be specified for ephemeral containers.

Pod-level security context settings provide defaults. Explicit
container-level settings take precedence. An explicit UID of zero is
rejected even when `runAsNonRoot` is true.

Malformed workload specifications and workloads without regular
containers fail closed.

## 4. Severity and gate outcomes

| Severity | Treatment |
|---|---|
| CRITICAL | Blocking |
| HIGH | Blocking |
| MEDIUM | Warning |
| LOW | Warning |

The current A23 rule catalogue defines CRITICAL and HIGH rules. MEDIUM and
LOW are reserved warning levels; no warning-level rule is currently
implemented.

The policy-gate runner returns:

| Exit code | Meaning | Required action |
|---|---|---|
| `0` | Policy passed; no blocking findings | Continue to subsequent release gates |
| `1` | CRITICAL or HIGH policy findings | Block release and remediate |
| `2` | Tool, configuration, metadata or output error | Block release and repair validation |

The runner fails closed when Conftest is missing, execution fails,
JSON output is malformed, a rule ID is unknown, or finding metadata
does not match the policy catalogue.

The JSON report contains milestone, status, release decision, severity
counts, findings, file paths, messages, remediation and execution errors.

## 5. Reproduction

From the repository root, install or expose the verified OPA and Conftest
executables on PATH, then run:

```bash
opa check policies/a23
opa test policies/a23 -v
conftest test --policy policies/a23 tests/fixtures/a23/secure-deployment.yaml
python scripts/a23_policy_gate.py --input tests/fixtures/a23/secure-deployment.yaml
```

## 6. Test strategy

OPA tests cover secure workloads, privileged containers, init and ephemeral containers, root execution, host namespace sharing, mutable images, missing resource limits, malformed workload specifications, CronJob templates and boundary conditions.

Python runner tests cover successful policy evaluation, blocking findings, unknown rules, malformed JSON, scanner execution errors and missing Conftest.

## 7. Remediation workflow

1. Review the rule ID, severity, affected file and container in the JSON report.
2. Apply the remediation guidance to the workload manifest.
3. Re-run the policy gate against the updated manifest.
4. Retain the report as validation evidence.
5. Do not bypass CRITICAL or HIGH findings without an approved policy change.

## 8. Scope and limitations

A23 validates local Kubernetes workload YAML for the supported workload types. It does not implement a Kubernetes admission webhook, Gatekeeper deployment, cluster-wide enforcement, hosted CI runner permission enforcement, or universal Terraform, OpenTofu, Helm-rendered and cloud-resource policy coverage.

Digest validation checks image-reference format. It does not prove that an image exists, that its digest is authentic, or that the image is trusted.

MEDIUM and LOW are reserved warning severities; no rules at those levels are currently implemented.

## 9. Acceptance evidence

Validation evidence is retained under `validation-evidence/a23/`. It includes OPA formatting, policy checks and tests, Python runner tests, secure and blocked fixture reports, full Project A tests, static quality checks and formal acceptance review.

A23 is accepted only after all six detailed acceptance gates pass, the full Project A validation succeeds, and the evidence inventory and checksums are verified.
