# A23 — Formal Acceptance Review

**Date:** 29 November 2026  
**Milestone:** A23 — Policy-as-Code  
**Policy version:** 1.0.0  
**Decision:** ACCEPTED

## 1. Acceptance gates

| Gate | Acceptance requirement | Result |
|---|---|---|
| A23.1 | Define policy structure and reusable rules | PASS |
| A23.2 | Implement OPA/Conftest policy checks | PASS |
| A23.3 | Detect critical misconfigurations | PASS |
| A23.4 | Block critical policy violations | PASS |
| A23.5 | Test positive, negative and boundary cases | PASS |
| A23.6 | Produce actionable policy findings and remediation guidance | PASS |

## 2. Implementation

Implemented a versioned Kubernetes workload policy catalogue using OPA
Rego v1 and Conftest, with a Python policy-gate runner.

The catalogue contains seven rules:

- A23-K8S-000: invalid or missing workload specification.
- A23-K8S-001: privileged container execution.
- A23-K8S-002: non-root execution enforcement.
- A23-K8S-003: privilege escalation.
- A23-K8S-004: CPU and memory limits.
- A23-K8S-005: host namespace sharing.
- A23-K8S-006: digest-pinned container images.

CRITICAL and HIGH findings block the gate. The runner fails closed on
tool, configuration, metadata and malformed-output errors.

## 3. Validation results

| Validation | Result |
|---|---:|
| OPA policy tests | 16 passed |
| A23 Python runner tests | 6 passed |
| Full Project A tests | 385 passed |
| Ruff lint | Passed |
| Ruff formatting | 50 files passed |
| Python compilation | Passed |
| Git whitespace validation | Passed |
| OPA formatting | Passed |
| OPA policy check | Passed |

### Fixture integration results

| Fixture | Decision | Findings |
|---|---|---:|
| secure-deployment | PASS | 0 |
| privileged-container | BLOCKED | 6 |
| privileged-init-container | BLOCKED | 5 |
| missing-resource-limits | BLOCKED | 3 |

All four fixture decisions matched their expected outcomes.

## 4. Retained evidence

Evidence is stored in this directory:

- OPA formatting and policy check logs.
- OPA test output.
- Python runner test output.
- Full Project A test output.
- Ruff lint and formatting output.
- Python compilation and Git whitespace check output.
- Tool versions.
- Secure workload report and log.
- Three blocked workload reports and logs.

`SHA256SUMS` records the integrity hashes of the retained evidence files.

## 5. Scope limitations

This milestone implements local static Kubernetes workload YAML validation.
It does not claim Kubernetes admission-webhook or Gatekeeper deployment,
cluster-wide enforcement, hosted CI runner enforcement, or universal
Terraform, OpenTofu, Helm-rendered and cloud-resource policy coverage.

Image digest validation checks reference format; it does not prove image
existence, digest authenticity or image trust.

MEDIUM and LOW are reserved warning severities; no rules at those levels
are currently implemented.

## 6. Acceptance decision

All six A23 child acceptance gates passed. The OPA and Python tests passed,
all positive and negative fixture outcomes matched expectations, and the
full Project A validation and static quality checks passed.

The milestone is accepted subject to the accompanying evidence checksum
verification. No intermediate Git commit, push, tag or release is created.
The programme's single consolidated Git release remains deferred until
all 73 milestones and final programme acceptance are complete.
