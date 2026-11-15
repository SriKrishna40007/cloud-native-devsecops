# Cloud-Native & DevSecOps Engineering Platform

**Version:** 1.0.0 target
**Status:** Foundation implementation
**Implementation start:** 12 November 2026

## Objective

Build a reproducible, security-focused cloud-native engineering platform
demonstrating infrastructure-as-code analysis, cloud security patterns,
IAM risk analysis, Kubernetes security, software supply-chain controls,
policy enforcement, GitOps, monitoring and recovery.

## Technology baseline

Python 3.13, OpenTofu, Trivy, OPA/Conftest, Docker, kind, Helm, Argo CD,
Syft, Cosign, Prometheus, Grafana, pytest and GitHub Actions.

## Repository structure

| Path | Responsibility |
|---|---|
| `.github/workflows/` | Project-specific CI workflows |
| `config/` | Non-secret configuration |
| `docs/` | Architecture and engineering documentation |
| `infra/opentofu/` | Infrastructure as code |
| `policies/` | Policy definitions and tests |
| `platform/docker/` | Container build and hardening |
| `platform/kubernetes/` | Kubernetes manifests |
| `platform/helm/` | Helm deployment packaging |
| `src/devsecops/` | Python tooling and automation |
| `tests/` | Automated test suites |
| `monitoring/` | Prometheus and Grafana configuration |
| `scripts/` | Reproducible development and validation scripts |

## Acceptance demonstration

An intentionally insecure deployment must be detected and blocked.
A corrected deployment must pass policy checks, deploy in the local
Kubernetes environment, pass health validation and produce traceable
security evidence.

## Engineering constraints

- Zero paid cloud dependencies.
- Python 3.13 is the runtime baseline.
- Use isolated Python environments.
- Ruff provides Python formatting and linting.
- pytest provides automated testing.
- No secrets committed to Git.
- Local and simulated controls must be labelled accurately.
- No unsupported production-scale claims.
- Heavy workloads must respect available local resources.
- Every accepted milestone requires tests, evidence, documentation
  and a verified Git checkpoint.

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for component
responsibilities, repository boundaries, local execution and security
principles.

## Programme controls

The sibling `master-control` repository contains the authoritative
programme checklist, architecture baseline, decisions, progress dashboard,
engineering standards and release tracker.

## A05 — IaC Security Scanning and Plan Risk Analysis

A05 provides local infrastructure security analysis using Trivy and a
Python-based OpenTofu plan analyzer.

Capabilities:
- Normalize Trivy misconfiguration findings into structured records.
- Report rule IDs, severity, resource, target, source lines and remediation.
- Detect destructive infrastructure changes.
- Identify wildcard IAM permissions and broad privileged roles.
- Detect public network ingress, public storage and disabled encryption.
- Generate machine-readable JSON risk reports.
- Test security findings against deliberately insecure fixtures.

Run the complete A05 validation:

    bash scripts/validate_a05.sh

The runner performs local validation only. It does not execute
`tofu apply` or provision cloud resources.

Evidence is retained in timestamped directories under
`artifacts/a05-validation/`.

Known limitation: Trivy reported that identity, network and storage
variable values were unavailable when evaluating the local root module.
The clean baseline result must not be interpreted as complete evaluation
of every variable-dependent configuration.

The insecure SSH fixture is for regression testing only and must never
be applied or deployed.

## A06 — Drift Detection and Remediation

A06 implements local configuration-drift detection, security-impact
classification, recommendation-only remediation planning, explicit
approval and simulated recovery verification.

The workflow uses OpenTofu planned values and controlled local snapshot
fixtures. It does not inspect or modify live cloud infrastructure,
execute `tofu apply`, or perform real provider remediation.

See [A06 Drift Detection and Remediation](docs/A06-DRIFT-DETECTION-AND-RECOVERY.md)
for architecture, CLI usage, evidence and security boundaries.
