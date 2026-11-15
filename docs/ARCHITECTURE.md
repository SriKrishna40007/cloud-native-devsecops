# Cloud-Native & DevSecOps Platform Architecture

## 1. Purpose

This repository contains an independent, local-first cloud-native and
DevSecOps engineering platform. It demonstrates infrastructure security,
policy enforcement, container and Kubernetes security, software supply-chain
controls, GitOps, observability and recovery.

## 2. Repository boundaries

- This repository owns Project A source code, infrastructure, policies,
  tests, documentation and CI workflows.
- Programme governance and progress tracking belong to the sibling
  `master-control` repository.
- Project B remains an independent repository with its own dependencies,
  environments, CI, tests and release history.
- Existing repositories outside `D:/Career-Projects` are not dependencies
  unless explicitly approved through the programme decision process.

## 3. Component responsibilities

| Component | Responsibility |
|---|---|
| `src/devsecops/` | Python tooling, analysis and automation |
| `infra/opentofu/` | Infrastructure-as-code configurations and modules |
| `policies/` | OPA and Conftest policy definitions and tests |
| `platform/docker/` | Container build definitions and hardening |
| `platform/kubernetes/` | Kubernetes manifests and workload configuration |
| `platform/helm/` | Helm charts and deployment packaging |
| `monitoring/` | Prometheus and Grafana configuration |
| `config/` | Non-secret project configuration |
| `scripts/` | Reproducible developer and validation scripts |
| `tests/` | Automated unit, integration, negative and security tests |
| `docs/` | Architecture, operations and implementation documentation |
| `.github/workflows/` | Project-specific GitHub Actions workflows |

## 4. Local execution model

The acceptance environment is local and reproducible. Docker and kind
provide the container and Kubernetes execution environment. Helm packages
deployments, and Argo CD demonstrates local GitOps workflows.

OpenTofu, Trivy, OPA/Conftest, Syft and Cosign provide infrastructure,
security, policy and software supply-chain validation.

Prometheus and Grafana provide local observability demonstrations.

No paid AWS or Azure account is required.

## 5. Security boundaries

- Never commit credentials, tokens, private keys or production secrets.
- Use environment variables or an explicitly approved local secret mechanism.
- Keep infrastructure, policy, application and deployment responsibilities
  separate.
- Apply least privilege and explicit security policy.
- Validate untrusted configuration and deployment inputs.
- Retain traceable evidence for policy decisions, security findings,
  deployment outcomes and recovery demonstrations.
- Do not represent simulations as real cloud-provider enforcement.

## 6. Acceptance demonstration

An intentionally insecure deployment must be detected and blocked.
A corrected deployment must pass policy checks, deploy in the local
Kubernetes environment, pass health validation and produce traceable
security evidence.

## 7. Resource constraints

Development and validation must account for the available local CPU,
memory and disk capacity. Heavy workloads must not be launched concurrently
without verifying resource availability.

## 8. Architecture governance

The approved programme architecture baseline and decision register in
`master-control` remain authoritative. Changes require a documented,
justified decision before implementation.

## 9. Infrastructure scanning and plan risk analysis

A05 introduces two complementary security-analysis capabilities:

- Trivy scans infrastructure-as-code source and produces structured
  misconfiguration findings.
- The Python plan analyzer inspects OpenTofu plan JSON for destructive
  changes, privilege expansion, public network ingress, public storage
  and disabled storage encryption.

The scanner invokes Trivy as a subprocess without shell evaluation.
The plan analyzer treats plan content as JSON data and does not execute it.

The consolidated validation entry point is
`scripts/validate_a05.sh`. It performs local infrastructure validation,
plan analysis, automated tests, Python lint and format checks, and
baseline and deliberately insecure fixture scans.

The insecure fixture is intended only for regression testing. It must
not be applied or deployed.

Trivy evaluation can be incomplete when Terraform variable values are
unavailable. Such warnings must be retained in validation evidence.
A clean scan result must not be represented as complete evaluation when
variable-dependent configuration was not fully resolved.

All A05 validation is local. It does not provision cloud resources or
demonstrate cloud-provider enforcement.
