# Cloud-Native & DevSecOps Engineering Platform

A local-first engineering platform demonstrating how to design, validate, secure, deploy and operate cloud-native workloads using infrastructure-as-code, policy enforcement, container security, Kubernetes and GitOps.

**Implementation language:** Python 3.13
**Execution model:** Local development and validation
**Cloud budget:** Zero paid cloud services required
**Programme:** Career-Projects — Project A

---

## 1. What is this project?

This project demonstrates how an engineering team can build and operate software while continuously checking that its infrastructure, deployment configuration and runtime environment follow security requirements.

Think of it as a security inspection system for a software delivery pipeline:

- Infrastructure definitions are inspected before infrastructure changes are approved.
- Security policies check whether configurations meet required controls.
- Container images are inspected and hardened.
- Kubernetes workloads are configured with restricted permissions and runtime protections.
- GitOps manages the desired deployment state.
- Monitoring identifies service health and workload problems.
- Recovery workflows help investigate and validate proposed remediation.

The platform combines these capabilities into one locally reproducible engineering environment.

## 2. Why was it built?

Modern software delivery involves infrastructure, application code, containers, deployment platforms, identities, policies and operational monitoring.

A weakness in any one of these areas can expose an application or disrupt its availability.

This project demonstrates practical controls for:

- Detecting insecure infrastructure configurations before deployment.
- Identifying risky infrastructure plan changes.
- Enforcing security policies consistently.
- Reducing container privileges and attack surface.
- Applying Kubernetes workload and network controls.
- Generating and verifying software supply-chain evidence.
- Detecting deployment drift and security events.
- Operating applications through GitOps and monitoring.
- Recording validation results for review.

**Intended beneficiaries:** Cloud engineers, DevSecOps engineers, platform engineers, security engineers and technical reviewers.

## 3. Capabilities

| Capability | What it does |
|---|---|
| Infrastructure-as-code analysis | Inspects infrastructure definitions and plans for security risks |
| Drift detection | Compares expected and observed configuration snapshots |
| IAM and access analysis | Examines permissions, privilege and access-control risks |
| Security configuration | Demonstrates secure configuration and key-management practices |
| Audit and investigation | Analyses security events and maintains local audit evidence |
| Container hardening | Builds and validates restricted container images |
| Kubernetes security | Demonstrates RBAC, workload restrictions, network controls and resource limits |
| Software supply-chain security | Generates SBOM and verifies dependency and provenance evidence |
| CI security checks | Integrates security and code-quality checks into automated validation |
| Policy as code | Evaluates deployment and security requirements against policies |
| GitOps | Uses Argo CD and Helm to reconcile a local Kubernetes deployment |
| Monitoring | Uses Prometheus and Grafana to observe workload health and alerts |
| Recovery | Supports evidence-based drift and remediation workflows |

These are engineering demonstrations. The presence of a capability does not imply that it is connected to a production cloud environment.

## 4. Architecture and how it works

The platform is organised into cooperating layers:

1. **Source and infrastructure layer** — Python modules, OpenTofu definitions and configuration.
2. **Analysis layer** — infrastructure scanning, plan analysis, IAM and security-event analysis.
3. **Policy layer** — policy definitions and validation gates.
4. **Build and supply-chain layer** — Docker images, dependency checks, SBOM and provenance evidence.
5. **Deployment layer** — Kubernetes manifests, Helm charts and Argo CD applications.
6. **Operations layer** — Prometheus, Grafana, health checks and recovery evidence.
7. **Validation layer** — automated tests, scripts and retained validation artifacts.

The general workflow is:

```text
Infrastructure and application inputs
                 |
                 v
       Static and risk analysis
                 |
                 v
        Security policy checks
                 |
                 v
       Build and supply-chain checks
                 |
                 v
       Kubernetes / GitOps deployment
                 |
                 v
        Monitoring and investigation
                 |
                 v
        Evidence and recovery review
```

## 5. Technology baseline

| Technology | Purpose |
|---|---|
| Python 3.13 | Core engineering tools and automation |
| OpenTofu | Infrastructure-as-code workflows |
| Trivy | Vulnerability and misconfiguration scanning |
| OPA / Conftest | Policy-as-code validation |
| Docker | Container builds and hardening |
| kind | Local Kubernetes environment |
| Helm | Kubernetes application packaging |
| Argo CD | GitOps reconciliation |
| Syft | Software bill of materials generation |
| Cosign | Software artifact signing and verification |
| Prometheus | Metrics collection and alerting |
| Grafana | Monitoring dashboards |
| pytest | Automated testing |
| Ruff | Python linting and formatting |
| GitHub Actions | CI workflow definitions |

Tool availability and runtime requirements vary by validation workflow. The project does not require paid cloud services.

## 6. Repository structure

| Path | Responsibility |
|---|---|
| `.github/workflows/` | CI workflow definitions |
| `config/` | Non-secret configuration |
| `docs/` | Architecture and engineering documentation |
| `infra/opentofu/` | Infrastructure as code |
| `policies/` | Policy definitions and tests |
| `platform/docker/` | Container build and hardening |
| `platform/kubernetes/` | Kubernetes manifests |
| `platform/helm/` | Helm deployment packaging |
| `platform/gitops/` | GitOps configuration |
| `src/devsecops/` | Python tooling and automation |
| `tests/` | Automated test suites |
| `monitoring/` | Prometheus and Grafana configuration |
| `scripts/` | Development and validation scripts |
| `validation-evidence/` | Retained milestone validation evidence |

## 7. Acceptance demonstration

The intended end-to-end engineering demonstration is:

1. Identify an intentionally insecure infrastructure or workload configuration.
2. Detect the security issue through scanning or policy validation.
3. Correct the configuration and validate the change.
4. Build and inspect a hardened container image.
5. Deploy workloads in a local Kubernetes environment.
6. Validate application health and security configuration.
7. Observe workload metrics and alerts.
8. Retain evidence that supports engineering review.

This is an acceptance objective. Individual stages must be validated independently; the presence of a script or configuration does not prove that the complete workflow has passed.

## 8. Engineering constraints

- Zero paid cloud dependencies.
- Python 3.13 is the runtime baseline.
- Use isolated Python environments.
- Ruff provides Python formatting and linting.
- pytest provides automated testing.
- No secrets committed to Git.
- Local and simulated controls must be labelled accurately.
- No unsupported production-scale claims.
- Heavy workloads must respect available local resources.
- Accepted milestones require tests, evidence and documentation.

## 9. Architecture documentation

See [Architecture](docs/ARCHITECTURE.md) for component responsibilities, repository boundaries, local execution and security principles.

The sibling `master-control` repository contains the programme checklist, architecture baseline, decisions, progress dashboard, engineering standards and release tracker.

## 10. A05 — IaC Security Scanning and Plan Risk Analysis

A05 provides local infrastructure security analysis using Trivy and a Python-based OpenTofu plan analyzer.

Capabilities:

- Normalize Trivy misconfiguration findings into structured records.
- Report rule IDs, severity, resource, target, source lines and remediation.
- Detect destructive infrastructure changes.
- Identify wildcard IAM permissions and broad privileged roles.
- Detect public network ingress, public storage and disabled encryption.
- Generate machine-readable JSON risk reports.
- Test security findings against deliberately insecure fixtures.

Run the A05 validation:

```bash
bash scripts/validate_a05.sh
```

The runner performs local validation only. It does not execute `tofu apply` or provision cloud resources.

Evidence is retained in timestamped directories under `artifacts/a05-validation/`.

Known limitation: Trivy reported that identity, network and storage variable values were unavailable when evaluating the local root module. A clean baseline result must not be interpreted as complete evaluation of every variable-dependent configuration.

The insecure SSH fixture is for regression testing only and must never be applied or deployed.

## 11. A06 — Drift Detection and Remediation

A06 implements local configuration-drift detection, security-impact classification, recommendation-only remediation planning, explicit approval and simulated recovery verification.

The workflow uses OpenTofu planned values and controlled local snapshot fixtures. It does not inspect or modify live cloud infrastructure, execute `tofu apply`, or perform real provider remediation.

See [A06 Drift Detection and Remediation](docs/A06-DRIFT-DETECTION-AND-RECOVERY.md) for architecture, CLI usage, evidence and security boundaries.

## 12. Prerequisites and installation

The verified development environment uses:

- Windows with Git Bash
- Python 3.13 (tested with Python 3.13.5)
- Git
- The pinned dependencies in `requirements.lock`
- Docker and the relevant infrastructure tools for their respective validation workflows

Create and activate the Python virtual environment:

```bash
py -3.13 -m venv .venv
source .venv/Scripts/activate
python --version
```

Install the locked dependencies and the project in the activated environment:

```bash
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-build-isolation --no-deps -e .
python -m pip check
```

If `pip check` reports broken requirements, resolve those before running the application or tests.

## 13. Run the tests and quality checks

Run these commands from the repository root with `.venv` activated:

```bash
python -m pytest -q
python -m ruff check .
python -m ruff format --check .
python -m compileall -q src tests
git diff --check
```

The Python test suite validates the application code. Infrastructure, container and Kubernetes runtime workflows have separate prerequisites and validation scripts.
## 14. How to use the platform

This repository is a toolkit, not a web application with a single start command. There is no installed `devsecops` console command. Run the workflow script that matches your task from the repository root in Git Bash.

| Task | Command | Important boundary |
|---|---|---|
| Analyse infrastructure and plan risk | `bash scripts/validate_a05.sh` | Requires OpenTofu (`tofu`) and Trivy. Creates a plan and analyses it; never runs `tofu apply`. |
| Build and assess hardened image | `bash scripts/validate_a13.sh` | Requires Docker Desktop Linux engine and Trivy. Image build success does not equal vulnerability-policy acceptance. |
| Validate Kubernetes workload security | `bash scripts/validate_a14.sh` | Follow the A14 guide for local cluster/tool prerequisites. |
| Inspect GitOps state | `bash scripts/validate_a24.sh` | Read-only checks of an already prepared kind/Argo CD environment; it does not install the cluster or Argo CD. |
| Validate observability configuration | `bash scripts/validate_a25.sh` | Static checks; runtime alert and dashboard exercises are separate. |

Activate `.venv` before Python-backed validation. Review each script's output and evidence. A05's insecure SSH fixture is test-only. Trivy may report incomplete evaluation when variables are unavailable. A13 unresolved HIGH/CRITICAL findings require risk review. A24 `Unknown`, `OutOfSync` or unhealthy status is not a successful deployment. A25 static validation does not prove runtime alert testing.

## 15. Detailed documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security Architecture](docs/SECURITY_ARCHITECTURE.md)
- [A06 Drift Detection and Recovery](docs/A06-DRIFT-DETECTION-AND-RECOVERY.md)
- [A13 Docker Hardening](docs/A13-DOCKER-HARDENING.md)
- [A14 Kubernetes RBAC and Workload Security](docs/A14-KUBERNETES-RBAC-AND-WORKLOAD-SECURITY.md)
- [A24 GitOps and Reproducible Deployment](docs/A24-GITOPS-AND-REPRODUCIBLE-DEPLOYMENT.md)
- [A25 Monitoring and Observability](docs/A25-MONITORING-AND-OBSERVABILITY.md)
- [A26 Detection and Investigation](docs/A26-DETECTION-AND-INVESTIGATION.md)

The A07–A26 milestone guides are in `docs/`. Read the relevant guide before running a workflow; it defines prerequisites, procedure, evidence and limitations. The master-control checklist and current evidence—not this README alone—determine acceptance.

## 16. Configuration

The Python configuration module reads the following environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `DEVSECOPS_ENV` | `local` | Runtime environment label |
| `LOG_LEVEL` | `INFO` | Logging level |
| `ARTIFACTS_DIR` | `./artifacts` | Artifact output directory |

Git Bash examples:

```bash
export DEVSECOPS_ENV=local
export LOG_LEVEL=INFO
export ARTIFACTS_DIR=./artifacts

```

## Setup and acceptance guide

See [A30 guide](docs/A30-SETUP-DEMO-AND-UAT.md).
