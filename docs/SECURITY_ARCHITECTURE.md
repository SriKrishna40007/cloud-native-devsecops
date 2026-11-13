# A02 — Requirements, Threat Model and Security Architecture

## 1. Functional requirements (A02.1)

- FR-01: Provision and validate infrastructure through reusable OpenTofu modules.
- FR-02: Scan infrastructure configuration and plans for security risks.
- FR-03: Detect infrastructure drift and report deviations.
- FR-04: Analyse IAM permissions and identify excessive privileges.
- FR-05: Build hardened container images and Kubernetes workloads.
- FR-06: Enforce Kubernetes RBAC, network policies, resource limits and security contexts.
- FR-07: Support deployment, rollback and recovery workflows.
- FR-08: Generate SBOMs and verify image signatures and provenance.
- FR-09: Enforce policy gates in local and CI workflows.
- FR-10: Provide monitoring and security evidence.

## 2. Non-functional requirements

- NFR-01: Local reproducibility without paid cloud dependencies.
- NFR-02: Python 3.13 tooling and pinned dependencies.
- NFR-03: Secrets must never be committed or printed in logs.
- NFR-04: Security checks must produce actionable evidence.
- NFR-05: Failed critical security gates must prevent release.
- NFR-06: Workloads must respect available CPU, RAM and disk.
- NFR-07: Cloud-specific examples must be labelled as simulations unless provider evidence exists.

## 3. Assets and trust boundaries (A02.2)

Assets:
- Source code, IaC definitions and deployment plans.
- Cloud identity and access policies.
- Secrets, tokens and signing keys.
- Container images, SBOMs and provenance records.
- Kubernetes configurations and runtime workloads.
- CI credentials, logs, reports and audit evidence.

Trust boundaries:
1. Developer workstation to Git repository.
2. Pull request to CI execution environment.
3. CI environment to artifact storage.
4. Artifact storage to deployment environment.
5. Kubernetes workloads to cluster control plane.
6. Platform components to external cloud APIs and registries.

Assumptions:
- Repository changes may be malicious or compromised.
- External images and modules are not trusted by default.
- Cloud credentials are unavailable unless explicitly configured.
- Local simulations do not prove production cloud security.

## 4. Attacker scenarios and abuse cases (A02.3)

- T01: Malicious pull request executes untrusted build commands.
- T02: IaC introduces public exposure or excessive IAM permissions.
- T03: Secrets leak through source code, plans or CI logs.
- T04: Compromised container image enters the deployment pipeline.
- T05: Kubernetes workload escapes intended permissions or network boundaries.
- T06: Attacker bypasses policy checks or modifies security configuration.
- T07: Infrastructure drift creates an unreviewed exposure.
- T08: Compromised signing or provenance material enables artifact impersonation.

## 5. Threat-to-control mapping (A02.4)

| Threat | Required controls |
|---|---|
| T01 | Protected branches, isolated CI, least-privilege runners |
| T02 | IaC scanning, policy-as-code, plan review |
| T03 | Secret scanning, environment-based secrets, log redaction |
| T04 | Image scanning, SBOM, signature verification |
| T05 | RBAC, network policies, security contexts, resource limits |
| T06 | Protected policy files, mandatory checks, audit evidence |
| T07 | Drift detection, reviewed reconciliation |
| T08 | Protected signing keys, provenance verification, key rotation |

## 6. Severity and release decisions (A02.5)

- Critical: Immediate release blocker. Requires remediation and retesting.
- High: Release blocker unless formally reclassified through documented evidence.
- Medium: Must have an owner, mitigation and target resolution date.
- Low: May be accepted with documented rationale and monitoring.

Risk acceptance requires:
- Named risk owner.
- Description and impact.
- Evidence supporting the decision.
- Compensating controls.
- Expiry or review date.
- Explicit approval.

No unresolved Critical finding may be accepted for release. High findings require documented security review and explicit approval before any exception.

## 7. Acceptance demonstration review (A02.6)

The architecture must demonstrate:
- Reusable IaC validation.
- Security scanning and policy enforcement.
- IAM risk analysis.
- Container and Kubernetes hardening.
- Deployment rollback and recovery.
- SBOM and signature verification.
- GitOps and monitoring evidence.

Provider-specific production claims require actual provider evidence. Local demonstrations must be labelled accurately.

## 8. Acceptance conditions

A02 is accepted only when all six checklist gates are reviewed, requirements are internally consistent, threat scenarios map to controls, risk decisions are defined, and the architecture supports the approved demonstration.
