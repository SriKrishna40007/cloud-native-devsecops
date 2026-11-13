# Cloud-Native & DevSecOps Engineering Platform

Version: 1.0.0 target
Status: Planning baseline
Implementation start: 12 November 2026

## Objective
Build a reproducible, security-focused cloud-native engineering platform demonstrating infrastructure-as-code analysis, cloud security patterns, IAM risk analysis, Kubernetes security, software supply-chain controls, policy enforcement, GitOps, monitoring and recovery.

## Technology baseline
Python 3.13, OpenTofu, Trivy, OPA/Conftest, Docker, kind, Helm, Argo CD, Syft, Cosign, Prometheus, Grafana, pytest and GitHub Actions.

## Acceptance demonstration
An intentionally insecure deployment must be detected and blocked. A corrected deployment must pass policy checks, deploy in the local Kubernetes environment, pass health validation and produce traceable security evidence.

## Repository structure
Implementation directories will be established against the approved detailed acceptance checklist. No feature is considered complete merely because its directory or documentation exists.

## Constraints
- Zero paid cloud dependencies.
- Local and simulated controls must be labelled accurately.
- No unsupported production-scale claims.
- No secrets committed to Git.
- Every accepted milestone requires tests, evidence, documentation and a verified Git checkpoint.

## Programme controls
See the sibling master-control repository for the authoritative checklist, architecture baseline, decisions, progress dashboard and release tracker.
