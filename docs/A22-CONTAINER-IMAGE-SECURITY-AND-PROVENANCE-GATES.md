# A22 — Container Image Security and Provenance Gates

**Status:** Implementation in progress
**Policy version:** 1.0
**Scope:** Local container image security validation and signed provenance verification

## 1. Objective

A22 adds fail-closed container image security checks to the Cloud-Native
DevSecOps project. The pipeline inspects selected local Docker images,
validates runtime identity and build-context exclusions, verifies signed
provenance for the designated image, scans vulnerabilities with Trivy, and
evaluates findings against a versioned policy.

A successful result means the checks implemented by this local pipeline
passed. It does not claim that a hosted CI/CD platform, registry, or remote
deployment environment has been secured.

## 2. Implemented controls

### 2.1 Image vulnerability scanning

- Trivy scans each requested image using the vulnerability scanner.
- The report includes UNKNOWN, CRITICAL, HIGH, MEDIUM, and LOW severities.
- Scanner execution failures, missing reports, and malformed scan output
  fail closed.
- Findings are evaluated against `policies/a22-image-security-policy.json`.

### 2.2 Severity policy

| Severity | Policy treatment |
|---|---|
| CRITICAL | Blocking |
| HIGH | Blocking |
| UNKNOWN | Blocking |
| MEDIUM | Warning |
| LOW | Warning |

An image with blocking findings must not be treated as release-eligible.
Warnings remain visible in the generated report and require remediation
tracking; they are not silently discarded.

### 2.3 Runtime identity and image configuration

- Each inspected image must declare the configured non-root runtime user
  `10001:10001`.
- Sensitive environment variable names containing indicators such as
  SECRET, TOKEN, PASSWORD, API_KEY, or PRIVATE_KEY are rejected.
- Image inspection failures or invalid runtime configuration block the
  pipeline.

These checks validate the inspected image configuration. They do not
replace runtime admission controls or deployment-level security policies.

### 2.4 Build-context and secret exclusions

The repository `.dockerignore` must include the policy-required exclusions:

- `.env` and `.env.*`
- `*.key` and `*.pem`
- `secrets`
- `artifacts`
- `validation-evidence`

The pipeline checks that these required exclusion entries exist. This is a
build-context exclusion check, not a general-purpose secret scanner. It does
not prove that secrets were never committed, copied into an earlier image
layer, or exposed through an external build service.

### 2.5 Provenance and signature verification

- The designated provenance image must also be included in the image scan
  list.
- Its provenance subject name must match the selected image reference.
- Its SHA-256 subject digest must match the locally inspected Docker image
  ID.
- The existing A20 provenance verification workflow validates the
  provenance structure and verifies the Cosign blob signature using the
  configured public trust anchor.
- The pipeline uses the public verification key and signed bundle. The
  signing private key is not required by this verification workflow.

The current subject digest is a local Docker image ID. It is not represented
as a registry manifest digest. Registry publication and remote artifact
attestation verification are outside this local A22 implementation scope.

### 2.6 Pipeline execution and permissions

The local pipeline invokes Docker, Trivy, Python, and Cosign as external
tools. It does not implement a hosted CI identity, remote secret store,
federated workload identity, or remote runner permission model.

The current controls cover the repository build-context exclusions,
inspected image environment configuration, non-root image user, and
public-key-only provenance verification. Hosted pipeline permissions and
secret injection must be configured separately if a hosted runner is
introduced.

## 3. Pipeline outcomes

The pipeline returns the following exit codes:

| Exit code | Meaning | Required action |
|---|---|---|
| `0` | Policy passed; no pipeline errors | Preserve report and continue to subsequent release gates |
| `1` | One or more policy blockers found | Block release; remediate findings |
| `2` | Required check or scanner failed | Block release; repair the failed validation and rerun |

The generated `image-security-report.json` records image metadata, scanner
statuses, findings, policy evaluation, and errors.

## 4. Exception workflow

Exceptions are risk decisions, not a mechanism for bypassing a failed gate.

Every proposed exception must have a uniquely identifiable record containing:

1. Exception ID and affected image or package.
2. Finding identifier, severity, scanner output, and affected version.
3. Technical justification and evidence that remediation is not immediately
   feasible.
4. Named risk owner and approving authority.
5. Compensating controls and residual-risk assessment.
6. Remediation owner, target date, and expiry date.
7. Approval date and links to supporting evidence.

### Approval and restrictions

- No exception is valid without explicit approval from the designated
  risk owner and approving authority.
- CRITICAL, HIGH, and UNKNOWN findings remain release-blocking under the
  current automated policy. An exception record does not silently change
  that policy or make the pipeline pass.
- Any proposed change to blocking policy requires a separately reviewed
  policy change, documented rationale, and updated tests.
- Expired, unapproved, or incomplete exceptions are invalid.
- Exceptions must be reviewed at expiry and whenever the affected image,
  package, or threat context changes.

### Remediation procedure

1. Identify the affected image, package, vulnerability, and severity.
2. Upgrade or replace the affected package or rebuild from a corrected base
   image.
3. Rebuild the image and retain its new immutable image identifier.
4. Re-run Trivy and review the complete report.
5. Re-verify provenance and signature against the rebuilt image.
6. Confirm runtime identity and build-context exclusions.
7. Attach fresh validation evidence and close the exception only after
   successful verification.

## 5. Reproduction

From the repository root, run:

```bash
.venv/Scripts/python.exe scripts/a22_image_security_pipeline.py \
  --image career-projects/devsecops:a20-provenance \
  --image career-projects/devsecops:a13-alpine-hardened \
  --provenance-image career-projects/devsecops:a20-provenance \
  --output-dir artifacts/a22-preflight
```

## 6. Current observed validation baseline

The initial real-image run inspected two local images:

- 22 total vulnerability findings.
- 0 CRITICAL, HIGH, or UNKNOWN blockers.
- 22 MEDIUM/LOW warnings.
- 0 pipeline errors.
- A20 provenance and signature verification succeeded.
- The policy allowed the pipeline to proceed.

This is an observed scan result, not a permanent vulnerability guarantee.
Re-scan before release because image contents, vulnerability databases, and
scanner versions can change.

## 7. Known scope limitations

- No hosted CI/CD runner permission enforcement.
- No remote secret manager or federated identity integration.
- `.dockerignore` validation does not scan Git history or every image layer
  for embedded credentials.
- Local Docker image ID verification is not registry manifest digest
  verification.
- Runtime restrictions such as read-only root filesystem, dropped
  capabilities, no-new-privileges, resource limits, and seccomp remain
  deployment/runtime responsibilities unless separately enforced.
- MEDIUM and LOW findings remain visible warnings under policy version 1.0.

## 8. Acceptance evidence

The A22 acceptance package must retain:

- Policy and implementation source.
- Focused and end-to-end test results.
- Real-image Trivy reports and consolidated pipeline report.
- Image inspection and provenance verification results.
- Tool versions and validation logs.
- Exception/remediation workflow documentation.
- Acceptance review and evidence checksums.

A22 is not formally complete until all six detailed acceptance gates pass,
the full Project A validation suite is clean, evidence is reviewed, and
the master trackers are updated.
