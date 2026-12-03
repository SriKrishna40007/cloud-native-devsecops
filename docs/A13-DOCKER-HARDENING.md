# A13 — Docker Image Hardening

**Project:** Cloud-Native & DevSecOps
**Milestone:** A13
**Review date:** 28 November 2026
**Status:** ACCEPTED — all six detailed gates passed

## 1. Objective

Build and validate a hardened container image for the DevSecOps Python
package, using an intentionally insecure image as a negative control.

The Debian slim image was investigated first. Its remaining HIGH
vulnerabilities prevented acceptance under the strict vulnerability policy.
A digest-pinned Alpine candidate was then evaluated and selected based on
its scan results and runtime validation.

## 2. Selected Alpine candidate

Dockerfile: `platform/docker/Dockerfile.alpine-candidate`

Base image:

- `python:3.13-alpine`
- Digest:
  `sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e`
- Observed Alpine version: 3.24.4
- Observed Python version: 3.13.18

Hardening controls in the image:

- Digest-pinned base image.
- Numeric non-root runtime identity, UID/GID 10001.
- Application-only copy from `src/devsecops/`.
- Application files owned by UID/GID 10001.
- pip, pip metadata, pip launchers and ensurepip removed.
- SUID/SGID bits removed from regular files under `/usr`.
- Python bytecode generation disabled.
- Unbuffered Python output enabled.

The candidate is a one-shot package execution image. It is not a
long-running service image and does not declare a HEALTHCHECK.

## 3. Runtime security controls

The dedicated validator runs the candidate with:

- Read-only root filesystem.
- Writable `/tmp` tmpfs with `noexec`, `nosuid`, `nodev`, size 16 MiB.
- All Linux capabilities dropped.
- `no-new-privileges`.
- Memory limit of 128 MiB.
- CPU limit of 0.5.
- Process limit of 64.

Runtime checks confirmed:

- UID/GID are 10001:10001.
- Effective capabilities are zero.
- `NoNewPrivs` is 1.
- Seccomp mode is 2.
- `/app` is not writable.
- `/tmp` remains writable for temporary files.
- pip and ensurepip are absent.
- No SUID/SGID regular files were found under `/usr`.
- The application imports and reports version 0.1.0.

These runtime restrictions are supplied by the container runtime invocation.
They are not automatically enforced by the Dockerfile. Deployment manifests
or runtime configuration must apply equivalent restrictions.

## 4. Debian investigation and selection rationale

The original Debian slim image remains documented as an investigated
baseline, not the selected hardened candidate.

Its pinned base was:

`python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50`

After package updates and removal of Python installer tooling, the
recorded scan contained:

| Severity | Unique findings |
|---|---:|
| CRITICAL | 0 |
| HIGH | 13 |
| MEDIUM | 36 |
| LOW | 39 |
| UNKNOWN | 11 |

All 13 HIGH findings had no Trivy FixedVersion listed in that scan.
The absence of a listed fix does not establish that a vulnerability is
harmless or that no upstream or distribution-level remediation exists.

The Debian candidate therefore remains blocked by the strict policy.
No HIGH findings were suppressed, downgraded or accepted as harmless.
Essential packages and libraries required by Python extensions were not
force-removed to reduce the image size.

The Alpine base-image investigation initially identified five HIGH
findings associated with Python-bundled tooling and vendored modules.
The candidate removes pip and ensurepip. The resulting candidate image
scan is recorded separately below.

## 5. Alpine vulnerability assessment

The recorded Alpine candidate image scan reports:

| Severity | Unique findings |
|---|---:|
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 4 |
| LOW | 2 |
| UNKNOWN | 0 |
| **Total** | **6** |

The strict candidate policy passes because there are no CRITICAL or HIGH
findings. MEDIUM and LOW findings remain visible in the raw report and
have not been suppressed.

The policy is implemented in
`scripts/validate_a13_alpine.sh`. It exits with code 2 if any CRITICAL
or HIGH finding is present.

## 6. Static configuration validation

Trivy configuration scans were run against the Alpine candidate Dockerfile
and the intentionally insecure fixture.

Recorded result:

- Alpine candidate Dockerfile: one finding; zero HIGH/CRITICAL.
- Insecure fixture: two findings, including one HIGH/CRITICAL finding.

The raw JSON reports are retained. The image-level Trivy misconfiguration
scan is not claimed as a separate successful image configuration audit;
the recorded configuration result is from scanning the Dockerfile.

## 7. Negative-control validation

The intentionally insecure fixture is
`platform/docker/fixtures/insecure.Dockerfile`.

The validator confirmed:

- The fixture uses implicit root execution.
- The application directory is world-writable.
- Trivy detects a HIGH/CRITICAL Dockerfile misconfiguration.

The negative control demonstrates that the validation process detects
the deliberately introduced weaknesses.

## 8. SBOM and evidence interpretation

A CycloneDX SBOM was generated for the Alpine candidate. A separate Trivy
vulnerability scan was also generated.

SBOM generation does not replace vulnerability scanning. The SBOM,
vulnerability report, Dockerfile configuration report and Docker image
inspection metadata are retained as separate evidence artifacts.

Evidence is stored in `validation-evidence/a13/`. The `SHA256SUMS`
manifest covers the archived evidence files and was verified successfully.

## 9. Reproducibility

Run the dedicated Alpine validation from the repository root:

```bash
bash scripts/validate_a13_alpine.sh

```
