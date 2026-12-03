# A13 — Formal Acceptance Record

Date: 28 November 2026
Status: ACCEPTED

All six A13 detailed acceptance gates passed.

- Digest-pinned Alpine candidate selected; Debian candidate retained as a rejected comparison.
- Non-root UID/GID 10001:10001 verified.
- pip, ensurepip and SUID/SGID bits removed; effective capabilities are zero at runtime.
- Read-only root filesystem, restricted writable tmpfs, no-new-privileges and resource limits validated.
- Alpine image vulnerability policy: 0 CRITICAL, 0 HIGH, 4 MEDIUM, 2 LOW.
- Trivy Dockerfile configuration scan and intentionally insecure negative control passed.
- CycloneDX SBOM and image inspection metadata retained.
- Full Project A test suite: 291 passed.
- Ruff lint and formatting passed; git diff --check passed.
- All 20 pre-existing evidence archive checksums verified before this acceptance record was added.

Debian comparison: 13 HIGH findings remained without a Trivy FixedVersion in the recorded scan. They were not suppressed or accepted as harmless. The Alpine candidate is the selected image.

Evidence directory: validation-evidence/a13/
No commit or push created; consolidated programme release remains deferred.
