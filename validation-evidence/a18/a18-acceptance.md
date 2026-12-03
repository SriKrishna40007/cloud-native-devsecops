# A18 — Formal Acceptance Record

Date: 28 November 2026
Milestone: A18 — SBOM generation
Status: ACCEPTED

## Acceptance gates

- [x] A18.1 Generate SBOM using Syft.
  - Syft 1.57.2 generated image, source, Python development environment,
    and Trivy tool inventories.
- [x] A18.2 Include relevant image and dependency components.
  - Image: 30 CycloneDX package components.
  - Source: 1 CycloneDX package component.
  - Python development environment: 9 CycloneDX PyPI components.
  - Trivy tool: 388 CycloneDX package components.
  - Separate inventories prevent Trivy's bundled dependencies from being
    misrepresented as project runtime dependencies.
- [x] A18.3 Validate SBOM format and completeness.
  - CycloneDX metadata and package component structure validated.
  - SPDX document and package metadata validated.
  - Python SBOM reconciled against the installed package manifest and
    captured pip freeze: 9 manifest entries, 9 SBOM entries, 8 pinned
    distributions, and one editable project.
- [x] A18.4 Retain versioned SBOM evidence.
  - CycloneDX and SPDX documents, source/image provenance, tool versions,
    package captures, baseline, drift report, and documentation retained
    under validation-evidence/a18/.
  - 22 evidence files verified against SHA256SUMS.
- [x] A18.5 Detect and report unexpected components.
  - First-observed component baseline and repeatable drift report implemented.
  - Added: 0; removed: 0; version changes: 0 across all four inventories.

## Validation results

- Focused SBOM tests: 6 passed.
- Full Project A test suite: 304 passed.
- Ruff lint: passed.
- Ruff format check: passed.
- Python compileall: passed.
- Python dependency reconciliation: passed.
- SBOM drift validation: no component drift.
- Evidence SHA-256 verification: all 22 entries passed.

## Governance and limitations

The first-observed component baseline remains `pending-security-review`.
It is a drift reference, not an approved allowlist or vulnerability
assessment. Review and approval remain separate security-governance actions.

CycloneDX and SPDX package counts can differ because the formats represent
document and root package metadata differently. Their inventories are
validated structurally; counts are not assumed to be identical.

No cloud deployment, paid service, remote push, Git commit, or release is
claimed by this milestone.

Result: A18 accepted.
