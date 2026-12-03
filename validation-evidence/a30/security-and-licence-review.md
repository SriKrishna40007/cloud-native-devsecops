# A30.3 Security and Licence Review

Date: 3 December 2026

## Secret scanning
- Gitleaks scanned 9 Git commits; no leaks found.
- Trivy workspace secret scan passed, excluding local Cosign keys.
- Cosign keys are Git-ignored and untracked; retained for A20 validation.

## Dependency licence review
- Inspected locked packages: Colorama, iniconfig, packaging, pip, pluggy, Pygments, pytest, Ruff and Setuptools.
- Bundled licence files were present in the inspected wheels.
- Observed licence terms include MIT, BSD-2-Clause, Apache-2.0 and BSD-style terms.
- Pip bundled components retain individual licence notices.
- Installed Setuptools 84.1.0 matches requirements.lock.
- Historical 80.9.0 wheelhouse artifact is stale and is not evidence for the current locked build.

## Limitations
- This is a technical dependency review, not legal advice or a legal opinion.
- No independent penetration test or external legal review is claimed.
- No secret leaks were detected in the scanned Git history or workspace.
