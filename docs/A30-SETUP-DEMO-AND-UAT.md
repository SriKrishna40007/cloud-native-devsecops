# A30 Setup and Demonstration Guide
Prerequisites: Windows, Git Bash, Python 3.13, Docker Desktop, kubectl and Helm.
Install: create .venv, activate it, install requirements.lock with --require-hashes, then install the project with --no-build-isolation --no-deps.
Validation: pytest, coverage with an 80 percent threshold, Ruff lint and format, compileall, pip check and git diff --check.
Policy demo: A23 secure fixture must PASS; privileged fixture must be BLOCKED. Never deploy the negative fixture.
A29 demo: use Docker Desktop context and devsecops-a29-acceptance namespace. Verify rollout, health, readiness, version, metrics and Prometheus target.
Evidence: validation-evidence directories. Verify SHA256SUMS manifests.
Limitations: local demonstration only; hosted production and hosted CI are not implied.
