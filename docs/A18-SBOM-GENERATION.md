# A18 — Software Bill of Materials (SBOM) Generation

## Objective

Generate versioned software component inventories for the deployable image,
project source, Python development environment, and the Trivy scanning tool.
Validate the SBOM documents, retain provenance, and detect component drift.

## Tooling and formats

- Generator: Anchore Syft 1.57.2.
- Image inventory: CycloneDX JSON and SPDX JSON.
- Source inventory: CycloneDX JSON and SPDX JSON.
- Python development environment: CycloneDX JSON and SPDX JSON.
- Trivy executable inventory: CycloneDX JSON and SPDX JSON.
- Runtime image: `career-projects/devsecops:a13-alpine-hardened`.
- The image digest, Docker version, Syft version, and Trivy provenance are
  retained in `validation-evidence/a18/`.

## Inventory scope

| Inventory | Purpose |
|---|---|
| `image.*` | Packages discovered in the hardened container image |
| `source.*` | Components Syft can identify from the project source tree |
| `python-dev-environment.*` | Installed Python distributions in the captured development environment |
| `trivy-tool.*` | Dependencies bundled into the Trivy executable |

The Trivy executable is inventoried separately and must not be interpreted as
a project runtime dependency. The source inventory is limited to components
discoverable by the scanner; it is not a substitute for the installed Python
environment inventory.

## Python dependency reconciliation

`python-dev-environment-packages.json` is the captured installed-distribution
manifest. `python-dev-environment-freeze.txt` records pinned distributions and
the editable project installation.

The validator checks that:

1. Python SBOM PyPI components exactly match the package manifest by
   normalized distribution name and version.
2. Pinned entries in `pip freeze` match all non-editable manifest entries.
3. The editable project marker and editable installation entry match the
   project name and version in the manifest.

The project itself is expected as an SBOM component and is separately
identified as editable in the package manifest and freeze output.

## Validation and drift detection

Run from the repository root in Git Bash:

```bash
.venv/Scripts/python.exe scripts/validate_sbom.py
.venv/Scripts/python.exe -m pytest -q tests/test_sbom_validation.py
.venv/Scripts/python.exe -m pytest -q
.venv/Scripts/python.exe -m ruff check .
.venv/Scripts/python.exe -m ruff format --check .
.venv/Scripts/python.exe -m compileall -q src tests scripts

echo "A18 validator, documentation, and test batch completed."
.venv/Scripts/python.exe -m pytest -q
.venv/Scripts/python.exe -m ruff check .
.venv/Scripts/python.exe -m ruff format --check .
.venv/Scripts/python.exe -m compileall -q src tests scripts
.venv/Scripts/python.exe -m ruff format scripts/validate_sbom.py tests/test_sbom_validation.py
.venv/Scripts/python.exe -m ruff check scripts/validate_sbom.py tests/test_sbom_validation.py
.venv/Scripts/python.exe -m pytest -q tests/test_sbom_validation.py
.venv/Scripts/python.exe scripts/validate_sbom.py
