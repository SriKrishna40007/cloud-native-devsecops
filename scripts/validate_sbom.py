"""Validate Syft SBOM documents and detect component inventory drift."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

EVIDENCE = Path("validation-evidence/a18")
BASELINE = EVIDENCE / "component-baseline.json"
REPORT = EVIDENCE / "component-drift-report.json"
PYTHON_MANIFEST = EVIDENCE / "python-dev-environment-packages.json"
PYTHON_FREEZE = EVIDENCE / "python-dev-environment-freeze.txt"

INVENTORIES = {
    "image": "image.cyclonedx.json",
    "source": "source.cyclonedx.json",
    "python-development": "python-dev-environment.cyclonedx.json",
    "trivy-tool": "trivy-tool.cyclonedx.json",
}


class SbomValidationError(ValueError):
    """Raised when an SBOM is malformed or incomplete."""


def load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SbomValidationError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise SbomValidationError(f"{path}: document root must be an object")
    return data


def package_records(data: dict[str, Any], path: str) -> list[dict[str, str]]:
    if data.get("bomFormat") != "CycloneDX":
        raise SbomValidationError(f"{path}: expected CycloneDX format")
    if not data.get("specVersion") or not data.get("serialNumber"):
        raise SbomValidationError(f"{path}: missing specVersion or serialNumber")
    if not isinstance(data.get("components"), list):
        raise SbomValidationError(f"{path}: components must be a list")

    records = []
    for index, component in enumerate(data["components"]):
        if not isinstance(component, dict):
            raise SbomValidationError(f"{path}: component {index} is not an object")
        if component.get("type") == "file":
            continue

        purl = component.get("purl")
        name = component.get("name")
        if not purl:
            continue
        if not name:
            raise SbomValidationError(f"{path}: package component {index} has no name")

        version = str(component.get("version") or "UNKNOWN")
        identity = purl.split("@", 1)[0]
        records.append(
            {
                "identity": identity,
                "purl": purl,
                "name": name,
                "version": version,
            }
        )

    if not records:
        raise SbomValidationError(f"{path}: no package components with package URLs")
    identities = [record["identity"] for record in records]
    if len(identities) != len(set(identities)):
        raise SbomValidationError(f"{path}: duplicate package identities detected")
    return sorted(records, key=lambda item: item["identity"])


def validate_spdx(path: Path) -> dict[str, Any]:
    data = load_json(path)
    if not str(data.get("spdxVersion", "")).startswith("SPDX-"):
        raise SbomValidationError(f"{path}: missing or invalid SPDX version")
    if data.get("SPDXID") != "SPDXRef-DOCUMENT":
        raise SbomValidationError(f"{path}: invalid document SPDXID")
    if not data.get("documentNamespace") or not data.get("creationInfo"):
        raise SbomValidationError(f"{path}: missing namespace or creation metadata")

    packages = data.get("packages")
    if not isinstance(packages, list) or not packages:
        raise SbomValidationError(f"{path}: packages must be a non-empty list")

    for index, package in enumerate(packages):
        if not package.get("name") or not package.get("SPDXID"):
            raise SbomValidationError(f"{path}: package {index} missing name or SPDXID")
    return data


def normalize_distribution_name(name: str) -> str:
    """Normalize a Python distribution name using PEP 503 rules."""
    return re.sub(r"[-_.]+", "-", name).lower()


def validate_python_environment(
    bom: dict[str, Any],
    manifest_path: Path,
    freeze_path: Path,
) -> dict[str, int]:
    """Reconcile Python SBOM packages with the captured manifest and pip freeze."""
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        freeze_text = freeze_path.read_text(encoding="utf-8")
    except (OSError, json.JSONDecodeError) as exc:
        raise SbomValidationError(f"Python environment evidence: {exc}") from exc

    if not isinstance(manifest, list) or not manifest:
        raise SbomValidationError("Python package manifest must be a non-empty list")

    manifest_records: dict[str, dict[str, Any]] = {}
    for index, package in enumerate(manifest):
        if not isinstance(package, dict) or not package.get("name") or not package.get("version"):
            raise SbomValidationError(f"Python package manifest entry {index} is incomplete")
        name = normalize_distribution_name(str(package["name"]))
        if name in manifest_records:
            raise SbomValidationError(f"Duplicate Python manifest package: {name}")
        manifest_records[name] = package

    sbom_records: dict[str, str] = {}
    for component in bom.get("components", []):
        if not isinstance(component, dict):
            continue
        if not str(component.get("purl", "")).startswith("pkg:pypi/"):
            continue
        name = normalize_distribution_name(str(component.get("name", "")))
        version = str(component.get("version") or "UNKNOWN")
        if not name:
            raise SbomValidationError("Python SBOM contains a package without a name")
        if name in sbom_records:
            raise SbomValidationError(f"Duplicate Python SBOM package: {name}")
        sbom_records[name] = version

    expected_records = {name: str(package["version"]) for name, package in manifest_records.items()}
    if sbom_records != expected_records:
        missing = sorted(set(expected_records) - set(sbom_records))
        unexpected = sorted(set(sbom_records) - set(expected_records))
        mismatched = {
            name: (expected_records[name], sbom_records[name])
            for name in sorted(set(expected_records) & set(sbom_records))
            if expected_records[name] != sbom_records[name]
        }
        raise SbomValidationError(
            "Python SBOM/manifest mismatch: "
            f"missing={missing}, unexpected={unexpected}, versions={mismatched}"
        )

    editable = {
        name: package
        for name, package in manifest_records.items()
        if package.get("editable_project_location")
    }
    if len(editable) != 1:
        raise SbomValidationError("Python manifest must identify exactly one editable project")

    editable_name, editable_package = next(iter(editable.items()))
    editable_version = str(editable_package["version"])
    marker = re.search(
        r"^# Editable Git install with no remote "
        r"\(([^=]+)==([^)]+)\)$",
        freeze_text,
        flags=re.MULTILINE,
    )
    if not marker:
        raise SbomValidationError("pip freeze is missing the editable project marker")
    if (
        normalize_distribution_name(marker.group(1)) != editable_name
        or marker.group(2) != editable_version
        or not re.search(r"^-e\s+\S+", freeze_text, flags=re.MULTILINE)
    ):
        raise SbomValidationError("pip freeze editable project does not match manifest")

    frozen: dict[str, str] = {}
    for line in freeze_text.splitlines():
        match = re.match(r"^([A-Za-z0-9_.-]+)==(.+)$", line.strip())
        if not match:
            continue
        name = normalize_distribution_name(match.group(1))
        if name in frozen:
            raise SbomValidationError(f"Duplicate pinned pip freeze package: {name}")
        frozen[name] = match.group(2)

    expected_frozen = {
        name: str(package["version"])
        for name, package in manifest_records.items()
        if name != editable_name
    }
    if frozen != expected_frozen:
        missing = sorted(set(expected_frozen) - set(frozen))
        unexpected = sorted(set(frozen) - set(expected_frozen))
        version_mismatches = {
            name: (expected_frozen[name], frozen[name])
            for name in sorted(set(expected_frozen) & set(frozen))
            if expected_frozen[name] != frozen[name]
        }
        raise SbomValidationError(
            "pip freeze/manifest mismatch: "
            f"missing={missing}, unexpected={unexpected}, "
            f"version_mismatches={version_mismatches}"
        )

    return {
        "manifest_package_count": len(manifest_records),
        "sbom_pypi_package_count": len(sbom_records),
        "pinned_freeze_package_count": len(frozen),
        "editable_project_count": len(editable),
    }


def build_baseline() -> dict[str, Any]:
    inventories = {}
    for name, filename in INVENTORIES.items():
        path = EVIDENCE / filename
        data = load_json(path)
        inventories[name] = {
            "source_file": filename,
            "spec_version": data["specVersion"],
            "serial_number": data["serialNumber"],
            "components": package_records(data, str(path)),
        }

        spdx_name = filename.replace(".cyclonedx.json", ".spdx.json")
        spdx_path = EVIDENCE / spdx_name
        validate_spdx(spdx_path)

    python_validation = validate_python_environment(
        load_json(EVIDENCE / INVENTORIES["python-development"]),
        PYTHON_MANIFEST,
        PYTHON_FREEZE,
    )

    return {
        "python_environment_validation": python_validation,
        "baseline_type": "first-observed-inventory",
        "approval_status": "pending-security-review",
        "description": (
            "Initial Syft-observed component inventory. This is a drift "
            "reference, not an approved allowlist or vulnerability assessment."
        ),
        "inventories": inventories,
    }


def compare_inventory(
    baseline: list[dict[str, str]],
    current: list[dict[str, str]],
) -> dict[str, list[dict[str, str]]]:
    old = {item["identity"]: item for item in baseline}
    new = {item["identity"]: item for item in current}

    added = [new[key] for key in sorted(new.keys() - old.keys())]
    removed = [old[key] for key in sorted(old.keys() - new.keys())]
    changed = []
    for key in sorted(old.keys() & new.keys()):
        if old[key]["version"] != new[key]["version"]:
            changed.append(
                {
                    "identity": key,
                    "name": new[key]["name"],
                    "baseline_version": old[key]["version"],
                    "current_version": new[key]["version"],
                }
            )
    return {"added": added, "removed": removed, "version_changes": changed}


def validate_and_compare(baseline: dict[str, Any]) -> dict[str, Any]:
    if set(baseline.get("inventories", {})) != set(INVENTORIES):
        raise SbomValidationError("Baseline inventory set does not match configuration")

    report: dict[str, Any] = {
        "baseline_type": baseline.get("baseline_type"),
        "approval_status": baseline.get("approval_status"),
        "inventories": {},
        "has_drift": False,
    }

    for name, filename in INVENTORIES.items():
        path = EVIDENCE / filename
        data = load_json(path)
        current = package_records(data, str(path))
        spdx_path = EVIDENCE / filename.replace(".cyclonedx.json", ".spdx.json")
        spdx = validate_spdx(spdx_path)

        drift = compare_inventory(baseline["inventories"][name]["components"], current)
        report["inventories"][name] = {
            "cyclonedx_file": filename,
            "spdx_file": spdx_path.name,
            "cyclonedx_spec_version": data["specVersion"],
            "spdx_version": spdx["spdxVersion"],
            "cyclonedx_package_count": len(current),
            "spdx_package_count": len(spdx["packages"]),
            **drift,
        }
        if any(drift.values()):
            report["has_drift"] = True

    report["python_environment_validation"] = validate_python_environment(
        load_json(EVIDENCE / INVENTORIES["python-development"]),
        PYTHON_MANIFEST,
        PYTHON_FREEZE,
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write-baseline",
        action="store_true",
        help="capture the current inventories as a first-observed baseline",
    )
    args = parser.parse_args()

    try:
        EVIDENCE.mkdir(parents=True, exist_ok=True)

        if args.write_baseline:
            baseline = build_baseline()
            BASELINE.write_text(
                json.dumps(baseline, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            print(f"First-observed baseline written: {BASELINE}")
            print("Approval status: pending-security-review")
            return 0

        baseline = load_json(BASELINE)
        report = validate_and_compare(baseline)
        REPORT.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        for name, result in report["inventories"].items():
            print(
                f"{name}: {result['cyclonedx_package_count']} CycloneDX "
                f"packages; {result['spdx_package_count']} SPDX packages"
            )
            for category in ("added", "removed", "version_changes"):
                entries = result[category]
                print(f"  {category}: {len(entries)}")
                for entry in entries:
                    print(f"    {entry}")

        print(f"Report: {REPORT}")
        if report["has_drift"]:
            print("RESULT: COMPONENT DRIFT DETECTED")
            return 1
        print("RESULT: NO COMPONENT DRIFT")
        return 0

    except (SbomValidationError, KeyError, TypeError) as exc:
        print(f"SBOM VALIDATION FAILED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
