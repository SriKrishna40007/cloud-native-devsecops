import pytest

from scripts.validate_sbom import (
    SbomValidationError,
    compare_inventory,
    package_records,
)


def component(name, version, purl):
    return {
        "type": "library",
        "name": name,
        "version": version,
        "purl": purl,
    }


def test_package_records_extracts_versioned_packages():
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:test",
        "components": [
            component("requests", "2.32.0", "pkg:pypi/requests@2.32.0"),
            {"type": "file", "name": "app.py"},
        ],
    }

    records = package_records(document, "test.json")

    assert records == [
        {
            "identity": "pkg:pypi/requests",
            "purl": "pkg:pypi/requests@2.32.0",
            "name": "requests",
            "version": "2.32.0",
        }
    ]


def test_package_records_rejects_wrong_format():
    with pytest.raises(SbomValidationError, match="CycloneDX"):
        package_records({"bomFormat": "SPDX", "components": []}, "test.json")


def test_package_records_rejects_duplicate_package_identity():
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:test",
        "components": [
            component("requests", "2.32.0", "pkg:pypi/requests@2.32.0"),
            component("requests", "2.33.0", "pkg:pypi/requests@2.33.0"),
        ],
    }

    with pytest.raises(SbomValidationError, match="duplicate"):
        package_records(document, "test.json")


def test_compare_inventory_detects_additions_removals_and_version_changes():
    baseline = [
        {
            "identity": "pkg:pypi/requests",
            "name": "requests",
            "version": "2.31.0",
            "purl": "pkg:pypi/requests@2.31.0",
        },
        {
            "identity": "pkg:pypi/urllib3",
            "name": "urllib3",
            "version": "2.2.0",
            "purl": "pkg:pypi/urllib3@2.2.0",
        },
    ]
    current = [
        {
            "identity": "pkg:pypi/requests",
            "name": "requests",
            "version": "2.32.0",
            "purl": "pkg:pypi/requests@2.32.0",
        },
        {
            "identity": "pkg:pypi/idna",
            "name": "idna",
            "version": "3.10",
            "purl": "pkg:pypi/idna@3.10",
        },
    ]

    result = compare_inventory(baseline, current)

    assert [item["name"] for item in result["added"]] == ["idna"]
    assert [item["name"] for item in result["removed"]] == ["urllib3"]
    assert result["version_changes"] == [
        {
            "identity": "pkg:pypi/requests",
            "name": "requests",
            "baseline_version": "2.31.0",
            "current_version": "2.32.0",
        }
    ]


def test_python_environment_reconciles_sbom_manifest_and_freeze(tmp_path):
    import json

    from scripts.validate_sbom import validate_python_environment

    manifest = [
        {
            "name": "sample-project",
            "version": "1.0.0",
            "editable_project_location": "/workspace/sample-project",
        },
        {"name": "requests", "version": "2.32.0"},
    ]
    bom = {
        "components": [
            component("sample-project", "1.0.0", "pkg:pypi/sample-project@1.0.0"),
            component("requests", "2.32.0", "pkg:pypi/requests@2.32.0"),
        ]
    }
    manifest_path = tmp_path / "packages.json"
    freeze_path = tmp_path / "freeze.txt"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    freeze_path.write_text(
        "# Editable Git install with no remote (sample-project==1.0.0)\n"
        "-e /workspace/sample-project\n"
        "requests==2.32.0\n",
        encoding="utf-8",
    )

    result = validate_python_environment(bom, manifest_path, freeze_path)

    assert result == {
        "manifest_package_count": 2,
        "sbom_pypi_package_count": 2,
        "pinned_freeze_package_count": 1,
        "editable_project_count": 1,
    }


def test_python_environment_rejects_sbom_version_mismatch(tmp_path):
    import json

    from scripts.validate_sbom import validate_python_environment

    manifest = [
        {
            "name": "sample-project",
            "version": "1.0.0",
            "editable_project_location": "/workspace/sample-project",
        },
        {"name": "requests", "version": "2.32.0"},
    ]
    bom = {
        "components": [
            component("sample-project", "1.0.0", "pkg:pypi/sample-project@1.0.0"),
            component("requests", "2.31.0", "pkg:pypi/requests@2.31.0"),
        ]
    }
    manifest_path = tmp_path / "packages.json"
    freeze_path = tmp_path / "freeze.txt"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    freeze_path.write_text(
        "# Editable Git install with no remote (sample-project==1.0.0)\n"
        "-e /workspace/sample-project\n"
        "requests==2.32.0\n",
        encoding="utf-8",
    )

    with pytest.raises(SbomValidationError, match="SBOM/manifest mismatch"):
        validate_python_environment(bom, manifest_path, freeze_path)
