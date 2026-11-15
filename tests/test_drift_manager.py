import json

import pytest

from devsecops.drift_manager import (
    build_expected_snapshot,
    classify_drift_report,
    compare_snapshots,
    load_plan_file,
    load_snapshot_file,
)


def make_plan():
    identity = {
        "kind": "identity-access-contract",
        "controls": {"mfa_required": True, "privileged": False},
    }
    network = {
        "kind": "network-security-contract",
        "controls": {"default_deny_ingress": True},
    }

    return {
        "format_version": "1.2",
        "terraform_version": "1.13.9",
        "planned_values": {
            "outputs": {
                "identity_contract": {
                    "sensitive": False,
                    "value": identity,
                },
                "network_contract": {
                    "sensitive": False,
                    "value": network,
                },
            },
            "root_module": {
                "resources": [],
                "child_modules": [
                    {
                        "resources": [
                            {
                                "address": "module.identity.terraform_data.identity_contract",
                                "type": "terraform_data",
                                "values": {"input": identity},
                            },
                            {
                                "address": "module.network.terraform_data.network_contract",
                                "type": "terraform_data",
                                "values": {"input": network},
                            },
                        ],
                        "child_modules": [],
                    }
                ],
            },
        },
    }


def test_captures_expected_contracts_and_provenance():
    snapshot = build_expected_snapshot(make_plan())

    assert snapshot["snapshot_schema_version"] == 1
    assert snapshot["snapshot_type"] == "expected"
    assert snapshot["provenance"]["source"] == "opentofu-planned-values"
    assert snapshot["provenance"]["opentofu_version"] == "1.13.9"

    identity = snapshot["contracts"]["identity_contract"]
    assert identity["resource_address"] == ("module.identity.terraform_data.identity_contract")
    assert identity["resource_type"] == "terraform_data"
    assert identity["value"]["controls"]["mfa_required"] is True


def test_captures_all_expected_outputs():
    snapshot = build_expected_snapshot(make_plan())

    assert set(snapshot["contracts"]) == {
        "identity_contract",
        "network_contract",
    }


def test_accepts_valid_plan_sha256():
    digest = "a" * 64

    snapshot = build_expected_snapshot(make_plan(), plan_sha256=digest)

    assert snapshot["provenance"]["plan_sha256"] == digest


@pytest.mark.parametrize("digest", ["invalid", "A" * 64, "a" * 63])
def test_rejects_invalid_plan_sha256(digest):
    with pytest.raises(ValueError, match="SHA-256"):
        build_expected_snapshot(make_plan(), plan_sha256=digest)


def test_rejects_sensitive_output():
    plan = make_plan()
    plan["planned_values"]["outputs"]["identity_contract"]["sensitive"] = True

    with pytest.raises(ValueError, match="sensitive output"):
        build_expected_snapshot(plan)


def test_rejects_output_without_value():
    plan = make_plan()
    del plan["planned_values"]["outputs"]["identity_contract"]["value"]

    with pytest.raises(ValueError, match="no value"):
        build_expected_snapshot(plan)


def test_rejects_non_object_output():
    plan = make_plan()
    plan["planned_values"]["outputs"]["identity_contract"]["value"] = "invalid"

    with pytest.raises(ValueError, match="must be an object"):
        build_expected_snapshot(plan)


def test_rejects_unsupported_plan_format():
    plan = make_plan()
    plan["format_version"] = "2.0"

    with pytest.raises(ValueError, match="Unsupported plan format major"):
        build_expected_snapshot(plan)


def test_rejects_errored_plan():
    plan = make_plan()
    plan["errored"] = True

    with pytest.raises(ValueError, match="marked this plan as errored"):
        build_expected_snapshot(plan)


def test_rejects_missing_planned_outputs():
    plan = make_plan()
    plan["planned_values"]["outputs"] = {}

    with pytest.raises(ValueError, match="at least one planned output"):
        build_expected_snapshot(plan)


def test_rejects_invalid_resource_collection():
    plan = make_plan()
    plan["planned_values"]["root_module"]["resources"] = "invalid"

    with pytest.raises(ValueError, match="resources and child_modules"):
        build_expected_snapshot(plan)


def test_load_plan_file_returns_sha256(tmp_path):
    path = tmp_path / "plan.json"
    content = json.dumps(make_plan()).encode("utf-8")
    path.write_bytes(content)

    plan, digest = load_plan_file(path)

    import hashlib

    assert plan["format_version"] == "1.2"
    assert digest == hashlib.sha256(content).hexdigest()


def test_load_plan_file_rejects_invalid_json(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text("{invalid", encoding="utf-8")

    with pytest.raises(ValueError, match="valid UTF-8 JSON"):
        load_plan_file(path)


def test_load_plan_file_rejects_missing_file(tmp_path):
    with pytest.raises(ValueError, match="does not exist"):
        load_plan_file(tmp_path / "missing.json")


def test_load_plan_file_rejects_empty_file(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text("", encoding="utf-8")

    with pytest.raises(ValueError, match="empty or exceeds"):
        load_plan_file(path)


def test_rejects_output_without_matching_resource_provenance():
    plan = make_plan()
    plan["planned_values"]["root_module"]["child_modules"][0]["resources"].pop()

    with pytest.raises(ValueError, match="No planned resource provenance"):
        build_expected_snapshot(plan)


def test_rejects_duplicate_resource_contract_kind():
    plan = make_plan()
    duplicate = {
        "address": "module.duplicate.terraform_data.identity_contract",
        "type": "terraform_data",
        "values": {
            "input": {
                "kind": "identity-access-contract",
            }
        },
    }
    plan["planned_values"]["root_module"]["resources"].append(duplicate)

    with pytest.raises(ValueError, match="Duplicate planned resource contract kind"):
        build_expected_snapshot(plan)


def make_snapshot(snapshot_type, contracts):
    return {
        "snapshot_schema_version": 1,
        "snapshot_type": snapshot_type,
        "contracts": {name: {"value": value} for name, value in contracts.items()},
    }


def test_identical_snapshots_report_no_drift():
    value = {"kind": "network", "controls": {"flow_logging": True}}
    expected = make_snapshot("expected", {"network": value})
    observed = make_snapshot("observed", {"network": value})

    report = compare_snapshots(expected, observed)

    assert report["drift_detected"] is False
    assert report["drift_count"] == 0
    assert report["findings"] == []


def test_detects_changed_nested_attribute():
    expected = make_snapshot(
        "expected",
        {"network": {"controls": {"flow_logging_enabled": True}}},
    )
    observed = make_snapshot(
        "observed",
        {"network": {"controls": {"flow_logging_enabled": False}}},
    )

    report = compare_snapshots(expected, observed)

    assert report["drift_detected"] is True
    assert report["drift_count"] == 1
    assert report["findings"][0]["path"] == "/controls/flow_logging_enabled"
    assert report["findings"][0]["change_type"] == "changed"
    assert report["findings"][0]["expected_value"] is True
    assert report["findings"][0]["observed_value"] is False


def test_detects_missing_attribute():
    expected = make_snapshot(
        "expected",
        {"identity": {"controls": {"mfa_required": True, "approval_required": True}}},
    )
    observed = make_snapshot(
        "observed",
        {"identity": {"controls": {"mfa_required": True}}},
    )

    report = compare_snapshots(expected, observed)

    assert report["counts"]["missing"] == 1
    assert report["findings"][0]["path"] == "/controls/approval_required"


def test_detects_added_attribute():
    expected = make_snapshot(
        "expected",
        {"identity": {"controls": {"mfa_required": True}}},
    )
    observed = make_snapshot(
        "observed",
        {"identity": {"controls": {"mfa_required": True, "temporary_admin": True}}},
    )

    report = compare_snapshots(expected, observed)

    assert report["counts"]["added"] == 1
    assert report["findings"][0]["path"] == "/controls/temporary_admin"


def test_detects_missing_contract():
    expected = make_snapshot(
        "expected",
        {"network": {"kind": "network"}, "storage": {"kind": "storage"}},
    )
    observed = make_snapshot("observed", {"network": {"kind": "network"}})

    report = compare_snapshots(expected, observed)

    assert report["counts"]["missing_contract"] == 1
    assert report["findings"][0]["contract"] == "storage"
    assert report["findings"][0]["change_type"] == "missing_contract"


def test_detects_added_contract():
    expected = make_snapshot("expected", {"network": {"kind": "network"}})
    observed = make_snapshot(
        "observed",
        {"network": {"kind": "network"}, "unexpected": {"kind": "unexpected"}},
    )

    report = compare_snapshots(expected, observed)

    assert report["counts"]["added_contract"] == 1
    assert report["findings"][0]["contract"] == "unexpected"
    assert report["findings"][0]["change_type"] == "added_contract"


def test_compares_lists_as_complete_values():
    expected = make_snapshot("expected", {"identity": {"actions": ["read", "write"]}})
    observed = make_snapshot("observed", {"identity": {"actions": ["read"]}})

    report = compare_snapshots(expected, observed)

    assert report["drift_count"] == 1
    assert report["findings"][0]["path"] == "/actions"
    assert report["findings"][0]["change_type"] == "changed"


@pytest.mark.parametrize(
    ("expected_type", "observed_type", "message"),
    [
        ("observed", "observed", "First snapshot"),
        ("expected", "expected", "Second snapshot"),
    ],
)
def test_rejects_wrong_snapshot_types(expected_type, observed_type, message):
    expected = make_snapshot(expected_type, {"network": {"kind": "network"}})
    observed = make_snapshot(observed_type, {"network": {"kind": "network"}})

    with pytest.raises(ValueError, match=message):
        compare_snapshots(expected, observed)


def test_rejects_empty_snapshot_contracts():
    expected = make_snapshot("expected", {"network": {"kind": "network"}})
    observed = make_snapshot("observed", {})

    with pytest.raises(ValueError, match="at least one contract"):
        compare_snapshots(expected, observed)


def test_load_snapshot_file_validates_snapshot(tmp_path):
    snapshot = make_snapshot("expected", {"network": {"kind": "network"}})
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")

    loaded = load_snapshot_file(path)

    assert loaded["snapshot_type"] == "expected"
    assert "network" in loaded["contracts"]


def test_load_snapshot_file_rejects_unsupported_schema(tmp_path):
    snapshot = make_snapshot("expected", {"network": {"kind": "network"}})
    snapshot["snapshot_schema_version"] = 99
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported snapshot schema"):
        load_snapshot_file(path)


def test_load_snapshot_file_rejects_invalid_contract_value(tmp_path):
    snapshot = make_snapshot("expected", {"network": {"kind": "network"}})
    snapshot["contracts"]["network"]["value"] = []
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")

    with pytest.raises(ValueError, match="value must be an object"):
        load_snapshot_file(path)


def test_classifies_four_demonstrated_security_drifts_as_critical():
    report = {
        "findings": [
            {
                "contract": "identity_contract",
                "path": "/controls/mfa_required",
                "change_type": "changed",
                "expected_value": True,
                "observed_value": False,
            },
            {
                "contract": "network_contract",
                "path": "/controls/permitted_public_ingress_cidrs",
                "change_type": "changed",
                "expected_value": [],
                "observed_value": ["0.0.0.0/0"],
            },
            {
                "contract": "storage_contract",
                "path": "/controls/public_access_blocked",
                "change_type": "changed",
                "expected_value": True,
                "observed_value": False,
            },
            {
                "contract": "storage_contract",
                "path": "/encryption/required",
                "change_type": "changed",
                "expected_value": True,
                "observed_value": False,
            },
        ]
    }

    result = classify_drift_report(report)

    assert result["severity_counts"] == {
        "CRITICAL": 4,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }
    assert result["impact_counts"]["security"] == 4
    assert all(item["impact_domain"] == "security" for item in result["findings"])
    assert all(item["rationale"] for item in result["findings"])
    assert all(item["recommended_action"] for item in result["findings"])


def test_classifies_disabled_flow_logging_as_medium_both():
    report = {
        "findings": [
            {
                "contract": "network_contract",
                "path": "/controls/flow_logging_enabled",
                "change_type": "changed",
                "expected_value": True,
                "observed_value": False,
            }
        ]
    }

    result = classify_drift_report(report)

    finding = result["findings"][0]
    assert finding["severity"] == "MEDIUM"
    assert finding["impact_domain"] == "both"


def test_classifies_disabled_versioning_as_medium_operational():
    report = {
        "findings": [
            {
                "contract": "storage_contract",
                "path": "/controls/versioning_enabled",
                "change_type": "changed",
                "expected_value": True,
                "observed_value": False,
            }
        ]
    }

    result = classify_drift_report(report)

    finding = result["findings"][0]
    assert finding["severity"] == "MEDIUM"
    assert finding["impact_domain"] == "operational"


def test_classifies_reduced_retention_as_high_both():
    report = {
        "findings": [
            {
                "contract": "storage_contract",
                "path": "/controls/retention_days",
                "change_type": "changed",
                "expected_value": 365,
                "observed_value": 30,
            }
        ]
    }

    result = classify_drift_report(report)

    finding = result["findings"][0]
    assert finding["severity"] == "HIGH"
    assert finding["impact_domain"] == "both"


def test_classifies_missing_contract_as_high_both():
    report = {
        "findings": [
            {
                "contract": "identity_contract",
                "path": "/",
                "change_type": "missing_contract",
                "expected_value": {"kind": "identity-access-contract"},
                "observed_value": None,
            }
        ]
    }

    result = classify_drift_report(report)

    finding = result["findings"][0]
    assert finding["severity"] == "HIGH"
    assert finding["impact_domain"] == "both"


def test_classifies_unplanned_contract_as_low_operational():
    report = {
        "findings": [
            {
                "contract": "unexpected_contract",
                "path": "/",
                "change_type": "added_contract",
                "expected_value": None,
                "observed_value": {"kind": "unexpected"},
            }
        ]
    }

    result = classify_drift_report(report)

    finding = result["findings"][0]
    assert finding["severity"] == "LOW"
    assert finding["impact_domain"] == "operational"


@pytest.mark.parametrize(
    ("report", "message"),
    [
        ([], "must be an object"),
        ({}, "findings must be a list"),
        ({"findings": ["invalid"]}, "invalid finding"),
        (
            {"findings": [{"contract": "network"}]},
            "missing valid classification fields",
        ),
    ],
)
def test_rejects_malformed_classification_reports(report, message):
    with pytest.raises(ValueError, match=message):
        classify_drift_report(report)


@pytest.mark.parametrize(
    ("contract", "path", "severity"),
    [
        ("identity_contract", "/controls/mfa_required", "CRITICAL"),
        ("network_contract", "/controls/default_deny_ingress", "CRITICAL"),
        ("storage_contract", "/controls/public_access_blocked", "CRITICAL"),
        ("storage_contract", "/encryption/required", "CRITICAL"),
        ("storage_contract", "/controls/tls_required", "HIGH"),
        ("storage_contract", "/controls/audit_logging_enabled", "HIGH"),
    ],
)
def test_missing_security_controls_receive_safe_classification(contract, path, severity):
    report = {
        "findings": [
            {
                "contract": contract,
                "path": path,
                "change_type": "missing",
                "expected_value": True,
                "observed_value": None,
            }
        ]
    }

    result = classify_drift_report(report)

    assert result["findings"][0]["severity"] == severity
    assert result["findings"][0]["rationale"]
    assert result["findings"][0]["recommended_action"]


def test_detects_boolean_integer_type_drift():
    expected = make_snapshot("expected", {"network": {"controls": {"enabled": True}}})
    observed = make_snapshot("observed", {"network": {"controls": {"enabled": 1}}})

    report = compare_snapshots(expected, observed)

    assert report["drift_detected"] is True
    assert report["drift_count"] == 1
    assert report["findings"][0]["change_type"] == "changed"


@pytest.mark.parametrize("malformed_side", ["expected", "observed"])
def test_rejects_malformed_contract_entries_for_added_or_missing_contracts(
    malformed_side,
):
    expected = make_snapshot("expected", {"network": {"kind": "network"}})
    observed = make_snapshot("observed", {"network": {"kind": "network"}})

    if malformed_side == "expected":
        expected["contracts"]["unexpected"] = None
    else:
        observed["contracts"]["unexpected"] = None

    with pytest.raises(ValueError, match="Invalid contract entry"):
        compare_snapshots(expected, observed)


def test_rejects_non_string_plan_sha256():
    with pytest.raises(ValueError, match="SHA-256"):
        build_expected_snapshot(make_plan(), plan_sha256=123)


@pytest.mark.parametrize(
    ("contract", "path", "expected_value", "observed_value"),
    [
        (
            "identity_contract",
            "/controls/session_duration_minutes",
            True,
            120,
        ),
        (
            "storage_contract",
            "/controls/retention_days",
            365,
            True,
        ),
    ],
)
def test_boolean_values_are_not_classified_as_numeric(
    contract, path, expected_value, observed_value
):
    report = {
        "findings": [
            {
                "contract": contract,
                "path": path,
                "change_type": "changed",
                "expected_value": expected_value,
                "observed_value": observed_value,
            }
        ]
    }

    result = classify_drift_report(report)

    finding = result["findings"][0]
    assert finding["severity"] == "MEDIUM"
    assert finding["impact_domain"] == "operational"
