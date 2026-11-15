import pytest

from devsecops.remediation import build_remediation_plan

SOURCE_HASH = "a" * 64


def sample_report():
    return {
        "report_version": "1.0",
        "classification_version": "1.0",
        "drift_detected": True,
        "drift_count": 2,
        "findings": [
            {
                "contract": "identity_contract",
                "path": "/controls/mfa_required",
                "change_type": "changed",
                "expected_value": True,
                "observed_value": False,
                "severity": "CRITICAL",
                "impact_domain": "security",
                "rationale": "Multi-factor authentication is disabled.",
                "recommended_action": "Restore the approved MFA requirement.",
            },
            {
                "contract": "storage_contract",
                "path": "/controls/versioning_enabled",
                "change_type": "added",
                "expected_value": None,
                "observed_value": True,
                "severity": "LOW",
                "impact_domain": "operational",
                "rationale": "Unexpected configuration attribute.",
                "recommended_action": "Review the unexpected attribute.",
            },
        ],
    }


def test_builds_recommendation_only_plan():
    plan = build_remediation_plan(sample_report(), SOURCE_HASH)

    assert plan["plan_schema_version"] == "1.0"
    assert plan["status"] == "PROPOSED_NOT_EXECUTED"
    assert plan["execution_performed"] is False
    assert plan["source_report"]["sha256"] == SOURCE_HASH
    assert len(plan["proposed_changes"]) == 2


def test_preserves_expected_and_observed_values():
    plan = build_remediation_plan(sample_report(), SOURCE_HASH)

    change = plan["proposed_changes"][0]
    assert change["expected_value"] is True
    assert change["observed_value"] is False
    assert change["severity"] == "CRITICAL"
    assert change["impact_domain"] == "security"


def test_every_change_requires_explicit_human_approval():
    plan = build_remediation_plan(sample_report(), SOURCE_HASH)

    assert plan["approval_required"] is True
    assert all(change["requires_explicit_approval"] is True for change in plan["proposed_changes"])


def test_unexpected_attribute_is_marked_for_destructive_review():
    plan = build_remediation_plan(sample_report(), SOURCE_HASH)

    change = plan["proposed_changes"][1]
    assert change["change_type"] == "added"
    assert change["potentially_destructive"] is True


@pytest.mark.parametrize(
    "finding",
    [
        {
            "contract": "unknown_contract",
            "path": "/controls/mfa_required",
            "change_type": "changed",
        },
        {
            "contract": "identity_contract",
            "path": "/controls/unknown_setting",
            "change_type": "changed",
        },
    ],
)
def test_rejects_unsupported_contracts_and_paths(finding):
    report = sample_report()
    report["findings"] = [finding]
    report["drift_count"] = 1

    with pytest.raises(ValueError):
        build_remediation_plan(report, SOURCE_HASH)


def test_rejects_invalid_source_report_hash():
    with pytest.raises(ValueError):
        build_remediation_plan(sample_report(), "invalid")


def test_rejects_unclassified_report():
    report = sample_report()
    del report["classification_version"]

    with pytest.raises(ValueError):
        build_remediation_plan(report, SOURCE_HASH)
