import copy
import hashlib
import json

import pytest

from devsecops.approval import (
    APPROVAL_ACKNOWLEDGEMENT,
    approve_plan,
    hash_plan_bytes,
)
from devsecops.remediation import build_remediation_plan

SOURCE_HASH = "a" * 64


def canonical_plan_hash(plan):
    serialized = json.dumps(plan, indent=2, sort_keys=True, allow_nan=False) + "\n"
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def sample_plan():
    report = {
        "report_version": "1.0",
        "classification_version": "1.0",
        "drift_detected": True,
        "drift_count": 1,
        "findings": [
            {
                "contract": "identity_contract",
                "path": "/controls/mfa_required",
                "change_type": "changed",
                "expected_value": True,
                "observed_value": False,
                "severity": "CRITICAL",
                "impact_domain": "security",
                "rationale": "MFA is disabled.",
                "recommended_action": "Restore MFA.",
            }
        ],
    }
    return build_remediation_plan(report, SOURCE_HASH)


def approve(plan=None, **kwargs):
    plan = sample_plan() if plan is None else plan
    return approve_plan(
        plan=plan,
        reviewer=kwargs.get("reviewer", "A06 simulated reviewer"),
        acknowledgement=kwargs.get("acknowledgement", APPROVAL_ACKNOWLEDGEMENT),
        plan_sha256=kwargs.get("plan_sha256", canonical_plan_hash(plan)),
        acknowledge_destructive_risk=kwargs.get("acknowledge_destructive_risk", False),
    )


def test_records_approval_for_simulation_only():
    result = approve()
    assert result["status"] == "APPROVED_FOR_SIMULATION_ONLY"
    assert result["execution_performed"] is False
    assert result["approval"]["reviewer"] == "A06 simulated reviewer"
    assert result["approval"]["plan_sha256"] == canonical_plan_hash(result["plan"])


def test_binds_approval_to_specific_plan_id():
    plan = sample_plan()
    result = approve(plan)
    assert result["approval"]["plan_id"] == plan["plan_id"]


def test_rejects_valid_format_hash_for_different_plan():
    with pytest.raises(ValueError, match="does not match the canonical plan"):
        approve(plan_sha256="b" * 64)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"reviewer": " "},
        {"acknowledgement": "yes"},
        {"plan_sha256": "invalid"},
    ],
)
def test_rejects_invalid_approval_inputs(kwargs):
    with pytest.raises(ValueError):
        approve(**kwargs)


def test_rejects_plan_that_already_indicates_execution():
    plan = sample_plan()
    plan["execution_performed"] = True
    with pytest.raises(ValueError):
        approve(plan)


def test_rejects_change_without_explicit_approval():
    plan = sample_plan()
    plan["proposed_changes"][0]["requires_explicit_approval"] = False
    with pytest.raises(ValueError):
        approve(plan)


def test_rejects_unsupported_remediation_path():
    plan = sample_plan()
    plan["proposed_changes"][0]["path"] = "/controls/unapproved"
    with pytest.raises(ValueError):
        approve(plan)


def test_destructive_change_requires_risk_acknowledgement():
    plan = sample_plan()
    plan["proposed_changes"][0]["potentially_destructive"] = True
    with pytest.raises(ValueError):
        approve(plan)

    result = approve(plan, acknowledge_destructive_risk=True)
    assert result["approval"]["destructive_risk_acknowledged"] is True


def test_plan_hash_uses_exact_bytes():
    raw = b'{"plan":"example"}'
    assert hash_plan_bytes(raw) == hashlib.sha256(raw).hexdigest()


def test_does_not_mutate_original_plan():
    plan = sample_plan()
    original = copy.deepcopy(plan)
    approve(plan)
    assert plan == original
