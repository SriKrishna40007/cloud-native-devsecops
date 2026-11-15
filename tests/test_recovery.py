import copy
import hashlib
import json

import pytest

from devsecops.approval import APPROVAL_ACKNOWLEDGEMENT, approve_plan
from devsecops.recovery import (
    build_recovery_verification,
    simulate_recovery,
    validate_approval_record,
)
from devsecops.remediation import build_remediation_plan


def snapshots():
    expected = {
        "snapshot_schema_version": 1,
        "snapshot_type": "expected",
        "contracts": {
            "identity_contract": {
                "resource_address": "module.identity.test",
                "resource_type": "terraform_data",
                "value": {"controls": {"mfa_required": True}},
            }
        },
    }
    observed = copy.deepcopy(expected)
    observed["snapshot_type"] = "observed"
    observed["contracts"]["identity_contract"]["value"]["controls"]["mfa_required"] = False
    return expected, observed


def approved_record(expected, observed):
    from devsecops.drift_manager import classify_drift_report, compare_snapshots

    report = classify_drift_report(compare_snapshots(expected, observed))
    plan = build_remediation_plan(
        report,
        "a" * 64,
    )
    raw = (json.dumps(plan, indent=2, sort_keys=True) + "\n").encode()
    return approve_plan(
        plan,
        "A06 simulated test reviewer",
        APPROVAL_ACKNOWLEDGEMENT,
        hashlib.sha256(raw).hexdigest(),
    )


def test_simulates_recovery_and_verifies_zero_drift():
    expected, observed = snapshots()
    approval = approved_record(expected, observed)
    original = copy.deepcopy(observed)

    recovered = simulate_recovery(approval, expected, observed)
    verification = build_recovery_verification(expected, recovered, approval)

    assert observed == original
    assert recovered["contracts"] == expected["contracts"]
    assert verification["recovery_verified"] is True
    assert verification["drift_count"] == 0
    assert verification["execution_performed"] is False
    assert verification["infrastructure_modified"] is False


def test_rejects_tampered_embedded_plan():
    expected, observed = snapshots()
    approval = approved_record(expected, observed)
    approval["plan"]["proposed_changes"][0]["expected_value"] = False

    with pytest.raises(ValueError, match="hash"):
        validate_approval_record(approval)


def test_rejects_wrong_approval_status():
    expected, observed = snapshots()
    approval = approved_record(expected, observed)
    approval["status"] = "PROPOSED_NOT_EXECUTED"

    with pytest.raises(ValueError, match="not approved"):
        validate_approval_record(approval)


def test_rejects_wrong_acknowledgement():
    expected, observed = snapshots()
    approval = approved_record(expected, observed)
    approval["approval"]["acknowledgement"] = "yes"

    with pytest.raises(ValueError, match="acknowledgement"):
        validate_approval_record(approval)


def test_rejects_plan_id_mismatch():
    expected, observed = snapshots()
    approval = approved_record(expected, observed)
    approval["approval"]["plan_id"] = "another-plan"

    with pytest.raises(ValueError, match="ID"):
        validate_approval_record(approval)


def test_rejects_stale_observed_value():
    expected, observed = snapshots()
    approval = approved_record(expected, observed)
    changed_again = copy.deepcopy(observed)
    changed_again["contracts"]["identity_contract"]["value"]["controls"]["mfa_required"] = True

    with pytest.raises(ValueError, match="Observed value differs from approved value"):
        simulate_recovery(approval, expected, changed_again)


def test_rejects_destructive_plan_without_risk_acknowledgement():
    expected, observed = snapshots()
    approval = approved_record(expected, observed)
    approval["plan"]["proposed_changes"][0]["potentially_destructive"] = True
    raw = (json.dumps(approval["plan"], indent=2, sort_keys=True) + "\n").encode()
    approval["approval"]["plan_sha256"] = hashlib.sha256(raw).hexdigest()

    with pytest.raises(ValueError, match="risk"):
        validate_approval_record(approval)


def test_rejects_observed_snapshot_with_wrong_type():
    expected, observed = snapshots()
    approval = approved_record(expected, observed)
    observed["snapshot_type"] = "expected"

    with pytest.raises(ValueError, match="type"):
        simulate_recovery(approval, expected, observed)
