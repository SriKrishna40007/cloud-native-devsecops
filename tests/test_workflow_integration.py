"""A27 cross-component tests for the controlled drift-to-recovery workflow."""

import copy
import hashlib
import json

import pytest

from devsecops.approval import APPROVAL_ACKNOWLEDGEMENT, approve_plan
from devsecops.drift_manager import classify_drift_report, compare_snapshots
from devsecops.recovery import (
    build_recovery_verification,
    simulate_recovery,
    validate_approval_record,
)
from devsecops.remediation import build_remediation_plan, hash_report_bytes


def make_snapshots():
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


def make_approval(expected, observed):
    drift = compare_snapshots(expected, observed)
    report = classify_drift_report(drift)
    report_bytes = (json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n").encode(
        "utf-8"
    )
    plan = build_remediation_plan(report, hash_report_bytes(report_bytes))
    plan_bytes = (json.dumps(plan, indent=2, sort_keys=True, allow_nan=False) + "\n").encode(
        "utf-8"
    )
    return approve_plan(
        plan=plan,
        reviewer="A27 integration test reviewer",
        acknowledgement=APPROVAL_ACKNOWLEDGEMENT,
        plan_sha256=hashlib.sha256(plan_bytes).hexdigest(),
    )


def test_complete_drift_to_simulated_recovery_workflow():
    expected, observed = make_snapshots()
    expected_before = copy.deepcopy(expected)
    observed_before = copy.deepcopy(observed)

    approval = make_approval(expected, observed)
    assert approval["status"] == "APPROVED_FOR_SIMULATION_ONLY"
    assert approval["execution_performed"] is False

    recovered = simulate_recovery(approval, expected, observed)
    verification = build_recovery_verification(expected, recovered, approval)

    assert recovered["contracts"] == expected["contracts"]
    assert recovered["provenance"]["observation_mode"] == "simulated-recovery"
    assert verification["recovery_verified"] is True
    assert verification["drift_count"] == 0
    assert verification["execution_performed"] is False
    assert verification["infrastructure_modified"] is False

    # The workflow must not mutate either caller-owned input snapshot.
    assert expected == expected_before
    assert observed == observed_before


def test_workflow_rejects_tampered_approved_plan():
    expected, observed = make_snapshots()
    approval = make_approval(expected, observed)
    approval["plan"]["proposed_changes"][0]["expected_value"] = False

    with pytest.raises(ValueError, match="hash"):
        validate_approval_record(approval)


def test_workflow_rejects_stale_observed_state_without_mutation():
    expected, observed = make_snapshots()
    approval = make_approval(expected, observed)

    stale = copy.deepcopy(observed)
    stale["contracts"]["identity_contract"]["value"]["controls"]["mfa_required"] = True
    stale_before = copy.deepcopy(stale)

    with pytest.raises(ValueError, match="Observed value differs"):
        simulate_recovery(approval, expected, stale)

    assert stale == stale_before


def test_workflow_rejects_snapshot_type_mismatch():
    expected, observed = make_snapshots()
    approval = make_approval(expected, observed)
    observed["snapshot_type"] = "expected"

    with pytest.raises(ValueError, match="type"):
        simulate_recovery(approval, expected, observed)
