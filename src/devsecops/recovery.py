"""Safely simulate approved A06 recovery against local snapshot copies."""

import copy
import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from devsecops.approval import (
    APPROVAL_ACKNOWLEDGEMENT,
    validate_proposed_plan,
)
from devsecops.drift_manager import compare_snapshots


def _canonical_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _same_json(left: Any, right: Any) -> bool:
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(
        right, sort_keys=True, allow_nan=False
    )


def _get_parent(document: dict[str, Any], contract: str, path: str):
    parts = path.lstrip("/").split("/")
    current = document["contracts"][contract]["value"]
    for part in parts[:-1]:
        if not isinstance(current, dict) or part not in current:
            raise ValueError(f"Snapshot path does not exist: {contract} {path}")
        current = current[part]
    if not isinstance(current, dict):
        raise ValueError(f"Snapshot path parent is not an object: {path}")
    return current, parts[-1]


def validate_approval_record(record: dict[str, Any]) -> dict[str, Any]:
    """Verify approval metadata and bind it to the exact embedded plan."""
    if not isinstance(record, dict):
        raise ValueError("Approval record must be an object.")
    if record.get("approval_schema_version") != "1.0":
        raise ValueError("Unsupported approval schema.")
    if record.get("status") != "APPROVED_FOR_SIMULATION_ONLY":
        raise ValueError("Plan is not approved for simulation.")
    if record.get("execution_performed") is not False:
        raise ValueError("Approval record indicates execution occurred.")

    plan = record.get("plan")
    validate_proposed_plan(plan)

    approval = record.get("approval")
    if not isinstance(approval, dict):
        raise ValueError("Approval metadata is missing.")
    if approval.get("plan_id") != plan.get("plan_id"):
        raise ValueError("Approval plan ID does not match the embedded plan.")
    if approval.get("acknowledgement") != APPROVAL_ACKNOWLEDGEMENT:
        raise ValueError("Approval acknowledgement is invalid.")
    if not isinstance(approval.get("reviewer"), str) or not approval["reviewer"].strip():
        raise ValueError("Approval reviewer identity is missing.")

    expected_hash = hashlib.sha256(_canonical_bytes(plan)).hexdigest()
    if approval.get("plan_sha256") != expected_hash:
        raise ValueError("Embedded plan hash does not match the approved plan.")

    if any(change["potentially_destructive"] for change in plan["proposed_changes"]):
        if approval.get("destructive_risk_acknowledged") is not True:
            raise ValueError("Destructive risk was not explicitly acknowledged.")

    return plan


def simulate_recovery(
    approval_record: dict[str, Any],
    expected_snapshot: dict[str, Any],
    observed_snapshot: dict[str, Any],
) -> dict[str, Any]:
    """Apply approved changes to a copy of a simulated observed snapshot."""
    plan = validate_approval_record(approval_record)

    # Validate both inputs and their snapshot types before changing a copy.
    compare_snapshots(expected_snapshot, observed_snapshot)

    recovered = copy.deepcopy(observed_snapshot)
    contracts = recovered["contracts"]
    expected_contracts = expected_snapshot["contracts"]

    for change in plan["proposed_changes"]:
        contract = change["contract"]
        path = change["path"]
        change_type = change["change_type"]

        if change_type == "missing_contract":
            if contract in contracts or contract not in expected_contracts:
                raise ValueError(f"Missing-contract state no longer matches approval: {contract}")
            expected_entry = expected_contracts[contract]
            if not _same_json(change["expected_value"], expected_entry["value"]):
                raise ValueError("Approved missing-contract target differs from expected snapshot.")
            contracts[contract] = copy.deepcopy(expected_entry)
            continue

        if change_type == "added_contract":
            if contract not in contracts or contract in expected_contracts:
                raise ValueError(f"Added-contract state no longer matches approval: {contract}")
            if not _same_json(change["observed_value"], contracts[contract]["value"]):
                raise ValueError("Observed contract differs from approved added-contract value.")
            del contracts[contract]
            continue

        if contract not in contracts or contract not in expected_contracts:
            raise ValueError(f"Contract is missing from a snapshot: {contract}")

        parent, key = _get_parent(recovered, contract, path)
        expected_parent, expected_key = _get_parent(expected_snapshot, contract, path)
        expected_exists = expected_key in expected_parent
        observed_exists = key in parent

        if change_type == "missing":
            if observed_exists or not expected_exists:
                raise ValueError(f"Missing attribute state no longer matches approval: {path}")
            if not _same_json(change["expected_value"], expected_parent[expected_key]):
                raise ValueError(f"Expected value differs from approved target: {path}")
            parent[key] = copy.deepcopy(expected_parent[expected_key])

        elif change_type == "added":
            if not observed_exists or expected_exists:
                raise ValueError(f"Added attribute state no longer matches approval: {path}")
            if not _same_json(change["observed_value"], parent[key]):
                raise ValueError(f"Observed value differs from approved value: {path}")
            del parent[key]

        elif change_type == "changed":
            if not observed_exists or not expected_exists:
                raise ValueError(f"Changed attribute state no longer matches approval: {path}")
            if not _same_json(change["observed_value"], parent[key]):
                raise ValueError(f"Observed value differs from approved value: {path}")
            if not _same_json(change["expected_value"], expected_parent[expected_key]):
                raise ValueError(f"Expected target differs from approved value: {path}")
            parent[key] = copy.deepcopy(expected_parent[expected_key])

        else:
            raise ValueError(f"Unsupported approved change type: {change_type}")

    recovered["captured_at"] = datetime.now(UTC).isoformat()
    recovered["provenance"] = {
        "observation_mode": "simulated-recovery",
        "source": "a06-local-recovery-simulator",
        "description": "Recovered copy of a controlled fixture; no infrastructure was changed.",
        "approval_plan_id": plan["plan_id"],
    }
    recovered["snapshot_type"] = "observed"
    return recovered


def build_recovery_verification(
    expected_snapshot: dict[str, Any],
    recovered_snapshot: dict[str, Any],
    approval_record: dict[str, Any],
) -> dict[str, Any]:
    """Compare recovered state to baseline and produce auditable evidence."""
    plan = validate_approval_record(approval_record)
    comparison = compare_snapshots(expected_snapshot, recovered_snapshot)

    recovered_hash = hashlib.sha256(_canonical_bytes(recovered_snapshot)).hexdigest()
    return {
        "verification_schema_version": "1.0",
        "verification_type": "simulated-recovery",
        "verified_at": datetime.now(UTC).isoformat(),
        "plan_id": plan["plan_id"],
        "reviewer": approval_record["approval"]["reviewer"],
        "recovered_snapshot_sha256": recovered_hash,
        "drift_detected": comparison["drift_detected"],
        "drift_count": comparison["drift_count"],
        "findings": comparison["findings"],
        "recovery_verified": comparison["drift_count"] == 0,
        "execution_performed": False,
        "infrastructure_modified": False,
    }
