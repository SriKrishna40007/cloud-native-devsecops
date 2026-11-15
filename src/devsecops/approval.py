"""Human approval gate for simulated A06 remediation workflows."""

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any

from devsecops.remediation import SUPPORTED_PATHS, _validate_sha256

APPROVAL_ACKNOWLEDGEMENT = "I_REVIEWED_THIS_PLAN_AND_APPROVE_SIMULATED_RECOVERY"
CHANGE_TYPES = {"missing", "added", "changed", "missing_contract", "added_contract"}
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


def hash_plan_bytes(raw: bytes) -> str:
    """Hash the exact plan bytes reviewed by the approval workflow."""
    return hashlib.sha256(raw).hexdigest()


def validate_proposed_plan(plan: dict[str, Any]) -> None:
    """Reject malformed, altered, unsupported, or already-executed plans."""
    if not isinstance(plan, dict):
        raise ValueError("Remediation plan must be a JSON object.")

    if plan.get("plan_schema_version") != "1.0":
        raise ValueError("Unsupported remediation plan schema.")

    if plan.get("status") != "PROPOSED_NOT_EXECUTED":
        raise ValueError("Only unexecuted proposed plans can be reviewed.")

    if plan.get("approval_required") is not True:
        raise ValueError("Plan does not require explicit approval.")

    if plan.get("execution_performed") is not False:
        raise ValueError("Plan indicates execution has already occurred.")

    source = plan.get("source_report")
    if not isinstance(source, dict):
        raise ValueError("Plan source report metadata is missing.")
    if source.get("report_version") != "1.0":
        raise ValueError("Unsupported source report version.")
    _validate_sha256(source.get("sha256"))

    changes = plan.get("proposed_changes")
    if not isinstance(changes, list) or not changes:
        raise ValueError("Plan must contain proposed changes.")

    if plan.get("proposed_change_count") != len(changes):
        raise ValueError("Proposed change count does not match the plan.")

    for change in changes:
        if not isinstance(change, dict):
            raise ValueError("Plan contains an invalid change.")

        contract = change.get("contract")
        path = change.get("path")
        change_type = change.get("change_type")

        if change_type not in CHANGE_TYPES:
            raise ValueError("Plan contains an unsupported change type.")

        if not isinstance(contract, str) or contract not in SUPPORTED_PATHS:
            raise ValueError("Plan contains an unsupported contract.")

        if change_type in {"missing_contract", "added_contract"}:
            if path != "/":
                raise ValueError("Invalid contract-level change path.")
        elif path not in SUPPORTED_PATHS[contract]:
            raise ValueError(f"Unsupported remediation path: {contract} {path}")

        if change.get("requires_explicit_approval") is not True:
            raise ValueError("Every proposed change must require explicit approval.")

        if change.get("execution_performed") is not False:
            raise ValueError("A proposed change indicates execution occurred.")

        if change.get("severity") not in SEVERITIES:
            raise ValueError("A proposed change has an invalid severity.")

        if not isinstance(change.get("potentially_destructive"), bool):
            raise ValueError("Destructive-change classification is missing.")

        if not isinstance(change.get("rationale"), str) or not change["rationale"].strip():
            raise ValueError("Change rationale is missing.")

        if (
            not isinstance(change.get("recommended_action"), str)
            or not change["recommended_action"].strip()
        ):
            raise ValueError("Recommended action is missing.")


def approve_plan(
    plan: dict[str, Any],
    reviewer: str,
    acknowledgement: str,
    plan_sha256: str,
    acknowledge_destructive_risk: bool = False,
) -> dict[str, Any]:
    """Record explicit human approval for simulated recovery only."""
    validate_proposed_plan(plan)
    _validate_sha256(plan_sha256)

    try:
        canonical_plan = (
            json.dumps(plan, indent=2, sort_keys=True, allow_nan=False) + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("Remediation plan cannot be canonically serialized.") from exc

    expected_hash = hashlib.sha256(canonical_plan).hexdigest()
    if not hmac.compare_digest(plan_sha256, expected_hash):
        raise ValueError("Plan hash does not match the canonical plan content.")

    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("A non-empty reviewer identity is required.")

    if acknowledgement != APPROVAL_ACKNOWLEDGEMENT:
        raise ValueError("The exact approval acknowledgement is required.")

    has_destructive_changes = any(
        change["potentially_destructive"] for change in plan["proposed_changes"]
    )
    if has_destructive_changes and acknowledge_destructive_risk is not True:
        raise ValueError("Destructive changes require explicit risk acknowledgement.")

    return {
        "approval_schema_version": "1.0",
        "status": "APPROVED_FOR_SIMULATION_ONLY",
        "plan": plan,
        "approval": {
            "plan_id": plan["plan_id"],
            "plan_sha256": plan_sha256,
            "reviewer": reviewer.strip(),
            "approved_at": datetime.now(UTC).isoformat(),
            "acknowledgement": acknowledgement,
            "destructive_risk_acknowledged": acknowledge_destructive_risk,
        },
        "execution_performed": False,
    }
