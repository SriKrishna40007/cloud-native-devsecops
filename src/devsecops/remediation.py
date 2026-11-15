"""Generate safe, recommendation-only A06 remediation plans."""

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

SUPPORTED_PATHS = {
    "identity_contract": {
        "/controls/mfa_required",
        "/controls/privileged",
        "/controls/least_privilege",
        "/controls/approval_required",
        "/actions",
        "/resources",
        "/controls/session_duration_minutes",
    },
    "network_contract": {
        "/controls/permitted_public_ingress_cidrs",
        "/controls/default_deny_ingress",
        "/controls/private_default_internet_route",
        "/controls/flow_logging_enabled",
        "/controls/subnets_within_address_space",
        "/controls/no_overlapping_subnets",
        "/segments",
        "/address_space",
    },
    "storage_contract": {
        "/controls/public_access_blocked",
        "/encryption/required",
        "/controls/tls_required",
        "/controls/audit_logging_enabled",
        "/controls/versioning_enabled",
        "/controls/retention_days",
        "/encryption/algorithm",
        "/encryption/customer_managed_key_required",
        "/classification",
    },
}

SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
IMPACT_DOMAINS = {"security", "operational", "both"}
CHANGE_TYPES = {"missing", "added", "changed", "missing_contract", "added_contract"}


def _validate_sha256(value: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError("source_report_sha256 must be a lowercase SHA-256 digest.")


def _validate_report(report: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(report, dict):
        raise ValueError("Classified drift report must be an object.")

    if report.get("classification_version") != "1.0":
        raise ValueError("A classified drift report version 1.0 is required.")

    if report.get("report_version") != "1.0":
        raise ValueError("Unsupported drift report version.")

    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Drift report findings must be a list.")

    if report.get("drift_count") != len(findings):
        raise ValueError("Drift report count does not match its findings.")

    if report.get("drift_detected") is not bool(findings):
        raise ValueError("Drift report detection flag does not match its findings.")

    try:
        json.dumps(report, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("Drift report must contain valid JSON data.") from exc

    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Drift report contains an invalid finding.")

        contract = finding.get("contract")
        path = finding.get("path")
        change_type = finding.get("change_type")

        if not isinstance(contract, str) or not isinstance(path, str):
            raise ValueError("Finding contract and path must be strings.")

        if change_type not in CHANGE_TYPES:
            raise ValueError("Finding has an unsupported change type.")

        if finding.get("severity") not in SEVERITIES:
            raise ValueError("Finding has an invalid severity.")

        if finding.get("impact_domain") not in IMPACT_DOMAINS:
            raise ValueError("Finding has an invalid impact domain.")

        if not isinstance(finding.get("rationale"), str) or not isinstance(
            finding.get("recommended_action"), str
        ):
            raise ValueError("Finding is missing its rationale or recommended action.")

        if change_type in {"missing_contract", "added_contract"}:
            if path != "/" or contract not in SUPPORTED_PATHS:
                raise ValueError("Unsupported contract-level remediation.")
        elif contract not in SUPPORTED_PATHS or path not in SUPPORTED_PATHS[contract]:
            raise ValueError(f"Unsupported remediation contract or path: {contract} {path}")

        if change_type in {"missing", "changed"} and "expected_value" not in finding:
            raise ValueError("Finding is missing its expected target value.")

        if change_type in {"added", "added_contract"} and "observed_value" not in finding:
            raise ValueError("Finding is missing its observed value.")

    return findings


def build_remediation_plan(
    report: dict[str, Any],
    source_report_sha256: str,
) -> dict[str, Any]:
    """Build a human-reviewable plan. This function never executes remediation."""
    _validate_sha256(source_report_sha256)
    findings = _validate_report(report)

    proposed_changes = []

    for index, finding in enumerate(findings, start=1):
        change_type = finding["change_type"]
        proposed_changes.append(
            {
                "change_id": f"change-{index:03d}",
                "contract": finding["contract"],
                "path": finding["path"],
                "change_type": change_type,
                "expected_value": finding.get("expected_value"),
                "observed_value": finding.get("observed_value"),
                "severity": finding["severity"],
                "impact_domain": finding["impact_domain"],
                "rationale": finding["rationale"],
                "recommended_action": finding["recommended_action"],
                "requires_explicit_approval": True,
                "potentially_destructive": change_type in {"added", "added_contract"},
                "execution_performed": False,
            }
        )

    return {
        "plan_schema_version": "1.0",
        "plan_id": str(uuid.uuid4()),
        "created_at": datetime.now(UTC).isoformat(),
        "status": "PROPOSED_NOT_EXECUTED",
        "source_report": {
            "report_version": report["report_version"],
            "sha256": source_report_sha256,
        },
        "approval_required": True,
        "execution_performed": False,
        "proposed_change_count": len(proposed_changes),
        "proposed_changes": proposed_changes,
    }


def hash_report_bytes(raw: bytes) -> str:
    """Return the SHA-256 digest of the exact source report bytes."""
    return hashlib.sha256(raw).hexdigest()
