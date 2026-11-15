"""Capture and validate versioned configuration snapshots for A06."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_PLAN_BYTES = 50 * 1024 * 1024
SUPPORTED_FORMAT_MAJOR = 1
SNAPSHOT_SCHEMA_VERSION = 1


def _walk_resources(module: dict[str, Any]):
    """Yield resources recursively from an OpenTofu planned root module."""
    resources = module.get("resources", [])
    children = module.get("child_modules", [])

    if not isinstance(resources, list) or not isinstance(children, list):
        raise ValueError("Plan module resources and child_modules must be lists.")

    for resource in resources:
        if not isinstance(resource, dict):
            raise ValueError("Plan contains an invalid planned resource.")
        yield resource

    for child in children:
        if not isinstance(child, dict):
            raise ValueError("Plan contains an invalid child module.")
        yield from _walk_resources(child)


def _validate_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """Validate the minimum OpenTofu plan structure required for capture."""
    if not isinstance(plan, dict):
        raise ValueError("Plan must be a JSON object.")

    version = plan.get("format_version")
    if not isinstance(version, str):
        raise ValueError("Plan is missing a valid format_version.")

    try:
        major = int(version.split(".", maxsplit=1)[0])
    except ValueError as exc:
        raise ValueError("Unsupported plan format_version.") from exc

    if major != SUPPORTED_FORMAT_MAJOR:
        raise ValueError(f"Unsupported plan format major version: {major}.")

    if plan.get("errored") is True:
        raise ValueError("OpenTofu marked this plan as errored.")

    planned_values = plan.get("planned_values")
    if not isinstance(planned_values, dict):
        raise ValueError("Plan is missing planned_values.")

    outputs = planned_values.get("outputs")
    if not isinstance(outputs, dict) or not outputs:
        raise ValueError("Plan must contain at least one planned output.")

    root_module = planned_values.get("root_module")
    if not isinstance(root_module, dict):
        raise ValueError("Plan is missing a valid planned root_module.")

    return planned_values


def build_expected_snapshot(
    plan: dict[str, Any],
    *,
    plan_sha256: str | None = None,
) -> dict[str, Any]:
    """Build an expected configuration snapshot from OpenTofu planned outputs."""
    planned_values = _validate_plan(plan)
    outputs = planned_values["outputs"]

    resources = list(_walk_resources(planned_values["root_module"]))
    resource_by_kind: dict[str, dict[str, str]] = {}

    for resource in resources:
        values = resource.get("values")
        if not isinstance(values, dict):
            continue

        contract = values.get("input")
        if not isinstance(contract, dict):
            continue

        kind = contract.get("kind")
        address = resource.get("address")
        resource_type = resource.get("type")

        if isinstance(kind, str) and isinstance(address, str):
            if kind in resource_by_kind:
                raise ValueError(f"Duplicate planned resource contract kind: {kind}.")
            resource_by_kind[kind] = {
                "address": address,
                "type": str(resource_type or "unknown"),
            }

    contracts: dict[str, Any] = {}

    for name, output in sorted(outputs.items()):
        if not isinstance(name, str) or not isinstance(output, dict):
            raise ValueError("Plan contains an invalid planned output entry.")

        if output.get("sensitive") is True:
            raise ValueError(f"Refusing to capture sensitive output: {name}.")

        if "value" not in output:
            raise ValueError(f"Planned output has no value: {name}.")

        value = output["value"]
        if not isinstance(value, dict):
            raise ValueError(f"Planned output must be an object: {name}.")

        try:
            json.dumps(value, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Planned output is not valid JSON data: {name}.") from exc

        kind = value.get("kind")
        if not isinstance(kind, str) or not kind:
            raise ValueError(f"Planned output is missing a valid contract kind: {name}.")

        provenance = resource_by_kind.get(kind)
        if provenance is None:
            raise ValueError(f"No planned resource provenance found for output: {name}.")

        contracts[name] = {
            "resource_address": provenance.get("address"),
            "resource_type": provenance.get("type"),
            "value": value,
        }

    if plan_sha256 is not None and (
        not isinstance(plan_sha256, str)
        or len(plan_sha256) != 64
        or any(character not in "0123456789abcdef" for character in plan_sha256)
    ):
        raise ValueError("plan_sha256 must be a lowercase SHA-256 hex digest.")

    return {
        "snapshot_schema_version": SNAPSHOT_SCHEMA_VERSION,
        "snapshot_type": "expected",
        "captured_at": datetime.now(UTC).isoformat(),
        "provenance": {
            "source": "opentofu-planned-values",
            "plan_format_version": plan["format_version"],
            "opentofu_version": plan.get("terraform_version"),
            "plan_sha256": plan_sha256,
            "observation_mode": "local-configuration-model",
        },
        "contracts": contracts,
    }


def load_plan_file(path: str | Path) -> tuple[dict[str, Any], str]:
    """Load bounded OpenTofu plan JSON and return its SHA-256 digest."""
    plan_path = Path(path)

    if not plan_path.is_file():
        raise ValueError(f"Plan JSON file does not exist: {plan_path}")

    size = plan_path.stat().st_size
    if size <= 0 or size > MAX_PLAN_BYTES:
        raise ValueError("Plan JSON file is empty or exceeds the size limit.")

    raw = plan_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()

    try:
        plan = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Plan file is not valid UTF-8 JSON.") from exc

    if not isinstance(plan, dict):
        raise ValueError("Plan JSON root must be an object.")

    return plan, digest


MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024


def load_snapshot_file(path: str | Path) -> dict[str, Any]:
    """Load and validate a bounded A06 snapshot JSON document."""
    snapshot_path = Path(path)

    if not snapshot_path.is_file():
        raise ValueError(f"Snapshot file does not exist: {snapshot_path}")

    size = snapshot_path.stat().st_size
    if size <= 0 or size > MAX_SNAPSHOT_BYTES:
        raise ValueError("Snapshot file is empty or exceeds the size limit.")

    try:
        snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Snapshot file is not valid UTF-8 JSON.") from exc

    if not isinstance(snapshot, dict):
        raise ValueError("Snapshot JSON root must be an object.")

    if snapshot.get("snapshot_schema_version") != SNAPSHOT_SCHEMA_VERSION:
        raise ValueError("Unsupported snapshot schema version.")

    if snapshot.get("snapshot_type") not in {"expected", "observed"}:
        raise ValueError("Snapshot type must be expected or observed.")

    contracts = snapshot.get("contracts")
    if not isinstance(contracts, dict) or not contracts:
        raise ValueError("Snapshot must contain a non-empty contracts object.")

    for name, contract in contracts.items():
        if not isinstance(name, str) or not name:
            raise ValueError("Snapshot contains an invalid contract name.")
        if not isinstance(contract, dict):
            raise ValueError(f"Snapshot contract must be an object: {name}.")
        if not isinstance(contract.get("value"), dict):
            raise ValueError(f"Snapshot contract value must be an object: {name}.")

    return snapshot


def _compare_values(
    expected: Any,
    observed: Any,
    *,
    contract: str,
    path: str = "",
) -> list[dict[str, Any]]:
    """Recursively compare object attributes; compare arrays as whole values."""
    if isinstance(expected, dict) and isinstance(observed, dict):
        differences: list[dict[str, Any]] = []
        keys = sorted(set(expected) | set(observed))

        for key in keys:
            child_path = f"{path}/{key}"
            if key not in observed:
                differences.append(
                    {
                        "contract": contract,
                        "path": child_path,
                        "change_type": "missing",
                        "expected_value": expected[key],
                        "observed_value": None,
                    }
                )
            elif key not in expected:
                differences.append(
                    {
                        "contract": contract,
                        "path": child_path,
                        "change_type": "added",
                        "expected_value": None,
                        "observed_value": observed[key],
                    }
                )
            else:
                differences.extend(
                    _compare_values(
                        expected[key],
                        observed[key],
                        contract=contract,
                        path=child_path,
                    )
                )

        return differences

    if type(expected) is not type(observed) or expected != observed:
        return [
            {
                "contract": contract,
                "path": path or "/",
                "change_type": "changed",
                "expected_value": expected,
                "observed_value": observed,
            }
        ]

    return []


def compare_snapshots(
    expected_snapshot: dict[str, Any],
    observed_snapshot: dict[str, Any],
) -> dict[str, Any]:
    """Identify configuration drift between expected and observed snapshots."""
    if not isinstance(expected_snapshot, dict) or not isinstance(observed_snapshot, dict):
        raise ValueError("Expected and observed snapshots must be JSON objects.")

    if expected_snapshot.get("snapshot_schema_version") != SNAPSHOT_SCHEMA_VERSION:
        raise ValueError("Unsupported expected snapshot schema version.")
    if observed_snapshot.get("snapshot_schema_version") != SNAPSHOT_SCHEMA_VERSION:
        raise ValueError("Unsupported observed snapshot schema version.")

    if expected_snapshot.get("snapshot_type") != "expected":
        raise ValueError("First snapshot must have type 'expected'.")
    if observed_snapshot.get("snapshot_type") != "observed":
        raise ValueError("Second snapshot must have type 'observed'.")

    expected_contracts = expected_snapshot.get("contracts")
    observed_contracts = observed_snapshot.get("contracts")

    if not isinstance(expected_contracts, dict) or not isinstance(observed_contracts, dict):
        raise ValueError("Both snapshots must contain contracts objects.")

    if not expected_contracts or not observed_contracts:
        raise ValueError("Both snapshots must contain at least one contract.")

    for snapshot_contracts in (expected_contracts, observed_contracts):
        for name, entry in snapshot_contracts.items():
            if not isinstance(name, str) or not name:
                raise ValueError("Snapshot contains an invalid contract name.")
            if not isinstance(entry, dict):
                raise ValueError(f"Invalid contract entry: {name}.")
            if not isinstance(entry.get("value"), dict):
                raise ValueError(f"Contract values must be objects: {name}.")

    differences: list[dict[str, Any]] = []

    for name in sorted(set(expected_contracts) | set(observed_contracts)):
        if name not in observed_contracts:
            differences.append(
                {
                    "contract": name,
                    "path": "/",
                    "change_type": "missing_contract",
                    "expected_value": expected_contracts[name].get("value"),
                    "observed_value": None,
                }
            )
            continue

        if name not in expected_contracts:
            differences.append(
                {
                    "contract": name,
                    "path": "/",
                    "change_type": "added_contract",
                    "expected_value": None,
                    "observed_value": observed_contracts[name].get("value"),
                }
            )
            continue

        expected_entry = expected_contracts[name]
        observed_entry = observed_contracts[name]

        if not isinstance(expected_entry, dict) or not isinstance(observed_entry, dict):
            raise ValueError(f"Invalid contract entry: {name}.")

        expected_value = expected_entry.get("value")
        observed_value = observed_entry.get("value")

        if not isinstance(expected_value, dict) or not isinstance(observed_value, dict):
            raise ValueError(f"Contract values must be objects: {name}.")

        differences.extend(
            _compare_values(
                expected_value,
                observed_value,
                contract=name,
            )
        )

    counts = {
        change_type: sum(item["change_type"] == change_type for item in differences)
        for change_type in (
            "missing_contract",
            "added_contract",
            "missing",
            "added",
            "changed",
        )
    }

    return {
        "report_version": "1.0",
        "comparison_mode": "snapshot-configuration-diff",
        "expected_snapshot_type": "expected",
        "observed_snapshot_type": "observed",
        "drift_detected": bool(differences),
        "drift_count": len(differences),
        "counts": counts,
        "findings": differences,
    }


def classify_drift_report(report: dict[str, Any]) -> dict[str, Any]:
    """Classify drift findings using explicit contract-specific security rules."""
    if not isinstance(report, dict):
        raise ValueError("Drift report must be an object.")

    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Drift report findings must be a list.")

    classified = []

    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Drift report contains an invalid finding.")

        contract = finding.get("contract")
        path = finding.get("path")
        change_type = finding.get("change_type")
        observed = finding.get("observed_value")
        expected = finding.get("expected_value")

        if not all(isinstance(item, str) for item in (contract, path, change_type)):
            raise ValueError("Drift finding is missing valid classification fields.")

        severity = "MEDIUM"
        domain = "operational"
        rationale = "Configuration differs from the expected baseline."
        remediation = "Review the difference and restore the approved configuration if appropriate."

        if change_type == "missing_contract":
            severity = "HIGH"
            domain = "both"
            rationale = "An expected security contract is absent from the observation."
            remediation = "Investigate the missing contract and restore its approved configuration."
        elif change_type == "added_contract":
            severity = "LOW"
            domain = "operational"
            rationale = "An unplanned contract exists in the observed configuration."
            remediation = (
                "Verify ownership and authorization before retaining the additional contract."
            )
        elif contract == "identity_contract":
            if path.endswith("/mfa_required") and (observed is False or change_type == "missing"):
                severity, domain = "CRITICAL", "security"
                rationale = "Multi-factor authentication is disabled."
                remediation = "Restore the approved MFA requirement."
            elif path.endswith("/privileged") and observed is True:
                severity, domain = "CRITICAL", "security"
                rationale = "The identity has unexpectedly gained privileged status."
                remediation = "Remove unauthorized privilege and verify least-privilege access."
            elif path.endswith("/least_privilege") and observed is False:
                severity, domain = "CRITICAL", "security"
                rationale = "The least-privilege control is disabled."
                remediation = "Restore least-privilege permissions."
            elif path.endswith("/approval_required") and observed is False:
                severity, domain = "HIGH", "security"
                rationale = "Privileged or sensitive access no longer requires approval."
                remediation = "Restore the approval requirement."
            elif path.endswith(("/actions", "/resources")):
                if isinstance(observed, list) and "*" in observed:
                    severity, domain = "CRITICAL", "security"
                    rationale = "Identity permissions contain a wildcard grant."
                    remediation = "Replace wildcard grants with explicit approved permissions."
                else:
                    severity, domain = "HIGH", "security"
                    rationale = "The identity permission scope differs from the approved baseline."
                    remediation = "Review the permission expansion and restore approved scope."
            elif path.endswith("/session_duration_minutes") and (
                isinstance(expected, (int, float))
                and not isinstance(expected, bool)
                and isinstance(observed, (int, float))
                and not isinstance(observed, bool)
                and observed > expected
            ):
                severity, domain = "MEDIUM", "security"
                rationale = "The identity session duration has increased."
                remediation = (
                    "Restore the approved session duration or document an authorized exception."
                )
        elif contract == "network_contract":
            if path.endswith("/permitted_public_ingress_cidrs") and (
                isinstance(observed, list) or change_type == "missing"
            ):
                if change_type == "missing":
                    severity, domain = "HIGH", "security"
                    rationale = (
                        "The observed configuration is missing the public ingress allowlist."
                    )
                    remediation = "Restore and verify the approved ingress CIDR allowlist."
                elif any(item in {"0.0.0.0/0", "::/0", "*"} for item in observed):
                    severity, domain = "CRITICAL", "security"
                    rationale = "Network ingress permits unrestricted public sources."
                    remediation = "Restrict ingress to explicitly approved source CIDRs."
                else:
                    severity, domain = "HIGH", "security"
                    rationale = "The permitted public ingress scope differs from baseline."
                    remediation = "Review and restore the approved ingress CIDR allowlist."
            elif path.endswith("/default_deny_ingress") and (
                observed is False or change_type == "missing"
            ):
                severity, domain = "CRITICAL", "security"
                rationale = "The default-deny ingress control is disabled."
                remediation = "Restore default-deny ingress."
            elif path.endswith("/private_default_internet_route") and observed is True:
                severity, domain = "HIGH", "both"
                rationale = "Private network segments have an unexpected default internet route."
                remediation = "Remove unauthorized private internet routing."
            elif path.endswith("/flow_logging_enabled") and (
                observed is False or change_type == "missing"
            ):
                severity, domain = "MEDIUM", "both"
                rationale = "Network flow logging is disabled."
                remediation = "Restore network flow logging and verify log collection."
            elif path.startswith("/segments/") or path == "/address_space":
                severity, domain = "MEDIUM", "operational"
                rationale = "Network addressing or segmentation differs from baseline."
                remediation = (
                    "Validate routing, subnet boundaries and dependent network configuration."
                )
        elif contract == "storage_contract":
            if path.endswith("/public_access_blocked") and (
                observed is False or change_type == "missing"
            ):
                severity, domain = "CRITICAL", "security"
                rationale = "Storage public-access blocking is disabled."
                remediation = "Restore storage public-access blocking."
            elif path.endswith("/encryption/required") and (
                observed is False or change_type == "missing"
            ):
                severity, domain = "CRITICAL", "security"
                rationale = "The storage encryption requirement is disabled."
                remediation = "Restore mandatory encryption at rest."
            elif path.endswith("/tls_required") and (observed is False or change_type == "missing"):
                severity, domain = "HIGH", "security"
                rationale = "The storage TLS requirement is disabled."
                remediation = "Require secure TLS connections."
            elif path.endswith("/audit_logging_enabled") and (
                observed is False or change_type == "missing"
            ):
                severity, domain = "HIGH", "both"
                rationale = "Storage audit logging is disabled."
                remediation = "Restore audit logging and verify event collection."
            elif path.endswith("/versioning_enabled") and observed is False:
                severity, domain = "MEDIUM", "operational"
                rationale = "Storage versioning is disabled."
                remediation = "Restore versioning to support recovery from accidental changes."
            elif path.endswith("/retention_days") and (
                isinstance(expected, (int, float))
                and not isinstance(expected, bool)
                and isinstance(observed, (int, float))
                and not isinstance(observed, bool)
                and observed < expected
            ):
                severity, domain = "HIGH", "both"
                rationale = "The storage retention period has been reduced."
                remediation = (
                    "Restore the approved retention period and check retention obligations."
                )

        classified.append(
            {
                **finding,
                "severity": severity,
                "impact_domain": domain,
                "rationale": rationale,
                "recommended_action": remediation,
            }
        )

    result = dict(report)
    result["classification_version"] = "1.0"
    result["findings"] = classified
    result["severity_counts"] = {
        level: sum(item["severity"] == level for item in classified)
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }
    result["impact_counts"] = {
        domain: sum(item["impact_domain"] == domain for item in classified)
        for domain in ("security", "operational", "both")
    }
    return result
