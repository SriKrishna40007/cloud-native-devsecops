"""Safely inspect OpenTofu plan JSON for high-risk infrastructure changes."""

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .iam_policy import analyze_iam_policy
from .security_patterns import (
    IdentityGrant,
    NetworkRule,
    PatternFinding,
    StoragePolicy,
    evaluate_identity_grant,
    evaluate_network_rule,
    evaluate_storage_policy,
)

MAX_PLAN_BYTES = 50 * 1024 * 1024
SUPPORTED_FORMAT_MAJOR = 1
SENSITIVE_PORTS = {22, 3389, 3306, 5432, 1433}


@dataclass(frozen=True)
class RiskFinding:
    resource: str
    resource_type: str
    actions: tuple[str, ...]
    severity: str
    category: str
    title: str
    detail: str
    remediation: str


def _walk(value: Any):
    """Yield nested mapping keys and values, including JSON-encoded policies."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key).lower(), item
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)
    elif isinstance(value, str) and value.lstrip().startswith(("{", "[")):
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError:
            return
        if isinstance(decoded, (dict, list)):
            yield from _walk(decoded)


def _walk_ingress(value: Any):
    """Yield fields belonging to inbound rules, excluding outbound rules."""
    if isinstance(value, dict):
        direction = str(value.get("direction", "")).lower()
        rule_type = str(value.get("type", "")).lower()
        is_inbound = direction in {"ingress", "inbound"} or rule_type == "ingress"

        if is_inbound:
            yield from _walk(value)
            return

        for key, item in value.items():
            normalized = str(key).lower()
            if normalized in {"ingress", "inbound"}:
                yield from _walk(item)
            elif normalized not in {"egress", "outbound"}:
                yield from _walk_ingress(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_ingress(item)


def _contains_wildcard(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip() == "*"
    if isinstance(value, list):
        return any(_contains_wildcard(item) for item in value)
    if isinstance(value, dict):
        return any(_contains_wildcard(item) for item in value.values())
    return False


def _is_public(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip() in {"0.0.0.0/0", "::/0", "*"}
    if isinstance(value, list):
        return any(_is_public(item) for item in value)
    return False


def _findings_for_resource(item: dict[str, Any]) -> list[RiskFinding]:
    address = str(item.get("address", "unknown"))
    resource_type = str(item.get("type", "unknown"))
    change = item.get("change")
    if not isinstance(change, dict):
        raise ValueError("Plan resource change must contain a valid change object.")

    raw_actions = change.get("actions", [])
    if not isinstance(raw_actions, list) or any(
        not isinstance(action, str) for action in raw_actions
    ):
        raise ValueError("Plan resource change actions must be a list of strings.")

    actions = tuple(raw_actions)
    before = change.get("before")
    after = change.get("after")

    if before is not None and not isinstance(before, dict):
        raise ValueError("Plan resource change before value must be an object or null.")
    if after is not None and not isinstance(after, dict):
        raise ValueError("Plan resource change after value must be an object or null.")

    before = before or {}
    after = after or {}
    combined = {"before": before, "after": after}
    findings: list[RiskFinding] = []

    if "delete" in actions:
        findings.append(
            RiskFinding(
                address,
                resource_type,
                actions,
                "HIGH",
                "destructive-change",
                "Resource deletion or replacement",
                "The plan includes a resource deletion action.",
                "Confirm the deletion is intentional and that backups "
                "and dependencies are protected.",
            )
        )

    identity_type = any(
        token in resource_type.lower()
        for token in ("iam", "role_assignment", "role_policy", "authorization")
    )
    if identity_type:
        broad_roles = {
            "owner",
            "contributor",
            "administrator",
            "global administrator",
            "user access administrator",
            "administratoraccess",
            "admin",
        }
        privileged_role = any(
            key in {"role_definition_name", "role_name", "role"}
            and isinstance(value, str)
            and value.strip().casefold() in broad_roles
            for key, value in _walk(after)
        )

        policy_keys = {
            "policy",
            "assume_role_policy",
            "assume_role_policy_document",
            "inline_policy",
        }
        policy_documents = [
            value
            for key, value in _walk(after)
            if key in policy_keys
            and (
                (isinstance(value, dict) and "Statement" in value)
                or (isinstance(value, str) and value.lstrip().startswith("{"))
            )
        ]

        detailed_policy_analysis = False
        policy_risks: list[PatternFinding] = []
        risk_categories = {
            "wildcard-actions",
            "wildcard-resources",
            "unrestricted-principal",
            "broad-not-action",
            "broad-not-resource",
            "privilege-management-capability",
            "dangerous-privilege-permission",
            "role-assumption-delegation",
            "policy-modification-risk",
            "credential-lifecycle-risk",
            "privilege-escalation-path",
            "privilege-escalation-risk-score",
            "condition-broad-match",
            "condition-if-exists",
            "condition-null-true",
            "condition-combination",
        }

        for policy_document in policy_documents:
            try:
                policy_findings = analyze_iam_policy(policy_document)
            except ValueError:
                # Preserve legacy detection for incomplete provider policy shapes.
                continue

            detailed_policy_analysis = True

            for finding in policy_findings:
                findings.append(
                    RiskFinding(
                        address,
                        resource_type,
                        actions,
                        finding.severity,
                        finding.category,
                        finding.category.replace("-", " ").title(),
                        finding.detail,
                        finding.remediation,
                    )
                )

            policy_risks.extend(
                finding for finding in policy_findings if finding.category in risk_categories
            )

        legacy_wildcard = False
        if not detailed_policy_analysis:
            legacy_wildcard = any(
                key in {"actions", "action", "resources", "resource"} and _contains_wildcard(value)
                for key, value in _walk(after)
            )

        # Emit exactly one privilege summary per Terraform resource.
        summary_reasons = []
        if policy_risks:
            summary_reasons.append(
                "One or more IAM policy documents contain broad permissions "
                "or sensitive identity-management capabilities."
            )
        if privileged_role:
            summary_reasons.append("A broad privileged role is assigned.")
        if legacy_wildcard:
            summary_reasons.append("An identity policy contains wildcard permissions.")

        if summary_reasons:
            critical_risk = (
                privileged_role
                or legacy_wildcard
                or any(finding.severity == "CRITICAL" for finding in policy_risks)
            )
            severity = "CRITICAL" if critical_risk else "HIGH"

            findings.append(
                RiskFinding(
                    address,
                    resource_type,
                    actions,
                    severity,
                    "privilege-expansion",
                    "IAM privilege risk",
                    " ".join(summary_reasons),
                    "Review detailed IAM findings, restrict privileged role "
                    "assignments, and reduce permissions to explicitly approved "
                    "least-privilege grants.",
                )
            )

    network_type = any(
        token in resource_type.lower()
        for token in ("security_group", "firewall", "network_security_rule")
    )
    if network_type:
        public_ingress = False
        sensitive_port = False
        for key, value in _walk_ingress(combined):
            if key in {
                "cidr_blocks",
                "cidr_ipv6",
                "source_ranges",
                "source_address_prefix",
                "source_address_prefixes",
            } and _is_public(value):
                public_ingress = True
            if key in {"from_port", "to_port", "port", "destination_port_range"}:
                try:
                    port_text = str(value).strip()
                    if "-" in port_text:
                        low, high = (int(part) for part in port_text.split("-", 1))
                        sensitive_port |= any(low <= port <= high for port in SENSITIVE_PORTS)
                    else:
                        sensitive_port |= int(port_text) in SENSITIVE_PORTS
                except (TypeError, ValueError):
                    pass
        if public_ingress:
            severity = "CRITICAL" if sensitive_port else "HIGH"
            findings.append(
                RiskFinding(
                    address,
                    resource_type,
                    actions,
                    severity,
                    "public-network-exposure",
                    "Public network ingress",
                    "An inbound network rule permits traffic from an unrestricted internet range.",
                    "Restrict source CIDRs and expose only required ports to approved networks.",
                )
            )

    storage_type = any(token in resource_type.lower() for token in ("storage", "s3_bucket", "blob"))
    if storage_type:
        for key, value in _walk(combined):
            if key in {"public", "public_access", "publicly_accessible"} and value is True:
                findings.append(
                    RiskFinding(
                        address,
                        resource_type,
                        actions,
                        "HIGH",
                        "public-storage",
                        "Public storage access enabled",
                        f"Storage attribute '{key}' is enabled.",
                        "Disable public access and use explicit identity-based access controls.",
                    )
                )
                break
            if key in {"encrypted", "encryption_enabled"} and value is False:
                findings.append(
                    RiskFinding(
                        address,
                        resource_type,
                        actions,
                        "HIGH",
                        "encryption-disabled",
                        "Storage encryption disabled",
                        f"Storage attribute '{key}' is disabled.",
                        "Enable encryption at rest and validate the required "
                        "key-management policy.",
                    )
                )
                break

    return findings


def analyze_plan_data(plan: dict[str, Any]) -> list[RiskFinding]:
    """Analyze a decoded OpenTofu plan document."""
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

    changes = plan.get("resource_changes", [])
    if not isinstance(changes, list):
        raise ValueError("Plan resource_changes must be a list.")

    findings: list[RiskFinding] = []
    for item in changes:
        if not isinstance(item, dict):
            raise ValueError("Plan contains an invalid resource change entry.")
        findings.extend(_findings_for_resource(item))

    return findings


def load_plan(path: str | Path) -> dict[str, Any]:
    """Load bounded JSON plan data; never execute or evaluate plan content."""
    plan_path = Path(path)
    if not plan_path.is_file():
        raise FileNotFoundError(f"Plan file not found: {plan_path}")

    size = plan_path.stat().st_size
    if size > MAX_PLAN_BYTES:
        raise ValueError(f"Plan exceeds the {MAX_PLAN_BYTES}-byte size limit.")

    try:
        data = json.loads(plan_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Plan is not valid UTF-8 JSON.") from exc

    if not isinstance(data, dict):
        raise ValueError("Plan must contain a JSON object.")
    return data


def findings_as_dicts(findings: list[RiskFinding]) -> list[dict[str, Any]]:
    """Convert findings into JSON-serializable dictionaries."""
    return [asdict(finding) for finding in findings]


def _adapt_pattern_findings(
    resource_type: str,
    findings: Iterable[PatternFinding],
) -> list[RiskFinding]:
    """Convert normalized security findings to the established analyzer contract."""
    return [
        RiskFinding(
            resource=finding.subject,
            resource_type=resource_type,
            actions=(),
            severity=finding.severity,
            category=finding.category,
            title=finding.category.replace("-", " ").title(),
            detail=finding.detail,
            remediation=finding.remediation,
        )
        for finding in findings
    ]


def analyze_security_patterns(
    *,
    identity_grants: Iterable[IdentityGrant] = (),
    network_rules: Iterable[NetworkRule] = (),
    storage_policies: Iterable[StoragePolicy] = (),
) -> list[RiskFinding]:
    """Evaluate cloud-neutral patterns using the standard RiskFinding contract.

    This explicit normalized-input path is intentionally separate from
    provider-specific OpenTofu plan decoding in analyze_plan_data().
    """
    findings: list[RiskFinding] = []

    for grant in identity_grants:
        findings.extend(
            _adapt_pattern_findings(
                "identity-grant",
                evaluate_identity_grant(grant),
            )
        )

    for rule in network_rules:
        findings.extend(
            _adapt_pattern_findings(
                "network-rule",
                evaluate_network_rule(rule),
            )
        )

    for policy in storage_policies:
        findings.extend(
            _adapt_pattern_findings(
                "storage-policy",
                evaluate_storage_policy(policy),
            )
        )

    return findings
