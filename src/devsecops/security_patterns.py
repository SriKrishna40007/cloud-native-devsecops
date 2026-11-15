"""Cloud-neutral IAM, network and storage security-pattern validation."""

from dataclasses import dataclass
from ipaddress import ip_network
from typing import Literal

Severity = Literal["CRITICAL", "HIGH", "MEDIUM"]


@dataclass(frozen=True)
class PatternFinding:
    """A policy-pattern violation identified by a local validator."""

    category: str
    severity: Severity
    subject: str
    detail: str
    remediation: str


@dataclass(frozen=True)
class IdentityGrant:
    """An explicit identity permission grant."""

    principal: str
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    role: str = "custom"


@dataclass(frozen=True)
class NetworkRule:
    """A network flow rule between named trust zones."""

    name: str
    direction: Literal["ingress", "egress"]
    source_zone: str
    destination_zone: str
    source_ranges: tuple[str, ...]
    destination_ports: tuple[int, ...]
    public_exposure_approved: bool = False
    approval_reference: str | None = None


@dataclass(frozen=True)
class StoragePolicy:
    """A cloud-neutral storage security configuration."""

    name: str
    public_access: bool
    encryption_at_rest: bool
    identity_principals: tuple[str, ...]
    allowed_actions: tuple[str, ...]
    audit_logging: bool
    retention_days: int


_BROAD_ROLES = {
    "admin",
    "administrator",
    "owner",
    "global administrator",
    "user access administrator",
    "contributor",
}

_PUBLIC_NETWORKS = {"0.0.0.0/0", "::/0"}
_WILDCARDS = {"*", "*:*"}


def _finding(
    category: str,
    severity: Severity,
    subject: str,
    detail: str,
    remediation: str,
) -> PatternFinding:
    return PatternFinding(category, severity, subject, detail, remediation)


def evaluate_identity_grant(grant: IdentityGrant) -> list[PatternFinding]:
    """Identify broad or incomplete identity grants."""
    findings: list[PatternFinding] = []

    if not grant.principal.strip():
        findings.append(
            _finding(
                "missing-principal",
                "HIGH",
                "identity",
                "The identity grant has no principal.",
                "Bind the grant to an explicit workload or user identity.",
            )
        )

    if (
        not grant.actions
        or not grant.resources
        or any(not action.strip() for action in grant.actions)
        or any(not resource.strip() for resource in grant.resources)
    ):
        findings.append(
            _finding(
                "incomplete-scope",
                "HIGH",
                grant.principal or "identity",
                "Actions and resources must both be explicitly scoped.",
                "Specify the minimum required actions and resource identifiers.",
            )
        )

    if any(action.strip() in _WILDCARDS for action in grant.actions):
        findings.append(
            _finding(
                "wildcard-actions",
                "CRITICAL",
                grant.principal or "identity",
                "The grant contains wildcard actions.",
                "Replace wildcard actions with the minimum required operations.",
            )
        )

    if any(resource.strip() in _WILDCARDS for resource in grant.resources):
        findings.append(
            _finding(
                "wildcard-resources",
                "CRITICAL",
                grant.principal or "identity",
                "The grant applies to wildcard resources.",
                "Restrict the grant to explicitly identified resources.",
            )
        )

    if grant.role.strip().casefold() in _BROAD_ROLES:
        findings.append(
            _finding(
                "broad-privileged-role",
                "CRITICAL",
                grant.principal or "identity",
                f"The assigned role '{grant.role}' is broadly privileged.",
                "Use a narrowly scoped custom role with explicit permissions.",
            )
        )

    return findings


def evaluate_network_rule(rule: NetworkRule) -> list[PatternFinding]:
    """Validate network direction, trust-zone boundaries and source ranges."""
    findings: list[PatternFinding] = []

    if not rule.name.strip() or not rule.source_zone.strip() or not rule.destination_zone.strip():
        findings.append(
            _finding(
                "incomplete-network-rule",
                "HIGH",
                rule.name or "network-rule",
                "Rule name and both trust zones are required.",
                "Define the source and destination trust boundaries explicitly.",
            )
        )

    if rule.direction not in {"ingress", "egress"}:
        findings.append(
            _finding(
                "invalid-direction",
                "HIGH",
                rule.name,
                "Network direction must be ingress or egress.",
                "Use an explicit ingress or egress rule.",
            )
        )

    if not rule.destination_ports or any(
        isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
        for port in rule.destination_ports
    ):
        findings.append(
            _finding(
                "invalid-destination-ports",
                "HIGH",
                rule.name,
                "At least one valid destination port from 1 to 65535 is required.",
                "Specify only the required destination ports.",
            )
        )

    if not rule.source_ranges:
        findings.append(
            _finding(
                "missing-source-ranges",
                "HIGH",
                rule.name,
                "The network rule has no explicit source range.",
                "Specify the approved source CIDR ranges.",
            )
        )

    parsed_ranges = []
    for source_range in rule.source_ranges:
        try:
            parsed_ranges.append(ip_network(source_range, strict=False))
        except ValueError:
            findings.append(
                _finding(
                    "invalid-source-range",
                    "HIGH",
                    rule.name,
                    f"Source range '{source_range}' is not a valid IP network.",
                    "Use a valid IPv4 or IPv6 CIDR range.",
                )
            )

    public_sources = [network for network in parsed_ranges if network.prefixlen == 0]

    if rule.direction == "ingress" and public_sources:
        approved = rule.public_exposure_approved and bool(
            rule.approval_reference and rule.approval_reference.strip()
        )
        if not approved:
            findings.append(
                _finding(
                    "unrestricted-public-ingress",
                    "CRITICAL",
                    rule.name,
                    "Inbound traffic is allowed from an unrestricted internet range.",
                    "Restrict source ranges or provide a documented approval reference "
                    "for the explicitly intended public service.",
                )
            )
        else:
            findings.append(
                _finding(
                    "approved-public-ingress",
                    "MEDIUM",
                    rule.name,
                    "Public ingress has an explicit approval reference; exposure "
                    "still requires review.",
                    "Verify the approved ports, service ownership, monitoring and expiry.",
                )
            )

    if rule.direction == "ingress" and rule.source_zone == rule.destination_zone:
        findings.append(
            _finding(
                "same-zone-ingress",
                "MEDIUM",
                rule.name,
                "An ingress rule connects a trust zone to itself.",
                "Review whether this rule is necessary and document its boundary.",
            )
        )

    return findings


def evaluate_storage_policy(policy: StoragePolicy) -> list[PatternFinding]:
    """Identify public, unencrypted or inadequately controlled storage."""
    findings: list[PatternFinding] = []

    if not policy.name.strip():
        findings.append(
            _finding(
                "missing-storage-name",
                "HIGH",
                "storage",
                "The storage policy has no resource name.",
                "Assign an explicit storage resource identifier.",
            )
        )

    if policy.public_access:
        findings.append(
            _finding(
                "public-storage",
                "CRITICAL",
                policy.name,
                "Public or anonymous storage access is enabled.",
                "Disable public access and use explicit identity-based permissions.",
            )
        )

    if not policy.encryption_at_rest:
        findings.append(
            _finding(
                "encryption-disabled",
                "HIGH",
                policy.name,
                "Storage encryption at rest is disabled.",
                "Enable encryption and define key-management responsibilities.",
            )
        )

    if not policy.identity_principals or any(
        not principal.strip() for principal in policy.identity_principals
    ):
        findings.append(
            _finding(
                "missing-storage-identities",
                "HIGH",
                policy.name,
                "No explicit identity principals are configured.",
                "Grant access only to named workload or user identities.",
            )
        )

    if not policy.allowed_actions or any(not action.strip() for action in policy.allowed_actions):
        findings.append(
            _finding(
                "incomplete-storage-scope",
                "HIGH",
                policy.name,
                "Storage access has no explicitly scoped allowed actions.",
                "Specify the minimum required storage operations.",
            )
        )

    if any(action.strip() in _WILDCARDS for action in policy.allowed_actions):
        findings.append(
            _finding(
                "wildcard-storage-actions",
                "CRITICAL",
                policy.name,
                "Storage permissions contain wildcard actions.",
                "Replace wildcard actions with explicit read, write or administrative operations.",
            )
        )

    if not policy.audit_logging:
        findings.append(
            _finding(
                "storage-audit-disabled",
                "HIGH",
                policy.name,
                "Storage access audit logging is disabled.",
                "Enable access logging and define log protection and retention.",
            )
        )

    if (
        isinstance(policy.retention_days, bool)
        or not isinstance(policy.retention_days, int)
        or policy.retention_days <= 0
    ):
        findings.append(
            _finding(
                "invalid-retention",
                "MEDIUM",
                policy.name,
                "Storage retention must be a positive number of days.",
                "Define a positive retention period consistent with data policy.",
            )
        )

    return findings
