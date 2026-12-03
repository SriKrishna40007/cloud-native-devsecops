"""Incident grouping, triage, recommendations, and audit evidence."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from typing import Any

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def build_investigation(findings: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Group findings by source and produce a chronological investigation record."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for finding in findings:
        required = (
            "finding_id",
            "rule_id",
            "severity",
            "event_id",
            "source",
            "observed_at",
            "evidence_ref",
            "provenance",
        )
        if any(key not in finding for key in required):
            raise ValueError("finding is missing required investigation fields")
        if finding["severity"] not in SEVERITY_ORDER:
            raise ValueError("finding has an unsupported severity")
        grouped[str(finding["source"])].append(dict(finding))

    incidents = []
    for source, source_findings in sorted(grouped.items()):
        ordered = sorted(
            source_findings,
            key=lambda item: (item["observed_at"], item["finding_id"]),
        )
        highest = min(
            (item["severity"] for item in ordered),
            key=lambda severity: SEVERITY_ORDER[severity],
        )
        incidents.append(
            {
                "incident_id": f"INC-{len(incidents) + 1:04d}",
                "source": source,
                "severity": highest,
                "finding_ids": [item["finding_id"] for item in ordered],
                "timeline": [
                    {
                        "observed_at": item["observed_at"],
                        "event_id": item["event_id"],
                        "evidence_ref": item["evidence_ref"],
                        "provenance": item["provenance"],
                        "rule_id": item["rule_id"],
                    }
                    for item in ordered
                ],
                "triage": _triage(highest),
                "recommendations": [_recommendation(item["rule_id"]) for item in ordered],
            }
        )

    return {
        "incident_count": len(incidents),
        "finding_count": len(findings),
        "incidents": incidents,
    }


def _triage(severity: str) -> str:
    return {
        "CRITICAL": "Immediate investigation; contain only through an authorized change process.",
        "HIGH": "Prioritize investigation and validate scope and exposure.",
        "MEDIUM": "Review during the current operational triage cycle.",
        "LOW": "Record and review during routine security monitoring.",
    }[severity]


def _recommendation(rule_id: str) -> str:
    recommendations = {
        "IAM_WILDCARD_PERMISSION": (
            "Review the identity grant and replace wildcard permissions with least-privilege scope."
        ),
        "NETWORK_ADMIN_INGRESS": (
            "Restrict administrative ingress to explicitly approved trusted source ranges."
        ),
        "STORAGE_PUBLIC_ACCESS": (
            "Review exposure and disable public access unless formally approved."
        ),
        "STORAGE_UNENCRYPTED": (
            "Enable the required encryption control through an approved change."
        ),
        "KUBERNETES_PRIVILEGED_WORKLOAD": (
            "Remove privileged execution where possible and review required capabilities."
        ),
        "KUBERNETES_WORKLOAD_UNAVAILABLE": (
            "Inspect pod events, scheduling, probes, and replica health."
        ),
        "PROMETHEUS_TARGET_UNAVAILABLE": (
            "Inspect target health, service discovery, network policy, and scrape errors."
        ),
        "HTTP_ERROR_RATE_HIGH": (
            "Inspect application errors, dependency health, and recent deployments."
        ),
        "CONFIGURATION_DRIFT": (
            "Compare expected and observed state; use the approved drift-remediation workflow."
        ),
    }
    return recommendations.get(
        rule_id,
        "Review the finding and determine an approved response.",
    )


def record_investigation(
    audit_logger: Any,
    investigation: Mapping[str, Any],
    *,
    actor: str = "a26-detection",
    correlation_id: str = "a26-investigation",
) -> None:
    """Write investigation evidence through the existing AuditLogger."""
    if not hasattr(audit_logger, "append"):
        raise TypeError("audit_logger must expose an append method")

    audit_logger.append(
        actor=actor,
        action="security_investigation_recorded",
        resource="a26/detection",
        outcome="success",
        correlation_id=correlation_id,
        details={
            "incident_count": investigation.get("incident_count", 0),
            "finding_count": investigation.get("finding_count", 0),
            "incident_ids": [
                incident.get("incident_id") for incident in investigation.get("incidents", [])
            ],
        },
    )
