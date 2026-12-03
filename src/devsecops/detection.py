"""Deterministic security-event detection with explicit event provenance."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

PROVENANCE_VALUES = {"synthetic", "local_observation", "external_alert"}
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

RULES = {
    "IAM_WILDCARD_PERMISSION": ("HIGH", "Wildcard or broadly privileged identity permission"),
    "NETWORK_ADMIN_INGRESS": ("CRITICAL", "Unrestricted administrative network ingress"),
    "STORAGE_PUBLIC_ACCESS": ("CRITICAL", "Publicly accessible storage"),
    "STORAGE_UNENCRYPTED": ("HIGH", "Storage encryption is disabled"),
    "KUBERNETES_PRIVILEGED_WORKLOAD": ("CRITICAL", "Privileged Kubernetes workload"),
    "KUBERNETES_WORKLOAD_UNAVAILABLE": (
        "HIGH",
        "Kubernetes workload availability below expectation",
    ),
    "PROMETHEUS_TARGET_UNAVAILABLE": ("HIGH", "Prometheus workload target is unavailable"),
    "HTTP_ERROR_RATE_HIGH": ("MEDIUM", "Application HTTP 5xx error rate exceeds threshold"),
    "CONFIGURATION_DRIFT": ("MEDIUM", "Configuration drift detected"),
}


class DetectionInputError(ValueError):
    """Raised when an event does not meet the normalized event contract."""


def _timestamp(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DetectionInputError("observed_at must be a non-empty ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise DetectionInputError("observed_at must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise DetectionInputError("observed_at must include a timezone")
    return parsed.astimezone(UTC).isoformat()


def normalize_event(event: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize one event without discarding provenance."""
    if not isinstance(event, Mapping):
        raise DetectionInputError("event must be a mapping")

    required = ("event_id", "event_type", "source", "observed_at", "evidence_ref", "provenance")
    missing = [key for key in required if key not in event]
    if missing:
        raise DetectionInputError(f"missing required event fields: {', '.join(missing)}")

    for key in ("event_id", "event_type", "source", "evidence_ref"):
        if not isinstance(event[key], str) or not event[key].strip():
            raise DetectionInputError(f"{key} must be a non-empty string")

    provenance = event["provenance"]
    if provenance not in PROVENANCE_VALUES:
        raise DetectionInputError(f"provenance must be one of {sorted(PROVENANCE_VALUES)}")

    attributes = event.get("attributes", {})
    if not isinstance(attributes, Mapping):
        raise DetectionInputError("attributes must be a mapping")

    return {
        "event_id": event["event_id"].strip(),
        "event_type": event["event_type"].strip().upper(),
        "source": event["source"].strip(),
        "observed_at": _timestamp(event["observed_at"]),
        "evidence_ref": event["evidence_ref"].strip(),
        "provenance": provenance,
        "attributes": dict(attributes),
    }


def detect_event(event: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Evaluate a normalized event and return zero or more deterministic findings."""
    normalized = normalize_event(event)
    kind = normalized["event_type"]
    attrs = normalized["attributes"]
    rule_id: str | None = None

    if kind == "IAM_POLICY":
        actions = attrs.get("actions", [])
        resources = attrs.get("resources", [])
        if isinstance(actions, list) and isinstance(resources, list):
            if "*" in actions or "*" in resources:
                rule_id = "IAM_WILDCARD_PERMISSION"

    elif kind == "NETWORK_RULE":
        ports = attrs.get("ports", [])
        public = attrs.get("source_cidr") in {"0.0.0.0/0", "::/0"}
        admin_port = isinstance(ports, list) and any(
            port in {22, 3389, "22", "3389"} for port in ports
        )
        if public and (admin_port or attrs.get("administrative") is True):
            rule_id = "NETWORK_ADMIN_INGRESS"

    elif kind == "STORAGE_POLICY":
        if attrs.get("public_access") is True:
            rule_id = "STORAGE_PUBLIC_ACCESS"
        elif attrs.get("encryption_enabled") is False:
            rule_id = "STORAGE_UNENCRYPTED"

    elif kind == "KUBERNETES_WORKLOAD":
        if attrs.get("privileged") is True:
            rule_id = "KUBERNETES_PRIVILEGED_WORKLOAD"
        elif attrs.get("available_replicas", 1) < attrs.get("desired_replicas", 1):
            rule_id = "KUBERNETES_WORKLOAD_UNAVAILABLE"

    elif kind == "PROMETHEUS_TARGET":
        if attrs.get("up") is False:
            rule_id = "PROMETHEUS_TARGET_UNAVAILABLE"

    elif kind == "APPLICATION_METRICS":
        error_rate = attrs.get("http_5xx_ratio", 0)
        threshold = attrs.get("threshold", 0.05)
        if (
            isinstance(error_rate, (int, float))
            and isinstance(threshold, (int, float))
            and error_rate > threshold
        ):
            rule_id = "HTTP_ERROR_RATE_HIGH"

    elif kind == "CONFIGURATION_DRIFT":
        if attrs.get("drift_detected") is True:
            rule_id = "CONFIGURATION_DRIFT"

    if rule_id is None:
        return []

    severity, description = RULES[rule_id]
    return [
        {
            "finding_id": f"{rule_id}:{normalized['event_id']}",
            "rule_id": rule_id,
            "severity": severity,
            "description": description,
            "event_id": normalized["event_id"],
            "source": normalized["source"],
            "observed_at": normalized["observed_at"],
            "evidence_ref": normalized["evidence_ref"],
            "provenance": normalized["provenance"],
            "synthetic": normalized["provenance"] == "synthetic",
            "attributes": dict(attrs),
        }
    ]


def detect_events(events: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Detect findings across events, preserving deterministic input order."""
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for event in events:
        for finding in detect_event(event):
            if finding["finding_id"] in seen:
                continue
            seen.add(finding["finding_id"])
            findings.append(finding)
    return findings
