import json
from pathlib import Path

import pytest

from devsecops.detection import DetectionInputError, detect_event, detect_events

FIXTURES = Path(__file__).parent / "fixtures" / "a26"


def load_events(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_synthetic_positive_fixtures_trigger_expected_rules():
    events = load_events(FIXTURES / "synthetic" / "security-events.json")
    findings = detect_events(events)

    assert {item["rule_id"] for item in findings} == {
        "IAM_WILDCARD_PERMISSION",
        "NETWORK_ADMIN_INGRESS",
        "STORAGE_PUBLIC_ACCESS",
        "KUBERNETES_PRIVILEGED_WORKLOAD",
        "PROMETHEUS_TARGET_UNAVAILABLE",
        "HTTP_ERROR_RATE_HIGH",
        "CONFIGURATION_DRIFT",
    }
    assert all(item["provenance"] == "synthetic" for item in findings)
    assert all(item["synthetic"] is True for item in findings)
    assert all(item["evidence_ref"].startswith("fixture://") for item in findings)


def test_negative_fixtures_create_no_findings():
    events = load_events(FIXTURES / "negative" / "benign-events.json")
    assert detect_events(events) == []


@pytest.mark.parametrize(
    "change",
    [
        {"provenance": "unknown"},
        {"source": ""},
        {"evidence_ref": ""},
        {"observed_at": "not-a-date"},
        {"observed_at": "2026-11-29T10:00:00"},
    ],
)
def test_invalid_event_contract_is_rejected(change):
    event = {
        "event_id": "invalid-001",
        "event_type": "IAM_POLICY",
        "source": "test",
        "observed_at": "2026-11-29T10:00:00Z",
        "evidence_ref": "fixture://invalid",
        "provenance": "synthetic",
        "attributes": {},
    }
    event.update(change)
    with pytest.raises(DetectionInputError):
        detect_event(event)


def test_duplicate_event_findings_are_deduplicated():
    event = load_events(FIXTURES / "synthetic" / "security-events.json")[0]
    assert len(detect_events([event, event])) == 1


def test_unknown_event_type_is_a_negative_event():
    event = {
        "event_id": "unknown-001",
        "event_type": "UNSUPPORTED_EVENT",
        "source": "test",
        "observed_at": "2026-11-29T10:00:00Z",
        "evidence_ref": "fixture://unknown",
        "provenance": "local_observation",
        "attributes": {},
    }
    assert detect_event(event) == []


@pytest.mark.parametrize(
    ("event_type", "attributes", "expected_rule"),
    [
        (
            "STORAGE_POLICY",
            {"public_access": False, "encryption_enabled": False},
            "STORAGE_UNENCRYPTED",
        ),
        (
            "KUBERNETES_WORKLOAD",
            {"privileged": False, "desired_replicas": 3, "available_replicas": 1},
            "KUBERNETES_WORKLOAD_UNAVAILABLE",
        ),
    ],
)
def test_additional_detection_rules(event_type, attributes, expected_rule):
    event = {
        "event_id": f"additional-{expected_rule.lower()}",
        "event_type": event_type,
        "source": "local-test",
        "observed_at": "2026-11-29T10:00:00Z",
        "evidence_ref": "test://a26/additional",
        "provenance": "local_observation",
        "attributes": attributes,
    }

    findings = detect_event(event)

    assert len(findings) == 1
    assert findings[0]["rule_id"] == expected_rule
    assert findings[0]["provenance"] == "local_observation"
    assert findings[0]["synthetic"] is False


def test_external_alert_provenance_is_preserved():
    event = {
        "event_id": "external-iam-001",
        "event_type": "IAM_POLICY",
        "source": "external-monitor",
        "observed_at": "2026-11-29T10:00:00Z",
        "evidence_ref": "alert://provider/event-001",
        "provenance": "external_alert",
        "attributes": {"actions": ["*"], "resources": ["*"]},
    }

    finding = detect_event(event)[0]

    assert finding["provenance"] == "external_alert"
    assert finding["synthetic"] is False
    assert finding["evidence_ref"] == "alert://provider/event-001"
