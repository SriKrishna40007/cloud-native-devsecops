import json
from pathlib import Path

import pytest

from devsecops.audit import AuditLogger
from devsecops.detection import detect_events
from devsecops.investigation import build_investigation, record_investigation

FIXTURE = Path(__file__).parent / "fixtures" / "a26" / "synthetic" / "security-events.json"


def test_investigation_groups_findings_and_preserves_timeline():
    events = json.loads(FIXTURE.read_text(encoding="utf-8"))
    findings = detect_events(events)
    result = build_investigation(findings)

    assert result["finding_count"] == 7
    assert result["incident_count"] == 7
    for incident in result["incidents"]:
        assert incident["timeline"]
        assert incident["recommendations"]
        assert incident["triage"]
        timestamps = [item["observed_at"] for item in incident["timeline"]]
        assert timestamps == sorted(timestamps)


def test_investigation_rejects_incomplete_findings():
    with pytest.raises(ValueError, match="missing required"):
        build_investigation([{"finding_id": "incomplete"}])


def test_investigation_is_written_to_hash_chained_audit_log(tmp_path):
    findings = detect_events(json.loads(FIXTURE.read_text(encoding="utf-8")))
    investigation = build_investigation(findings)
    logger = AuditLogger(tmp_path / "a26-audit.jsonl")

    record_investigation(logger, investigation)

    verification = logger.verify()
    assert verification.valid
    assert verification.events_checked == 1


def test_investigation_does_not_accept_logger_without_append():
    with pytest.raises(TypeError, match="append"):
        record_investigation(object(), {"incident_count": 0, "finding_count": 0, "incidents": []})
