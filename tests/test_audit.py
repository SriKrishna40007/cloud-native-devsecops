import json

import pytest

from devsecops.audit import AuditLogger


def test_appends_structured_event_and_verifies_chain(tmp_path):
    logger = AuditLogger(tmp_path / "audit" / "events.jsonl")

    event = logger.append(
        actor="alice",
        action="policy.evaluate",
        resource="deployment/prod",
        outcome="denied",
        correlation_id="request-123",
        details={"policy": "least-privilege", "attempt": 1},
    )

    assert event.actor == "alice"
    assert event.action == "policy.evaluate"
    assert event.timestamp.endswith("+00:00")
    assert logger.verify().valid is True
    assert logger.verify().events_checked == 1


def test_appends_multiple_events_as_a_valid_chain(tmp_path):
    logger = AuditLogger(tmp_path / "events.jsonl")

    for index in range(3):
        logger.append(
            actor="system",
            action="security.scan",
            resource=f"workspace/{index}",
            outcome="completed",
            correlation_id=f"run-{index}",
        )

    result = logger.verify()
    assert result.valid is True
    assert result.events_checked == 3


def test_redacts_sensitive_detail_values_recursively(tmp_path):
    path = tmp_path / "events.jsonl"
    logger = AuditLogger(path)

    logger.append(
        actor="alice",
        action="auth.login",
        resource="service",
        outcome="success",
        correlation_id="request-1",
        details={
            "api_token": "do-not-store-this",
            "nested": {
                "password": "also-secret",
                "safe_label": "login",
            },
            "items": [{"authorization": "Bearer private-value"}],
        },
    )

    content = path.read_text(encoding="utf-8")
    assert "do-not-store-this" not in content
    assert "also-secret" not in content
    assert "Bearer private-value" not in content
    assert "[REDACTED]" in content
    assert logger.verify().valid is True


@pytest.mark.parametrize(
    "field",
    ["actor", "action", "resource", "outcome", "correlation_id"],
)
def test_rejects_empty_required_fields(tmp_path, field):
    logger = AuditLogger(tmp_path / "events.jsonl")
    values = {
        "actor": "alice",
        "action": "test",
        "resource": "service",
        "outcome": "success",
        "correlation_id": "request-1",
    }
    values[field] = " "

    with pytest.raises(ValueError, match=f"{field} must be a non-empty string"):
        logger.append(**values)


def test_rejects_non_mapping_details(tmp_path):
    logger = AuditLogger(tmp_path / "events.jsonl")

    with pytest.raises(TypeError, match="details must be a mapping"):
        logger.append(
            actor="alice",
            action="test",
            resource="service",
            outcome="success",
            correlation_id="request-1",
            details=["not", "a", "mapping"],
        )


def test_rejects_unsupported_detail_values_without_writing(tmp_path):
    path = tmp_path / "events.jsonl"
    logger = AuditLogger(path)

    with pytest.raises(TypeError, match="Unsupported audit detail type"):
        logger.append(
            actor="alice",
            action="test",
            resource="service",
            outcome="success",
            correlation_id="request-1",
            details={"unsupported": object()},
        )

    assert not path.exists()


def test_detects_modified_event_content(tmp_path):
    path = tmp_path / "events.jsonl"
    logger = AuditLogger(path)
    logger.append(
        actor="alice",
        action="policy.evaluate",
        resource="deployment",
        outcome="allowed",
        correlation_id="request-1",
        details={"policy": "baseline"},
    )

    record = json.loads(path.read_text(encoding="utf-8"))
    record["outcome"] = "denied"
    path.write_text(json.dumps(record) + "\n", encoding="utf-8")

    result = logger.verify()
    assert result.valid is False
    assert result.error_line == 1
    assert result.events_checked == 0


def test_detects_removed_or_reordered_chain_link(tmp_path):
    path = tmp_path / "events.jsonl"
    logger = AuditLogger(path)

    for index in range(2):
        logger.append(
            actor="system",
            action="scan",
            resource=f"target/{index}",
            outcome="completed",
            correlation_id=f"run-{index}",
        )

    records = path.read_text(encoding="utf-8").splitlines()
    path.write_text(records[1] + "\n", encoding="utf-8")

    result = logger.verify()
    assert result.valid is False
    assert result.error_line == 1


def test_refuses_to_append_after_detecting_tampering(tmp_path):
    path = tmp_path / "events.jsonl"
    logger = AuditLogger(path)
    logger.append(
        actor="alice",
        action="test",
        resource="service",
        outcome="success",
        correlation_id="request-1",
    )
    path.write_text('{"tampered": true}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="Refusing to append"):
        logger.append(
            actor="alice",
            action="test",
            resource="service",
            outcome="success",
            correlation_id="request-2",
        )


def test_empty_or_missing_log_verifies_as_valid(tmp_path):
    logger = AuditLogger(tmp_path / "not-created.jsonl")

    result = logger.verify()
    assert result.valid is True
    assert result.events_checked == 0


def test_detects_invalid_json_line(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("{invalid json}\n", encoding="utf-8")

    result = AuditLogger(path).verify()
    assert result.valid is False
    assert result.error_line == 1


def test_redacts_additional_credential_fields(tmp_path):
    path = tmp_path / "events.jsonl"
    logger = AuditLogger(path)

    logger.append(
        actor="alice",
        action="auth.login",
        resource="service",
        outcome="success",
        correlation_id="request-2",
        details={
            "access_key": "private-access-key",
            "auth_header": "private-auth-header",
            "cookie": "private-session-cookie",
        },
    )

    content = path.read_text(encoding="utf-8")
    assert "private-access-key" not in content
    assert "private-auth-header" not in content
    assert "private-session-cookie" not in content


def test_rejects_record_missing_required_event_fields(tmp_path):
    import hashlib

    path = tmp_path / "events.jsonl"
    logger = AuditLogger(path)
    logger.append(
        actor="alice",
        action="test",
        resource="service",
        outcome="success",
        correlation_id="request-3",
    )

    record = json.loads(path.read_text(encoding="utf-8"))
    del record["actor"]

    payload = {key: value for key, value in record.items() if key != "event_hash"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    record["event_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    path.write_text(json.dumps(record) + "\n", encoding="utf-8")

    result = logger.verify()
    assert result.valid is False


def test_concurrent_writes_from_separate_logger_instances(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    path = tmp_path / "events.jsonl"
    loggers = [AuditLogger(path), AuditLogger(path)]

    def write_event(index):
        logger = loggers[index % 2]
        logger.append(
            actor=f"worker-{index}",
            action="audit.concurrent-test",
            resource=f"task/{index}",
            outcome="completed",
            correlation_id=f"concurrent-{index}",
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(write_event, range(40)))

    result = loggers[0].verify()
    assert result.valid is True
    assert result.events_checked == 40
    assert len(path.read_text(encoding="utf-8").splitlines()) == 40


def test_concurrent_writes_from_separate_processes(tmp_path):
    import os
    import subprocess
    import sys
    from pathlib import Path

    path = tmp_path / "multi-process-events.jsonl"
    project_root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    src_path = str(project_root / "src")
    env["PYTHONPATH"] = os.pathsep.join(
        part for part in (src_path, env.get("PYTHONPATH", "")) if part
    )

    script = """
import sys
from devsecops.audit import AuditLogger

logger = AuditLogger(sys.argv[1])
worker = sys.argv[2]
for index in range(20):
    logger.append(
        actor=worker,
        action="audit.process-test",
        resource=f"task/{index}",
        outcome="completed",
        correlation_id=f"{worker}-{index}",
    )
"""

    processes = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(path), worker],
            cwd=project_root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for worker in ("process-a", "process-b")
    ]

    for process in processes:
        stdout, stderr = process.communicate(timeout=45)
        assert process.returncode == 0, f"stdout={stdout}\nstderr={stderr}"

    result = AuditLogger(path).verify()
    assert result.valid is True
    assert result.events_checked == 40
    assert len(path.read_text(encoding="utf-8").splitlines()) == 40


def test_investigates_retained_events_by_correlation_id(tmp_path):
    path = tmp_path / "audit" / "investigation.jsonl"
    logger = AuditLogger(path)

    logger.append(
        actor="alice",
        action="policy.evaluate",
        resource="deployment/prod",
        outcome="denied",
        correlation_id="incident-42",
        details={"policy": "production-access"},
    )
    logger.append(
        actor="system",
        action="security.alert",
        resource="deployment/prod",
        outcome="created",
        correlation_id="incident-42",
    )
    logger.append(
        actor="bob",
        action="policy.evaluate",
        resource="deployment/dev",
        outcome="allowed",
        correlation_id="unrelated-incident",
    )

    verification = logger.verify()
    assert verification.valid is True
    assert verification.events_checked == 3

    retained_events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    incident_events = [
        event for event in retained_events if event["correlation_id"] == "incident-42"
    ]

    assert len(incident_events) == 2
    assert [event["action"] for event in incident_events] == [
        "policy.evaluate",
        "security.alert",
    ]
    assert all(event["resource"] == "deployment/prod" for event in incident_events)
