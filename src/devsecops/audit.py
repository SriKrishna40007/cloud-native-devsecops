"""Structured, hash-chained local audit logging."""

import hashlib
import json
import os
import re
import threading
import uuid
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SENSITIVE_KEY = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|authorization|access[_-]?key|auth[_-]?header|cookie|session[_-]?id|refresh[_-]?token|client[_-]?secret)",
    re.IGNORECASE,
)
_GENESIS_HASH = "0" * 64


_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}


def _path_lock(path: Path) -> threading.Lock:
    """Return a shared thread lock for each resolved audit-log path."""
    key = os.path.normcase(str(path.resolve()))
    with _LOCKS_GUARD:
        return _PATH_LOCKS.setdefault(key, threading.Lock())


@contextmanager
def _file_lock(path: Path):
    """Serialize audit writers across processes."""
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)

    with lock_path.open("a+b") as stream:
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            stream.write(b"\\0")
            stream.flush()
        stream.seek(0)

        if os.name == "nt":
            import msvcrt

            msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


@dataclass(frozen=True)
class AuditEvent:
    """A normalized security-relevant audit event."""

    actor: str
    action: str
    resource: str
    outcome: str
    correlation_id: str
    details: Mapping[str, Any]
    event_id: str
    timestamp: str


@dataclass(frozen=True)
class AuditVerification:
    """Result of verifying an audit log hash chain."""

    valid: bool
    events_checked: int
    error_line: int | None = None
    reason: str | None = None


def _redact(value: Any) -> Any:
    """Redact sensitive mapping values recursively."""
    if isinstance(value, Mapping):
        return {
            str(key): ("[REDACTED]" if _SENSITIVE_KEY.search(str(key)) else _redact(item))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"Unsupported audit detail type: {type(value).__name__}")


def _canonical_json(value: Mapping[str, Any]) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _event_hash(record: Mapping[str, Any]) -> str:
    payload = {key: value for key, value in record.items() if key != "event_hash"}
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


class AuditLogger:
    """Append structured events to a local hash-chained JSONL file.

    The hash chain detects accidental or unauthorized record modification.
    It is not a substitute for remote immutable storage or protected backups.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = _path_lock(self.path)

    def append(
        self,
        *,
        actor: str,
        action: str,
        resource: str,
        outcome: str,
        correlation_id: str,
        details: Mapping[str, Any] | None = None,
    ) -> AuditEvent:
        """Validate, redact, and durably append one event."""
        fields = {
            "actor": actor,
            "action": action,
            "resource": resource,
            "outcome": outcome,
            "correlation_id": correlation_id,
        }
        for name, value in fields.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")

        if details is not None and not isinstance(details, Mapping):
            raise TypeError("details must be a mapping")

        safe_details = _redact(details or {})
        # Validate JSON compatibility before touching the audit file.
        _canonical_json(safe_details)

        event = AuditEvent(
            actor=actor,
            action=action,
            resource=resource,
            outcome=outcome,
            correlation_id=correlation_id,
            details=safe_details,
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(UTC).isoformat(),
        )

        with self._lock, _file_lock(self.path):
            verification = self.verify()
            if not verification.valid:
                raise ValueError(f"Refusing to append to invalid audit log: {verification.reason}")

            previous_hash = _GENESIS_HASH
            if self.path.exists() and self.path.stat().st_size:
                with self.path.open("r", encoding="utf-8") as stream:
                    for line in stream:
                        previous_hash = json.loads(line)["event_hash"]

            record = asdict(event)
            record["previous_hash"] = previous_hash
            record["event_hash"] = _event_hash(record)

            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(_canonical_json(record) + "\n")
                stream.flush()
                os.fsync(stream.fileno())

            try:
                self.path.chmod(0o600)
            except OSError:
                # Windows ACLs are managed separately from POSIX mode bits.
                pass

        return event

    def verify(self) -> AuditVerification:
        """Verify every record, its structure, and the complete hash chain."""
        if not self.path.exists():
            return AuditVerification(valid=True, events_checked=0)

        previous_hash = _GENESIS_HASH
        checked = 0

        try:
            with self.path.open("r", encoding="utf-8") as stream:
                for line_number, line in enumerate(stream, start=1):
                    try:
                        record = json.loads(line)
                        if not isinstance(record, dict):
                            raise ValueError("record must be a JSON object")

                        required_fields = {
                            "actor",
                            "action",
                            "resource",
                            "outcome",
                            "correlation_id",
                            "details",
                            "event_id",
                            "timestamp",
                            "previous_hash",
                            "event_hash",
                        }
                        missing_fields = required_fields.difference(record)
                        if missing_fields:
                            raise ValueError(
                                f"missing required fields: {', '.join(sorted(missing_fields))}"
                            )

                        for field in (
                            "actor",
                            "action",
                            "resource",
                            "outcome",
                            "correlation_id",
                            "event_id",
                            "timestamp",
                        ):
                            value = record[field]
                            if not isinstance(value, str) or not value.strip():
                                raise ValueError(f"{field} must be a non-empty string")

                        if not isinstance(record["details"], dict):
                            raise ValueError("details must be a JSON object")

                        try:
                            uuid.UUID(record["event_id"])
                            parsed_timestamp = datetime.fromisoformat(record["timestamp"])
                            if parsed_timestamp.tzinfo is None:
                                raise ValueError("timestamp must include a timezone")
                        except (ValueError, TypeError) as exc:
                            raise ValueError("invalid event ID or timestamp") from exc

                        for field in ("previous_hash", "event_hash"):
                            value = record[field]
                            if not isinstance(value, str) or not re.fullmatch(
                                r"[0-9a-f]{64}", value
                            ):
                                raise ValueError(f"{field} must be a SHA-256 hex digest")

                        if record.get("previous_hash") != previous_hash:
                            raise ValueError("previous hash does not match")
                        stored_hash = record.get("event_hash")
                        if not isinstance(stored_hash, str) or stored_hash != _event_hash(record):
                            raise ValueError("event hash does not match")
                        previous_hash = stored_hash
                        checked += 1
                    except (json.JSONDecodeError, TypeError, ValueError, KeyError) as exc:
                        return AuditVerification(
                            valid=False,
                            events_checked=checked,
                            error_line=line_number,
                            reason=str(exc),
                        )
        except (OSError, UnicodeError) as exc:
            return AuditVerification(
                valid=False,
                events_checked=checked,
                reason=f"unable to read audit log: {exc}",
            )

        return AuditVerification(valid=True, events_checked=checked)
