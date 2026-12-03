# A09 — Audit Logging and Investigation

## Purpose

Define the local audit event format, safe event collection, integrity checks,
investigation workflow and retention limitations.

## Security-relevant events

Audit records should identify:
- Actor responsible for the action.
- Action or operation performed.
- Resource or target affected.
- Outcome of the operation.
- Correlation identifier for related activity.
- UTC timestamp with timezone information.
- Structured details restricted to safe, non-secret metadata.
- Unique event identifier.

Events should be sufficiently descriptive to support investigation without
recording passwords, access tokens, authorization headers, cookies, private
keys, raw credentials or unnecessary sensitive payloads.

## Collection and protection

The local audit logger writes structured JSON Lines records. It validates
required fields, redacts sensitive detail values recursively, writes records
with restrictive file permissions where supported, flushes data and requests
an operating-system sync after appending.

Concurrent-write tests exercise multiple logger instances and processes.
These tests demonstrate behaviour in the tested local environment; they do
not establish a guarantee for every filesystem or network-mounted volume.

## Integrity verification

Each event includes a previous-record hash and an event hash. Verification
checks record structure, required fields, timestamps, hash format, previous
hash linkage and event content.

The hash chain is tamper-evident, not tamper-proof. An attacker who can rewrite
the complete log and recompute every hash may be able to conceal modification.
The local implementation does not provide remote immutable storage, trusted
timestamping, digital signatures or an independently protected verification
key.

## Investigation procedure

1. Preserve a copy of the relevant audit file before investigation.
2. Run the logger's verification operation and record its result.
3. Identify the event or correlation ID associated with the incident.
4. Review events in timestamp order, including actor, action, resource and
   outcome.
5. Correlate related events using the correlation identifier.
6. Inspect safe structured details for relevant context.
7. If verification fails, record the failing line and reported reason.
8. Preserve the original evidence and document conclusions separately.
9. Do not repair or rewrite the original evidence during investigation.

Example local investigation:

```python
from pathlib import Path
from devsecops.audit import AuditLogger

logger = AuditLogger(Path("artifacts/audit/events.jsonl"))
result = logger.verify()

print({
    "valid": result.valid,
    "events_checked": result.events_checked,
    "error_line": result.error_line,
    "reason": result.reason,
})
```

The example verifies integrity. Investigation of event meaning requires
reviewing the retained JSONL records and correlating their identifiers.

## Retention and limitations

The local logger does not implement a central retention service, automated
retention schedule, legal hold, remote archival, immutable object lock or
automated secure deletion. Retention periods must be selected by the system
owner according to operational, privacy and legal requirements.

Protect audit files and backups with access controls. Store investigation
copies separately from the original evidence and document their provenance.

## Acceptance mapping

- A09.1: Security-relevant event fields are defined.
- A09.2: Structured local event collection is implemented.
- A09.3: Sensitive values are redacted before persistence.
- A09.4: Required event fields and timezone-aware timestamps are validated.
- A09.5: Retained evidence can be verified and investigated using the procedure.
- A09.6: Retention and integrity limitations are documented.
