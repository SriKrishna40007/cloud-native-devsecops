# A26 — Detection and Investigation

## Objective

Provide deterministic security-event detection, investigation records, triage guidance,
remediation recommendations, and locally verifiable audit evidence. The implementation
reuses the existing Project A audit subsystem and does not make infrastructure changes.

## Architecture

1. Event sources provide normalized JSON events.
2. The detection layer validates event identity, source, timestamp, evidence reference,
   provenance, and attributes.
3. Deterministic rules evaluate supported event types.
4. Findings retain their source event, observation time, evidence reference, and provenance.
5. The investigation layer groups findings by source and builds an ordered evidence timeline.
6. Triage guidance and recommendation-only response actions are generated.
7. Optional audit recording uses the existing local hash-chained `AuditLogger`.

## Event contract

Each event contains:

| Field | Purpose |
|---|---|
| `event_id` | Stable identifier for the source event |
| `event_type` | Normalized event category |
| `source` | System or fixture that produced the event |
| `observed_at` | ISO-8601 timestamp including timezone |
| `evidence_ref` | Reference to the supporting evidence |
| `provenance` | `synthetic`, `local_observation`, or `external_alert` |
| `attributes` | Event-specific structured values |

Naive timestamps, missing required fields, empty identifiers, unsupported provenance,
and non-mapping attributes are rejected.

## Detection catalogue

| Rule | Trigger | Default severity |
|---|---|---|
| `IAM_WILDCARD_PERMISSION` | Wildcard action or resource | HIGH |
| `NETWORK_ADMIN_INGRESS` | Public source range with administrative port or flag | CRITICAL |
| `STORAGE_PUBLIC_ACCESS` | Public access enabled | CRITICAL |
| `STORAGE_UNENCRYPTED` | Encryption explicitly disabled | HIGH |
| `KUBERNETES_PRIVILEGED_WORKLOAD` | Privileged workload | CRITICAL |
| `KUBERNETES_WORKLOAD_UNAVAILABLE` | Available replicas below desired replicas | HIGH |
| `PROMETHEUS_TARGET_UNAVAILABLE` | Target reports `up=false` | HIGH |
| `HTTP_ERROR_RATE_HIGH` | HTTP 5xx ratio exceeds event threshold | MEDIUM |
| `CONFIGURATION_DRIFT` | Drift explicitly reported | MEDIUM |

The rules are deterministic and intentionally narrow. They do not replace the existing
security-pattern evaluators or A06 drift classification. The configuration-drift event
consumes a previously classified drift signal; it does not independently compare snapshots.

## Provenance and evidence integrity

- `synthetic` identifies test fixtures and simulated events.
- `local_observation` identifies events observed by a local environment.
- `external_alert` identifies alerts supplied by an external monitoring source.
- Provenance is retained in each finding and investigation timeline.
- The CLI classification is derived from the input event set, including when no finding
  is produced.
- Fixture evidence references are labelled `fixture://` and are not real environment alerts.

A provenance label is a declaration supplied by the event producer. It is not cryptographic
proof of origin. Production integrations must authenticate and validate their sources.

## Investigation and triage

Findings are grouped by source into investigation records. Each record contains:
- Stable finding references.
- A chronological evidence timeline.
- Highest severity within the source group.
- Severity-based triage guidance.
- Rule-specific remediation recommendations.

The current grouping is source-based, not a claim that all findings from one source share
a confirmed common root cause. Investigators must validate scope, impact, and relationships.

## Remediation and audit

Recommendations are advisory. The A26 implementation does not:
- Change IAM permissions.
- Modify network policies or firewall rules.
- Change storage access or encryption.
- Patch or restart Kubernetes workloads.
- Change Prometheus or application configuration.
- Execute drift remediation.

Optional audit recording calls `AuditLogger.append()` and preserves the existing audit
subsystem's validation, redaction, and hash-chain behavior. The hash chain is tamper-evident,
not tamper-proof; it is not a remote immutable log or protected backup.

## CLI

Run detection against an event-array JSON file:

```bash
.venv/Scripts/python.exe scripts/detect_security_events.py \
  tests/fixtures/a26/synthetic/security-events.json \
  --output validation-evidence/a26/synthetic-findings.json \
  --audit-log validation-evidence/a26/synthetic-audit.jsonl
