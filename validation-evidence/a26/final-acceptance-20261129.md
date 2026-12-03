# A26 — Detection and Investigation Acceptance

Date: 29 November 2026
Status: ACCEPTED

## Accepted scope

- A26.1: Infrastructure and workload threat scenarios defined.
- A26.2: Nine deterministic detection rules implemented.
- A26.3: Positive and negative event fixtures validated.
- A26.4: Investigation grouping, timeline, triage and recommendations implemented.
- A26.5: Investigation audit records retained and hash-chain verified.
- A26.6: Synthetic, local-observation and external-alert provenance distinguished.

## Validation results

- Focused A26 tests: 16 passed.
- Full Project A test suite: 407 passed.
- Ruff lint: passed.
- Ruff formatting: 57 files passed.
- Python compile check: passed.
- Git whitespace check: passed.
- Audit verification: valid; 2 events checked.
- Synthetic fixture: classification synthetic; 7 findings.
- Benign fixture: classification synthetic; 0 findings.

## Evidence and limitations

- Detection documentation: docs/A26-DETECTION-AND-INVESTIGATION.md
- Synthetic fixture output: validation-evidence/a26/synthetic-findings.json
- Benign fixture output: validation-evidence/a26/negative-findings.json
- Audit evidence: validation-evidence/a26/synthetic-audit.jsonl

Synthetic fixture events are not real environment alerts. Event provenance is
producer-declared and is not cryptographic proof. Drift detection consumes a
classified signal rather than independently comparing snapshots. Investigation
grouping does not establish a confirmed root cause. Remediation recommendations
are advisory; no automatic infrastructure changes are performed. The audit
hash chain is tamper-evident, not tamper-proof, and no remote immutable store
is configured.

## Acceptance decision

All six A26 acceptance gates are supported by implementation, tests,
documentation and retained evidence. A26 is formally accepted and GREEN.

No intermediate commit, push, tag or release was created. The consolidated
Git release remains deferred until final programme acceptance.
