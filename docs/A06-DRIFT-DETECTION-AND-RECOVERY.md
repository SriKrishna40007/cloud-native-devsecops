# A06 — Drift Detection and Remediation

## 1. Objective

A06 implements a local configuration-drift analysis and reviewed
remediation workflow.

The workflow captures an expected configuration baseline, compares an
observed configuration, identifies and classifies differences, generates
a recommendation-only remediation plan, records explicit approval and
demonstrates recovery against a separate simulated snapshot.

A06 does not provision, modify or repair real cloud infrastructure.

## 2. Architecture

The workflow consists of six capabilities:

| Gate | Capability | Implementation |
|---|---|---|
| A06.1 | Capture expected and observed configuration | `drift_manager.py`, `capture_snapshot.py` |
| A06.2 | Identify configuration drift | `compare_snapshots`, `detect_drift.py` |
| A06.3 | Classify security and operational impact | `classify_drift_report` |
| A06.4 | Generate proposed remediation | `remediation.py`, `propose_remediation.py` |
| A06.5 | Require explicit human review and approval | `approval.py`, `approve_remediation.py` |
| A06.6 | Simulate recovery and verify the result | `recovery.py`, `simulate_recovery.py` |

### Data flow

1. OpenTofu planned values provide the local expected configuration.
2. Snapshot comparison identifies missing, added and changed attributes.
3. Contract-specific rules classify severity and impact.
4. The remediation planner creates a recommendation-only plan.
5. An explicit reviewer acknowledgement creates an approval record.
6. The recovery simulator applies approved changes to a copy of the observed snapshot.
7. The recovered snapshot is compared with the expected baseline.

## 3. Snapshot model

Snapshots use schema version 1 and contain:

- `snapshot_type`: expected or observed.
- `captured_at`: capture timestamp.
- `contracts`: configuration contract values and resource provenance.
- `provenance`: source and observation-mode metadata.

The expected baseline is derived from OpenTofu planned values.
The A06 local environment uses `terraform_data` security contracts.

The observed drift fixture is a controlled test fixture. It is not a
live cloud observation.

Arrays are compared as complete values. Object attributes are compared
recursively. Contract-level differences are reported separately.

## 4. Drift classification

Findings are classified using contract-specific rules.

Severity levels:

- CRITICAL
- HIGH
- MEDIUM
- LOW

Impact domains:

- security
- operational
- both

The classification covers identity, network and storage security
contracts, including MFA, privilege scope, public ingress, default-deny
controls, public storage access, encryption, TLS, audit logging,
versioning and retention.

Classification is rule-based. It does not claim that a cloud provider
has enforced or observed these controls.

## 5. Remediation proposal

The remediation planner:

- Accepts classified drift reports.
- Restricts changes to supported contracts and paths.
- Preserves expected and observed values.
- Records severity, impact, rationale and recommended action.
- Requires explicit approval for every proposed change.
- Marks potentially destructive changes for additional review.
- Records the exact source-report SHA-256.
- Sets status to `PROPOSED_NOT_EXECUTED`.

The planner never executes remediation.

## 6. Approval gate

The approval workflow validates the proposed plan before recording
approval.

Required controls include:

- Supported plan schema and status.
- Valid source-report SHA-256.
- Supported contract and remediation path.
- Explicit approval requirement for every change.
- Reviewer identity.
- Exact acknowledgement phrase.
- Additional destructive-risk acknowledgement when applicable.
- SHA-256 binding to the exact plan content.

The approval record is marked:

`APPROVED_FOR_SIMULATION_ONLY`

Approval is limited to the local recovery demonstration. It does not
authorize real infrastructure changes.

## 7. Simulated recovery

The recovery simulator:

- Validates the approval record and embedded plan.
- Verifies the plan hash and reviewer acknowledgement.
- Rejects unsupported paths and mismatched observed values.
- Rejects stale approvals when the observed value has changed.
- Applies approved changes only to a deep copy of the observed snapshot.
- Preserves the original input snapshots.
- Produces a separate recovered snapshot and verification report.

The verification report records residual drift, recovery status,
reviewer, plan ID and simulation-only execution flags.

A successful demonstration requires zero residual drift.

## 8. CLI usage

Run commands from the repository root with the project virtual
environment activated.

### Capture expected snapshot

    python scripts/capture_snapshot.py \
      --plan artifacts/a06-discovery/a06-baseline.json \
      --output artifacts/a06-discovery/expected-snapshot.json

### Detect and classify drift

    python scripts/detect_drift.py \
      --expected artifacts/a06-discovery/expected-snapshot.json \
      --observed artifacts/a06-discovery/observed-drifted.json \
      --output artifacts/a06-discovery/drift-findings-classified-report.json

### Generate a remediation proposal

    python scripts/propose_remediation.py \
      --report artifacts/a06-discovery/drift-findings-classified-report.json \
      --output artifacts/a06-discovery/a06-remediation-proposal.json

### Record explicit simulated approval

    python scripts/approve_remediation.py \
      --plan artifacts/a06-discovery/a06-remediation-proposal.json \
      --output artifacts/a06-discovery/a06-remediation-approved-simulation.json \
      --reviewer "REPLACE-WITH-REVIEWER" \
      --acknowledgement I_REVIEWED_THIS_PLAN_AND_APPROVE_SIMULATED_RECOVERY

For plans containing potentially destructive changes, also provide
`--acknowledge-destructive-risk` after reviewing the risk.

### Simulate recovery and verify

    python scripts/simulate_recovery.py \
      --approval artifacts/a06-discovery/a06-remediation-approved-simulation.json \
      --expected artifacts/a06-discovery/expected-snapshot.json \
      --observed artifacts/a06-discovery/observed-drifted.json \
      --recovered-output artifacts/a06-discovery/a06-recovered-simulation.json \
      --verification-output artifacts/a06-discovery/a06-recovery-verification.json

Output files are created exclusively. Existing files are not overwritten.

## 9. Evidence

A06 evidence is retained under:

`artifacts/a06-discovery/`

Key evidence includes:

- `a06-baseline.tfplan`
- `a06-baseline.json`
- `expected-snapshot.json`
- `observed-clean.json`
- `observed-drifted.json`
- `drift-clean-report.json`
- `drift-findings-report.json`
- `drift-clean-classified-report.json`
- `drift-findings-classified-report.json`
- `a06-remediation-proposal.json`
- `a06-remediation-approved-simulation.json`
- `a06-recovered-simulation.json`
- `a06-recovery-verification.json`

Generated evidence is local and is not automatically committed.

## 10. Validation results

The completed local validation demonstrated:

- Four controlled security drift findings.
- Four proposed remediation changes.
- Explicit simulated approval.
- Approval hash verification.
- Zero residual drift after simulated recovery.
- Original observed snapshot preservation.
- No infrastructure modification.
- No remediation execution.

The focused A06 test suite passed 75 tests.

The full Project A test suite passed 137 tests.
Ruff lint and formatting checks passed.

## 11. Security boundaries and limitations

- No AWS or Azure account is required.
- No cloud credentials are used by the A06 simulation.
- No `tofu apply` is performed.
- No real cloud resources are inspected or modified.
- `terraform_data` contracts are local configuration models, not
  provider-managed infrastructure.
- The controlled observed snapshot is not a live infrastructure
  observation.
- Approval authorizes simulation only.
- Recovery modifies a local copy of a snapshot, not infrastructure.
- Zero residual drift proves equality of the simulated recovered
  configuration to the expected snapshot; it does not prove production
  cloud recovery.

Actual provider drift detection and remediation require a separately
approved provider integration, authenticated observation, provider
specific validation and production safety controls.
