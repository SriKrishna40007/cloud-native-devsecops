#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
EVIDENCE_DIR="$ROOT/artifacts/a05-validation/$RUN_ID"
mkdir -p "$EVIDENCE_DIR"

TRIVY_BIN="$(command -v trivy || true)"
if [[ -z "$TRIVY_BIN" ]]; then
    echo "ERROR: Trivy is not available in PATH." >&2
    exit 2
fi

echo "===== A05 TOOL VERSIONS ====="
python --version
python -m pytest --version
python -m ruff --version
tofu version
"$TRIVY_BIN" --version

echo "===== OPENTOFU FORMAT ====="
tofu fmt -check -recursive infra/opentofu

echo "===== OPENTOFU INITIALIZATION AND VALIDATION ====="
cd "$ROOT/infra/opentofu/environments/local"
tofu init -backend=false -input=false -no-color
tofu validate -no-color

echo "===== OPENTOFU PLAN — NO APPLY ====="
PLAN_FILE="$EVIDENCE_DIR/local.tfplan"
PLAN_JSON="$EVIDENCE_DIR/local-plan.json"
tofu plan -input=false -refresh=false -no-color \
    -var-file=terraform.tfvars.example \
    -out="$PLAN_FILE"

echo "===== CONVERT PLAN TO JSON ====="
tofu show -json "$PLAN_FILE" > "$PLAN_JSON"

cd "$ROOT"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

echo "===== A05 PLAN RISK ANALYSIS ====="
python scripts/analyze_plan.py \
    --plan "$PLAN_JSON" \
    --output "$EVIDENCE_DIR/local-plan-risk.json"

echo "===== PYTEST ====="
python -m pytest -q

echo "===== RUFF LINT ====="
python -m ruff check .

echo "===== RUFF FORMAT CHECK ====="
python -m ruff format --check .

echo "===== TRIVY BASELINE SCAN ====="
BASELINE_REPORT="$EVIDENCE_DIR/trivy-baseline.json"
TRIVY_BIN="$TRIVY_BIN" bash scripts/scan_iac.sh "$BASELINE_REPORT"

echo "===== TRIVY INTENTIONALLY INSECURE FIXTURE SCAN ====="
FIXTURE_REPORT="$EVIDENCE_DIR/trivy-insecure-fixture.json"
"$TRIVY_BIN" config \
    --disable-telemetry \
    --format json \
    --output "$FIXTURE_REPORT" \
    tests/fixtures/a05/iac

echo "===== VERIFY TRIVY FINDINGS ====="
A05_BASELINE_REPORT="$BASELINE_REPORT" \
A05_FIXTURE_REPORT="$FIXTURE_REPORT" \
python - <<'PY'
import os
from pathlib import Path

from devsecops.iac_scanner import parse_trivy_report

baseline_path = Path(os.environ["A05_BASELINE_REPORT"])
fixture_path = Path(os.environ["A05_FIXTURE_REPORT"])

baseline_findings = parse_trivy_report(
    __import__("json").loads(baseline_path.read_text(encoding="utf-8"))
)
fixture_findings = parse_trivy_report(
    __import__("json").loads(fixture_path.read_text(encoding="utf-8"))
)

if baseline_findings:
    raise SystemExit(
        f"Expected a clean baseline, found {len(baseline_findings)} finding(s)."
    )

ssh_findings = [
    finding
    for finding in fixture_findings
    if finding.resource == "aws_security_group.insecure_ssh"
    and finding.severity in {"CRITICAL", "HIGH"}
]

if not ssh_findings:
    raise SystemExit(
        "Expected HIGH or CRITICAL public SSH finding was not detected."
    )

print(f"Baseline findings: {len(baseline_findings)}")
print(f"Insecure fixture findings: {len(fixture_findings)}")
for finding in fixture_findings:
    print(
        f"{finding.severity}: {finding.rule_id} "
        f"{finding.resource} lines {finding.start_line}-{finding.end_line}"
    )
print("PASS: public SSH exposure detected in the insecure fixture.")
PY

echo "===== PATCH WHITESPACE CHECK ====="
git diff --check

echo "===== A05 VALIDATION COMPLETE ====="
echo "Evidence directory: $EVIDENCE_DIR"
