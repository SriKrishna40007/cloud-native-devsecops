#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

EVIDENCE="validation-evidence/a25"
mkdir -p "$EVIDENCE"

source .venv/Scripts/activate

echo "A25: unit tests"
python -m pytest -q tests/test_a25_observability.py

echo "A25: lint and formatting"
ruff check platform/kubernetes/a25/app.py tests/test_a25_observability.py
ruff format --check platform/kubernetes/a25/app.py tests/test_a25_observability.py

echo "A25: Python compilation"
python -m py_compile platform/kubernetes/a25/app.py tests/test_a25_observability.py

echo "A25: Kustomize render"
kubectl kustomize platform/kubernetes/a25 > "$EVIDENCE/rendered-stack.yaml"

grep -q 'kind: Deployment' "$EVIDENCE/rendered-stack.yaml"
grep -q 'name: a25-prometheus' "$EVIDENCE/rendered-stack.yaml"
grep -q 'name: a25-grafana' "$EVIDENCE/rendered-stack.yaml"
grep -q 'name: a25-workload' "$EVIDENCE/rendered-stack.yaml"

cp platform/kubernetes/a25/prometheus/prometheus.yml "$EVIDENCE/"
cp platform/kubernetes/a25/prometheus/alert-rules.yml "$EVIDENCE/"
cp platform/kubernetes/a25/grafana/dashboards/a25-overview.json "$EVIDENCE/"

(
  cd "$EVIDENCE"
  sha256sum rendered-stack.yaml prometheus.yml alert-rules.yml a25-overview.json > SHA256SUMS
  sha256sum -c SHA256SUMS
)

echo "A25 STATIC VALIDATION: PASS"
echo "Evidence: $EVIDENCE"
