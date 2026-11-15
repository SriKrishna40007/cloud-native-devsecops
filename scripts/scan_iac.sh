#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -n "${TRIVY_BIN:-}" ]]; then
    SCANNER="$TRIVY_BIN"
elif command -v trivy >/dev/null 2>&1; then
    SCANNER="$(command -v trivy)"
elif [[ -f "$ROOT/artifacts/tools/trivy/trivy.exe" ]]; then
    SCANNER="$ROOT/artifacts/tools/trivy/trivy.exe"
else
    echo "ERROR: Trivy not found. Set TRIVY_BIN or install Trivy." >&2
    exit 2
fi

OUTPUT="${1:-artifacts/a05-validation/trivy-source.json}"
mkdir -p "$(dirname "$OUTPUT")"

echo "Trivy executable: $SCANNER"
echo "IaC target: infra/opentofu"
echo "JSON report: $OUTPUT"

"$SCANNER" config \
    --disable-telemetry \
    --format json \
    --output "$OUTPUT" \
    infra/opentofu

echo "Trivy source scan completed."
echo "Report saved to: $OUTPUT"
