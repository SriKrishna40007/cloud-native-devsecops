#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "===== TOOL VERSIONS ====="
python --version
python -m pytest --version
python -m ruff --version
tofu version

echo "===== OPENTOFU FORMAT ====="
tofu fmt -check -recursive infra/opentofu

echo "===== LOCAL ROOT INITIALIZATION AND VALIDATION ====="
cd infra/opentofu/environments/local
tofu init -backend=false -input=false -no-color
tofu validate -no-color

echo "===== LOCAL EXAMPLE PLAN (NO APPLY) ====="
mkdir -p "$ROOT/artifacts/a04-validation"
tofu plan -input=false -refresh=false -no-color \
  -var-file=terraform.tfvars.example \
  -out="$ROOT/artifacts/a04-validation/local.tfplan"

cd "$ROOT"

echo "===== MODULE POSITIVE, NEGATIVE AND REGRESSION TESTS ====="
python -m pytest -q

echo "===== PYTHON LINT ====="
python -m ruff check .

echo "===== PYTHON FORMAT ====="
python -m ruff format --check .

echo "===== PATCH CHECK ====="
git diff --check

echo "===== A04 VALIDATION COMPLETE ====="
