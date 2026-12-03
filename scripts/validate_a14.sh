#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EVIDENCE="$ROOT/validation-evidence/a14"
APP_NS="devsecops-a14-app"
OBSERVER_NS="devsecops-a14-observer"
OBSERVER="system:serviceaccount:${OBSERVER_NS}:a14-observer"
WORKLOAD="system:serviceaccount:${APP_NS}:a14-workload"
DEPLOYMENT="a14-hardened-workload"

mkdir -p "$EVIDENCE"
cd "$ROOT"

echo "A14 Kubernetes RBAC and workload validation"
kubectl apply -k platform/kubernetes/a14/base \
  | tee "$EVIDENCE/apply.log"

kubectl rollout status "deployment/$DEPLOYMENT" \
  -n "$APP_NS" --timeout=120s \
  | tee "$EVIDENCE/rollout.log"

POD="$(kubectl get pods -n "$APP_NS" \
  -l app.kubernetes.io/name="$DEPLOYMENT" \
  -o jsonpath='{.items[0].metadata.name}')"

if [[ -z "$POD" ]]; then
  echo "FAIL: workload pod not found" >&2
  exit 1
fi

check_access() {
  local identity="$1"
  local verb="$2"
  local resource="$3"
  local namespace="$4"
  local expected="$5"
  local actual

  actual="$(kubectl auth can-i "$verb" "$resource" \
    --as="$identity" -n "$namespace" 2>/dev/null || true)"

  printf '%s %s %s namespace=%s expected=%s actual=%s\n' \
    "$identity" "$verb" "$resource" "$namespace" "$expected" "$actual" \
    | tee -a "$EVIDENCE/rbac-results.txt"

  [[ "$actual" == "$expected" ]]
}

: > "$EVIDENCE/rbac-results.txt"

check_access "$OBSERVER" get pods "$APP_NS" yes
check_access "$OBSERVER" list pods "$APP_NS" yes
check_access "$OBSERVER" get services "$APP_NS" yes
check_access "$OBSERVER" list namespaces "" yes

check_access "$OBSERVER" get pods "$OBSERVER_NS" no
check_access "$OBSERVER" get secrets "$APP_NS" no
check_access "$OBSERVER" list secrets "$APP_NS" no
check_access "$OBSERVER" create pods "$APP_NS" no
check_access "$OBSERVER" delete pods "$APP_NS" no
check_access "$OBSERVER" get nodes "" no

check_access "$WORKLOAD" get pods "$APP_NS" no
check_access "$WORKLOAD" get secrets "$APP_NS" no
check_access "$WORKLOAD" create pods "$APP_NS" no

echo "===== WORKLOAD IDENTITY ====="
kubectl exec -n "$APP_NS" "$POD" -- \
  python -c "import os; print('UID:',os.getuid()); print('GID:',os.getgid())" \
  | tee "$EVIDENCE/workload-identity.txt"

echo "===== WORKLOAD SECURITY STATUS ====="
kubectl exec -n "$APP_NS" "$POD" -- \
  python -c "p=open('/proc/self/status').read().splitlines(); print('\n'.join(x for x in p if x.startswith(('CapEff:','NoNewPrivs:','Seccomp:'))))" \
  | tee "$EVIDENCE/workload-security-status.txt"

echo "===== FILESYSTEM AND TOKEN TESTS ====="
kubectl exec -n "$APP_NS" "$POD" -- \
  python -c "from pathlib import Path; p=Path('/tmp/a14-write-test'); p.write_text('ok'); assert p.read_text()=='ok'; assert not Path('/var/run/secrets/kubernetes.io/serviceaccount/token').exists(); print('tmp writable; service-account token absent')" \
  | tee "$EVIDENCE/filesystem-tests.txt"

if kubectl exec -n "$APP_NS" "$POD" -- \
  python -c "open('/app/a14-write-test','w').write('unexpected')" \
  > "$EVIDENCE/read-only-write-attempt.txt" 2>&1; then
  echo "FAIL: application filesystem unexpectedly writable" >&2
  exit 1
else
  echo "PASS: application filesystem is read-only" \
    | tee -a "$EVIDENCE/filesystem-tests.txt"
fi

kubectl get deployment,pods,serviceaccounts,roles,rolebindings \
  -n "$APP_NS" -o wide > "$EVIDENCE/app-resources.txt"

kubectl get clusterroles,clusterrolebindings \
  -o yaml > "$EVIDENCE/cluster-rbac-snapshot.yaml"

kubectl get namespaces "$APP_NS" "$OBSERVER_NS" \
  --show-labels > "$EVIDENCE/namespace-security-labels.txt"

echo "A14 LIVE VALIDATION: PASS" | tee "$EVIDENCE/result.txt"
