# A24 — GitOps and Reproducible Deployment

## 1. Objective

A24 demonstrates declarative workload configuration, Helm packaging,
Argo CD reconciliation, controlled rollback, and repeatable local deployment.

The implementation is local-first. It does not require a cloud account,
paid service, public Git hosting, or externally exposed Kubernetes service.

## 2. Architecture

- Kubernetes: local kind cluster.
- Workload namespace: `devsecops-a24-gitops`.
- GitOps controller: Argo CD v3.6.3.
- Package manager: Helm v3.22.1.
- Workload chart: `platform/helm/a24-gitops-workload`.
- Argo CD Application: `platform/gitops/a24/application.yaml`.
- Local Git transport: Git daemon on TCP port 9418.
- Repository URL: `git://host.docker.internal:9418/a24.git`.
- Workload image: `career-projects/devsecops:a13-alpine-hardened`.
- Application service: internal ClusterIP on port 8080.

The application is intentionally isolated from the A17 recovery workload.

## 3. Prerequisites

Install or prepare the following on the Windows host:

- Docker Desktop with a running local Kubernetes kind cluster.
- kubectl compatible with the cluster.
- kind.
- Git for Windows (Git Bash).
- Helm v3.22.1.
- A locally built image named
  `career-projects/devsecops:a13-alpine-hardened`.

Confirm the local image exists:

```bash
docker image inspect career-projects/devsecops:a13-alpine-hardened

### 2. Create the A24 validation script

This script is designed to fail fast if any required check fails. It creates a new timestamped evidence directory and does not alter Kubernetes resources.

```bash
cat > scripts/validate_a24.sh <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHART_DIR="$ROOT_DIR/platform/helm/a24-gitops-workload"
APP_FILE="$ROOT_DIR/platform/gitops/a24/application.yaml"
NAMESPACE="devsecops-a24-gitops"
APP_NAME="a24-gitops"
DEPLOYMENT="a24-gitops-workload"
EXPECTED_VERSION="1.0.0"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
EVIDENCE_DIR="$ROOT_DIR/validation-evidence/a24/run-$TIMESTAMP"

mkdir -p "$EVIDENCE_DIR"
exec > >(tee "$EVIDENCE_DIR/validation.log") 2>&1

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

pass() {
  echo "PASS: $*"
}

assert_equal() {
  local actual="$1"
  local expected="$2"
  local description="$3"

  if [[ "$actual" != "$expected" ]]; then
    fail "$description (expected '$expected', got '$actual')"
  fi

  pass "$description"
}

echo "A24 validation started: $(date -Iseconds)"
echo "Repository: $ROOT_DIR"
echo "Evidence: $EVIDENCE_DIR"

cd "$ROOT_DIR"

echo
echo "=== Required local tools ==="
command -v helm >/dev/null || fail "helm is not installed"
command -v kubectl >/dev/null || fail "kubectl is not installed"
command -v git >/dev/null || fail "git is not installed"

helm version --short
kubectl config current-context
kubectl version --client

echo
echo "=== Required A24 files ==="
test -f "$CHART_DIR/Chart.yaml" || fail "Helm Chart.yaml missing"
test -f "$CHART_DIR/values.yaml" || fail "Helm values.yaml missing"
test -f "$APP_FILE" || fail "Argo CD Application manifest missing"
pass "A24 chart and Application files exist"

echo
echo "=== Helm lint and render ==="
helm lint "$CHART_DIR"
helm template "$APP_NAME" "$CHART_DIR" \
  --namespace "$NAMESPACE" >/dev/null
pass "Helm chart lint and render succeeded"

echo
echo "=== Argo CD Application ==="
kubectl get application "$APP_NAME" -n argocd
APP_SYNC="$(kubectl get application "$APP_NAME" -n argocd \
  -o jsonpath='{.status.sync.status}')"
APP_HEALTH="$(kubectl get application "$APP_NAME" -n argocd \
  -o jsonpath='{.status.health.status}')"
APP_REVISION="$(kubectl get application "$APP_NAME" -n argocd \
  -o jsonpath='{.status.sync.revision}')"

assert_equal "$APP_SYNC" "Synced" "Argo CD sync status"
assert_equal "$APP_HEALTH" "Healthy" "Argo CD health status"
test -n "$APP_REVISION" || fail "Argo CD revision is empty"
echo "Argo CD revision: $APP_REVISION"

echo
echo "=== Managed Kubernetes resources ==="
kubectl get deployment,service,configmap -n "$NAMESPACE"

DESIRED="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.spec.replicas}')"
READY="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.status.readyReplicas}')"
AVAILABLE="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.status.availableReplicas}')"

assert_equal "$DESIRED" "2" "Deployment desired replicas"
assert_equal "$READY" "2" "Deployment ready replicas"
assert_equal "$AVAILABLE" "2" "Deployment available replicas"

SERVICE_TYPE="$(kubectl get service "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.spec.type}')"
assert_equal "$SERVICE_TYPE" "ClusterIP" "Service remains internal ClusterIP"

echo
echo "=== Workload security configuration ==="
RUN_AS_NON_ROOT="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.spec.template.spec.securityContext.runAsNonRoot}')"
RUN_AS_USER="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.spec.template.spec.securityContext.runAsUser}')"
SECCOMP="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.spec.template.spec.securityContext.seccompProfile.type}')"
NO_TOKEN="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.spec.template.spec.automountServiceAccountToken}')"
NO_PRIV_ESC="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation}')"
READ_ONLY_FS="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem}')"
DROP_CAPS="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
  -o jsonpath='{.spec.template.spec.containers[0].securityContext.capabilities.drop[0]}')"

assert_equal "$RUN_AS_NON_ROOT" "true" "Non-root enforcement"
assert_equal "$RUN_AS_USER" "10001" "Runtime UID"
assert_equal "$SECCOMP" "RuntimeDefault" "Seccomp profile"
assert_equal "$NO_TOKEN" "false" "Service account token automount disabled"
assert_equal "$NO_PRIV_ESC" "false" "Privilege escalation disabled"
assert_equal "$READ_ONLY_FS" "true" "Read-only root filesystem"
assert_equal "$DROP_CAPS" "ALL" "All Linux capabilities dropped"

echo
echo "=== Runtime health and version ==="
HEALTH_OUTPUT="$(kubectl exec -n "$NAMESPACE" \
  "deployment/$DEPLOYMENT" -- \
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/healthz').read().decode())")"
READY_OUTPUT="$(kubectl exec -n "$NAMESPACE" \
  "deployment/$DEPLOYMENT" -- \
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/readyz').read().decode())")"
VERSION_OUTPUT="$(kubectl exec -n "$NAMESPACE" \
  "deployment/$DEPLOYMENT" -- \
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/version').read().decode())")"

echo "$HEALTH_OUTPUT"
echo "$READY_OUTPUT"
echo "$VERSION_OUTPUT"

grep -q '"status": "healthy"' <<<"$HEALTH_OUTPUT" \
  || fail "Health endpoint did not report healthy"
grep -q '"status": "ready"' <<<"$READY_OUTPUT" \
  || fail "Readiness endpoint did not report ready"
grep -q "\"version\": \"$EXPECTED_VERSION\"" <<<"$VERSION_OUTPUT" \
  || fail "Runtime version is not $EXPECTED_VERSION"

pass "Runtime endpoints and baseline version verified"

echo
echo "=== GitOps source connectivity ==="
REPO_URL="git://host.docker.internal:9418/a24.git"
REMOTE_REFS="$(kubectl exec -n argocd deploy/argocd-repo-server -- \
  git ls-remote "$REPO_URL")" \
  || fail "Argo CD repo-server cannot reach the local Git source"

grep -q 'refs/heads/main' <<<"$REMOTE_REFS" \
  || fail "Local Git source does not expose main"
echo "$REMOTE_REFS"
pass "Argo CD repo-server can read the local Git source"

echo
echo "=== Final state ==="
kubectl get application "$APP_NAME" -n argocd
kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE"

echo
echo "A24 VALIDATION: PASS"
echo "Evidence log: $EVIDENCE_DIR/validation.log"
