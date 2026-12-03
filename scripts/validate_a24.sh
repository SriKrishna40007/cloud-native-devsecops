#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHART="$ROOT_DIR/platform/helm/a24-gitops-workload"
APP_FILE="$ROOT_DIR/platform/gitops/a24/application.yaml"
NAMESPACE="devsecops-a24-gitops"
APP="a24-gitops"
DEPLOYMENT="a24-gitops-workload"
REPO_URL="git://host.docker.internal:9418/a24.git"
EVIDENCE="$ROOT_DIR/validation-evidence/a24/run-$(date +%Y%m%d-%H%M%S)"

mkdir -p "$EVIDENCE"
exec > >(tee "$EVIDENCE/validation.log") 2>&1

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pass() {
    echo "PASS: $*"
}

assert_eq() {
    [[ "$1" == "$2" ]] || fail "$3: expected '$2', got '$1'"
    pass "$3"
}

cd "$ROOT_DIR"

echo "A24 validation: $(date -Iseconds)"
echo "Evidence directory: $EVIDENCE"

echo
echo "===== REQUIRED FILES AND TOOLS ====="
for tool in helm kubectl git; do
    command -v "$tool" >/dev/null || fail "$tool is missing"
done

test -f "$CHART/Chart.yaml" || fail "Chart.yaml missing"
test -f "$CHART/values.yaml" || fail "values.yaml missing"
test -f "$APP_FILE" || fail "Argo CD Application manifest missing"
pass "Required tools and A24 files exist"

echo
echo "===== HELM VALIDATION ====="
helm version --short | tee "$EVIDENCE/helm-version.txt"
helm lint "$CHART"
helm template "$APP" "$CHART" \
    --namespace "$NAMESPACE" > "$EVIDENCE/rendered-helm.yaml"
pass "Helm lint and rendering passed"

echo
echo "===== ARGO CD APPLICATION ====="
kubectl get application "$APP" -n argocd -o yaml \
    > "$EVIDENCE/argocd-application.yaml"

SYNC="$(kubectl get application "$APP" -n argocd \
    -o jsonpath='{.status.sync.status}')"
HEALTH="$(kubectl get application "$APP" -n argocd \
    -o jsonpath='{.status.health.status}')"
REVISION="$(kubectl get application "$APP" -n argocd \
    -o jsonpath='{.status.sync.revision}')"
SOURCE_URL="$(kubectl get application "$APP" -n argocd \
    -o jsonpath='{.spec.source.repoURL}')"
SOURCE_PATH="$(kubectl get application "$APP" -n argocd \
    -o jsonpath='{.spec.source.path}')"
TARGET_REVISION="$(kubectl get application "$APP" -n argocd \
    -o jsonpath='{.spec.source.targetRevision}')"
SELF_HEAL="$(kubectl get application "$APP" -n argocd \
    -o jsonpath='{.spec.syncPolicy.automated.selfHeal}')"
PRUNE="$(kubectl get application "$APP" -n argocd \
    -o jsonpath='{.spec.syncPolicy.automated.prune}')"

assert_eq "$SYNC" "Synced" "Argo CD sync"
assert_eq "$HEALTH" "Healthy" "Argo CD health"
assert_eq "$SOURCE_URL" "$REPO_URL" "Git source URL"
assert_eq "$SOURCE_PATH" "platform/helm/a24-gitops-workload" "Helm source path"
assert_eq "$TARGET_REVISION" "main" "Git target branch"
assert_eq "$SELF_HEAL" "true" "Automated self-healing"
assert_eq "$PRUNE" "true" "Automated pruning"

echo "Argo CD revision: $REVISION"

echo
echo "===== LOCAL GIT SOURCE CONNECTIVITY ====="
REMOTE_REFS="$(kubectl exec -n argocd deploy/argocd-repo-server -- \
    git ls-remote "$REPO_URL" refs/heads/main)" \
    || fail "Argo CD repo-server cannot access local Git source"

echo "$REMOTE_REFS" | tee "$EVIDENCE/local-git-refs.txt"
REMOTE_REVISION="$(awk 'NR==1 {print $1}' <<< "$REMOTE_REFS")"

test -n "$REMOTE_REVISION" || fail "Remote main revision is empty"
assert_eq "$REVISION" "$REMOTE_REVISION" "Argo CD revision matches local Git main"

echo
echo "===== DEPLOYMENT AND SERVICE ====="
kubectl get deployment,service,configmap -n "$NAMESPACE" \
    -o wide | tee "$EVIDENCE/workload-resources.txt"

DESIRED="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
    -o jsonpath='{.spec.replicas}')"
READY="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
    -o jsonpath='{.status.readyReplicas}')"
AVAILABLE="$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" \
    -o jsonpath='{.status.availableReplicas}')"
SERVICE_TYPE="$(kubectl get service "$DEPLOYMENT" -n "$NAMESPACE" \
    -o jsonpath='{.spec.type}')"

assert_eq "$DESIRED" "2" "Desired replicas"
assert_eq "$READY" "2" "Ready replicas"
assert_eq "$AVAILABLE" "2" "Available replicas"
assert_eq "$SERVICE_TYPE" "ClusterIP" "Internal service type"

kubectl rollout status deployment/"$DEPLOYMENT" \
    -n "$NAMESPACE" --timeout=60s

echo
echo "===== POD SECURITY SETTINGS ====="
POD="$(kubectl get pods -n "$NAMESPACE" \
    -l app.kubernetes.io/instance="$APP" \
    -o jsonpath='{.items[0].metadata.name}')"
test -n "$POD" || fail "No workload pod found"

kubectl get pods -n "$NAMESPACE" \
    -l app.kubernetes.io/instance="$APP" -o yaml \
    > "$EVIDENCE/workload-pods.yaml"

POD_UID="$(kubectl get pod "$POD" -n "$NAMESPACE" \
    -o jsonpath='{.spec.securityContext.runAsUser}')"
POD_GID="$(kubectl get pod "$POD" -n "$NAMESPACE" \
    -o jsonpath='{.spec.securityContext.runAsGroup}')"
NON_ROOT="$(kubectl get pod "$POD" -n "$NAMESPACE" \
    -o jsonpath='{.spec.securityContext.runAsNonRoot}')"
SECCOMP="$(kubectl get pod "$POD" -n "$NAMESPACE" \
    -o jsonpath='{.spec.securityContext.seccompProfile.type}')"
NO_TOKEN="$(kubectl get pod "$POD" -n "$NAMESPACE" \
    -o jsonpath='{.spec.automountServiceAccountToken}')"
NO_PRIV="$(kubectl get pod "$POD" -n "$NAMESPACE" \
    -o jsonpath='{.spec.containers[0].securityContext.allowPrivilegeEscalation}')"
READ_ONLY="$(kubectl get pod "$POD" -n "$NAMESPACE" \
    -o jsonpath='{.spec.containers[0].securityContext.readOnlyRootFilesystem}')"
DROP_CAPS="$(kubectl get pod "$POD" -n "$NAMESPACE" \
    -o jsonpath='{.spec.containers[0].securityContext.capabilities.drop[0]}')"

assert_eq "$POD_UID" "10001" "Runtime UID"
assert_eq "$POD_GID" "10001" "Runtime GID"
assert_eq "$NON_ROOT" "true" "Non-root enforcement"
assert_eq "$SECCOMP" "RuntimeDefault" "Seccomp profile"
assert_eq "$NO_TOKEN" "false" "Service account token automount disabled"
assert_eq "$NO_PRIV" "false" "Privilege escalation disabled"
assert_eq "$READ_ONLY" "true" "Read-only root filesystem"
assert_eq "$DROP_CAPS" "ALL" "All capabilities dropped"

echo
echo "===== APPLICATION ENDPOINTS ====="
for endpoint in healthz readyz version; do
    kubectl exec -n "$NAMESPACE" "deployment/$DEPLOYMENT" -- \
        python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/$endpoint', timeout=5).read().decode())" \
        | tee "$EVIDENCE/$endpoint.json"
done

grep -q '"status": "healthy"' "$EVIDENCE/healthz.json" \
    || fail "Health endpoint failed"
grep -q '"status": "ready"' "$EVIDENCE/readyz.json" \
    || fail "Readiness endpoint failed"
grep -q '"version": "1.0.0"' "$EVIDENCE/version.json" \
    || fail "Application version mismatch"
pass "Application endpoints passed"

echo
echo "===== FINAL STATUS ====="
kubectl get application "$APP" -n argocd
kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE"

echo
echo "A24 READ-ONLY VALIDATION: PASS"
echo "Evidence: $EVIDENCE"

(
    cd "$EVIDENCE"
    find . -type f ! -name SHA256SUMS -print0 |
        sort -z |
        xargs -0 sha256sum > SHA256SUMS
)

echo "Evidence checksums generated."
