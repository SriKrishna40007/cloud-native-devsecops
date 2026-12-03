from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "platform/kubernetes/a14/base"


def read_manifest(name: str) -> str:
    return (BASE / name).read_text(encoding="utf-8")


def test_a14_has_isolated_pod_security_namespaces() -> None:
    content = read_manifest("namespace.yaml")
    assert "devsecops-a14-app" in content
    assert "devsecops-a14-observer" in content
    assert content.count("pod-security.kubernetes.io/enforce: restricted") == 2


def test_a14_service_accounts_do_not_mount_api_tokens() -> None:
    content = read_manifest("serviceaccounts.yaml")
    assert content.count("automountServiceAccountToken: false") == 2


def test_a14_rbac_is_read_only_and_scoped() -> None:
    content = read_manifest("rbac.yaml")
    assert "kind: Role" in content
    assert "kind: RoleBinding" in content
    assert "kind: ClusterRole" in content
    assert "kind: ClusterRoleBinding" in content
    assert '"secrets"' not in content
    assert '"create"' not in content
    assert '"delete"' not in content


def test_a14_workload_uses_hardened_local_image() -> None:
    content = read_manifest("deployment.yaml")
    assert "career-projects/devsecops:a13-alpine-hardened" in content
    assert "imagePullPolicy: Never" in content
    assert "serviceAccountName: a14-workload" in content


def test_a14_workload_enforces_restricted_security_context() -> None:
    content = read_manifest("deployment.yaml")
    for required in (
        "runAsNonRoot: true",
        "runAsUser: 10001",
        "runAsGroup: 10001",
        "allowPrivilegeEscalation: false",
        "readOnlyRootFilesystem: true",
        'drop: ["ALL"]',
        "type: RuntimeDefault",
    ):
        assert required in content


def test_a14_workload_has_bounded_resources_and_tmp_storage() -> None:
    content = read_manifest("deployment.yaml")
    assert "cpu: 250m" in content
    assert "memory: 128Mi" in content
    assert "sizeLimit: 16Mi" in content


def test_a14_validator_checks_positive_and_negative_authorization() -> None:
    content = (ROOT / "scripts/validate_a14.sh").read_text(encoding="utf-8")
    assert 'check_access "$OBSERVER" get pods "$APP_NS" yes' in content
    assert 'check_access "$OBSERVER" get secrets "$APP_NS" no' in content
    assert 'check_access "$OBSERVER" create pods "$APP_NS" no' in content
    assert 'check_access "$WORKLOAD" get pods "$APP_NS" no' in content
