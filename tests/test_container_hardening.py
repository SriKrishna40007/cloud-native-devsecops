import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HARDENED_DOCKERFILE = ROOT / "platform/docker/Dockerfile"
INSECURE_DOCKERFILE = ROOT / "platform/docker/fixtures/insecure.Dockerfile"
DOCKERIGNORE = ROOT / ".dockerignore"

TRIXIE_DIGEST = "sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50"


def test_hardened_image_uses_digest_pinned_trixie_base() -> None:
    content = HARDENED_DOCKERFILE.read_text(encoding="utf-8")
    assert f"FROM python:3.13-slim@{TRIXIE_DIGEST}" in content


def test_hardened_image_uses_non_root_numeric_identity() -> None:
    content = HARDENED_DOCKERFILE.read_text(encoding="utf-8")
    assert re.search(r"^USER 10001:10001$", content, re.MULTILINE)


def test_hardened_image_copies_only_application_package() -> None:
    content = HARDENED_DOCKERFILE.read_text(encoding="utf-8")
    assert "COPY --chown=10001:10001 src/devsecops/ /app/devsecops/" in content
    assert "COPY . " not in content
    assert "ADD " not in content


def test_hardened_image_applies_updates_and_cleans_package_caches() -> None:
    content = HARDENED_DOCKERFILE.read_text(encoding="utf-8")
    assert "apt-get update" in content
    assert "apt-get upgrade -y --no-install-recommends" in content
    assert "find /usr -xdev -type f -perm /6000 -exec chmod a-s {} +" in content
    assert "apt-get clean" in content
    assert "rm -rf /var/lib/apt/lists/*" in content


def test_hardened_image_removes_package_management_tools() -> None:
    content = HARDENED_DOCKERFILE.read_text(encoding="utf-8")
    for path in (
        "/usr/local/lib/python3.13/site-packages/pip",
        "/usr/local/lib/python3.13/ensurepip",
        "/usr/local/bin/pip3",
    ):
        assert path in content


def test_hardened_image_sets_python_runtime_safety_options() -> None:
    content = HARDENED_DOCKERFILE.read_text(encoding="utf-8")
    assert "PYTHONDONTWRITEBYTECODE=1" in content
    assert "PYTHONUNBUFFERED=1" in content


def test_insecure_fixture_retains_expected_negative_controls() -> None:
    content = INSECURE_DOCKERFILE.read_text(encoding="utf-8")
    assert "chmod -R 777" in content
    assert not re.search(r"^USER\s+", content, re.MULTILINE)


def test_dockerignore_excludes_sensitive_and_unneeded_content() -> None:
    content = DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
    for required in (".git", ".env", "*.pem", "*.key", "secrets", "credentials"):
        assert required in content
    for required in ("tests", "artifacts", "validation-evidence", ".venv"):
        assert required in content


def test_alpine_candidate_uses_digest_pinned_base() -> None:
    dockerfile = ROOT / "platform/docker/Dockerfile.alpine-candidate"
    content = dockerfile.read_text(encoding="utf-8")
    digest = "sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e"
    assert f"FROM python:3.13-alpine@{digest}" in content


def test_alpine_candidate_uses_non_root_identity_and_minimal_copy() -> None:
    dockerfile = ROOT / "platform/docker/Dockerfile.alpine-candidate"
    content = dockerfile.read_text(encoding="utf-8")
    assert re.search(r"^USER 10001:10001$", content, re.MULTILINE)
    assert "COPY --chown=10001:10001 src/devsecops/ /app/devsecops/" in content
    assert "COPY . " not in content
    assert "ADD " not in content


def test_alpine_candidate_removes_python_installer_tools_and_setid_bits() -> None:
    dockerfile = ROOT / "platform/docker/Dockerfile.alpine-candidate"
    content = dockerfile.read_text(encoding="utf-8")
    for required in (
        "/usr/local/lib/python3.13/site-packages/pip",
        "/usr/local/lib/python3.13/ensurepip",
        "/usr/local/bin/pip3",
        "find /usr -xdev -type f -perm /6000 -exec chmod a-s {} +",
    ):
        assert required in content


def test_alpine_validator_enforces_strict_vulnerability_policy() -> None:
    validator = ROOT / "scripts/validate_a13_alpine.sh"
    content = validator.read_text(encoding="utf-8")
    assert "CRITICAL" in content
    assert "HIGH" in content
    assert "raise SystemExit(2)" in content
    assert "POLICY STATUS: PASS" in content
