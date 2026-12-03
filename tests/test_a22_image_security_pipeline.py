import argparse
import json
from pathlib import Path

import pytest

from scripts import a22_image_security_pipeline as pipeline
from scripts.a22_image_security_pipeline import (
    A22Error,
    evaluate_policy,
    normalize_trivy,
    read_json,
    validate_dockerignore,
    validate_runtime_config,
    verify_provenance,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "a22"
POLICY = json.loads(
    (ROOT / "policies" / "a22-image-security-policy.json").read_text(encoding="utf-8")
)
IMAGE_ID = "sha256:" + "a" * 64


def test_clean_trivy_report_normalizes_medium_and_low_findings():
    report = json.loads((FIXTURES / "trivy-clean.json").read_text(encoding="utf-8"))

    findings = normalize_trivy(report)
    evaluation = evaluate_policy(findings, POLICY)

    assert len(findings) == 2
    assert {item["severity"] for item in findings} == {"MEDIUM", "LOW"}
    assert evaluation["release_allowed"] is True
    assert evaluation["blocker_count"] == 0
    assert evaluation["warning_count"] == 2


def test_critical_and_unrecognized_severity_block_release():
    report = json.loads((FIXTURES / "trivy-blocked.json").read_text(encoding="utf-8"))

    findings = normalize_trivy(report)
    evaluation = evaluate_policy(findings, POLICY)

    assert findings[0]["severity"] == "CRITICAL"
    assert findings[1]["severity"] == "UNKNOWN"
    assert evaluation["release_allowed"] is False
    assert evaluation["blocker_count"] == 2


@pytest.mark.parametrize(
    "document",
    [
        [],
        {},
        {"Results": {}},
        {"Results": [{"Vulnerabilities": {}}]},
        {"Results": [None]},
        {"Results": [{"Vulnerabilities": [None]}]},
    ],
)
def test_malformed_trivy_output_is_rejected(document):
    with pytest.raises(A22Error):
        normalize_trivy(document)


def test_missing_severity_fails_closed():
    findings = normalize_trivy(
        {"Results": [{"Target": "image", "Vulnerabilities": [{"PkgName": "x"}]}]}
    )

    assert findings[0]["severity"] == "UNKNOWN"
    assert evaluate_policy(findings, POLICY)["release_allowed"] is False


def test_unknown_policy_severity_fails_closed():
    evaluation = evaluate_policy([{"source": "test", "severity": "NOT-A-SEVERITY"}], POLICY)

    assert evaluation["release_allowed"] is False
    assert evaluation["blocker_count"] == 1


def test_dockerignore_contains_required_secret_and_evidence_exclusions(tmp_path):
    (tmp_path / ".dockerignore").write_text(
        ".env\n.env.*\n*.key\n*.pem\nsecrets\nartifacts\nvalidation-evidence\n",
        encoding="utf-8",
    )

    exclusions = validate_dockerignore(tmp_path, POLICY)

    assert set(POLICY["required_dockerignore_entries"]) <= set(exclusions)


def test_missing_dockerignore_exclusion_blocks(tmp_path):
    (tmp_path / ".dockerignore").write_text(
        ".env\n.env.*\n*.key\n*.pem\nsecrets\nartifacts\n",
        encoding="utf-8",
    )

    with pytest.raises(A22Error, match="missing required exclusions"):
        validate_dockerignore(tmp_path, POLICY)


def test_missing_dockerignore_blocks(tmp_path):
    with pytest.raises(A22Error, match="missing"):
        validate_dockerignore(tmp_path, POLICY)


def test_non_root_runtime_user_passes():
    validate_runtime_config({"User": "10001:10001", "Env": []}, POLICY)


@pytest.mark.parametrize("user", ["", "0", "root", "1000:1000"])
def test_root_or_unapproved_runtime_user_blocks(user):
    with pytest.raises(A22Error, match="must run as"):
        validate_runtime_config({"User": user, "Env": []}, POLICY)


def test_sensitive_environment_variable_blocks_image():
    config = {
        "User": "10001:10001",
        "Env": ["PATH=/usr/bin", "API_TOKEN=should-not-be-baked-in"],
    }

    with pytest.raises(A22Error, match="potentially sensitive"):
        validate_runtime_config(config, POLICY)


def test_provenance_requires_matching_subject_and_image_digest(tmp_path, monkeypatch):
    provenance = tmp_path / "provenance.json"
    document = {
        "subject": [
            {
                "name": "example/image:tag",
                "digest": {"sha256": IMAGE_ID.removeprefix("sha256:")},
            }
        ]
    }
    provenance.write_text(json.dumps(document), encoding="utf-8")
    public_key = tmp_path / "trusted.pub"
    bundle = tmp_path / "signature.json"
    cosign = tmp_path / "cosign"
    for path in (public_key, bundle, cosign):
        path.write_text("test", encoding="utf-8")

    calls = []

    def fake_run(command, root):
        calls.append(command)
        return argparse.Namespace(returncode=0, stdout="Verified OK", stderr="")

    monkeypatch.setattr("scripts.a22_image_security_pipeline.run_command", fake_run)

    result = verify_provenance(
        tmp_path,
        "python",
        str(cosign),
        public_key,
        provenance,
        bundle,
        "example/image:tag",
        IMAGE_ID,
    )

    assert result["status"] == "verified"
    assert result["image_id"] == IMAGE_ID
    assert len(calls) == 1
    assert "verify" in calls[0]


def test_provenance_subject_name_mismatch_blocks_before_signature_check(tmp_path, monkeypatch):
    provenance = tmp_path / "provenance.json"
    provenance.write_text(
        json.dumps(
            {
                "subject": [
                    {
                        "name": "wrong/image:tag",
                        "digest": {"sha256": IMAGE_ID.removeprefix("sha256:")},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    def unexpected_run(*args, **kwargs):
        pytest.fail("Cosign must not run for a mismatched subject")

    monkeypatch.setattr("scripts.a22_image_security_pipeline.run_command", unexpected_run)

    with pytest.raises(A22Error, match="subject name mismatch"):
        verify_provenance(
            tmp_path,
            "python",
            "cosign",
            tmp_path / "key.pub",
            provenance,
            tmp_path / "bundle.json",
            "expected/image:tag",
            IMAGE_ID,
        )


def test_provenance_digest_mismatch_blocks_before_signature_check(tmp_path, monkeypatch):
    provenance = tmp_path / "provenance.json"
    provenance.write_text(
        json.dumps(
            {
                "subject": [
                    {
                        "name": "example/image:tag",
                        "digest": {"sha256": "b" * 64},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    def unexpected_run(*args, **kwargs):
        pytest.fail("Cosign must not run for a mismatched image digest")

    monkeypatch.setattr("scripts.a22_image_security_pipeline.run_command", unexpected_run)

    with pytest.raises(A22Error, match="digest does not match"):
        verify_provenance(
            tmp_path,
            "python",
            "cosign",
            tmp_path / "key.pub",
            provenance,
            tmp_path / "bundle.json",
            "example/image:tag",
            IMAGE_ID,
        )


def test_cosign_verification_failure_blocks_pipeline(tmp_path, monkeypatch):
    provenance = tmp_path / "provenance.json"
    provenance.write_text(
        json.dumps(
            {
                "subject": [
                    {
                        "name": "example/image:tag",
                        "digest": {"sha256": IMAGE_ID.removeprefix("sha256:")},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    public_key = tmp_path / "trusted.pub"
    bundle = tmp_path / "signature.json"
    cosign = tmp_path / "cosign"
    for path in (public_key, bundle, cosign):
        path.write_text("test", encoding="utf-8")

    monkeypatch.setattr(
        "scripts.a22_image_security_pipeline.run_command",
        lambda *args, **kwargs: argparse.Namespace(
            returncode=1, stdout="", stderr="signature verification failed"
        ),
    )

    with pytest.raises(A22Error, match="signature verification failed"):
        verify_provenance(
            tmp_path,
            "python",
            str(cosign),
            public_key,
            provenance,
            bundle,
            "example/image:tag",
            IMAGE_ID,
        )


def test_invalid_provenance_json_is_rejected(tmp_path):
    invalid = tmp_path / "invalid.json"
    invalid.write_text("{invalid", encoding="utf-8")

    with pytest.raises(A22Error, match="valid JSON"):
        read_json(invalid)


# End-to-end orchestration tests: external tools are mocked, pipeline logic is real.


def _pipeline_args(tmp_path):
    return argparse.Namespace(
        root=tmp_path,
        output_dir=tmp_path / "a22-output",
        policy=ROOT / "policies" / "a22-image-security-policy.json",
        image=["test/image:latest"],
        provenance_image="test/image:latest",
        docker_bin="docker",
        trivy_bin="trivy",
        python_bin="python",
        cosign_bin=tmp_path / "cosign",
        public_key=tmp_path / "signing.pub",
        provenance=tmp_path / "provenance.json",
        bundle=tmp_path / "provenance.sigstore.json",
    )


def _mock_pipeline_prerequisites(monkeypatch):
    monkeypatch.setattr(
        pipeline,
        "validate_dockerignore",
        lambda root, policy: policy["required_dockerignore_entries"],
    )
    monkeypatch.setattr(
        pipeline,
        "inspect_image",
        lambda root, docker_bin, image: (
            IMAGE_ID,
            {"User": "10001:10001", "Env": []},
        ),
    )
    monkeypatch.setattr(
        pipeline,
        "verify_provenance",
        lambda *args: {"status": "verified", "tool": "Cosign"},
    )


def test_run_pipeline_end_to_end_success(tmp_path, monkeypatch):
    _mock_pipeline_prerequisites(monkeypatch)
    monkeypatch.setattr(
        pipeline,
        "scan_image",
        lambda root, trivy_bin, image, report_path: (
            [{"severity": "MEDIUM", "source": "test", "package": "demo"}],
            {"tool": "Trivy", "status": "completed", "return_code": 0},
        ),
    )

    report, exit_code = pipeline.run_pipeline(_pipeline_args(tmp_path))

    assert exit_code == 0
    assert report["release_allowed"] is True
    assert report["blocker_count"] == 0
    assert report["warning_count"] == 1
    assert report["errors"] == []
    assert report["scanners"]["provenance"]["status"] == "verified"
    assert (tmp_path / "a22-output" / "image-security-report.json").is_file()


def test_run_pipeline_end_to_end_policy_block(tmp_path, monkeypatch):
    _mock_pipeline_prerequisites(monkeypatch)
    monkeypatch.setattr(
        pipeline,
        "scan_image",
        lambda root, trivy_bin, image, report_path: (
            [{"severity": "CRITICAL", "source": "test", "package": "demo"}],
            {"tool": "Trivy", "status": "completed", "return_code": 0},
        ),
    )

    report, exit_code = pipeline.run_pipeline(_pipeline_args(tmp_path))

    assert exit_code == 1
    assert report["release_allowed"] is False
    assert report["blocker_count"] == 1
    assert report["errors"] == []
    assert (tmp_path / "a22-output" / "image-security-report.json").is_file()


def test_run_pipeline_end_to_end_scanner_failure(tmp_path, monkeypatch):
    _mock_pipeline_prerequisites(monkeypatch)

    def fail_scan(root, trivy_bin, image, report_path):
        raise A22Error("simulated Trivy execution failure")

    monkeypatch.setattr(pipeline, "scan_image", fail_scan)

    report, exit_code = pipeline.run_pipeline(_pipeline_args(tmp_path))

    assert exit_code == 2
    assert report["release_allowed"] is False
    assert report["errors"]
    assert any("simulated Trivy execution failure" in error for error in report["errors"])
    assert report["scanners"]["image_1"]["status"] == "failed"
    assert (tmp_path / "a22-output" / "image-security-report.json").is_file()
