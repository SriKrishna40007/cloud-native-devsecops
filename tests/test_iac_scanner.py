import json
import subprocess

import pytest

from devsecops.iac_scanner import (
    findings_as_dicts,
    parse_trivy_report,
    run_trivy_scan,
)


def sample_report():
    return {
        "Results": [
            {
                "Target": "main.tf",
                "Misconfigurations": [
                    {
                        "ID": "AVD-AWS-0001",
                        "Severity": "HIGH",
                        "Title": "Public access enabled",
                        "Message": "Resource permits public access.",
                        "Resolution": "Disable public access.",
                        "CauseMetadata": {
                            "Resource": "aws_s3_bucket.example",
                            "StartLine": 10,
                            "EndLine": 15,
                        },
                    }
                ],
            }
        ],
    }


def test_normalizes_trivy_finding():
    findings = parse_trivy_report(sample_report())

    assert len(findings) == 1
    assert findings[0].rule_id == "AVD-AWS-0001"
    assert findings[0].severity == "HIGH"
    assert findings[0].resource == "aws_s3_bucket.example"
    assert findings[0].start_line == 10
    assert findings[0].remediation == "Disable public access."


def test_empty_results_are_clean():
    assert parse_trivy_report({"Results": []}) == []


def test_missing_results_is_rejected():
    with pytest.raises(ValueError, match="Results"):
        parse_trivy_report({})


def test_invalid_results_type_is_rejected():
    with pytest.raises(ValueError, match="Results must be a list"):
        parse_trivy_report({"Results": {}})


def test_invalid_finding_is_rejected():
    with pytest.raises(ValueError, match="invalid finding"):
        parse_trivy_report(
            {
                "Results": [
                    {
                        "Target": "main.tf",
                        "Misconfigurations": ["invalid"],
                    }
                ],
            }
        )


def test_findings_serialize_to_dictionaries():
    findings = parse_trivy_report(sample_report())
    result = findings_as_dicts(findings)

    assert result[0]["rule_id"] == "AVD-AWS-0001"
    assert result[0]["severity"] == "HIGH"


def test_runs_trivy_without_shell(tmp_path, monkeypatch):
    target = tmp_path / "infra"
    target.mkdir()
    output = tmp_path / "reports" / "trivy.json"

    def fake_run(command, **kwargs):
        assert command[0] == "trivy"
        assert command[1] == "config"
        assert "--disable-telemetry" in command
        assert kwargs["shell"] is not True
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(sample_report()), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    findings = run_trivy_scan(target, output)

    assert len(findings) == 1
    assert findings[0].rule_id == "AVD-AWS-0001"


def test_missing_target_is_rejected(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_trivy_scan(tmp_path / "missing", tmp_path / "report.json")


def test_stale_report_is_not_reused_when_trivy_produces_no_output(tmp_path, monkeypatch):
    target = tmp_path / "infra"
    target.mkdir()
    output = tmp_path / "reports" / "trivy.json"
    output.parent.mkdir(parents=True)
    output.write_text(json.dumps(sample_report()), encoding="utf-8")

    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(RuntimeError, match="without producing"):
        run_trivy_scan(target, output)

    assert not output.exists()
