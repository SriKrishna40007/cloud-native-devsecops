import importlib.util
import json
import subprocess
import sys
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "a23_policy_gate.py"
SPEC = importlib.util.spec_from_file_location("a23_policy_gate", MODULE_PATH)
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


RULE = {
    "id": "A23-K8S-001",
    "severity": "CRITICAL",
    "title": "Privileged container",
    "remediation": "Disable privileged mode.",
}


def setup_gate(tmp_path, monkeypatch, output, returncode=0, stderr=""):
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    metadata = tmp_path / "metadata.json"
    metadata.write_text(
        json.dumps(
            {
                "milestone": "A23",
                "rules": [RULE],
            }
        ),
        encoding="utf-8",
    )
    input_file = tmp_path / "input.yaml"
    input_file.write_text("kind: Pod\n", encoding="utf-8")

    monkeypatch.setattr(GATE.shutil, "which", lambda _: "conftest-test")
    monkeypatch.setattr(
        GATE.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], returncode, output, stderr),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "a23_policy_gate.py",
            "--input",
            str(input_file),
            "--policy-dir",
            str(policy_dir),
            "--metadata",
            str(metadata),
        ],
    )


def finding_payload(code="A23-K8S-001"):
    return json.dumps(
        [
            {
                "filename": "input.yaml",
                "successes": 1,
                "failures": [
                    {
                        "msg": "[A23-K8S-001] Privileged container.",
                        "metadata": {
                            "metadata": {
                                "code": code,
                                "severity": "CRITICAL",
                                "remediation": "Disable privileged mode.",
                            },
                            "query": "data.main.deny",
                        },
                    }
                ],
            }
        ]
    )


def test_secure_input_passes_and_allows_release(tmp_path, monkeypatch, capsys):
    setup_gate(
        tmp_path,
        monkeypatch,
        json.dumps([{"filename": "input.yaml", "successes": 10, "failures": []}]),
    )

    assert GATE.main() == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "PASS"
    assert report["release_allowed"] is True
    assert report["findings"] == []


def test_critical_finding_blocks_release(tmp_path, monkeypatch, capsys):
    setup_gate(tmp_path, monkeypatch, finding_payload(), returncode=1)

    assert GATE.main() == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "BLOCKED"
    assert report["release_allowed"] is False
    assert report["counts"]["CRITICAL"] == 1
    assert report["findings"][0]["remediation"] == RULE["remediation"]


def test_unknown_rule_fails_closed(tmp_path, monkeypatch, capsys):
    setup_gate(
        tmp_path,
        monkeypatch,
        finding_payload("A23-K8S-999"),
        returncode=1,
    )

    assert GATE.main() == 2
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "ERROR"
    assert report["release_allowed"] is False
    assert "Unknown or missing policy rule ID" in report["errors"][0]


def test_malformed_json_fails_closed(tmp_path, monkeypatch, capsys):
    setup_gate(tmp_path, monkeypatch, "not-json", returncode=1)

    assert GATE.main() == 2
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "ERROR"
    assert report["release_allowed"] is False


def test_scanner_execution_error_fails_closed(tmp_path, monkeypatch, capsys):
    setup_gate(
        tmp_path,
        monkeypatch,
        "[]",
        returncode=2,
        stderr="scanner crashed",
    )

    assert GATE.main() == 2
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "ERROR"
    assert report["release_allowed"] is False
    assert "scanner crashed" in report["errors"][0]


def test_missing_conftest_fails_closed(tmp_path, monkeypatch, capsys):
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    metadata = tmp_path / "metadata.json"
    metadata.write_text('{"milestone":"A23","rules":[]}', encoding="utf-8")
    input_file = tmp_path / "input.yaml"
    input_file.write_text("kind: Pod\n", encoding="utf-8")

    monkeypatch.setattr(GATE.shutil, "which", lambda _: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "a23_policy_gate.py",
            "--input",
            str(input_file),
            "--policy-dir",
            str(policy_dir),
            "--metadata",
            str(metadata),
        ],
    )

    assert GATE.main() == 2
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "ERROR"
    assert report["release_allowed"] is False
