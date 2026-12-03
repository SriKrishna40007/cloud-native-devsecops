#!/usr/bin/env python3
"""Fail-closed OPA/Conftest policy gate for A23."""

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

BLOCKING = {"CRITICAL", "HIGH"}
VALID_SEVERITIES = BLOCKING | {"MEDIUM", "LOW"}


def load_metadata(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("milestone") != "A23":
        raise ValueError("Policy metadata milestone must be A23")

    rules = {}
    for rule in data.get("rules", []):
        code = rule.get("id")
        severity = rule.get("severity")
        remediation = rule.get("remediation")
        if not code or code in rules:
            raise ValueError(f"Missing or duplicate rule ID: {code}")
        if severity not in VALID_SEVERITIES or not remediation:
            raise ValueError(f"Invalid severity/remediation for {code}")
        rules[code] = rule

    if not rules:
        raise ValueError("Policy metadata contains no rules")
    return rules


def parse_findings(payload, rules):
    if not isinstance(payload, list):
        raise ValueError("Conftest JSON output must be an array")

    findings = []
    for result in payload:
        if not isinstance(result, dict) or not isinstance(result.get("failures", []), list):
            raise ValueError("Malformed Conftest result entry")

        filename = result.get("filename", "")
        for failure in result.get("failures", []):
            if not isinstance(failure, dict):
                raise ValueError("Malformed policy failure")
            nested = failure.get("metadata", {})
            metadata = nested.get("metadata", {}) if isinstance(nested, dict) else {}
            code = metadata.get("code")
            if code not in rules:
                raise ValueError(f"Unknown or missing policy rule ID: {code}")

            rule = rules[code]
            severity = metadata.get("severity")
            remediation = metadata.get("remediation")
            if severity != rule["severity"] or remediation != rule["remediation"]:
                raise ValueError(f"Finding metadata mismatch for {code}")

            findings.append(
                {
                    "file": filename,
                    "rule_id": code,
                    "severity": severity,
                    "message": failure.get("msg", ""),
                    "remediation": remediation,
                }
            )
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("tests/fixtures/a23"),
        help="YAML file or directory to evaluate",
    )
    parser.add_argument("--policy-dir", type=Path, default=Path("policies/a23"))
    parser.add_argument(
        "--metadata",
        type=Path,
        default=Path("policies/a23/policy-metadata.json"),
    )
    parser.add_argument(
        "--conftest",
        default="conftest",
        help="Conftest executable or path",
    )
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args()

    report = {
        "milestone": "A23",
        "release_allowed": False,
        "status": "ERROR",
        "counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        "findings": [],
        "errors": [],
    }

    try:
        executable = shutil.which(args.conftest)
        if not executable and Path(args.conftest).is_file():
            executable = str(Path(args.conftest).resolve())
        if not executable:
            raise RuntimeError(f"Conftest executable not found: {args.conftest}")
        if not args.input.exists():
            raise RuntimeError(f"Input path does not exist: {args.input}")
        if not args.policy_dir.is_dir():
            raise RuntimeError(f"Policy directory not found: {args.policy_dir}")

        rules = load_metadata(args.metadata)
        command = [
            executable,
            "test",
            "--policy",
            str(args.policy_dir),
            "--output",
            "json",
            str(args.input),
        ]
        completed = subprocess.run(command, capture_output=True, text=True, check=False)

        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Conftest returned invalid JSON (exit {completed.returncode}): "
                f"{exc}; stderr={completed.stderr.strip()}"
            ) from exc

        report["findings"] = parse_findings(payload, rules)
        for finding in report["findings"]:
            report["counts"][finding["severity"]] += 1

        if completed.returncode not in (0, 1):
            raise RuntimeError(
                f"Conftest execution failed with exit {completed.returncode}: "
                f"{completed.stderr.strip()}"
            )
        if completed.returncode == 1 and not report["findings"]:
            raise RuntimeError("Conftest returned failure without structured policy findings")

        blocked = any(item["severity"] in BLOCKING for item in report["findings"])
        report["status"] = "BLOCKED" if blocked else "PASS"
        report["release_allowed"] = not blocked

    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        report["errors"].append(str(exc))
        report["status"] = "ERROR"
        report["release_allowed"] = False

    rendered = json.dumps(report, indent=2)
    print(rendered)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")

    if report["status"] == "ERROR":
        return 2
    if report["status"] == "BLOCKED":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
