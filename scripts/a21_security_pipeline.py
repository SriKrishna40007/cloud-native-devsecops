"""Run local SAST, SCA and IaC security gates with a fail-closed policy."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}


class PipelineError(RuntimeError):
    """Raised when a scanner or its output cannot be trusted."""


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PipelineError(f"Cannot read valid JSON from {path}: {exc}") from exc


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def severity_from_value(value: Any) -> str:
    """Normalize a severity label or CVSS base score."""
    if isinstance(value, str):
        label = value.strip().upper()
        if label in SEVERITIES:
            return label
        try:
            value = float(value)
        except ValueError:
            return "UNKNOWN"

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "UNKNOWN"

    score = float(value)
    if not 0.0 <= score <= 10.0:
        return "UNKNOWN"
    if score == 0:
        return "LOW"
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW"


def run_command(command: list[str], root: Path) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
            shell=False,
            timeout=600,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PipelineError(f"Unable to execute {command[0]}: {exc}") from exc


def normalize_sast(document: Any) -> list[dict[str, Any]]:
    if not isinstance(document, list):
        raise PipelineError("Ruff SAST output must be a JSON list.")

    findings = []
    for item in document:
        if not isinstance(item, dict):
            raise PipelineError("Ruff SAST output contains a malformed finding.")

        location = item.get("location") or {}
        findings.append(
            {
                "source": "sast",
                "rule_id": item.get("code") or "UNKNOWN",
                "severity": "HIGH",
                "target": item.get("filename") or "unknown",
                "line": location.get("row"),
                "message": item.get("message") or "Security rule triggered.",
                "remediation": (
                    "Review the security rule and correct or narrowly justify the finding."
                ),
            }
        )
    return findings


def normalize_sca(document: Any) -> list[dict[str, Any]]:
    if isinstance(document, dict):
        dependencies = document.get("dependencies")
    else:
        dependencies = document

    if not isinstance(dependencies, list):
        raise PipelineError("pip-audit output must contain a dependency list.")

    findings = []
    seen_advisories: set[tuple[str, str, str]] = set()
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            raise PipelineError("pip-audit output contains a malformed dependency.")

        vulnerabilities = dependency.get("vulns") or []
        if not isinstance(vulnerabilities, list):
            raise PipelineError("pip-audit vulnerability collection must be a list.")

        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise PipelineError("pip-audit contains a malformed vulnerability.")

            package = str(dependency.get("name") or "unknown").casefold()
            version = str(dependency.get("version") or "unknown")
            advisory_id = str(vulnerability.get("id") or "").strip()
            if advisory_id:
                advisory_key = (package, version, advisory_id.casefold())
                if advisory_key in seen_advisories:
                    continue
                seen_advisories.add(advisory_key)

            raw_score = vulnerability.get("cvss_score")
            if raw_score is None:
                raw_score = vulnerability.get("cvss")
            if isinstance(raw_score, dict):
                raw_score = raw_score.get("score")

            raw_severity = vulnerability.get("severity")
            severity = severity_from_value(raw_severity if raw_severity is not None else raw_score)

            findings.append(
                {
                    "source": "sca",
                    "rule_id": vulnerability.get("id") or "UNKNOWN",
                    "severity": severity,
                    "package": dependency.get("name") or "unknown",
                    "version": version,
                    "message": vulnerability.get("description")
                    or "Dependency vulnerability reported by pip-audit.",
                    "fix_versions": vulnerability.get("fix_versions") or [],
                    "aliases": vulnerability.get("aliases") or [],
                    "remediation": (
                        "Upgrade to a verified fixed version and regenerate the approved hash lock."
                    ),
                }
            )
    return findings


def normalize_iac(document: Any) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        raise PipelineError("Trivy IaC output must be a JSON object.")

    results = document.get("Results", [])
    if results is None:
        results = []
    if not isinstance(results, list):
        raise PipelineError("Trivy Results must be a list.")

    findings = []
    for result in results:
        if not isinstance(result, dict):
            raise PipelineError("Trivy contains a malformed result.")

        misconfigurations = result.get("Misconfigurations") or []
        if not isinstance(misconfigurations, list):
            raise PipelineError("Trivy Misconfigurations must be a list.")

        for item in misconfigurations:
            if not isinstance(item, dict):
                raise PipelineError("Trivy contains a malformed misconfiguration.")

            cause = item.get("CauseMetadata") or {}
            severity = severity_from_value(item.get("Severity"))
            findings.append(
                {
                    "source": "iac",
                    "rule_id": item.get("ID") or "UNKNOWN",
                    "severity": severity,
                    "target": result.get("Target") or "unknown",
                    "resource": cause.get("Resource") or "unknown",
                    "line_start": cause.get("StartLine"),
                    "line_end": cause.get("EndLine"),
                    "message": item.get("Message") or item.get("Title") or "IaC misconfiguration.",
                    "remediation": item.get("Resolution")
                    or "Review the Trivy recommendation and correct the configuration.",
                }
            )
    return findings


def execute_sast(root: Path, output_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    command = [
        sys.executable,
        "-m",
        "ruff",
        "check",
        "--select",
        "S",
        "--output-format",
        "json",
        "src",
    ]
    result = run_command(command, root)
    raw_path = output_dir / "sast-ruff.json"

    try:
        document = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise PipelineError(f"Ruff returned invalid JSON: {exc}") from exc

    write_json(raw_path, document)
    if result.returncode not in (0, 1):
        raise PipelineError(f"Ruff SAST failed ({result.returncode}): {result.stderr.strip()}")

    return normalize_sast(document), {
        "tool": "ruff",
        "return_code": result.returncode,
        "raw_report": raw_path.name,
        "status": "completed",
    }


def execute_sca(
    root: Path, output_dir: Path, pip_audit_bin: str
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    command = [
        pip_audit_bin,
        "--requirement",
        "requirements.lock",
        "--format",
        "json",
    ]
    result = run_command(command, root)
    raw_path = output_dir / "sca-pip-audit.json"

    try:
        document = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise PipelineError(f"pip-audit returned invalid JSON: {exc}") from exc

    write_json(raw_path, document)
    if result.returncode not in (0, 1):
        raise PipelineError(f"pip-audit failed ({result.returncode}): {result.stderr.strip()}")

    return normalize_sca(document), {
        "tool": "pip-audit",
        "return_code": result.returncode,
        "raw_report": raw_path.name,
        "status": "completed",
    }


def execute_iac(
    root: Path, output_dir: Path, trivy_bin: str
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw_path = output_dir / "iac-trivy.json"
    raw_path.unlink(missing_ok=True)

    command = [
        trivy_bin,
        "config",
        "--disable-telemetry",
        "--format",
        "json",
        "--output",
        str(raw_path),
        str(root / "infra" / "opentofu"),
    ]
    result = run_command(command, root)
    if result.returncode != 0:
        raise PipelineError(f"Trivy IaC scan failed ({result.returncode}): {result.stderr.strip()}")
    if not raw_path.is_file():
        raise PipelineError("Trivy completed without producing its JSON report.")

    document = read_json(raw_path)
    return normalize_iac(document), {
        "tool": "trivy",
        "return_code": result.returncode,
        "raw_report": raw_path.name,
        "status": "completed",
    }


def evaluate_policy(findings: list[dict[str, Any]], policy: dict[str, Any]) -> dict[str, Any]:
    blocking = set(policy.get("blocking_severities", []))
    warnings = set(policy.get("warning_severities", []))
    if not blocking or not blocking.issubset(SEVERITIES):
        raise PipelineError("Security policy has invalid blocking severities.")
    if not warnings.issubset(SEVERITIES):
        raise PipelineError("Security policy has invalid warning severities.")

    counts = {severity: 0 for severity in sorted(SEVERITIES)}
    blockers = []
    warning_findings = []

    for finding in findings:
        severity = finding.get("severity", "UNKNOWN")
        if severity not in SEVERITIES:
            severity = "UNKNOWN"
            finding["severity"] = severity
        counts[severity] += 1
        if severity in blocking:
            blockers.append(finding)
        elif severity in warnings:
            warning_findings.append(finding)
        else:
            # Unclassified severity is never silently accepted.
            finding["severity"] = "UNKNOWN"
            counts["UNKNOWN"] += 1
            blockers.append(finding)

    return {
        "severity_counts": counts,
        "finding_count": len(findings),
        "blocker_count": len(blockers),
        "warning_count": len(warning_findings),
        "release_allowed": not blockers,
        "blockers": blockers,
        "warnings": warning_findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output-dir", type=Path, default=Path("validation-evidence/a21"))
    parser.add_argument("--trivy-bin")
    parser.add_argument("--pip-audit-bin")
    args = parser.parse_args()

    root = args.root.resolve()
    output_dir = args.output_dir
    if not output_dir.is_absolute():
        output_dir = root / output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    policy_path = root / "policies" / "a21-security-policy.json"
    policy = read_json(policy_path)
    findings: list[dict[str, Any]] = []
    scanners: dict[str, Any] = {}
    errors: list[str] = []

    trivy_bin = args.trivy_bin or shutil.which("trivy")
    pip_audit_bin = args.pip_audit_bin or shutil.which("pip-audit")

    jobs = [
        ("sast", lambda: execute_sast(root, output_dir)),
        (
            "sca",
            lambda: execute_sca(
                root,
                output_dir,
                pip_audit_bin or "pip-audit",
            ),
        ),
        (
            "iac",
            lambda: execute_iac(root, output_dir, trivy_bin or "trivy"),
        ),
    ]

    if not trivy_bin:
        errors.append("Trivy executable not found.")
    if not pip_audit_bin:
        errors.append("pip-audit executable not found.")

    for name, job in jobs:
        if name == "sca" and not pip_audit_bin:
            scanners[name] = {"status": "failed"}
            continue
        if name == "iac" and not trivy_bin:
            scanners[name] = {"status": "failed"}
            continue
        try:
            scanner_findings, metadata = job()
            findings.extend(scanner_findings)
            scanners[name] = metadata
        except PipelineError as exc:
            scanners[name] = {"status": "failed", "error": str(exc)}
            errors.append(f"{name}: {exc}")

    evaluation = evaluate_policy(findings, policy)
    report = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "policy_version": policy.get("policy_version"),
        "scanners": scanners,
        "findings": findings,
        "errors": errors,
        **evaluation,
    }
    if errors:
        report["release_allowed"] = False

    report_path = output_dir / "security-report.json"
    write_json(report_path, report)

    print(f"Security report: {report_path}")
    print(f"Findings: {report['finding_count']}")
    print(f"Blockers: {report['blocker_count']}")
    print(f"Warnings: {report['warning_count']}")
    print(f"Scanner errors: {len(errors)}")

    if errors:
        print("FAIL: one or more security scanners failed.")
        for error in errors:
            print(f"  - {error}")
        return 2
    if not report["release_allowed"]:
        print("FAIL: security policy blocked the pipeline.")
        return 1

    print("PASS: A21 security policy allows the pipeline.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
