"""Run Trivy IaC scans and normalize misconfiguration findings."""

import json
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class IaCFinding:
    rule_id: str
    severity: str
    title: str
    resource: str
    target: str
    message: str
    remediation: str
    start_line: int | None
    end_line: int | None


def parse_trivy_report(report: dict[str, Any]) -> list[IaCFinding]:
    """Validate and normalize a Trivy JSON report."""
    if not isinstance(report, dict) or "Results" not in report:
        raise ValueError("Trivy report is missing its Results field.")

    results = report["Results"]
    if results is None:
        results = []
    if not isinstance(results, list):
        raise ValueError("Trivy Results must be a list.")

    findings: list[IaCFinding] = []

    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Trivy report contains an invalid result.")

        target = str(result.get("Target", "unknown"))
        misconfigurations = result.get("Misconfigurations") or []

        if not isinstance(misconfigurations, list):
            raise ValueError("Trivy Misconfigurations must be a list.")

        for item in misconfigurations:
            if not isinstance(item, dict):
                raise ValueError("Trivy report contains an invalid finding.")

            cause = item.get("CauseMetadata") or {}
            if not isinstance(cause, dict):
                cause = {}

            findings.append(
                IaCFinding(
                    rule_id=str(item.get("ID", "UNKNOWN")),
                    severity=str(item.get("Severity", "UNKNOWN")).upper(),
                    title=str(item.get("Title", "Untitled finding")),
                    resource=str(cause.get("Resource") or item.get("Resource") or target),
                    target=target,
                    message=str(item.get("Message") or item.get("Description") or ""),
                    remediation=str(item.get("Resolution") or "Review the affected configuration."),
                    start_line=cause.get("StartLine"),
                    end_line=cause.get("EndLine"),
                )
            )

    return findings


def run_trivy_scan(
    target: str | Path,
    output_path: str | Path,
    trivy_bin: str | Path = "trivy",
    skip_check_update: bool = False,
    timeout_seconds: int = 300,
) -> list[IaCFinding]:
    """Run Trivy against a local IaC directory and parse its JSON report."""
    target_path = Path(target)
    output = Path(output_path)

    if not target_path.exists():
        raise FileNotFoundError(f"IaC target does not exist: {target_path}")

    output.parent.mkdir(parents=True, exist_ok=True)

    # Never allow a previous report to be mistaken for this scan's output.
    output.unlink(missing_ok=True)

    command = [
        str(trivy_bin),
        "config",
        "--disable-telemetry",
        "--format",
        "json",
        "--output",
        str(output),
    ]

    if skip_check_update:
        command.append("--skip-check-update")

    command.append(str(target_path))

    # The executable is operator-configured; argv is constructed here, paths
    # are passed as individual arguments, and shell interpretation is disabled.
    try:
        completed = subprocess.run(  # noqa: S603
            command,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Trivy scan exceeded its time limit.") from exc
    except OSError as exc:
        raise RuntimeError(f"Unable to execute Trivy: {exc}") from exc

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise RuntimeError(f"Trivy scan failed: {detail[:2000]}")

    if not output.is_file():
        raise RuntimeError("Trivy completed without producing its JSON report.")

    try:
        report = json.loads(output.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Trivy produced invalid JSON output.") from exc

    return parse_trivy_report(report)


def findings_as_dicts(findings: list[IaCFinding]) -> list[dict[str, Any]]:
    """Convert normalized findings to JSON-serializable dictionaries."""
    return [asdict(finding) for finding in findings]
