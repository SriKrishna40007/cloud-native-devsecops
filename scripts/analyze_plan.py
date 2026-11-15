#!/usr/bin/env python3
"""Analyze an OpenTofu plan and produce a structured risk report."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from devsecops.plan_analyzer import (  # noqa: E402
    analyze_plan_data,
    findings_as_dicts,
    load_plan,
)

SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, help="OpenTofu plan JSON file")
    parser.add_argument(
        "--output",
        default="artifacts/a05-validation/plan-risk.json",
        help="JSON report output path",
    )
    parser.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Return exit code 1 when this severity or higher is found",
    )
    args = parser.parse_args()

    try:
        plan = load_plan(args.plan)
        findings = analyze_plan_data(plan)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    report = {
        "report_version": "1.0",
        "plan_format_version": plan["format_version"],
        "findings_count": len(findings),
        "findings": findings_as_dicts(findings),
    }

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Plan format: {plan['format_version']}")
    print(f"Resource changes: {len(plan.get('resource_changes') or [])}")
    print(f"Risk findings: {len(findings)}")

    for finding in findings:
        print(
            f"[{finding.severity}] {finding.category} | "
            f"{finding.resource} | actions={','.join(finding.actions)}"
        )
        print(f"  Finding: {finding.title}")
        print(f"  Detail: {finding.detail}")
        print(f"  Remediation: {finding.remediation}")

    print(f"JSON report: {output}")

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(item.severity, 0) >= threshold for item in findings):
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
