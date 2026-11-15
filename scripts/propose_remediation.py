#!/usr/bin/env python3
"""Generate a recommendation-only remediation plan from a classified drift report."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from devsecops.remediation import (  # noqa: E402
    build_remediation_plan,
    hash_report_bytes,
)

MAX_REPORT_BYTES = 10 * 1024 * 1024


def reject_nonstandard_constant(value: str) -> None:
    raise ValueError(f"Non-standard JSON numeric constant is not permitted: {value}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, help="Classified drift report JSON")
    parser.add_argument(
        "--output",
        required=True,
        help="New remediation plan JSON path; existing files are never overwritten",
    )
    args = parser.parse_args()

    try:
        report_path = Path(args.report)
        if not report_path.is_file():
            raise ValueError(f"Drift report does not exist: {report_path}")

        size = report_path.stat().st_size
        if size <= 0 or size > MAX_REPORT_BYTES:
            raise ValueError("Drift report is empty or exceeds the size limit.")

        raw = report_path.read_bytes()
        report_hash = hash_report_bytes(raw)

        try:
            report = json.loads(
                raw.decode("utf-8"),
                parse_constant=reject_nonstandard_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Drift report is not valid UTF-8 JSON.") from exc

        plan = build_remediation_plan(report, report_hash)

        if not plan["proposed_changes"]:
            raise ValueError(
                "No drift findings exist; refusing to create an empty remediation plan."
            )

        serialized = json.dumps(plan, indent=2, sort_keys=True, allow_nan=False) + "\n"

        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)

        with output.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)

    except FileExistsError:
        print(
            f"ERROR: Refusing to overwrite existing plan: {args.output}",
            file=sys.stderr,
        )
        return 2
    except (OSError, ValueError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"Remediation plan ID: {plan['plan_id']}")
    print(f"Proposed changes: {plan['proposed_change_count']}")
    print(f"Approval required: {plan['approval_required']}")
    print(f"Execution performed: {plan['execution_performed']}")
    print(f"Status: {plan['status']}")
    print(f"JSON plan: {output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
