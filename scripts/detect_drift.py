#!/usr/bin/env python3
"""Compare expected and observed configuration snapshots."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from devsecops.drift_manager import (  # noqa: E402
    classify_drift_report,
    compare_snapshots,
    load_snapshot_file,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected", required=True, help="Expected snapshot JSON")
    parser.add_argument("--observed", required=True, help="Observed snapshot JSON")
    parser.add_argument(
        "--output",
        required=True,
        help="New drift report JSON path; existing files are never overwritten",
    )
    args = parser.parse_args()

    try:
        expected = load_snapshot_file(args.expected)
        observed = load_snapshot_file(args.observed)

        report = compare_snapshots(expected, observed)
        report["expected_provenance"] = expected.get("provenance", {})
        report["observed_provenance"] = observed.get("provenance", {})
        report["expected_captured_at"] = expected.get("captured_at")
        report["observed_captured_at"] = observed.get("captured_at")
        report = classify_drift_report(report)

        serialized = (
            json.dumps(
                report,
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
            + "\n"
        )

        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)

        with output.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)

    except FileExistsError:
        print(f"ERROR: Refusing to overwrite existing report: {args.output}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"Drift detected: {report['drift_detected']}")
    print(f"Total differences: {report['drift_count']}")
    print("Severity summary:")
    for severity, count in report["severity_counts"].items():
        print(f"- {severity}: {count}")
    print("Impact summary:")
    for domain, count in report["impact_counts"].items():
        print(f"- {domain}: {count}")

    print("Change-type summary:")
    for change_type, count in report["counts"].items():
        print(f"- {change_type}: {count}")

    for finding in report["findings"]:
        print(
            f"[{finding['severity']} / {finding['impact_domain']}] "
            f"{finding['contract']} {finding['path']} "
            f"({finding['change_type']})"
        )
        print(f"  Rationale: {finding['rationale']}")
        print(f"  Recommended action: {finding['recommended_action']}")

    print(f"JSON report: {output}")

    return 1 if report["drift_detected"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
