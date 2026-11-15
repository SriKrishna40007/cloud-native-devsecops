#!/usr/bin/env python3
"""Run approved A06 recovery against a local simulated snapshot only."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from devsecops.drift_manager import load_snapshot_file  # noqa: E402
from devsecops.recovery import (  # noqa: E402
    build_recovery_verification,
    simulate_recovery,
)

MAX_APPROVAL_BYTES = 10 * 1024 * 1024


def reject_constant(value: str) -> None:
    raise ValueError(f"Non-standard JSON numeric constant: {value}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approval", required=True)
    parser.add_argument("--expected", required=True)
    parser.add_argument("--observed", required=True)
    parser.add_argument("--recovered-output", required=True)
    parser.add_argument("--verification-output", required=True)
    args = parser.parse_args()

    try:
        approval_path = Path(args.approval)
        if not approval_path.is_file():
            raise ValueError(f"Approval record does not exist: {approval_path}")
        size = approval_path.stat().st_size
        if size <= 0 or size > MAX_APPROVAL_BYTES:
            raise ValueError("Approval record is empty or exceeds the size limit.")

        approval = json.loads(
            approval_path.read_text(encoding="utf-8"),
            parse_constant=reject_constant,
        )
        expected = load_snapshot_file(args.expected)
        observed = load_snapshot_file(args.observed)

        recovered_path = Path(args.recovered_output)
        verification_path = Path(args.verification_output)

        input_paths = {
            Path(args.approval).resolve(),
            Path(args.expected).resolve(),
            Path(args.observed).resolve(),
        }
        output_paths = {recovered_path.resolve(), verification_path.resolve()}
        if len(output_paths) != 2 or output_paths & input_paths:
            raise ValueError("Output paths must be distinct and must not overwrite inputs.")

        # Refuse both existing outputs before writing either artifact.
        if recovered_path.exists() or verification_path.exists():
            raise FileExistsError("One or both output files already exist.")

        recovered = simulate_recovery(approval, expected, observed)
        verification = build_recovery_verification(expected, recovered, approval)

        recovered_path.parent.mkdir(parents=True, exist_ok=True)
        verification_path.parent.mkdir(parents=True, exist_ok=True)

        recovered_json = json.dumps(recovered, indent=2, sort_keys=True, allow_nan=False) + "\n"
        verification_json = (
            json.dumps(verification, indent=2, sort_keys=True, allow_nan=False) + "\n"
        )

        with recovered_path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(recovered_json)
        with verification_path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(verification_json)

    except FileExistsError as exc:
        print(f"ERROR: Refusing to overwrite output: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"Plan ID: {verification['plan_id']}")
    print(f"Reviewer: {verification['reviewer']}")
    print(f"Residual drift: {verification['drift_count']}")
    print(f"Recovery verified: {verification['recovery_verified']}")
    print(f"Infrastructure modified: {verification['infrastructure_modified']}")
    print(f"Execution performed: {verification['execution_performed']}")
    print(f"Recovered snapshot: {recovered_path}")
    print(f"Verification report: {verification_path}")
    return 0 if verification["recovery_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
