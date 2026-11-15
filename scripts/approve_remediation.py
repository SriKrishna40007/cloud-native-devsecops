#!/usr/bin/env python3
"""Record explicit approval for a simulated remediation plan."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from devsecops.approval import (  # noqa: E402
    APPROVAL_ACKNOWLEDGEMENT,
    approve_plan,
    hash_plan_bytes,
)

MAX_PLAN_BYTES = 10 * 1024 * 1024


def reject_constant(value: str) -> None:
    raise ValueError(f"Non-standard JSON numeric constant: {value}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--reviewer", required=True)
    parser.add_argument("--acknowledgement", required=True)
    parser.add_argument("--acknowledge-destructive-risk", action="store_true")
    args = parser.parse_args()

    try:
        plan_path = Path(args.plan)
        if not plan_path.is_file():
            raise ValueError(f"Plan does not exist: {plan_path}")

        size = plan_path.stat().st_size
        if size <= 0 or size > MAX_PLAN_BYTES:
            raise ValueError("Plan is empty or exceeds the size limit.")

        raw = plan_path.read_bytes()
        plan_hash = hash_plan_bytes(raw)
        plan = json.loads(
            raw.decode("utf-8"),
            parse_constant=reject_constant,
        )

        approved = approve_plan(
            plan=plan,
            reviewer=args.reviewer,
            acknowledgement=args.acknowledgement,
            plan_sha256=plan_hash,
            acknowledge_destructive_risk=args.acknowledge_destructive_risk,
        )

        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(approved, indent=2, sort_keys=True, allow_nan=False) + "\n"

        with output.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)

    except FileExistsError:
        print(f"ERROR: Refusing to overwrite: {args.output}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"Plan ID: {plan['plan_id']}")
    print(f"Reviewer: {approved['approval']['reviewer']}")
    print(f"Approval status: {approved['status']}")
    print(f"Plan hash verified: {approved['approval']['plan_sha256'] == plan_hash}")
    print(f"Execution performed: {approved['execution_performed']}")
    print(f"Approved plan: {output}")
    print(f"Required acknowledgement: {APPROVAL_ACKNOWLEDGEMENT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
