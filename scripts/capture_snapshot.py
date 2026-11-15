#!/usr/bin/env python3
"""Capture an expected configuration snapshot from OpenTofu plan JSON."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from devsecops.drift_manager import (  # noqa: E402
    build_expected_snapshot,
    load_plan_file,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--plan",
        required=True,
        help="Path to an OpenTofu show -json plan file",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="New expected snapshot JSON path; existing files are never overwritten",
    )
    args = parser.parse_args()

    try:
        plan, digest = load_plan_file(args.plan)
        snapshot = build_expected_snapshot(plan, plan_sha256=digest)
        serialized = json.dumps(snapshot, indent=2, sort_keys=True, allow_nan=False) + "\n"

        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)

        # Exclusive creation prevents accidental replacement of existing evidence.
        with output.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)

    except FileExistsError:
        print(f"ERROR: Refusing to overwrite existing snapshot: {args.output}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print("Expected configuration snapshot captured.")
    print(f"Snapshot: {output}")
    print(f"Contracts: {len(snapshot['contracts'])}")

    for name, contract in snapshot["contracts"].items():
        print(f"- {name}: {contract['resource_address']}")

    print(f"Plan SHA-256: {digest}")
    print("Observation mode: local-configuration-model")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
