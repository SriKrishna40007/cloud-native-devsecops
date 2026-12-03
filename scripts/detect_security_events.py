#!/usr/bin/env python3
"""Run deterministic A26 security-event detection against a JSON event file."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from devsecops.audit import AuditLogger
from devsecops.detection import DetectionInputError, detect_events
from devsecops.investigation import build_investigation, record_investigation


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="JSON file containing an array of events")
    parser.add_argument("--output", type=Path, help="Optional JSON findings output")
    parser.add_argument("--audit-log", type=Path, help="Optional local hash-chained audit log")
    args = parser.parse_args()

    try:
        payload: Any = json.loads(args.input.read_text(encoding="utf-8"))
        if not isinstance(payload, list):
            raise DetectionInputError("input JSON root must be an array of events")

        findings = detect_events(payload)
        investigation = build_investigation(findings)

        provenances = {event["provenance"] for event in payload}
        classification = (
            "no_events"
            if not provenances
            else next(iter(provenances))
            if len(provenances) == 1
            else "mixed"
        )

        result = {
            "classification": classification,
            "finding_count": len(findings),
            "findings": findings,
            "investigation": investigation,
        }

        if args.audit_log:
            record_investigation(
                AuditLogger(args.audit_log),
                investigation,
                correlation_id=f"a26-cli-{args.input.stem}",
            )

        serialized = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(serialized, encoding="utf-8")
        else:
            sys.stdout.write(serialized)

        return 1 if findings else 0

    except (OSError, json.JSONDecodeError, DetectionInputError, ValueError, TypeError) as exc:
        print(f"A26 detection error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
