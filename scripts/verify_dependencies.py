"""Validate pinned dependency locks and enforce vulnerability policy."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

HASH_PATTERN = re.compile(r"^\s*--hash=sha256:([a-fA-F0-9]{64})\s*$")
PIN_PATTERN = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)\s+\\$")
NAME_PATTERN = re.compile(r"[-_.]+")

APPROVED_INDEX = "https://pypi.org/simple"

SEVERITY_POLICY = {
    "critical": {"minimum_cvss": 9.0, "remediation_days": 0, "blocks_release": True},
    "high": {"minimum_cvss": 7.0, "remediation_days": 7, "blocks_release": True},
    "medium": {"minimum_cvss": 4.0, "remediation_days": 30, "blocks_release": False},
    "low": {"minimum_cvss": 0.1, "remediation_days": 90, "blocks_release": False},
    "unknown": {"minimum_cvss": None, "remediation_days": None, "blocks_release": True},
}


class DependencyValidationError(ValueError):
    """Raised when dependency integrity or policy validation fails."""


def normalize_name(name: str) -> str:
    return NAME_PATTERN.sub("-", name).lower()


def validate_index_url(value: str) -> str:
    """Require the explicitly approved HTTPS package index."""
    parsed = urlsplit(value)
    normalized_path = parsed.path.rstrip("/")
    if (
        parsed.scheme != "https"
        or parsed.hostname != "pypi.org"
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or normalized_path != "/simple"
        or parsed.query
        or parsed.fragment
    ):
        raise DependencyValidationError(
            f"Unapproved package index: {value!r}; expected {APPROVED_INDEX}"
        )
    return APPROVED_INDEX


def validate_lock(path: Path) -> list[dict[str, object]]:
    """Require exact pins and at least one SHA-256 hash per package."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise DependencyValidationError(f"Cannot read lock file {path}: {exc}") from exc

    records: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    seen: set[str] = set()

    for number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        pin_match = PIN_PATTERN.fullmatch(line)
        if pin_match:
            if current is not None:
                hashes = current["hashes"]
                if not hashes:
                    raise DependencyValidationError(
                        f"Package {current['name']} has no SHA-256 hashes"
                    )
                current = None

            name, version = pin_match.groups()
            normalized = normalize_name(name)
            if normalized in seen:
                raise DependencyValidationError(f"Line {number}: duplicate package {name}")
            seen.add(normalized)
            current = {
                "name": normalized,
                "version": version,
                "hashes": [],
            }
            records.append(current)
            continue

        hash_match = HASH_PATTERN.fullmatch(line)
        if hash_match and current is not None:
            hashes = current["hashes"]
            assert isinstance(hashes, list)
            hashes.append(hash_match.group(1).lower())
            continue

        raise DependencyValidationError(f"Line {number}: invalid or unassociated lock entry")

    if current is not None and not current["hashes"]:
        raise DependencyValidationError(f"Package {current['name']} has no SHA-256 hashes")
    if not records:
        raise DependencyValidationError("Lock file contains no pinned packages")

    return records


def classify_cvss(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "unknown"
    score = float(value)
    if not 0.0 <= score <= 10.0:
        return "unknown"
    if score == 0.0:
        return "none"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def evaluate_findings(document: object) -> dict[str, object]:
    """Evaluate normalized vulnerability findings using CVSS v3/v4 base scores."""
    if not isinstance(document, dict) or not isinstance(document.get("findings"), list):
        raise DependencyValidationError("Findings document must contain a findings list")

    evaluated = []
    blockers = []

    for index, finding in enumerate(document["findings"]):
        if not isinstance(finding, dict):
            raise DependencyValidationError(f"Finding {index} must be an object")

        package = finding.get("package")
        version = finding.get("version")
        advisory = finding.get("id")
        if not all(
            isinstance(value, str) and value.strip() for value in (package, version, advisory)
        ):
            raise DependencyValidationError(
                f"Finding {index} requires non-empty package, version, and id"
            )

        severity = classify_cvss(finding.get("cvss_score"))
        policy = SEVERITY_POLICY.get(severity)
        if severity == "none":
            policy = {
                "minimum_cvss": 0.0,
                "remediation_days": None,
                "blocks_release": False,
            }
        assert policy is not None

        result = {
            "package": package,
            "version": version,
            "id": advisory,
            "cvss_score": finding.get("cvss_score"),
            "severity": severity,
            "remediation_days": policy["remediation_days"],
            "blocks_release": policy["blocks_release"],
        }
        evaluated.append(result)
        if policy["blocks_release"]:
            blockers.append(result)

    return {
        "finding_count": len(evaluated),
        "blocker_count": len(blockers),
        "release_allowed": not blockers,
        "findings": evaluated,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path("requirements.lock"))
    parser.add_argument("--index-url", default=APPROVED_INDEX)
    parser.add_argument("--findings", type=Path)
    args = parser.parse_args()

    try:
        index = validate_index_url(args.index_url)
        packages = validate_lock(args.lock)

        print(f"Approved package index: {index}")
        print(f"Validated exact pins with SHA-256 hashes: {len(packages)}")

        if args.findings:
            try:
                findings = json.loads(args.findings.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise DependencyValidationError(f"Cannot read findings document: {exc}") from exc

            report = evaluate_findings(findings)
            print(
                f"Vulnerability findings: {report['finding_count']} | "
                f"release blockers: {report['blocker_count']}"
            )
            for item in report["findings"]:
                print(
                    f"{item['package']}=={item['version']} {item['id']}: "
                    f"{item['severity']} (remediation days: {item['remediation_days']})"
                )
            if not report["release_allowed"]:
                print("FAIL: release blocked by critical, high, or unknown-severity findings.")
                return 1

        print("PASS: dependency validation completed.")
        return 0
    except DependencyValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
