"""Run fail-closed container image, provenance and build-context security gates."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
DIGEST_PATTERN = re.compile(r"^sha256:[a-f0-9]{64}$")
SENSITIVE_ENV_MARKERS = ("SECRET", "TOKEN", "PASSWORD", "API_KEY", "PRIVATE_KEY")


class A22Error(RuntimeError):
    """Raised when an image security check cannot be trusted."""


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise A22Error(f"Cannot read valid JSON from {path}: {exc}") from exc


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def run_command(command: list[str], root: Path) -> subprocess.CompletedProcess[str]:
    """Execute a command without a shell and with a bounded timeout."""
    try:
        return subprocess.run(
            command,
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            shell=False,
            timeout=600,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise A22Error(f"Unable to execute {command[0]}: {exc}") from exc


def normalize_trivy(document: Any) -> list[dict[str, Any]]:
    """Normalize Trivy image findings; unknown severity is a blocker."""
    if not isinstance(document, dict):
        raise A22Error("Trivy image output must be a JSON object.")

    results = document.get("Results")
    if not isinstance(results, list):
        raise A22Error("Trivy image output must contain a Results list.")

    findings: list[dict[str, Any]] = []
    for result in results:
        if not isinstance(result, dict):
            raise A22Error("Trivy contains a malformed image result.")

        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            vulnerabilities = []
        if not isinstance(vulnerabilities, list):
            raise A22Error("Trivy Vulnerabilities must be a list.")

        for item in vulnerabilities:
            if not isinstance(item, dict):
                raise A22Error("Trivy contains a malformed vulnerability.")

            raw_severity = str(item.get("Severity") or "UNKNOWN").strip().upper()
            severity = raw_severity if raw_severity in SEVERITIES else "UNKNOWN"
            findings.append(
                {
                    "source": "trivy-image",
                    "target": result.get("Target") or "unknown",
                    "package": item.get("PkgName") or "unknown",
                    "installed_version": item.get("InstalledVersion") or "unknown",
                    "fixed_version": item.get("FixedVersion") or "",
                    "vulnerability_id": item.get("VulnerabilityID") or "UNKNOWN",
                    "severity": severity,
                    "title": item.get("Title") or "",
                    "primary_url": item.get("PrimaryURL") or "",
                }
            )

    return findings


def evaluate_policy(findings: list[dict[str, Any]], policy: dict[str, Any]) -> dict[str, Any]:
    blocking = set(policy.get("blocking_severities", []))
    warning = set(policy.get("warning_severities", []))
    normalized = []

    for finding in findings:
        item = dict(finding)
        severity = str(item.get("severity") or "UNKNOWN").upper()
        item["severity"] = severity if severity in SEVERITIES else "UNKNOWN"
        normalized.append(item)

    blockers = [item for item in normalized if item["severity"] in blocking]
    warnings = [item for item in normalized if item["severity"] in warning]
    return {
        "finding_count": len(normalized),
        "blocker_count": len(blockers),
        "warning_count": len(warnings),
        "blockers": blockers,
        "warnings": warnings,
        "release_allowed": not blockers,
    }


def validate_dockerignore(root: Path, policy: dict[str, Any]) -> list[str]:
    path = root / ".dockerignore"
    if not path.is_file():
        raise A22Error(".dockerignore is missing.")

    entries = {
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    required = set(policy.get("required_dockerignore_entries", []))
    missing = sorted(required - entries)
    if missing:
        raise A22Error(f".dockerignore is missing required exclusions: {missing}")
    return sorted(required)


def inspect_image(root: Path, docker_bin: str, image: str) -> tuple[str, dict[str, Any]]:
    result = run_command([docker_bin, "image", "inspect", image], root)
    if result.returncode != 0:
        raise A22Error(f"Docker image inspect failed: {result.stderr.strip()}")

    try:
        documents = json.loads(result.stdout)
        if not isinstance(documents, list) or len(documents) != 1:
            raise ValueError("expected exactly one image")
        document = documents[0]
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise A22Error(f"Docker returned invalid image metadata: {exc}") from exc

    image_id = document.get("Id")
    config = document.get("Config")
    if not isinstance(image_id, str) or not DIGEST_PATTERN.fullmatch(image_id):
        raise A22Error("Docker image ID is missing or is not a SHA-256 digest.")
    if not isinstance(config, dict):
        raise A22Error("Docker image configuration is missing.")
    return image_id, config


def validate_runtime_config(config: dict[str, Any], policy: dict[str, Any]) -> None:
    expected_user = policy.get("required_runtime_user")
    actual_user = config.get("User") or ""
    if actual_user != expected_user:
        raise A22Error(
            f"Image must run as {expected_user}; Docker reports {actual_user or 'root/default'}."
        )

    for entry in config.get("Env") or []:
        if not isinstance(entry, str) or "=" not in entry:
            continue
        name = entry.split("=", 1)[0].upper()
        if any(marker in name for marker in SENSITIVE_ENV_MARKERS):
            raise A22Error(
                f"Image configuration contains a potentially sensitive environment variable: {name}"
            )


def verify_provenance(
    root: Path,
    python_bin: str,
    cosign_bin: str,
    public_key: Path,
    provenance_path: Path,
    bundle_path: Path,
    image: str,
    image_id: str,
) -> dict[str, Any]:
    """Verify A20's signature and bind its subject to the inspected image ID."""
    document = read_json(provenance_path)
    subjects = document.get("subject") if isinstance(document, dict) else None
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise A22Error("Provenance must contain exactly one image subject.")

    subject = subjects[0]
    if not isinstance(subject, dict):
        raise A22Error("Provenance image subject is malformed.")

    subject_name = subject.get("name")
    digest_data = subject.get("digest")
    digest = digest_data.get("sha256") if isinstance(digest_data, dict) else None
    if subject_name != image:
        raise A22Error(
            f"Provenance subject name mismatch: expected {image}, received {subject_name}."
        )

    expected_digest = image_id.removeprefix("sha256:")
    if digest != expected_digest:
        raise A22Error("Provenance image digest does not match the local Docker image ID.")

    verifier = root / "scripts" / "a20_provenance.py"
    command = [
        python_bin,
        str(verifier),
        "verify",
        "--root",
        str(root),
        "--cosign",
        str(cosign_bin),
        "--public-key",
        str(public_key),
        "--provenance",
        str(provenance_path),
        "--bundle",
        str(bundle_path),
    ]
    result = run_command(command, root)
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise A22Error(f"A20 provenance signature verification failed: {detail}")

    return {
        "status": "verified",
        "subject": subject_name,
        "image_id": image_id,
        "verification": "A20 Cosign verify-blob",
        "output": result.stdout.strip(),
    }


def scan_image(
    root: Path,
    trivy_bin: str,
    image: str,
    report_path: Path,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    command = [
        trivy_bin,
        "image",
        "--scanners",
        "vuln",
        "--severity",
        "UNKNOWN,CRITICAL,HIGH,MEDIUM,LOW",
        "--format",
        "json",
        "--output",
        str(report_path.resolve()),
        image,
    ]
    result = run_command(command, root)
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise A22Error(f"Trivy image scan failed ({result.returncode}): {detail}")
    if not report_path.is_file():
        raise A22Error(f"Trivy did not produce its report: {report_path}")

    document = read_json(report_path)
    return normalize_trivy(document), {
        "tool": "Trivy",
        "status": "completed",
        "return_code": result.returncode,
        "report": report_path.name,
        "artifact": document.get("ArtifactName"),
        "artifact_type": document.get("ArtifactType"),
    }


def run_pipeline(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    root = args.root.resolve()
    output_dir = args.output_dir
    if not output_dir.is_absolute():
        output_dir = root / output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    policy = read_json(args.policy)
    scanners: dict[str, Any] = {}
    errors: list[str] = []
    findings: list[dict[str, Any]] = []
    image_metadata: dict[str, Any] = {}

    try:
        exclusions = validate_dockerignore(root, policy)
        scanners["dockerignore"] = {
            "status": "passed",
            "required_exclusions": exclusions,
        }
    except A22Error as exc:
        errors.append(str(exc))

    inspected: dict[str, tuple[str, dict[str, Any]]] = {}
    for image in args.image:
        try:
            image_id, config = inspect_image(root, args.docker_bin, image)
            validate_runtime_config(config, policy)
            inspected[image] = (image_id, config)
            image_metadata[image] = {
                "image_id": image_id,
                "runtime_user": config.get("User"),
                "runtime_config_status": "passed",
            }
        except A22Error as exc:
            errors.append(f"{image}: {exc}")

    provenance_image = args.provenance_image
    if provenance_image not in inspected:
        errors.append("The provenance image must be included in the --image list.")
    else:
        try:
            image_id, _ = inspected[provenance_image]
            scanners["provenance"] = verify_provenance(
                root,
                args.python_bin,
                str(args.cosign_bin),
                args.public_key,
                args.provenance,
                args.bundle,
                provenance_image,
                image_id,
            )
        except A22Error as exc:
            errors.append(f"provenance: {exc}")

    trivy_bin = args.trivy_bin or shutil.which("trivy")
    if not trivy_bin:
        errors.append("Trivy executable not found.")
    else:
        for index, image in enumerate(args.image, start=1):
            report_path = output_dir / f"image-{index}-trivy.json"
            try:
                image_findings, metadata = scan_image(root, trivy_bin, image, report_path)
                findings.extend([{"image": image, **finding} for finding in image_findings])
                scanners[f"image_{index}"] = metadata
            except A22Error as exc:
                scanners[f"image_{index}"] = {
                    "status": "failed",
                    "error": str(exc),
                }
                errors.append(f"{image}: {exc}")

    evaluation = evaluate_policy(findings, policy)
    report = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "policy_version": policy.get("policy_version"),
        "images": image_metadata,
        "scanners": scanners,
        "findings": findings,
        "errors": errors,
        **evaluation,
    }
    if errors:
        report["release_allowed"] = False

    write_json(output_dir / "image-security-report.json", report)
    return report, 2 if errors else (1 if not report["release_allowed"] else 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path("validation-evidence/a22"))
    parser.add_argument("--image", action="append", required=True)
    parser.add_argument("--provenance-image", required=True)
    parser.add_argument("--docker-bin", default="docker")
    parser.add_argument("--trivy-bin")
    parser.add_argument("--python-bin", default=sys.executable)
    parser.add_argument("--cosign-bin", type=Path)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--provenance", type=Path)
    parser.add_argument("--bundle", type=Path)
    args = parser.parse_args()

    root = args.root.resolve()
    args.policy = args.policy or root / "policies" / "a22-image-security-policy.json"
    args.cosign_bin = args.cosign_bin or root / "artifacts/tools/cosign/cosign.exe"
    args.public_key = args.public_key or root / "validation-evidence/a20/a20-signing.pub"
    args.provenance = args.provenance or root / "validation-evidence/a20/provenance.json"
    args.bundle = args.bundle or root / "validation-evidence/a20/provenance.sigstore.json"

    try:
        report, exit_code = run_pipeline(args)
    except A22Error as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    report_path = args.output_dir / "image-security-report.json"
    if not report_path.is_absolute():
        report_path = root / report_path

    print(f"Images inspected: {len(report['images'])}")
    print(f"Findings: {report['finding_count']}")
    print(f"Blockers: {report['blocker_count']}")
    print(f"Warnings: {report['warning_count']}")
    print(f"Pipeline errors: {len(report['errors'])}")
    print(f"Report: {report_path}")

    if exit_code == 2:
        print("FAIL: an image security check or required scanner failed.")
    elif exit_code == 1:
        print("FAIL: image security policy blocked the pipeline.")
    else:
        print("PASS: A22 image security policy allows the pipeline.")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
