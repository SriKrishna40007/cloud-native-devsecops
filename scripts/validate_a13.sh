#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

HARDENED_IMAGE="career-projects/devsecops:a13-hardened"
INSECURE_IMAGE="career-projects/devsecops:a13-insecure"
REPORT_DIR="$ROOT/artifacts/a13-validation"

mkdir -p "$REPORT_DIR"

for tool in docker trivy python; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "ERROR: required tool not found: $tool" >&2
        exit 1
    }
done

echo "===== TOOL VERSIONS ====="
docker --version
trivy --version
python --version

echo "===== BUILD HARDENED IMAGE ====="
docker build --pull=false \
    --file platform/docker/Dockerfile \
    --tag "$HARDENED_IMAGE" .

echo "===== BUILD INTENTIONALLY INSECURE FIXTURE ====="
docker build --pull=false \
    --file platform/docker/fixtures/insecure.Dockerfile \
    --tag "$INSECURE_IMAGE" .

echo "===== VERIFY IMAGE USER CONFIGURATION ====="
HARDENED_USER="$(docker image inspect "$HARDENED_IMAGE" --format '{{.Config.User}}')"
INSECURE_USER="$(docker image inspect "$INSECURE_IMAGE" --format '{{.Config.User}}')"

if [[ "$HARDENED_USER" != "10001:10001" ]]; then
    echo "ERROR: hardened image user is '$HARDENED_USER', expected 10001:10001" >&2
    exit 1
fi

if [[ -n "$INSECURE_USER" ]]; then
    echo "ERROR: insecure fixture unexpectedly declares user '$INSECURE_USER'" >&2
    exit 1
fi

printf 'Hardened image user: %s\n' "$HARDENED_USER"
printf 'Insecure fixture user: root (implicit)\n'

echo "===== VERIFY HARDENED RUNTIME RESTRICTIONS ====="
docker run --rm \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --cap-drop=ALL \
    --security-opt=no-new-privileges \
    --memory=128m \
    --cpus=0.5 \
    --pids-limit=64 \
    "$HARDENED_IMAGE"

echo "===== VERIFY HARDENED IMAGE CONTENTS ====="
docker run --rm --read-only --entrypoint python "$HARDENED_IMAGE" -c '
import importlib.util
import os
import stat

assert os.geteuid() == 10001, f"Unexpected UID: {os.geteuid()}"
assert os.getegid() == 10001, f"Unexpected GID: {os.getegid()}"

assert importlib.util.find_spec("pip") is None, "pip must not be installed"
assert importlib.util.find_spec("ensurepip") is None, "ensurepip must not be installed"

app_stat = os.stat("/app/devsecops")
assert app_stat.st_uid == 10001, f"Unexpected app owner UID: {app_stat.st_uid}"
assert not (app_stat.st_mode & stat.S_IWOTH), "Application directory is world-writable"

setid_files = []
for root, _, files in os.walk("/usr"):
    for name in files:
        path = os.path.join(root, name)
        try:
            mode = os.stat(path).st_mode
        except (FileNotFoundError, PermissionError):
            continue
        if stat.S_ISREG(mode) and mode & (stat.S_ISUID | stat.S_ISGID):
            setid_files.append((path, oct(stat.S_IMODE(mode))))

assert not setid_files, f"Unexpected SUID/SGID files: {setid_files}"

import devsecops
print("Hardened runtime checks passed")
print("UID/GID:", os.geteuid(), os.getegid())
print("Application version:", devsecops.__version__)
print("pip and ensurepip: absent")
print("Application directory: not world-writable")
'

echo "===== VERIFY INSECURE NEGATIVE CONTROL ====="
docker run --rm --entrypoint python "$INSECURE_IMAGE" -c '
import os
import stat

assert os.geteuid() == 0, f"Expected root, got UID {os.geteuid()}"

app_stat = os.stat("/app/devsecops")
assert app_stat.st_mode & stat.S_IWOTH, "Expected world-writable application directory"

print("Negative control confirmed: root execution and world-writable application directory")
'

echo "===== TRIVY DOCKERFILE MISCONFIGURATION SCANS ====="
trivy config --format json \
    --output "$REPORT_DIR/hardened-config.json" \
    platform/docker/Dockerfile

trivy config --format json \
    --output "$REPORT_DIR/insecure-config.json" \
    platform/docker/fixtures/insecure.Dockerfile

python - "$REPORT_DIR/hardened-config.json" "$REPORT_DIR/insecure-config.json" <<'PY'
import json
import sys
from pathlib import Path


def findings(path: str) -> list[dict]:
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    return [
        item
        for result in report.get("Results", [])
        for item in result.get("Misconfigurations", [])
    ]


hardened = findings(sys.argv[1])
insecure = findings(sys.argv[2])

blocking = [
    item
    for item in hardened
    if str(item.get("Severity", "")).upper() in {"HIGH", "CRITICAL"}
]

if blocking:
    print("Hardened Dockerfile has HIGH/CRITICAL misconfigurations:")
    for item in blocking:
        print(item.get("ID"), item.get("Severity"), item.get("Title"))
    raise SystemExit(1)

negative_control_findings = [
    item
    for item in insecure
    if str(item.get("Severity", "")).upper() in {"HIGH", "CRITICAL"}
]

if not negative_control_findings:
    raise SystemExit(
        "Negative control failed: expected at least one HIGH/CRITICAL "
        "Trivy misconfiguration finding"
    )

print(
    f"Hardened Dockerfile: {len(hardened)} findings; "
    "zero HIGH/CRITICAL."
)
print(
    f"Insecure fixture: {len(insecure)} findings; "
    f"{len(negative_control_findings)} HIGH/CRITICAL."
)
PY

echo "===== TRIVY IMAGE VULNERABILITY REPORTS ====="
trivy image --scanners vuln --format json \
    --output "$REPORT_DIR/hardened-vulnerabilities.json" \
    "$HARDENED_IMAGE"

trivy image --scanners vuln --format json \
    --output "$REPORT_DIR/insecure-vulnerabilities.json" \
    "$INSECURE_IMAGE"

echo "===== CYCLONEDX SBOM GENERATION ====="
trivy image --format cyclonedx \
    --output "$REPORT_DIR/hardened-sbom.cdx.json" \
    "$HARDENED_IMAGE"

trivy image --format cyclonedx \
    --output "$REPORT_DIR/insecure-sbom.cdx.json" \
    "$INSECURE_IMAGE"

echo "===== IMAGE METADATA EVIDENCE ====="
docker image inspect "$HARDENED_IMAGE" \
    > "$REPORT_DIR/hardened-image-inspect.json"

docker image inspect "$INSECURE_IMAGE" \
    > "$REPORT_DIR/insecure-image-inspect.json"

echo "===== VULNERABILITY ACCEPTANCE POLICY ====="
python - "$REPORT_DIR/hardened-vulnerabilities.json" \
    "$REPORT_DIR/vulnerability-policy.txt" <<'PY'
import json
import sys
from collections import defaultdict
from pathlib import Path

report_path = Path(sys.argv[1])
output_path = Path(sys.argv[2])

report = json.loads(report_path.read_text(encoding="utf-8"))

vulnerabilities = [
    vulnerability
    for result in report.get("Results", [])
    for vulnerability in result.get("Vulnerabilities", [])
]

unique = {}
for vulnerability in vulnerabilities:
    vulnerability_id = vulnerability.get("VulnerabilityID")
    if vulnerability_id:
        unique.setdefault(vulnerability_id, vulnerability)

counts = defaultdict(int)
for vulnerability in unique.values():
    severity = str(vulnerability.get("Severity", "UNKNOWN")).upper()
    counts[severity] += 1

critical = [
    item for item in unique.values()
    if str(item.get("Severity", "")).upper() == "CRITICAL"
]

high = [
    item for item in unique.values()
    if str(item.get("Severity", "")).upper() == "HIGH"
]

high_with_fix = [
    item for item in high
    if str(item.get("FixedVersion", "")).strip()
]

high_without_fix = [
    item for item in high
    if not str(item.get("FixedVersion", "")).strip()
]

lines = [
    "A13 HARDENED IMAGE VULNERABILITY POLICY",
    "",
    "Unique vulnerability counts:",
]

for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
    lines.append(f"{severity}: {counts[severity]}")

lines.extend([
    "",
    f"Critical findings: {len(critical)}",
    f"High findings with a listed fix: {len(high_with_fix)}",
    f"High findings without a listed fix: {len(high_without_fix)}",
    "",
    "HIGH FINDINGS REQUIRING REVIEW:",
])

for item in sorted(high, key=lambda value: value.get("VulnerabilityID", "")):
    lines.append(
        "- "
        f"{item.get('VulnerabilityID', 'UNKNOWN')} | "
        f"{item.get('PkgName', 'UNKNOWN')} | "
        f"Installed: {item.get('InstalledVersion', 'UNKNOWN')} | "
        f"Fixed: {item.get('FixedVersion') or 'No fix listed by Trivy'}"
    )

if critical:
    status = "BLOCKED: CRITICAL vulnerabilities detected"
elif high_with_fix:
    status = "BLOCKED: HIGH vulnerabilities with listed fixes detected"
elif high_without_fix:
    status = (
        "PENDING RISK REVIEW: unresolved HIGH vulnerabilities remain; "
        "A13 acceptance is not approved"
    )
else:
    status = "PASS: no CRITICAL or HIGH vulnerabilities detected"

lines.extend(["", f"POLICY STATUS: {status}"])
output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

print("\n".join(lines))

if critical or high_with_fix or high_without_fix:
    raise SystemExit(2)
PY

echo "===== A13 VALIDATION COMPLETE ====="
echo "Reports and SBOMs: $REPORT_DIR"
