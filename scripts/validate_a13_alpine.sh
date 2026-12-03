#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

IMAGE="career-projects/devsecops:a13-alpine-hardened"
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

echo "===== BUILD ALPINE CANDIDATE ====="
docker build --pull=false \
    --file platform/docker/Dockerfile.alpine-candidate \
    --tag "$IMAGE" .

echo "===== BUILD INSECURE NEGATIVE CONTROL ====="
docker build --pull=false \
    --file platform/docker/fixtures/insecure.Dockerfile \
    --tag "$INSECURE_IMAGE" .

echo "===== VERIFY IMAGE IDENTITY ====="
IMAGE_USER="$(docker image inspect "$IMAGE" --format '{{.Config.User}}')"
INSECURE_USER="$(docker image inspect "$INSECURE_IMAGE" --format '{{.Config.User}}')"

[[ "$IMAGE_USER" == "10001:10001" ]] || {
    echo "ERROR: Alpine image user is '$IMAGE_USER'" >&2
    exit 1
}
[[ -z "$INSECURE_USER" ]] || {
    echo "ERROR: negative control unexpectedly declares '$INSECURE_USER'" >&2
    exit 1
}

echo "Alpine image user: $IMAGE_USER"
echo "Negative control user: root (implicit)"

echo "===== VERIFY RESTRICTED RUNTIME ====="
docker run --rm \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
    --cap-drop=ALL \
    --security-opt=no-new-privileges \
    --memory=128m \
    --cpus=0.5 \
    --pids-limit=64 \
    --entrypoint python \
    "$IMAGE" -c '
import importlib.util
import os
import stat

assert os.geteuid() == 10001
assert os.getegid() == 10001
assert importlib.util.find_spec("pip") is None
assert importlib.util.find_spec("ensurepip") is None

app_stat = os.stat("/app/devsecops")
assert app_stat.st_uid == 10001
assert not (app_stat.st_mode & stat.S_IWOTH)

status = {}
with open("/proc/self/status", encoding="utf-8") as handle:
    for line in handle:
        if ":" in line:
            key, value = line.split(":", 1)
            status[key] = value.strip()

assert status.get("CapEff") == "0000000000000000", status.get("CapEff")
assert status.get("NoNewPrivs") == "1", status.get("NoNewPrivs")
assert status.get("Seccomp") == "2", status.get("Seccomp")

try:
    with open("/app/.a13-write-test", "w", encoding="utf-8") as handle:
        handle.write("unexpected")
except OSError:
    pass
else:
    raise AssertionError("/app unexpectedly writable")

tmp_path = "/tmp/a13-runtime-test"
with open(tmp_path, "w", encoding="utf-8") as handle:
    handle.write("tmpfs writable")
os.unlink(tmp_path)

setid_files = []
for root, _, files in os.walk("/usr"):
    for name in files:
        path = os.path.join(root, name)
        try:
            mode = os.stat(path).st_mode
        except (FileNotFoundError, PermissionError):
            continue
        if stat.S_ISREG(mode) and mode & (stat.S_ISUID | stat.S_ISGID):
            setid_files.append(path)

assert not setid_files, setid_files

import devsecops
print("Alpine runtime checks passed")
print("UID/GID:", os.geteuid(), os.getegid())
print("Application version:", devsecops.__version__)
print("Capabilities:", status["CapEff"])
print("NoNewPrivs:", status["NoNewPrivs"])
print("Seccomp:", status["Seccomp"])
print("Read-only /app and writable /tmp verified")
print("pip, ensurepip and SUID/SGID files: absent")
'

echo "===== VERIFY INSECURE NEGATIVE CONTROL ====="
docker run --rm --entrypoint python "$INSECURE_IMAGE" -c '
import os
import stat

assert os.geteuid() == 0
app_stat = os.stat("/app/devsecops")
assert app_stat.st_mode & stat.S_IWOTH
print("Negative control confirmed: root and world-writable application")
'

echo "===== TRIVY DOCKERFILE CONFIGURATION SCANS ====="
trivy config --format json \
    --output "$REPORT_DIR/alpine-candidate-config.json" \
    platform/docker/Dockerfile.alpine-candidate

trivy config --format json \
    --output "$REPORT_DIR/insecure-config.json" \
    platform/docker/fixtures/insecure.Dockerfile

python - "$REPORT_DIR/alpine-candidate-config.json" "$REPORT_DIR/insecure-config.json" <<'PY'
import json
import sys
from pathlib import Path

def findings(path):
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    return [
        item
        for result in report.get("Results", [])
        for item in result.get("Misconfigurations", [])
    ]

candidate = findings(sys.argv[1])
insecure = findings(sys.argv[2])

blocking = [
    item for item in candidate
    if str(item.get("Severity", "")).upper() in {"HIGH", "CRITICAL"}
]
negative = [
    item for item in insecure
    if str(item.get("Severity", "")).upper() in {"HIGH", "CRITICAL"}
]

if blocking:
    for item in blocking:
        print(item.get("ID"), item.get("Severity"), item.get("Title"))
    raise SystemExit("Alpine Dockerfile has HIGH/CRITICAL misconfigurations")

if not negative:
    raise SystemExit("Negative control did not produce HIGH/CRITICAL findings")

print(f"Alpine Dockerfile: {len(candidate)} findings; zero HIGH/CRITICAL")
print(f"Insecure Dockerfile: {len(insecure)} findings; {len(negative)} HIGH/CRITICAL")
PY

echo "===== TRIVY ALPINE IMAGE VULNERABILITY SCAN ====="
trivy image --scanners vuln --format json \
    --output "$REPORT_DIR/alpine-candidate-vulnerabilities.json" \
    "$IMAGE"

echo "===== GENERATE ALPINE CYCLONEDX SBOM ====="
trivy image --format cyclonedx \
    --output "$REPORT_DIR/alpine-candidate-sbom.cdx.json" \
    "$IMAGE"

echo "===== CAPTURE ALPINE IMAGE METADATA ====="
docker image inspect "$IMAGE" \
    > "$REPORT_DIR/alpine-candidate-image-inspect.json"

echo "===== STRICT ALPINE VULNERABILITY POLICY ====="
python - "$REPORT_DIR/alpine-candidate-vulnerabilities.json" \
    "$REPORT_DIR/alpine-candidate-vulnerability-policy.txt" <<'PY'
import json
import sys
from collections import Counter

from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
output = Path(sys.argv[2])

unique = {}
for result in report.get("Results", []):
    for item in result.get("Vulnerabilities", []) or []:
        vulnerability_id = item.get("VulnerabilityID")
        if vulnerability_id:
            unique.setdefault(vulnerability_id, item)

counts = Counter(
    str(item.get("Severity", "UNKNOWN")).upper()
    for item in unique.values()
)

lines = [
    "A13 ALPINE CANDIDATE VULNERABILITY POLICY",
    f"Unique vulnerabilities: {len(unique)}",
]
for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
    lines.append(f"{severity}: {counts[severity]}")

blocking = [
    item for item in unique.values()
    if str(item.get("Severity", "")).upper() in {"CRITICAL", "HIGH"}
]

lines.append("")
if blocking:
    lines.append("POLICY STATUS: BLOCKED — HIGH/CRITICAL findings detected")
    for item in sorted(blocking, key=lambda value: value.get("VulnerabilityID", "")):
        lines.append(
            f"- {item.get('VulnerabilityID')} | {item.get('PkgName')} | "
            f"Installed: {item.get('InstalledVersion')} | "
            f"Fixed: {item.get('FixedVersion') or 'No fix listed'}"
        )
else:
    lines.append("POLICY STATUS: PASS — zero CRITICAL and HIGH findings")

output.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))

if blocking:
    raise SystemExit(2)
PY

echo "===== FINAL IMAGE SMOKE TEST ====="
docker run --rm "$IMAGE"

echo "===== A13 ALPINE VALIDATION PASSED ====="
echo "Image: $IMAGE"
echo "Reports and SBOM: $REPORT_DIR"
