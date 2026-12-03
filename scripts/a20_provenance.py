"""Generate, sign and verify local build provenance using Cosign."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
BUILD_TYPE = "https://career-projects.local/a20/docker-build/v1"
DIGEST_PATTERN = re.compile(r"^sha256:[a-f0-9]{64}$")
BASE_IMAGE_PATTERN = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+@sha256:[a-fA-F0-9]{64})",
    re.MULTILINE,
)
EXCLUDED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "artifacts",
    "validation-evidence",
    "build",
    "dist",
}


class ProvenanceError(ValueError):
    """Raised when provenance generation or verification fails."""


def sha256_file(path: Path) -> str:
    """Return a file's SHA-256 digest."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise ProvenanceError(f"Cannot hash {path}: {exc}") from exc
    return digest.hexdigest()


def source_tree_digest(root: Path) -> str:
    """Hash repository source files deterministically, excluding generated output."""
    digest = hashlib.sha256()
    files = []

    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(root)

        if any(part in EXCLUDED_DIRECTORIES for part in relative.parts):
            continue

        files.append((relative.as_posix(), path))

    for relative, path in sorted(files, key=lambda item: item[0]):
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(bytes.fromhex(sha256_file(path)))
        digest.update(b"\0")

    return digest.hexdigest()


def run_command(
    command: list[str],
    *,
    cwd: Path,
    description: str,
) -> str:
    """Execute a command and fail closed with useful diagnostics."""
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise ProvenanceError(f"{description}: cannot execute command: {exc}") from exc

    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise ProvenanceError(f"{description} failed ({result.returncode}): {detail}")

    return result.stdout.strip()


def validate_provenance(document: object) -> dict[str, Any]:
    """Validate required in-toto subject and SLSA provenance fields."""
    if not isinstance(document, dict):
        raise ProvenanceError("Provenance root must be a JSON object")

    if document.get("_type") != STATEMENT_TYPE:
        raise ProvenanceError("Unsupported or missing in-toto statement type")

    if document.get("predicateType") != PREDICATE_TYPE:
        raise ProvenanceError("Unsupported or missing SLSA predicate type")

    subjects = document.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise ProvenanceError("Provenance must contain exactly one image subject")

    subject = subjects[0]
    if not isinstance(subject, dict) or not subject.get("name"):
        raise ProvenanceError("Image subject is incomplete")

    digests = subject.get("digest")
    if not isinstance(digests, dict):
        raise ProvenanceError("Image subject digest is missing")

    image_digest = digests.get("sha256")
    if not isinstance(image_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", image_digest):
        raise ProvenanceError("Image subject requires a valid SHA-256 digest")

    predicate = document.get("predicate")
    if not isinstance(predicate, dict):
        raise ProvenanceError("SLSA predicate must be an object")

    definition = predicate.get("buildDefinition")
    details = predicate.get("runDetails")
    if not isinstance(definition, dict) or not isinstance(details, dict):
        raise ProvenanceError("SLSA buildDefinition or runDetails is missing")

    if definition.get("buildType") != BUILD_TYPE:
        raise ProvenanceError("Unexpected build type")

    external = definition.get("externalParameters")
    materials = definition.get("resolvedDependencies")
    if not isinstance(external, dict) or not isinstance(materials, list) or not materials:
        raise ProvenanceError("Build parameters or resolved dependencies are missing")

    source_digest = external.get("source_tree_sha256")
    if not isinstance(source_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", source_digest):
        raise ProvenanceError("Source tree SHA-256 is missing or invalid")

    builder = details.get("builder")
    metadata = details.get("metadata")
    if not isinstance(builder, dict) or not builder.get("id"):
        raise ProvenanceError("Builder identity is missing")

    if not isinstance(metadata, dict) or not metadata.get("startedOn"):
        raise ProvenanceError("Build metadata is incomplete")

    return document


def load_provenance(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProvenanceError(f"Cannot load provenance {path}: {exc}") from exc
    return validate_provenance(document)


def generate_provenance(
    root: Path,
    image_tag: str,
    dockerfile: Path,
    output: Path,
    cosign_path: Path,
) -> dict[str, Any]:
    """Build the image and generate provenance for its immutable local image ID."""
    root = root.resolve()
    dockerfile = (root / dockerfile).resolve()
    output = (root / output).resolve()
    cosign_path = (root / cosign_path).resolve()

    if not dockerfile.is_file():
        raise ProvenanceError(f"Dockerfile does not exist: {dockerfile}")

    if not cosign_path.is_file():
        raise ProvenanceError(f"Cosign executable does not exist: {cosign_path}")

    if output.exists():
        raise ProvenanceError(f"Refusing to overwrite provenance: {output}")

    try:
        dockerfile_text = dockerfile.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProvenanceError(f"Cannot read Dockerfile: {exc}") from exc

    base_match = BASE_IMAGE_PATTERN.search(dockerfile_text)
    if not base_match:
        raise ProvenanceError("Dockerfile must use a digest-pinned FROM image")

    base_image = base_match.group(1)
    base_name, base_digest = base_image.rsplit("@", 1)

    source_digest = source_tree_digest(root)
    dockerfile_digest = sha256_file(dockerfile)
    git_commit = run_command(
        ["git", "rev-parse", "HEAD"], cwd=root, description="Read Git revision"
    )
    git_status = run_command(
        ["git", "status", "--porcelain", "--untracked-files=all"],
        cwd=root,
        description="Read Git working-tree state",
    )
    git_status_digest = hashlib.sha256(git_status.encode("utf-8")).hexdigest()
    docker_version = run_command(
        ["docker", "version", "--format", "{{.Server.Version}}"],
        cwd=root,
        description="Read Docker server version",
    )

    started = datetime.now(UTC).isoformat()
    invocation_id = str(uuid.uuid4())

    build_command = [
        "docker",
        "build",
        "--file",
        dockerfile.relative_to(root).as_posix(),
        "--tag",
        image_tag,
        ".",
    ]
    run_command(build_command, cwd=root, description="Build A20 image")

    image_id = run_command(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image_tag],
        cwd=root,
        description="Inspect built image",
    )
    finished = datetime.now(UTC).isoformat()

    if not DIGEST_PATTERN.fullmatch(image_id):
        raise ProvenanceError(f"Docker returned an invalid image ID: {image_id}")

    document = {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": image_tag,
                "digest": {"sha256": image_id.removeprefix("sha256:")},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {
                    "context": ".",
                    "dockerfile": dockerfile.relative_to(root).as_posix(),
                    "image_tag": image_tag,
                    "source_tree_sha256": source_digest,
                    "git_commit": git_commit,
                    "git_dirty": bool(git_status),
                    "git_status_sha256": git_status_digest,
                    "build_command": build_command,
                },
                "internalParameters": {
                    "docker_server_version": docker_version,
                    "cosign_version": run_command(
                        [str(cosign_path), "version"],
                        cwd=root,
                        description="Read Cosign version",
                    ),
                },
                "resolvedDependencies": [
                    {
                        "uri": "file:source-tree",
                        "digest": {"sha256": source_digest},
                    },
                    {
                        "uri": f"git+local:{root.as_posix()}",
                        "digest": {"gitCommit": git_commit},
                    },
                    {
                        "uri": f"file:{dockerfile.relative_to(root).as_posix()}",
                        "digest": {"sha256": dockerfile_digest},
                    },
                    {
                        "uri": base_name,
                        "digest": {"sha256": base_digest.removeprefix("sha256:")},
                    },
                ],
            },
            "runDetails": {
                "builder": {"id": "local-docker-engine"},
                "metadata": {
                    "invocationId": invocation_id,
                    "startedOn": started,
                    "finishedOn": finished,
                    "completeness": {
                        "parameters": True,
                        "environment": True,
                        "materials": True,
                    },
                    "reproducible": False,
                },
            },
        },
    }

    validate_provenance(document)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return document


def cosign_sign(
    cosign: Path,
    key: Path,
    provenance: Path,
    bundle: Path,
    root: Path,
) -> None:
    """Sign a validated provenance document and retain its Sigstore bundle."""
    load_provenance(provenance)

    for path in (cosign, key, provenance):
        if not path.is_file():
            raise ProvenanceError(f"Required signing input is missing: {path}")

    if bundle.exists():
        raise ProvenanceError(f"Refusing to overwrite signature bundle: {bundle}")

    run_command(
        [
            str(cosign.resolve()),
            "sign-blob",
            "--yes",
            "--key",
            str(key.resolve()),
            "--bundle",
            str(bundle.resolve()),
            str(provenance.resolve()),
        ],
        cwd=root,
        description="Cosign provenance signing",
    )

    if not bundle.is_file() or bundle.stat().st_size == 0:
        raise ProvenanceError("Cosign did not produce a non-empty signature bundle")


def cosign_verify(
    cosign: Path,
    public_key: Path,
    provenance: Path,
    bundle: Path,
    root: Path,
) -> None:
    """Verify a provenance signature against the explicitly trusted public key."""
    load_provenance(provenance)

    for path in (cosign, public_key, provenance, bundle):
        if not path.is_file():
            raise ProvenanceError(f"Required verification input is missing: {path}")

    run_command(
        [
            str(cosign.resolve()),
            "verify-blob",
            "--key",
            str(public_key.resolve()),
            "--bundle",
            str(bundle.resolve()),
            str(provenance.resolve()),
        ],
        cwd=root,
        description="Cosign signature verification",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)

    generate = subparsers.add_parser("generate", help="Build image and generate provenance")
    generate.add_argument("--root", type=Path, default=Path("."))
    generate.add_argument("--image-tag", required=True)
    generate.add_argument("--dockerfile", type=Path, required=True)
    generate.add_argument("--output", type=Path, required=True)
    generate.add_argument("--cosign", type=Path, required=True)

    sign = subparsers.add_parser("sign", help="Sign provenance and create a bundle")
    sign.add_argument("--root", type=Path, default=Path("."))
    sign.add_argument("--cosign", type=Path, required=True)
    sign.add_argument("--key", type=Path, required=True)
    sign.add_argument("--provenance", type=Path, required=True)
    sign.add_argument("--bundle", type=Path, required=True)

    verify = subparsers.add_parser("verify", help="Verify provenance signature")
    verify.add_argument("--root", type=Path, default=Path("."))
    verify.add_argument("--cosign", type=Path, required=True)
    verify.add_argument("--public-key", type=Path, required=True)
    verify.add_argument("--provenance", type=Path, required=True)
    verify.add_argument("--bundle", type=Path, required=True)

    args = parser.parse_args()

    try:
        if args.action == "generate":
            document = generate_provenance(
                args.root,
                args.image_tag,
                args.dockerfile,
                args.output,
                args.cosign,
            )
            print("PASS: provenance generated")
            print(f"Image: {document['subject'][0]['name']}")
            print(f"Image ID: sha256:{document['subject'][0]['digest']['sha256']}")
            source_tree_sha256 = document["predicate"]["buildDefinition"]["externalParameters"][
                "source_tree_sha256"
            ]
            print(f"Source tree SHA-256: {source_tree_sha256}")
            print(f"Output: {args.output}")
        elif args.action == "sign":
            cosign_sign(args.cosign, args.key, args.provenance, args.bundle, args.root)
            print(f"PASS: provenance signed; bundle retained at {args.bundle}")
        else:
            cosign_verify(
                args.cosign,
                args.public_key,
                args.provenance,
                args.bundle,
                args.root,
            )
            print("PASS: signature and provenance verified against trusted public key")

        return 0
    except ProvenanceError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
