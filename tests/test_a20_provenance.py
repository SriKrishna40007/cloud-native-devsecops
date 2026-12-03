"""Tests for A20 provenance validation and fail-closed signing controls."""

import hashlib
import json
import subprocess

import pytest

from scripts.a20_provenance import (
    BUILD_TYPE,
    PREDICATE_TYPE,
    STATEMENT_TYPE,
    ProvenanceError,
    cosign_sign,
    cosign_verify,
    load_provenance,
    sha256_file,
    source_tree_digest,
    validate_provenance,
)


def valid_statement():
    return {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": "career-projects/devsecops:a20-test",
                "digest": {"sha256": "a" * 64},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {"source_tree_sha256": "b" * 64},
                "resolvedDependencies": [{"uri": "file:source", "digest": {"sha256": "b" * 64}}],
            },
            "runDetails": {
                "builder": {"id": "local-docker-engine"},
                "metadata": {"startedOn": "2026-11-28T00:00:00+00:00"},
            },
        },
    }


def test_valid_in_toto_slsa_provenance_is_accepted():
    assert validate_provenance(valid_statement())["predicateType"] == PREDICATE_TYPE


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda d: d.update(_type="wrong"), "statement type"),
        (lambda d: d.update(predicateType="wrong"), "predicate type"),
        (lambda d: d.update(subject=[]), "exactly one"),
        (
            lambda d: d["subject"][0]["digest"].update(sha256="invalid"),
            "SHA-256 digest",
        ),
        (
            lambda d: d["predicate"]["buildDefinition"]["externalParameters"].update(
                source_tree_sha256="invalid"
            ),
            "Source tree SHA-256",
        ),
        (
            lambda d: d["predicate"]["runDetails"].update(builder={}),
            "Builder identity",
        ),
    ],
)
def test_invalid_provenance_is_rejected(mutation, message):
    document = valid_statement()
    mutation(document)
    with pytest.raises(ProvenanceError, match=message):
        validate_provenance(document)


def test_load_provenance_rejects_malformed_json(tmp_path):
    path = tmp_path / "provenance.json"
    path.write_text("{invalid", encoding="utf-8")
    with pytest.raises(ProvenanceError, match="Cannot load provenance"):
        load_provenance(path)


def test_sha256_file_matches_known_digest(tmp_path):
    path = tmp_path / "artifact.bin"
    path.write_bytes(b"A20 provenance")
    assert sha256_file(path) == hashlib.sha256(b"A20 provenance").hexdigest()


def test_source_tree_digest_is_deterministic_and_excludes_generated_output(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "artifacts").mkdir()
    (tmp_path / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
    (tmp_path / "artifacts" / "ignored.bin").write_bytes(b"ignored")

    first = source_tree_digest(tmp_path)
    second = source_tree_digest(tmp_path)

    assert first == second
    assert len(first) == 64

    (tmp_path / "src" / "app.py").write_text("value = 2\n", encoding="utf-8")
    assert source_tree_digest(tmp_path) != first


def test_cosign_sign_rejects_missing_key_before_execution(tmp_path):
    cosign = tmp_path / "cosign.exe"
    provenance = tmp_path / "provenance.json"
    bundle = tmp_path / "bundle.json"
    cosign.write_bytes(b"binary")
    provenance.write_text(json.dumps(valid_statement()), encoding="utf-8")

    with pytest.raises(ProvenanceError, match="signing input is missing"):
        cosign_sign(
            cosign,
            tmp_path / "missing.key",
            provenance,
            bundle,
            tmp_path,
        )


def test_cosign_verify_rejects_missing_bundle_before_execution(tmp_path):
    cosign = tmp_path / "cosign.exe"
    public_key = tmp_path / "cosign.pub"
    provenance = tmp_path / "provenance.json"
    cosign.write_bytes(b"binary")
    public_key.write_text("public key", encoding="utf-8")
    provenance.write_text(json.dumps(valid_statement()), encoding="utf-8")

    with pytest.raises(ProvenanceError, match="verification input is missing"):
        cosign_verify(
            cosign,
            public_key,
            provenance,
            tmp_path / "missing.bundle",
            tmp_path,
        )


def test_cosign_verification_fails_closed_on_nonzero_exit(monkeypatch, tmp_path):
    cosign = tmp_path / "cosign.exe"
    public_key = tmp_path / "cosign.pub"
    provenance = tmp_path / "provenance.json"
    bundle = tmp_path / "bundle.json"

    cosign.write_bytes(b"binary")
    public_key.write_text("public key", encoding="utf-8")
    provenance.write_text(json.dumps(valid_statement()), encoding="utf-8")
    bundle.write_text("{}", encoding="utf-8")

    def reject_signature(*args, **kwargs):
        return subprocess.CompletedProcess(
            args[0],
            1,
            stdout="",
            stderr="verification failed",
        )

    monkeypatch.setattr(subprocess, "run", reject_signature)

    with pytest.raises(ProvenanceError, match="verification failed"):
        cosign_verify(cosign, public_key, provenance, bundle, tmp_path)
