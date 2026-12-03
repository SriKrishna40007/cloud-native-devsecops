# A20 — Build Provenance and Image Signing

## Objective

Generate verifiable local build provenance, sign the provenance artifact with
Cosign, verify it against an explicitly trusted public key, and reject missing,
modified or incorrectly signed evidence.

## Scope and trust model

A20 uses a locally managed, key-based signing identity. The private key is
generated and retained locally; no hosted signing identity or container
registry is used.

Important observed Cosign behaviour: Cosign v3.1.6 `sign-blob` produced
Sigstore bundle v0.3 evidence containing Rekor transparency-log entries,
inclusion proofs and RFC 3161 timestamp verification data. Therefore, this
workflow is not fully independent of external Sigstore infrastructure during
signing. Signing requires access to the configured Sigstore transparency-log
and timestamp services. Verification validates the bundled signature and
verification material against the explicitly trusted public key and Cosign's
trust roots.

The private key is encrypted by Cosign and remains in the ignored local
`artifacts/tools/cosign/` directory. It must never be committed, copied into
Docker build contexts, or included in retained evidence.

The public key is copied to `validation-evidence/a20/` and is the explicit trust
anchor used by local verification. A verifier must obtain this key through a
trusted channel. A public key stored beside a signature is not, by itself,
proof that the key is trusted.

## Provenance format

The generator emits an in-toto Statement v1 with an SLSA provenance v1
predicate. The subject is the locally built Docker image, identified by its
immutable Docker image ID (`sha256`).

The provenance records:

- Image tag and immutable image ID.
- Git commit and whether the working tree was dirty.
- SHA-256 of the source tree and Git status.
- Dockerfile path and SHA-256.
- Digest-pinned base image reference.
- Docker server version and build command.
- Local builder identity and build timestamps.
- Cosign version used by the workflow.

The source-tree digest excludes generated evidence, local artifacts, virtual
environments and Git internals. The source tree is hashed deterministically by
relative path and file content.

A dirty working tree is recorded, not misrepresented as a clean commit. The
source-tree hash is the content identity for the captured local build inputs.

## Image digest semantics

This workflow builds and signs the provenance statement, not a registry-hosted
OCI manifest. The subject digest is the local Docker image ID (the image
configuration/content identity returned by `docker image inspect`).

No registry manifest digest, remote distribution or production deployment is
claimed. The provenance statement binds the local image ID to the recorded
build inputs.

## Signing and verification

Cosign signs the exact provenance JSON bytes and writes a Sigstore bundle.
Verification requires all of:

1. The provenance document passes structural validation.
2. The provenance file exists.
3. The signature bundle exists.
4. The trusted public key exists.
5. Cosign successfully verifies the bundle against that public key.

A changed provenance document, missing bundle, missing key or invalid
signature is a hard failure. The signing key password is supplied interactively
or through the Cosign-supported environment variable; it must not be written
to scripts, evidence, logs or source control.

## Observed Sigstore bundle behaviour

The retained `provenance.sigstore.json` uses media type
`application/vnd.dev.sigstore.bundle.v0.3+json`. Its verification material
contains a Rekor `hashedrekord` entry, an inclusion proof/checkpoint and RFC
3161 timestamp data. The negative wrong-key test also demonstrated rejection
when the bundle's transparency-log certificate did not match the supplied
trusted key.

The A20 trust decision remains anchored to the separately retained local
public key. Rekor and timestamp evidence provide additional integrity and
time-related verification material; they do not replace explicit key trust.

## Key handling and limitations

- Keep the encrypted private key and its password separate.
- Back up the private key securely outside this repository if recovery is
  required; do not put it in Git or the evidence directory.
- The public key is retained as verification material.
- Local key possession is the trust root; this workflow does not prove an
  independently verified human or CI identity.
- The retained signature bundle includes Rekor transparency-log inclusion
  evidence and RFC 3161 timestamp verification data, as observed in this run.
  These external attestations do not establish the identity of the local
  operator or prove that the build host was uncompromised.
- No remote builder attestation, registry image signature or reproducible-build
  claim is made.
- A local Docker image ID is not interchangeable with a registry manifest
  digest.
- Build provenance is evidence of the recorded local process, not proof that
  the host itself was uncompromised.

## Reproduction

Run from the repository root in Git Bash. The A20 commands and final evidence
manifest are recorded in `validation-evidence/a20/`.

```bash
artifacts/tools/cosign/cosign.exe version

.venv/Scripts/python.exe scripts/a20_provenance.py generate \
  --image-tag career-projects/devsecops:a20-provenance \
  --dockerfile platform/docker/Dockerfile.alpine-candidate \
  --output validation-evidence/a20/provenance.json \
  --cosign artifacts/tools/cosign/cosign.exe

.venv/Scripts/python.exe scripts/a20_provenance.py sign \
  --cosign artifacts/tools/cosign/cosign.exe \
  --key artifacts/tools/cosign/a20-signing.key \
  --provenance validation-evidence/a20/provenance.json \
  --bundle validation-evidence/a20/provenance.sigstore.json

.venv/Scripts/python.exe scripts/a20_provenance.py verify \
  --cosign artifacts/tools/cosign/cosign.exe \
  --public-key validation-evidence/a20/a20-signing.pub \
  --provenance validation-evidence/a20/provenance.json \
  --bundle validation-evidence/a20/provenance.sigstore.json

.venv/Scripts/python.exe -m pytest -q tests/test_a20_provenance.py
echo
echo "========== A20 FILES CREATED =========="
ls -l scripts/a20_provenance.py tests/test_a20_provenance.py docs/A20-PROVENANCE-AND-IMAGE-SIGNING.md
