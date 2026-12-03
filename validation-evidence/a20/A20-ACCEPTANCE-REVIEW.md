# A20 — Provenance and Image Signatures: Acceptance Review

**Acceptance date:** 28 November 2026  
**Status:** Accepted — all six detailed gates passed  
**Project:** Cloud-Native & DevSecOps

## Gate-by-gate review

| Gate | Acceptance result | Retained evidence |
|---|---|---|
| A20.1 Generate build provenance evidence | PASS — in-toto Statement v1 with SLSA provenance v1 generated for the local Docker image. | `provenance.json`, `image-inspect.json` |
| A20.2 Sign build artifacts or images with Cosign | PASS — the provenance build artifact was signed using Cosign 3.1.6. | `provenance.sigstore.json`, `a20-signing.pub` |
| A20.3 Verify signatures against trusted identity or key material | PASS — positive verification succeeded against the retained trusted public key. | `positive-verification.log`, `a20-signing.pub` |
| A20.4 Reject unsigned or incorrectly signed artifacts | PASS — wrong-key and tampered-provenance signatures were rejected. Unsigned input was rejected by the wrapper because its required bundle was missing. | `negative-wrong-key-verification.log`, `negative-tampered-verification.log`, `negative-unsigned-verification.log` |
| A20.5 Retain provenance and verification output | PASS — provenance, signature bundle, public key, image inspection, positive and negative verification outputs, and tool versions are retained and checksummed. | This directory and `SHA256SUMS` |
| A20.6 Document local signing trust assumptions | PASS — local key custody, public-key trust anchor, Sigstore transparency-log and timestamp dependencies, and limitations are documented. | `../../docs/A20-PROVENANCE-AND-IMAGE-SIGNING.md` |

## Consolidated validation

- Full Project A test suite: **339 passed**.
- Ruff lint: passed.
- Ruff format check: passed; 44 files already formatted.
- Python compilation: passed.
- Dependency consistency (`pip check`): passed.
- All 12 pre-review retained evidence checksums: passed.
- Cosign positive verification against the trusted public key: passed.
- Provenance subject and local Docker image ID: exact match.
- Private signing key: Git-ignored and absent from retained evidence.
- `git diff --check`: passed.

## Trust model and limitations

- The retained signature covers the provenance artifact. The Docker image itself was not directly signed; no OCI registry manifest signature is claimed.
- The provenance subject is a local Docker image ID, not a registry manifest digest.
- The signed provenance is a point-in-time build record. The trust-model documentation was corrected after the provenance snapshot was generated. The signed build-time record was preserved rather than silently regenerated; it must not be represented as a digest of the subsequently updated repository state.
- The observed Cosign bundle v0.3 contains Rekor transparency-log evidence, inclusion proof/checkpoint and RFC 3161 timestamp verification data. Signing therefore depends on the configured Sigstore transparency-log and timestamp services; this workflow is not fully offline.
- The retained public key is the explicit local trust anchor. Transparency-log and timestamp evidence does not independently establish the local operator's identity or prove that the build host was uncompromised.
- No remote builder attestation, registry publication, reproducible-build claim or production signing identity is asserted.
- The unsigned negative test demonstrates fail-closed rejection when the required bundle is missing; it does not claim a malformed bundle was independently tested by Cosign.

## Decision

All six A20 detailed acceptance gates are satisfied within the documented local-build scope. A20 is accepted. No intermediate Git commit or push was created; the consolidated Git release remains deferred.
