# A30 — A13 Image Security Review

Date: 3 December 2026
Scope: Selected A13 hardened container image

## Selected image

career-projects/devsecops:a13-alpine-hardened

The selected Alpine candidate is digest-pinned and uses a non-root
runtime identity. Its runtime restrictions and negative-control checks
are documented in docs/A13-DOCKER-HARDENING.md.

## Vulnerability assessment

The raw Trivy JSON contains repeated vulnerability entries. The A13
validation script deduplicates entries by VulnerabilityID before
calculating unique severity counts.

Authoritative unique counts for the selected Alpine candidate:

- CRITICAL: 0
- HIGH: 0
- MEDIUM: 4
- LOW: 2
- UNKNOWN: 0

The Alpine candidate policy reports PASS: zero CRITICAL and HIGH findings.

## Rejected Debian comparison

The Debian hardened image is not the selected A13 candidate.
Its separate scan reports 53 HIGH and 13 UNKNOWN findings.
These findings remain visible and were not suppressed, downgraded,
or accepted as harmless. The Debian candidate was rejected.

## Evidence

- validation-evidence/a13/alpine-candidate-vulnerabilities.json
- validation-evidence/a13/alpine-candidate-vulnerability-policy.txt
- validation-evidence/a13/hardened-vulnerabilities.json
- validation-evidence/a13/vulnerability-policy.txt
- scripts/validate_a13_alpine.sh

## Review conclusion

The selected Alpine candidate satisfies the recorded A13 vulnerability
policy. This conclusion applies to the selected image and recorded scan;
it does not constitute a blanket security approval of the entire
programme or a guarantee against newly disclosed vulnerabilities.

A30.3 broader security review remains open pending review of the
remaining project security controls and release evidence.
