# A12 — Acceptance Evidence

Date: 26 November 2026
Milestone: A12 — RBAC, MFA and JIT concepts
Repository: `cloud-native-devsecops`
Branch at validation: `main`

## Acceptance outcome

All seven A12 detailed acceptance gates are accepted within the documented
local reference-simulation scope.

| Gate | Acceptance evidence |
|---|---|
| A12.1 | Roles define explicit permissions, resource patterns and optional MFA-required permissions. Normal role assignment requires scoped `rbac:assign` authority; bootstrap provisioning is explicitly trusted. |
| A12.2 | Access evaluation tests demonstrate allowed and denied decisions for assigned roles, permissions and resource boundaries. |
| A12.3 | Sensitive role and JIT permissions require a recent MFA timestamp assertion. Missing, stale and future-dated assertions are rejected. |
| A12.4 | JIT requests validate role, resource scope, justification and bounded duration; successful requests remain pending until approval. |
| A12.5 | Self-approval and self-assignment are rejected. JIT approval requires independent `jit:approve` authority scoped to the requested resource and recent MFA. Unprivileged role assignment is rejected. |
| A12.6 | Tests demonstrate active grant access, expiry, revocation, rejection of unrelated revocation attempts and hash-chain audit verification. |
| A12.7 | Implementation documentation explicitly distinguishes this local simulation from Entra PIM and Conditional Access and records the missing provider and production capabilities. |

## Validation results

- Focused A12 tests: **24 passed**.
- Full Project A test suite: **279 passed**.
- `ruff check .`: passed.
- `ruff format --check .`: passed; 33 files already formatted.
- `python -m compileall -q src tests`: passed.
- `git diff --check`: passed.

## Scope and limitations

The implementation is an in-memory local reference simulation. MFA is modeled
using caller-supplied timestamps; no real MFA factor or identity provider is
connected. The bootstrap role-assignment operation is a trusted local
provisioning boundary and must not be exposed to untrusted callers. No Entra
PIM, Conditional Access, Graph integration, production persistence, distributed
coordination or live cloud enforcement is claimed.

See `docs/A12-RBAC-MFA-JIT-ACCESS-CONTROL.md` for implementation details and
limitations.

## Acceptance decision

A12 is accepted based on implementation, seven detailed acceptance gates,
focused and full-suite test results, lint, formatting, compilation, whitespace
validation, and documented simulation boundaries.

No commit, push, Entra tenant integration, cloud deployment or live provider
validation was performed as part of this acceptance.
