# A12 — RBAC, MFA and JIT Access Control

## Purpose and scope

This milestone implements a local reference simulation of role-based access
control (RBAC), MFA step-up concepts and time-bounded just-in-time (JIT)
privileged access. It is intended for engineering demonstration and automated
testing, not as a production identity or privileged-access service.

## Role and permission boundaries

`AccessControl` registers named roles with explicit permission sets, resource
patterns and optional MFA-required permissions. Resource and permission
matching uses case-sensitive wildcard matching. Role assignments are evaluated
against both permission and resource scope; unmatched access is denied.

Normal role assignment requires the assigning identity to hold `rbac:assign`
authority covering the target subject resource. Self-assignment is rejected.
The private bootstrap operation is reserved for trusted local provisioning.
Python visibility conventions are not a security boundary: callers must not
expose bootstrap operations to untrusted code. An integrating service must
authenticate and authorize provisioning callers.

## Access decisions and MFA step-up

Access evaluation considers assigned roles and active JIT grants. Sensitive
permissions declared by a role or JIT grant require a recent, timezone-aware
MFA assertion. The default assertion freshness window is 300 seconds.
Missing, stale or future-dated assertions deny sensitive access.

The MFA assertion is represented by a timestamp supplied to this local
simulation. No authenticator, identity provider, cryptographic challenge or
MFA factor is integrated.

## JIT request and approval lifecycle

A requester must select a registered role, a resource inside that role's
resource boundary, a bounded duration and a non-empty justification. A recent
MFA assertion is required to submit the request.

Requests remain pending until an independent approver acts. Self-approval is
prohibited. An approver must hold `jit:approve` permission for the requested
resource and must provide a recent MFA assertion. Successful approval creates
an active grant with a calculated expiry time.

The configured maximum JIT duration bounds requests. Expired grants cease
authorizing access; the expiry operation records the transition. Active grants
can be revoked by the requester or approver, and unrelated actors cannot
revoke them.

## Audit evidence

Access decisions and JIT lifecycle transitions are recorded through the
existing structured, redacting, hash-chained `AuditLogger`. Tests verify the
audit chain after access and JIT lifecycle operations.

## Validation

The focused A12 test module covers role/resource boundaries, positive and
negative access decisions, MFA freshness, JIT request constraints, independent
approval, unauthorized approval rejection, self-approval prevention, expiry,
revocation, and audit verification.

## Explicit limitations

This lab is not Microsoft Entra Privileged Identity Management (PIM) and does
not implement Microsoft Entra Conditional Access. It has no Entra tenant,
Graph/API integration, directory synchronization, provider-managed eligible
assignments, approval workflow, access reviews, authentication session
controls or Conditional Access policy evaluation.

The implementation is in-memory and does not provide durable state, distributed
coordination, production identity authentication, a real MFA provider or live
cloud enforcement. The timestamp-based MFA assertion is a testable concept,
not proof of an actual authentication factor. Provider-specific integration,
security review and operational controls would be required before production use.
