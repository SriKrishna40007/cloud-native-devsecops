"""Local RBAC, MFA step-up and just-in-time access reference implementation."""

from __future__ import annotations

import fnmatch
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from devsecops.audit import AuditLogger


@dataclass(frozen=True)
class Role:
    """A named permission boundary with explicit resource scopes."""

    name: str
    permissions: frozenset[str]
    resources: frozenset[str]
    mfa_required_permissions: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    subject: str
    permission: str
    resource: str
    reason: str


def _now() -> datetime:
    return datetime.now(UTC)


def _identity(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _aware_datetime(value: datetime, field_name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError(f"{field_name} must be a timezone-aware datetime.")
    return value.astimezone(UTC)


def _matches(patterns: frozenset[str], value: str) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


class AccessControl:
    """In-memory RBAC and JIT access engine with local hash-chained audit.

    This is a reference simulation. Role assignments and JIT state are held
    in memory; they are not a production identity or persistence service.
    """

    def __init__(
        self,
        audit_logger: AuditLogger,
        *,
        clock: Callable[[], datetime] = _now,
        max_jit_minutes: int = 120,
        mfa_max_age_seconds: int = 300,
    ) -> None:
        if not isinstance(audit_logger, AuditLogger):
            raise TypeError("audit_logger must be an AuditLogger.")
        if isinstance(max_jit_minutes, bool) or not isinstance(max_jit_minutes, int):
            raise ValueError("max_jit_minutes must be an integer.")
        if not 1 <= max_jit_minutes <= 1440:
            raise ValueError("max_jit_minutes must be between 1 and 1440.")
        if (
            isinstance(mfa_max_age_seconds, bool)
            or not isinstance(mfa_max_age_seconds, int)
            or mfa_max_age_seconds < 1
        ):
            raise ValueError("mfa_max_age_seconds must be a positive integer.")

        self.audit = audit_logger
        self.clock = clock
        self.max_jit_minutes = max_jit_minutes
        self.mfa_max_age_seconds = mfa_max_age_seconds
        self.roles: dict[str, Role] = {}
        self.assignments: dict[str, set[str]] = {}
        self.requests: dict[str, dict] = {}
        self.grants: dict[str, dict] = {}

    def _current_time(self) -> datetime:
        return _aware_datetime(self.clock(), "clock result")

    def _require_mfa(self, verified_at: datetime | None) -> None:
        if verified_at is None:
            raise PermissionError("MFA step-up verification is required.")
        verified = _aware_datetime(verified_at, "MFA verification time")
        age = (self._current_time() - verified).total_seconds()
        if age < 0 or age > self.mfa_max_age_seconds:
            raise PermissionError("MFA step-up assertion is expired or invalid.")

    def _record(
        self,
        *,
        actor: str,
        action: str,
        resource: str,
        outcome: str,
        correlation_id: str,
        details: dict,
    ) -> None:
        self.audit.append(
            actor=actor,
            action=action,
            resource=resource,
            outcome=outcome,
            correlation_id=correlation_id,
            details=details,
        )

    def register_role(
        self,
        name: str,
        *,
        permissions: set[str] | frozenset[str],
        resources: set[str] | frozenset[str],
        mfa_required_permissions: set[str] | frozenset[str] = frozenset(),
    ) -> Role:
        name = _identity(name, "role name")
        if name in self.roles:
            raise ValueError("Role already exists.")
        if not permissions or not resources:
            raise ValueError("Roles require permissions and resource scopes.")
        for collection_name, collection in (
            ("permissions", permissions),
            ("resources", resources),
            ("mfa_required_permissions", mfa_required_permissions),
        ):
            if not isinstance(collection, (set, frozenset)):
                raise TypeError(f"{collection_name} must be a set.")
            if any(not isinstance(item, str) or not item.strip() for item in collection):
                raise ValueError(f"{collection_name} contains an invalid entry.")

        role = Role(
            name=name,
            permissions=frozenset(permissions),
            resources=frozenset(resources),
            mfa_required_permissions=frozenset(mfa_required_permissions),
        )
        self.roles[name] = role
        return role

    def _bootstrap_role_assignment(self, subject: str, role_name: str) -> None:
        """Bootstrap an initial assignment through trusted local provisioning only."""
        subject = _identity(subject, "subject")
        role_name = _identity(role_name, "role name")
        if role_name not in self.roles:
            raise ValueError("Unknown role.")
        self._apply_role_assignment(subject, role_name, actor="access-control-bootstrap")

    def _apply_role_assignment(self, subject: str, role_name: str, *, actor: str) -> None:
        self.assignments.setdefault(subject, set()).add(role_name)
        self._record(
            actor=actor,
            action="rbac.role.assign",
            resource=f"subject/{subject}",
            outcome="success",
            correlation_id=str(uuid.uuid4()),
            details={"role": role_name},
        )

    def assign_role(self, subject: str, role_name: str, *, assigned_by: str) -> None:
        """Assign a role only when the actor has scoped rbac:assign authority.

        The assigned_by identity must be authenticated by the integrating
        identity boundary. This local reference engine does not authenticate
        identities or protect its private bootstrap operation from hostile code.
        """
        subject = _identity(subject, "subject")
        role_name = _identity(role_name, "role name")
        assigned_by = _identity(assigned_by, "assigned_by")
        if role_name not in self.roles:
            raise ValueError("Unknown role.")
        if assigned_by == subject:
            raise PermissionError("Self-assignment is prohibited.")

        assignment_resource = f"subject/{subject}"
        authorized = any(
            _matches(role.permissions, "rbac:assign")
            and _matches(role.resources, assignment_resource)
            for name in self.assignments.get(assigned_by, set())
            for role in (self.roles[name],)
        )
        if not authorized:
            raise PermissionError("Actor lacks rbac:assign permission for the target subject.")

        self._apply_role_assignment(subject, role_name, actor=assigned_by)

    def evaluate_access(
        self,
        subject: str,
        permission: str,
        resource: str,
        *,
        mfa_verified_at: datetime | None = None,
        correlation_id: str | None = None,
    ) -> AccessDecision:
        subject = _identity(subject, "subject")
        permission = _identity(permission, "permission")
        resource = _identity(resource, "resource")
        correlation_id = correlation_id or str(uuid.uuid4())

        matched_roles = [
            self.roles[name]
            for name in sorted(self.assignments.get(subject, set()))
            if _matches(self.roles[name].permissions, permission)
            and _matches(self.roles[name].resources, resource)
        ]

        jit_matches = [
            grant
            for grant in self.grants.values()
            if grant["subject"] == subject
            and grant["status"] == "ACTIVE"
            and grant["expires_at"] > self._current_time()
            and _matches(frozenset(grant["permissions"]), permission)
            and _matches(frozenset(grant["resources"]), resource)
        ]

        if not matched_roles and not jit_matches:
            decision = AccessDecision(
                False,
                subject,
                permission,
                resource,
                "No assigned role or active JIT grant covers this permission and resource.",
            )
        else:
            mfa_required = any(
                _matches(role.mfa_required_permissions, permission) for role in matched_roles
            ) or any(
                _matches(frozenset(grant["mfa_required_permissions"]), permission)
                for grant in jit_matches
            )
            if mfa_required:
                try:
                    self._require_mfa(mfa_verified_at)
                except (PermissionError, ValueError) as exc:
                    decision = AccessDecision(False, subject, permission, resource, str(exc))
                else:
                    decision = AccessDecision(
                        True,
                        subject,
                        permission,
                        resource,
                        "RBAC scope matched and recent MFA step-up verified.",
                    )
            else:
                decision = AccessDecision(
                    True,
                    subject,
                    permission,
                    resource,
                    "Assigned role or active JIT grant matched.",
                )

        self._record(
            actor=subject,
            action="rbac.access.evaluate",
            resource=resource,
            outcome="allowed" if decision.allowed else "denied",
            correlation_id=correlation_id,
            details={
                "permission": permission,
                "reason": decision.reason,
            },
        )
        return decision

    def request_jit(
        self,
        subject: str,
        role_name: str,
        *,
        resource: str,
        duration_minutes: int,
        reason: str,
        mfa_verified_at: datetime,
        correlation_id: str | None = None,
    ) -> dict:
        subject = _identity(subject, "subject")
        role_name = _identity(role_name, "role name")
        resource = _identity(resource, "resource")
        reason = _identity(reason, "reason")
        correlation_id = correlation_id or str(uuid.uuid4())

        if role_name not in self.roles:
            raise ValueError("Unknown JIT role.")
        if isinstance(duration_minutes, bool) or not isinstance(duration_minutes, int):
            raise ValueError("duration_minutes must be an integer.")
        if not 1 <= duration_minutes <= self.max_jit_minutes:
            raise ValueError("Requested duration exceeds the configured JIT boundary.")

        role = self.roles[role_name]
        if not _matches(role.resources, resource):
            raise PermissionError("Requested resource is outside the role resource boundary.")

        self._require_mfa(mfa_verified_at)
        request_id = str(uuid.uuid4())
        request = {
            "request_id": request_id,
            "subject": subject,
            "role": role_name,
            "permissions": sorted(role.permissions),
            "resources": [resource],
            "mfa_required_permissions": sorted(role.mfa_required_permissions),
            "duration_minutes": duration_minutes,
            "reason": reason,
            "status": "PENDING",
            "requested_at": self._current_time().isoformat(),
            "approver": None,
            "grant_id": None,
        }
        self.requests[request_id] = request
        self._record(
            actor=subject,
            action="jit.request",
            resource=resource,
            outcome="pending",
            correlation_id=correlation_id,
            details={
                "request_id": request_id,
                "role": role_name,
                "duration_minutes": duration_minutes,
                "reason": reason,
            },
        )
        return request.copy()

    def approve_jit(
        self,
        request_id: str,
        approver: str,
        *,
        mfa_verified_at: datetime,
        correlation_id: str | None = None,
    ) -> dict:
        request_id = _identity(request_id, "request_id")
        approver = _identity(approver, "approver")
        correlation_id = correlation_id or str(uuid.uuid4())

        request = self.requests.get(request_id)
        if request is None:
            raise ValueError("Unknown JIT request.")
        if request["status"] != "PENDING":
            raise ValueError("Only pending JIT requests can be approved.")
        if approver == request["subject"]:
            raise PermissionError("Self-approval is prohibited.")

        approver_roles = [self.roles[name] for name in self.assignments.get(approver, set())]
        authorized = any(
            _matches(role.permissions, "jit:approve")
            and any(_matches(role.resources, resource) for resource in request["resources"])
            for role in approver_roles
        )
        if not authorized:
            raise PermissionError(
                "Approver lacks jit:approve permission for the requested resource."
            )

        self._require_mfa(mfa_verified_at)
        now = self._current_time()
        grant_id = str(uuid.uuid4())
        expires_at = now + timedelta(minutes=request["duration_minutes"])
        grant = {
            "grant_id": grant_id,
            "request_id": request_id,
            "subject": request["subject"],
            "role": request["role"],
            "permissions": list(request["permissions"]),
            "resources": list(request["resources"]),
            "mfa_required_permissions": list(request["mfa_required_permissions"]),
            "approver": approver,
            "approved_at": now.isoformat(),
            "expires_at": expires_at,
            "status": "ACTIVE",
        }
        self.grants[grant_id] = grant
        request["status"] = "APPROVED"
        request["approver"] = approver
        request["grant_id"] = grant_id

        self._record(
            actor=approver,
            action="jit.approve",
            resource=f"jit-grant/{grant_id}",
            outcome="success",
            correlation_id=correlation_id,
            details={
                "request_id": request_id,
                "subject": request["subject"],
                "role": request["role"],
                "expires_at": expires_at.isoformat(),
            },
        )
        result = grant.copy()
        result["expires_at"] = expires_at.isoformat()
        return result

    def revoke_jit(
        self,
        grant_id: str,
        actor: str,
        *,
        reason: str,
        correlation_id: str | None = None,
    ) -> dict:
        grant_id = _identity(grant_id, "grant_id")
        actor = _identity(actor, "actor")
        reason = _identity(reason, "reason")
        correlation_id = correlation_id or str(uuid.uuid4())

        grant = self.grants.get(grant_id)
        if grant is None:
            raise ValueError("Unknown JIT grant.")
        if grant["status"] != "ACTIVE":
            raise ValueError("Only active JIT grants can be revoked.")
        if actor not in {grant["subject"], grant["approver"]}:
            raise PermissionError("Only the requester or approver may revoke this grant.")

        grant["status"] = "REVOKED"
        grant["revoked_at"] = self._current_time().isoformat()
        grant["revoked_by"] = actor
        self._record(
            actor=actor,
            action="jit.revoke",
            resource=f"jit-grant/{grant_id}",
            outcome="success",
            correlation_id=correlation_id,
            details={"reason": reason, "request_id": grant["request_id"]},
        )
        return {
            key: value.isoformat() if isinstance(value, datetime) else value
            for key, value in grant.items()
        }

    def expire_jit(self) -> list[str]:
        now = self._current_time()
        expired = []
        for grant_id, grant in self.grants.items():
            if grant["status"] == "ACTIVE" and grant["expires_at"] <= now:
                grant["status"] = "EXPIRED"
                grant["expired_at"] = now.isoformat()
                expired.append(grant_id)
                self._record(
                    actor="access-control-system",
                    action="jit.expire",
                    resource=f"jit-grant/{grant_id}",
                    outcome="expired",
                    correlation_id=str(uuid.uuid4()),
                    details={"request_id": grant["request_id"], "subject": grant["subject"]},
                )
        return expired
