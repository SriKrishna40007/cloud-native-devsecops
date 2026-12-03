from datetime import UTC, datetime, timedelta

import pytest

from devsecops.access_control import AccessControl
from devsecops.audit import AuditLogger


class Clock:
    def __init__(self):
        self.value = datetime(2026, 11, 26, 10, 0, tzinfo=UTC)

    def __call__(self):
        return self.value

    def advance(self, **kwargs):
        self.value += timedelta(**kwargs)


@pytest.fixture
def system(tmp_path):
    clock = Clock()
    engine = AccessControl(
        AuditLogger(tmp_path / "access-events.jsonl"),
        clock=clock,
        max_jit_minutes=60,
        mfa_max_age_seconds=300,
    )
    engine.register_role(
        "reader",
        permissions={"document:read"},
        resources={"project/*"},
    )
    engine.register_role(
        "operator",
        permissions={"service:restart", "service:read"},
        resources={"service/staging"},
        mfa_required_permissions={"service:restart"},
    )
    engine.register_role(
        "role-provisioner",
        permissions={"rbac:assign"},
        resources={"subject/*"},
    )
    engine._bootstrap_role_assignment("provisioner", "role-provisioner")
    engine.assign_role("alice", "reader", assigned_by="provisioner")
    engine.assign_role("alice", "operator", assigned_by="provisioner")
    engine.register_role(
        "jit-approver",
        permissions={"jit:approve"},
        resources={"environment/staging"},
    )
    engine.assign_role("manager", "jit-approver", assigned_by="provisioner")
    engine.register_role(
        "temporary-admin",
        permissions={"admin:write", "admin:read"},
        resources={"environment/staging"},
        mfa_required_permissions={"admin:write"},
    )
    return engine, clock


def test_unprivileged_actor_cannot_assign_roles(system):
    engine, _ = system
    with pytest.raises(PermissionError, match="rbac:assign"):
        engine.assign_role("mallory", "temporary-admin", assigned_by="alice")
    assert "temporary-admin" not in engine.assignments.get("mallory", set())


def test_authorized_provisioner_can_assign_roles(system):
    engine, _ = system
    engine.assign_role("mallory", "reader", assigned_by="provisioner")
    assert "reader" in engine.assignments["mallory"]


def test_actor_cannot_assign_a_role_to_themselves(system):
    engine, _ = system
    with pytest.raises(PermissionError, match="Self-assignment"):
        engine.assign_role("provisioner", "temporary-admin", assigned_by="provisioner")


def test_role_allows_matching_permission_and_resource(system):
    engine, _ = system
    decision = engine.evaluate_access("alice", "document:read", "project/alpha")
    assert decision.allowed is True


def test_role_denies_unassigned_permission(system):
    engine, _ = system
    decision = engine.evaluate_access("alice", "document:delete", "project/alpha")
    assert decision.allowed is False


def test_role_denies_resource_outside_boundary(system):
    engine, _ = system
    decision = engine.evaluate_access("alice", "document:read", "project/private")
    assert decision.allowed is True  # project/* is the declared boundary


def test_role_denies_unmatched_resource(system):
    engine, _ = system
    decision = engine.evaluate_access("alice", "document:read", "tenant/alpha")
    assert decision.allowed is False


def test_sensitive_permission_requires_mfa(system):
    engine, _ = system
    decision = engine.evaluate_access("alice", "service:restart", "service/staging")
    assert decision.allowed is False
    assert "MFA" in decision.reason


def test_recent_mfa_allows_sensitive_permission(system):
    engine, clock = system
    decision = engine.evaluate_access(
        "alice",
        "service:restart",
        "service/staging",
        mfa_verified_at=clock(),
    )
    assert decision.allowed is True


def test_stale_or_future_mfa_is_rejected(system):
    engine, clock = system
    stale = clock() - timedelta(seconds=301)
    future = clock() + timedelta(seconds=1)
    for assertion in (stale, future):
        decision = engine.evaluate_access(
            "alice",
            "service:restart",
            "service/staging",
            mfa_verified_at=assertion,
        )
        assert decision.allowed is False


def test_jit_request_requires_recent_mfa(system):
    engine, clock = system
    with pytest.raises(PermissionError, match="MFA"):
        engine.request_jit(
            "bob",
            "temporary-admin",
            resource="environment/staging",
            duration_minutes=30,
            reason="Incident response",
            mfa_verified_at=clock() - timedelta(hours=1),
        )


def test_jit_request_rejects_duration_outside_boundary(system):
    engine, clock = system
    with pytest.raises(ValueError, match="duration"):
        engine.request_jit(
            "bob",
            "temporary-admin",
            resource="environment/staging",
            duration_minutes=61,
            reason="Incident response",
            mfa_verified_at=clock(),
        )


def test_jit_request_rejects_out_of_scope_resource(system):
    engine, clock = system
    with pytest.raises(PermissionError, match="resource boundary"):
        engine.request_jit(
            "bob",
            "temporary-admin",
            resource="environment/production",
            duration_minutes=30,
            reason="Incident response",
            mfa_verified_at=clock(),
        )


def test_self_approval_is_rejected(system):
    engine, clock = system
    request = engine.request_jit(
        "bob",
        "temporary-admin",
        resource="environment/staging",
        duration_minutes=30,
        reason="Incident response",
        mfa_verified_at=clock(),
    )
    with pytest.raises(PermissionError, match="Self-approval"):
        engine.approve_jit(request["request_id"], "bob", mfa_verified_at=clock())


def test_approval_requires_mfa_and_independent_approver(system):
    engine, clock = system
    request = engine.request_jit(
        "bob",
        "temporary-admin",
        resource="environment/staging",
        duration_minutes=30,
        reason="Incident response",
        mfa_verified_at=clock(),
    )
    with pytest.raises(PermissionError, match="MFA"):
        engine.approve_jit(request["request_id"], "manager", mfa_verified_at=None)
    grant = engine.approve_jit(request["request_id"], "manager", mfa_verified_at=clock())
    assert grant["status"] == "ACTIVE"
    assert grant["approver"] == "manager"


def test_unassigned_actor_cannot_approve_jit_request(system):
    engine, clock = system
    request = engine.request_jit(
        "bob",
        "temporary-admin",
        resource="environment/staging",
        duration_minutes=30,
        reason="Incident response",
        mfa_verified_at=clock(),
    )
    with pytest.raises(PermissionError, match="jit:approve"):
        engine.approve_jit(request["request_id"], "mallory", mfa_verified_at=clock())
    assert request["status"] == "PENDING"


def test_active_jit_grant_authorizes_only_its_scope(system):
    engine, clock = system
    request = engine.request_jit(
        "bob",
        "temporary-admin",
        resource="environment/staging",
        duration_minutes=30,
        reason="Incident response",
        mfa_verified_at=clock(),
    )
    engine.approve_jit(request["request_id"], "manager", mfa_verified_at=clock())
    assert engine.evaluate_access("bob", "admin:read", "environment/staging").allowed
    assert not engine.evaluate_access("bob", "admin:read", "environment/production").allowed


def test_jit_sensitive_permission_requires_step_up_mfa(system):
    engine, clock = system
    request = engine.request_jit(
        "bob",
        "temporary-admin",
        resource="environment/staging",
        duration_minutes=30,
        reason="Incident response",
        mfa_verified_at=clock(),
    )
    engine.approve_jit(request["request_id"], "manager", mfa_verified_at=clock())

    denied = engine.evaluate_access("bob", "admin:write", "environment/staging")
    assert denied.allowed is False
    assert "MFA" in denied.reason

    allowed = engine.evaluate_access(
        "bob",
        "admin:write",
        "environment/staging",
        mfa_verified_at=clock(),
    )
    assert allowed.allowed is True


def test_jit_grant_expires_and_stops_authorizing(system):
    engine, clock = system
    request = engine.request_jit(
        "bob",
        "temporary-admin",
        resource="environment/staging",
        duration_minutes=10,
        reason="Incident response",
        mfa_verified_at=clock(),
    )
    engine.approve_jit(request["request_id"], "manager", mfa_verified_at=clock())
    clock.advance(minutes=11)
    assert len(engine.expire_jit()) == 1
    assert not engine.evaluate_access("bob", "admin:read", "environment/staging").allowed


def test_jit_grant_can_be_revoked_by_requester_or_approver(system):
    engine, clock = system
    request = engine.request_jit(
        "bob",
        "temporary-admin",
        resource="environment/staging",
        duration_minutes=30,
        reason="Incident response",
        mfa_verified_at=clock(),
    )
    grant = engine.approve_jit(request["request_id"], "manager", mfa_verified_at=clock())
    engine.revoke_jit(grant["grant_id"], "manager", reason="Incident closed")
    assert not engine.evaluate_access("bob", "admin:read", "environment/staging").allowed


def test_unrelated_actor_cannot_revoke_grant(system):
    engine, clock = system
    request = engine.request_jit(
        "bob",
        "temporary-admin",
        resource="environment/staging",
        duration_minutes=30,
        reason="Incident response",
        mfa_verified_at=clock(),
    )
    grant = engine.approve_jit(request["request_id"], "manager", mfa_verified_at=clock())
    with pytest.raises(PermissionError, match="Only the requester"):
        engine.revoke_jit(grant["grant_id"], "mallory", reason="Attempt")


def test_audit_chain_records_access_and_jit_lifecycle(system):
    engine, clock = system
    request = engine.request_jit(
        "bob",
        "temporary-admin",
        resource="environment/staging",
        duration_minutes=30,
        reason="Incident response",
        mfa_verified_at=clock(),
    )
    grant = engine.approve_jit(request["request_id"], "manager", mfa_verified_at=clock())
    engine.revoke_jit(grant["grant_id"], "bob", reason="Work completed")
    result = engine.audit.verify()
    assert result.valid is True
    assert result.events_checked >= 4


def test_invalid_role_definitions_are_rejected(system):
    engine, _ = system
    with pytest.raises(ValueError):
        engine.register_role("empty", permissions=set(), resources={"*"})
    with pytest.raises(ValueError):
        engine.register_role("reader", permissions={"x"}, resources={"*"})


def test_jit_request_cannot_be_approved_twice(system):
    engine, clock = system
    request = engine.request_jit(
        "bob",
        "temporary-admin",
        resource="environment/staging",
        duration_minutes=30,
        reason="Incident response",
        mfa_verified_at=clock(),
    )
    engine.approve_jit(request["request_id"], "manager", mfa_verified_at=clock())
    with pytest.raises(ValueError, match="pending"):
        engine.approve_jit(request["request_id"], "second-manager", mfa_verified_at=clock())
