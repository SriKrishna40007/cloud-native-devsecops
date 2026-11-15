from devsecops.security_patterns import (
    IdentityGrant,
    NetworkRule,
    StoragePolicy,
    evaluate_identity_grant,
    evaluate_network_rule,
    evaluate_storage_policy,
)


def categories(findings):
    return {finding.category for finding in findings}


def test_accepts_explicit_least_privilege_identity_grant():
    grant = IdentityGrant(
        principal="service:document-reader",
        actions=("document:read",),
        resources=("documents/approved/*",),
        role="document-reader",
    )

    assert evaluate_identity_grant(grant) == []


def test_detects_wildcard_identity_actions_and_resources():
    grant = IdentityGrant(
        principal="service:unrestricted",
        actions=("*",),
        resources=("*",),
    )

    assert categories(evaluate_identity_grant(grant)) == {
        "wildcard-actions",
        "wildcard-resources",
    }


def test_detects_broad_privileged_role():
    grant = IdentityGrant(
        principal="user:operator",
        actions=("resource:read",),
        resources=("resource/123",),
        role="Owner",
    )

    assert "broad-privileged-role" in categories(evaluate_identity_grant(grant))


def test_rejects_missing_identity_scope():
    grant = IdentityGrant(
        principal="",
        actions=(),
        resources=(),
    )

    assert categories(evaluate_identity_grant(grant)) == {
        "missing-principal",
        "incomplete-scope",
    }


def test_accepts_restricted_network_ingress():
    rule = NetworkRule(
        name="web-from-approved-network",
        direction="ingress",
        source_zone="internet-edge",
        destination_zone="application",
        source_ranges=("203.0.113.0/24",),
        destination_ports=(443,),
    )

    assert evaluate_network_rule(rule) == []


def test_detects_unrestricted_public_ingress():
    rule = NetworkRule(
        name="public-admin",
        direction="ingress",
        source_zone="internet",
        destination_zone="management",
        source_ranges=("0.0.0.0/0", "::/0"),
        destination_ports=(22,),
    )

    findings = evaluate_network_rule(rule)

    assert "unrestricted-public-ingress" in categories(findings)
    assert any(finding.severity == "CRITICAL" for finding in findings)


def test_public_ingress_requires_documented_approval():
    rule = NetworkRule(
        name="approved-public-web",
        direction="ingress",
        source_zone="internet",
        destination_zone="application",
        source_ranges=("0.0.0.0/0",),
        destination_ports=(443,),
        public_exposure_approved=True,
        approval_reference="SEC-APPROVAL-001",
    )

    findings = evaluate_network_rule(rule)

    assert "approved-public-ingress" in categories(findings)
    assert "unrestricted-public-ingress" not in categories(findings)


def test_public_ingress_approval_without_reference_is_rejected():
    rule = NetworkRule(
        name="unsubstantiated-public-web",
        direction="ingress",
        source_zone="internet",
        destination_zone="application",
        source_ranges=("0.0.0.0/0",),
        destination_ports=(443,),
        public_exposure_approved=True,
    )

    assert "unrestricted-public-ingress" in categories(evaluate_network_rule(rule))


def test_rejects_invalid_network_source_and_port():
    rule = NetworkRule(
        name="invalid-rule",
        direction="ingress",
        source_zone="edge",
        destination_zone="application",
        source_ranges=("not-a-cidr",),
        destination_ports=(70000,),
    )

    assert categories(evaluate_network_rule(rule)) == {
        "invalid-source-range",
        "invalid-destination-ports",
    }


def test_accepts_private_encrypted_audited_storage():
    policy = StoragePolicy(
        name="private-documents",
        public_access=False,
        encryption_at_rest=True,
        identity_principals=("service:document-reader",),
        allowed_actions=("object:read", "object:write"),
        audit_logging=True,
        retention_days=90,
    )

    assert evaluate_storage_policy(policy) == []


def test_detects_insecure_storage_configuration():
    policy = StoragePolicy(
        name="insecure-documents",
        public_access=True,
        encryption_at_rest=False,
        identity_principals=(),
        allowed_actions=("*",),
        audit_logging=False,
        retention_days=0,
    )

    assert categories(evaluate_storage_policy(policy)) == {
        "public-storage",
        "encryption-disabled",
        "missing-storage-identities",
        "wildcard-storage-actions",
        "storage-audit-disabled",
        "invalid-retention",
    }


def test_identity_rejects_blank_permission_scope():
    from devsecops.security_patterns import IdentityGrant, evaluate_identity_grant

    findings = evaluate_identity_grant(
        IdentityGrant(
            principal="service-orders",
            actions=(" ",),
            resources=(" ",),
        )
    )

    assert "incomplete-scope" in {finding.category for finding in findings}


def test_network_rejects_missing_source_ranges():
    from devsecops.security_patterns import NetworkRule, evaluate_network_rule

    findings = evaluate_network_rule(
        NetworkRule(
            name="orders-ingress",
            direction="ingress",
            source_zone="external",
            destination_zone="application",
            source_ranges=(),
            destination_ports=(443,),
        )
    )

    assert "missing-source-ranges" in {finding.category for finding in findings}


def test_storage_rejects_missing_name_identity_and_actions():
    from devsecops.security_patterns import StoragePolicy, evaluate_storage_policy

    findings = evaluate_storage_policy(
        StoragePolicy(
            name="",
            public_access=False,
            encryption_at_rest=True,
            identity_principals=(" ",),
            allowed_actions=(),
            audit_logging=True,
            retention_days=90,
        )
    )

    categories = {finding.category for finding in findings}
    assert "missing-storage-name" in categories
    assert "missing-storage-identities" in categories
    assert "incomplete-storage-scope" in categories
