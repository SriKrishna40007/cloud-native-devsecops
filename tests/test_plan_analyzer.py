import json

import pytest

from devsecops.plan_analyzer import (
    RiskFinding,
    analyze_plan_data,
    analyze_security_patterns,
    findings_as_dicts,
    load_plan,
)
from devsecops.security_patterns import (
    IdentityGrant,
    NetworkRule,
    StoragePolicy,
)


def make_plan(resource_type, before=None, after=None, actions=None):
    return {
        "format_version": "1.2",
        "resource_changes": [
            {
                "address": f"example.{resource_type}.test",
                "type": resource_type,
                "change": {
                    "actions": actions or ["update"],
                    "before": before or {},
                    "after": after or {},
                },
            }
        ],
    }


def test_detects_resource_deletion():
    plan = make_plan("aws_s3_bucket", actions=["delete"])
    findings = analyze_plan_data(plan)
    assert any(f.category == "destructive-change" for f in findings)


def test_detects_wildcard_iam_permissions():
    plan = make_plan(
        "aws_iam_policy",
        after={"policy": {"Statement": [{"Action": "*", "Resource": "*"}]}},
    )
    findings = analyze_plan_data(plan)
    assert any(f.category == "privilege-expansion" for f in findings)
    assert any(f.severity == "CRITICAL" for f in findings)


def test_detects_public_sensitive_network_ingress():
    plan = make_plan(
        "aws_security_group",
        after={
            "ingress": [
                {
                    "from_port": 22,
                    "to_port": 22,
                    "cidr_blocks": ["0.0.0.0/0"],
                }
            ]
        },
    )
    findings = analyze_plan_data(plan)
    assert any(f.category == "public-network-exposure" for f in findings)
    assert any(f.severity == "CRITICAL" for f in findings)


def test_detects_public_storage():
    plan = make_plan("aws_s3_bucket", after={"public_access": True})
    findings = analyze_plan_data(plan)
    assert any(f.category == "public-storage" for f in findings)


def test_detects_disabled_storage_encryption():
    plan = make_plan("azurerm_storage_account", after={"encryption_enabled": False})
    findings = analyze_plan_data(plan)
    assert any(f.category == "encryption-disabled" for f in findings)


def test_safe_contract_resource_has_no_findings():
    plan = make_plan(
        "terraform_data",
        after={"input": {"encryption": True, "public_access": False}},
        actions=["create"],
    )
    assert analyze_plan_data(plan) == []


def test_rejects_unsupported_plan_format():
    with pytest.raises(ValueError, match="Unsupported plan format"):
        analyze_plan_data({"format_version": "2.0", "resource_changes": []})


def test_rejects_errored_plan():
    with pytest.raises(ValueError, match="marked this plan as errored"):
        analyze_plan_data(
            {
                "format_version": "1.2",
                "errored": True,
                "resource_changes": [],
            }
        )


def test_load_plan_and_serialize_findings(tmp_path):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(make_plan("aws_s3_bucket", actions=["delete"])))

    findings = analyze_plan_data(load_plan(path))
    serialized = findings_as_dicts(findings)

    assert serialized[0]["category"] == "destructive-change"
    assert serialized[0]["actions"] == ("delete",)


def test_detects_wildcard_in_json_encoded_iam_policy():
    policy = json.dumps(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["*"],
                    "Resource": ["*"],
                }
            ]
        }
    )
    plan = make_plan("aws_iam_policy", after={"policy": policy})
    findings = analyze_plan_data(plan)
    assert any(f.category == "privilege-expansion" for f in findings)


def test_detects_broad_administrator_role_assignment():
    plan = make_plan(
        "azurerm_role_assignment",
        after={"role_definition_name": "Owner"},
    )
    findings = analyze_plan_data(plan)
    assert any(f.category == "privilege-expansion" for f in findings)


def test_public_egress_is_not_reported_as_public_ingress():
    plan = make_plan(
        "aws_security_group",
        after={
            "egress": [
                {
                    "from_port": 0,
                    "to_port": 0,
                    "cidr_blocks": ["0.0.0.0/0"],
                }
            ]
        },
    )
    findings = analyze_plan_data(plan)
    assert not any(f.category == "public-network-exposure" for f in findings)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ([], "valid change object"),
        ("invalid", "valid change object"),
        ({"actions": "delete"}, "list of strings"),
        ({"actions": [1]}, "list of strings"),
        ({"actions": [], "before": []}, "before value"),
        ({"actions": [], "after": "invalid"}, "after value"),
    ],
)
def test_rejects_malformed_resource_change(change, message):
    plan = {
        "format_version": "1.2",
        "resource_changes": [
            {
                "address": "example.resource.test",
                "type": "aws_s3_bucket",
                "change": change,
            }
        ],
    }

    with pytest.raises(ValueError, match=message):
        analyze_plan_data(plan)


def test_analyze_security_patterns_uses_standard_finding_contract():
    findings = analyze_security_patterns(
        identity_grants=[
            IdentityGrant(
                principal="service-orders",
                actions=("*",),
                resources=("bucket/orders",),
            )
        ],
        network_rules=[
            NetworkRule(
                name="orders-ingress",
                direction="ingress",
                source_zone="internet",
                destination_zone="application",
                source_ranges=("0.0.0.0/0",),
                destination_ports=(443,),
            )
        ],
        storage_policies=[
            StoragePolicy(
                name="orders-storage",
                public_access=True,
                encryption_at_rest=False,
                identity_principals=(),
                allowed_actions=("*",),
                audit_logging=False,
                retention_days=0,
            )
        ],
    )

    assert findings
    assert all(isinstance(finding, RiskFinding) for finding in findings)

    categories = {finding.category for finding in findings}
    assert "wildcard-actions" in categories
    assert "unrestricted-public-ingress" in categories
    assert "public-storage" in categories
    assert "encryption-disabled" in categories
    assert "storage-audit-disabled" in categories
    assert "invalid-retention" in categories

    serialized = findings_as_dicts(findings)
    assert len(serialized) == len(findings)
    assert all("resource_type" in finding for finding in serialized)


def test_analyze_security_patterns_accepts_secure_configurations():
    findings = analyze_security_patterns(
        identity_grants=[
            IdentityGrant(
                principal="service-orders",
                actions=("read",),
                resources=("bucket/orders",),
            )
        ],
        network_rules=[
            NetworkRule(
                name="internal-orders",
                direction="ingress",
                source_zone="private-network",
                destination_zone="application",
                source_ranges=("10.20.0.0/16",),
                destination_ports=(443,),
            )
        ],
        storage_policies=[
            StoragePolicy(
                name="orders-storage",
                public_access=False,
                encryption_at_rest=True,
                identity_principals=("service-orders",),
                allowed_actions=("read", "write"),
                audit_logging=True,
                retention_days=90,
            )
        ],
    )

    assert findings == []


def test_plan_detects_unrestricted_iam_principal():
    plan = make_plan(
        "aws_iam_policy",
        after={
            "policy": {
                "Statement": {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRole",
                    "Resource": "*",
                }
            }
        },
    )

    findings = analyze_plan_data(plan)
    categories = {finding.category for finding in findings}

    assert "unrestricted-principal" in categories
    assert "privilege-expansion" in categories
    assert all(finding.resource == "example.aws_iam_policy.test" for finding in findings)


def test_plan_detects_sensitive_iam_management_actions():
    plan = make_plan(
        "aws_iam_policy",
        after={
            "policy": {
                "Statement": {
                    "Effect": "Allow",
                    "Action": ["iam:PassRole", "iam:AttachRolePolicy"],
                    "Resource": "arn:aws:iam::123456789012:role/application",
                }
            }
        },
    )

    findings = analyze_plan_data(plan)
    categories = {finding.category for finding in findings}

    assert "privilege-management-capability" in categories
    assert "privilege-expansion" in categories


def test_plan_does_not_report_broad_deny_policy_as_privilege_expansion():
    plan = make_plan(
        "aws_iam_policy",
        after={
            "policy": {
                "Statement": {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "*",
                    "Resource": "*",
                }
            }
        },
    )

    findings = analyze_plan_data(plan)

    assert not any(
        finding.category
        in {
            "privilege-expansion",
            "wildcard-actions",
            "wildcard-resources",
            "unrestricted-principal",
        }
        for finding in findings
    )


def test_unchanged_risky_iam_policy_reports_each_finding_once():
    policy = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    plan = make_plan(
        "aws_iam_policy",
        before={"policy": policy},
        after={"policy": policy},
    )

    findings = analyze_plan_data(plan)
    categories = [finding.category for finding in findings]

    assert categories.count("wildcard-actions") == 1
    assert categories.count("wildcard-resources") == 1
    assert categories.count("privilege-expansion") == 1


def test_fixed_iam_policy_does_not_report_previous_risks():
    risky = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    safe = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::approved/reports/*",
            }
        ]
    }
    plan = make_plan(
        "aws_iam_policy",
        before={"policy": risky},
        after={"policy": safe},
    )

    findings = analyze_plan_data(plan)

    assert not any(
        finding.category
        in {
            "wildcard-actions",
            "wildcard-resources",
            "privilege-expansion",
        }
        for finding in findings
    )


def test_newly_risky_iam_policy_is_detected():
    safe = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::approved/reports/*",
            }
        ]
    }
    risky = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    plan = make_plan(
        "aws_iam_policy",
        before={"policy": safe},
        after={"policy": risky},
    )

    findings = analyze_plan_data(plan)
    categories = {finding.category for finding in findings}

    assert "wildcard-actions" in categories
    assert "wildcard-resources" in categories
    assert "privilege-expansion" in categories


def test_deleted_risky_iam_policy_does_not_report_stale_privileges():
    risky = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    plan = make_plan(
        "aws_iam_policy",
        before={"policy": risky},
        after={},
        actions=["delete"],
    )

    findings = analyze_plan_data(plan)
    categories = {finding.category for finding in findings}

    assert categories == {"destructive-change"}


def test_multiple_risky_policies_and_privileged_role_produce_one_summary():
    risky_policy = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    plan = make_plan(
        "aws_iam_role",
        after={
            "assume_role_policy": risky_policy,
            "inline_policy": risky_policy,
            "role_name": "AdministratorAccess",
        },
    )

    findings = analyze_plan_data(plan)
    categories = [finding.category for finding in findings]

    assert categories.count("wildcard-actions") == 2
    assert categories.count("wildcard-resources") == 2
    assert categories.count("privilege-expansion") == 1


def test_plan_surfaces_iam_condition_findings_and_single_summary():
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": {
                "StringLike": {"aws:PrincipalTag/team": "*"},
            },
        }
    }
    plan = make_plan("aws_iam_policy", after={"policy": policy})
    findings = analyze_plan_data(plan)
    categories = [finding.category for finding in findings]

    assert "condition-broad-match" in categories
    assert categories.count("privilege-expansion") == 1


def test_plan_surfaces_allow_deny_interaction_without_duplicate_summary():
    policy = {
        "Statement": [
            {
                "Sid": "AllowRead",
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::reports/*",
            },
            {
                "Sid": "DenyRead",
                "Effect": "Deny",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::reports/*",
            },
        ]
    }
    plan = make_plan("aws_iam_policy", after={"policy": policy})
    findings = analyze_plan_data(plan)
    categories = [finding.category for finding in findings]

    assert "explicit-deny-overlap" in categories
    assert categories.count("privilege-expansion") == 1


def test_plan_surfaces_a11_privilege_escalation_path_and_risk_summary():
    policy = {
        "Statement": [
            {
                "Sid": "PassWorkloadRole",
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": "arn:aws:iam::123456789012:role/workload",
            },
            {
                "Sid": "DeployFunction",
                "Effect": "Allow",
                "Action": "lambda:CreateFunction",
                "Resource": "*",
            },
        ]
    }
    findings = analyze_plan_data(make_plan("aws_iam_policy", after={"policy": policy}))
    categories = [item.category for item in findings]
    assert "privilege-escalation-path" in categories
    assert "privilege-escalation-risk-score" in categories
    assert categories.count("privilege-expansion") == 1
