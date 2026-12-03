import json

import pytest

from devsecops.iam_policy import analyze_iam_policy


def categories(findings):
    return {finding.category for finding in findings}


def test_accepts_explicit_least_privilege_policy():
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": ["arn:aws:s3:::approved-documents/reports/*"],
        },
    }

    assert analyze_iam_policy(policy) == []


def test_detects_full_action_and_resource_wildcards():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*",
            }
        }
    )

    assert categories(findings) == {"wildcard-actions", "wildcard-resources"}
    assert all(finding.severity == "CRITICAL" for finding in findings)


def test_detects_service_level_action_wildcard():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": "arn:aws:s3:::approved-documents",
            }
        }
    )

    assert "wildcard-actions" in categories(findings)
    assert findings[0].severity == "HIGH"


def test_detects_partial_action_and_resource_wildcards():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:GetObject*",
                "Resource": "arn:aws:s3:::approved-documents/*",
            }
        }
    )

    assert categories(findings) == {"wildcard-actions", "wildcard-resources"}
    assert all(finding.severity == "HIGH" for finding in findings)


def test_detects_unrestricted_string_principal():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole",
                "Resource": "*",
            }
        }
    )

    assert "unrestricted-principal" in categories(findings)


def test_detects_unrestricted_principal_inside_mapping():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Principal": {"AWS": ["arn:aws:iam::123456789012:root", "*"]},
                "Action": "sts:AssumeRole",
                "Resource": "*",
            }
        }
    )

    assert "unrestricted-principal" in categories(findings)


def test_detects_sensitive_role_management_capabilities():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": ["iam:PassRole", "iam:AttachRolePolicy"],
                "Resource": "arn:aws:iam::123456789012:role/application",
            }
        }
    )

    assert "privilege-management-capability" in categories(findings)


def test_detects_broad_not_action_and_not_resource():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "NotAction": ["iam:DeleteUser"],
                "NotResource": ["arn:aws:s3:::restricted"],
            }
        }
    )

    assert categories(findings) == {"broad-not-action", "broad-not-resource"}


def test_deny_wildcards_do_not_create_allow_findings():
    policy = {
        "Statement": {
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Principal": "*",
        }
    }

    assert analyze_iam_policy(policy) == []


def test_accepts_json_encoded_policy():
    policy = json.dumps(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": "*",
            }
        }
    )

    assert categories(analyze_iam_policy(policy)) == {
        "wildcard-actions",
        "wildcard-resources",
    }


@pytest.mark.parametrize(
    "policy",
    [
        "not-json",
        [],
        {},
        {"Statement": []},
        {"Statement": "invalid"},
        {"Statement": [None]},
        {"Statement": {"Action": "*"}},
        {"Statement": {"Effect": "Maybe", "Action": "*"}},
        {"Statement": {"Effect": "Allow", "Action": []}},
        {"Statement": {"Effect": "Allow", "Action": [""]}},
        {"Statement": {"Effect": "Allow", "Action": "*", "Resource": [None]}},
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": {"AWS": [123]},
            }
        },
    ],
)
def test_rejects_invalid_policy_documents(policy):
    with pytest.raises(ValueError):
        analyze_iam_policy(policy)


@pytest.mark.parametrize(
    "principal",
    ["", [], {}, {"AWS": []}, {"AWS": [""]}],
)
def test_rejects_empty_or_malformed_principal(principal):
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Principal": principal,
            "Action": "sts:AssumeRole",
            "Resource": "*",
        }
    }

    with pytest.raises(ValueError):
        analyze_iam_policy(policy)


@pytest.mark.parametrize(
    "statement",
    [
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "NotAction": "iam:*",
            "Resource": "*",
        },
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "*",
            "NotResource": "arn:aws:s3:::restricted",
        },
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
        },
    ],
)
def test_rejects_conflicting_or_missing_statement_scope(statement):
    with pytest.raises(ValueError):
        analyze_iam_policy({"Statement": statement})


def test_iam_condition_wildcards_are_reported():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Sid": "BroadCondition",
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::reports/*",
                "Condition": {"StringLike": {"aws:PrincipalTag/team": "*"}},
            }
        }
    )
    assert "condition-broad-match" in categories(findings)


def test_iam_condition_ifexists_and_null_true_are_reported():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*",
                "Condition": {
                    "StringEqualsIfExists": {"aws:PrincipalTag/team": "finance"},
                    "Null": {"aws:PrincipalTag/team": "true"},
                },
            }
        }
    )
    assert {"condition-if-exists", "condition-null-true"} <= categories(findings)


@pytest.mark.parametrize(
    "condition",
    [
        [],
        {"StringEquals": []},
        {"UnknownOperator": {"aws:username": "alice"}},
        {"StringEquals": {"": "alice"}},
        {"StringEquals": {"aws:username": {"nested": "invalid"}}},
    ],
)
def test_rejects_malformed_or_unsupported_conditions(condition):
    with pytest.raises(ValueError):
        analyze_iam_policy(
            {
                "Statement": {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                    "Condition": condition,
                }
            }
        )


def test_detects_contradictory_condition_combination():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"aws:PrincipalTag/team": "finance"},
                    "StringNotEquals": {"aws:PrincipalTag/team": "finance"},
                },
            }
        }
    )
    assert "condition-combination" in categories(findings)


def test_detects_overlapping_allow_and_deny_statements():
    findings = analyze_iam_policy(
        {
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
    )
    overlap = [item for item in findings if item.category == "explicit-deny-overlap"]
    assert len(overlap) == 1
    assert "DenyRead" in overlap[0].subject
    assert "AllowRead" in overlap[0].subject


def test_non_overlapping_allow_and_deny_actions_are_not_reported():
    findings = analyze_iam_policy(
        {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
                {"Effect": "Deny", "Action": "s3:PutObject", "Resource": "*"},
            ]
        }
    )
    assert "explicit-deny-overlap" not in categories(findings)


def test_incompatible_allow_and_deny_conditions_are_not_reported_as_overlap():
    findings = analyze_iam_policy(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                    "Condition": {"StringEquals": {"aws:PrincipalTag/team": "finance"}},
                },
                {
                    "Effect": "Deny",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                    "Condition": {"StringEquals": {"aws:PrincipalTag/team": "engineering"}},
                },
            ]
        }
    )
    assert "explicit-deny-overlap" not in categories(findings)


def test_a11_detects_dangerous_privilege_management_permissions():
    findings = analyze_iam_policy(
        {
            "Statement": [
                {
                    "Sid": "PolicyWriter",
                    "Effect": "Allow",
                    "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
                    "Resource": "*",
                }
            ]
        }
    )
    assert "dangerous-privilege-permission" in categories(findings)
    assert "policy-modification-risk" in categories(findings)
    assert any(item.subject == "PolicyWriter" for item in findings)


def test_a11_detects_role_assumption_and_passrole_delegation():
    findings = analyze_iam_policy(
        {
            "Statement": [
                {
                    "Sid": "Assume",
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": "arn:aws:iam::123456789012:role/target",
                },
                {
                    "Sid": "Pass",
                    "Effect": "Allow",
                    "Action": "iam:PassRole",
                    "Resource": "arn:aws:iam::123456789012:role/workload",
                },
            ]
        }
    )
    delegation = [item for item in findings if item.category == "role-assumption-delegation"]
    assert {item.subject for item in delegation} == {"Assume", "Pass"}


def test_a11_detects_credential_lifecycle_permissions():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Sid": "CredentialAdmin",
                "Effect": "Allow",
                "Action": ["iam:CreateAccessKey", "iam:CreateLoginProfile"],
                "Resource": "*",
            }
        }
    )
    assert "credential-lifecycle-risk" in categories(findings)


def test_a11_correlates_passrole_with_service_deployment():
    findings = analyze_iam_policy(
        {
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
    )
    path = next(item for item in findings if item.category == "privilege-escalation-path")
    assert path.severity == "HIGH"
    assert "PassWorkloadRole" in path.subject
    assert "DeployFunction" in path.subject


def test_a11_correlates_policy_modification_with_assumption():
    findings = analyze_iam_policy(
        {
            "Statement": [
                {
                    "Sid": "EditPolicy",
                    "Effect": "Allow",
                    "Action": "iam:PutRolePolicy",
                    "Resource": "*",
                },
                {
                    "Sid": "AssumeTarget",
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": "*",
                },
            ]
        }
    )
    assert "privilege-escalation-path" in categories(findings)


def test_a11_reports_bounded_explainable_risk_score():
    findings = analyze_iam_policy(
        {
            "Statement": [
                {
                    "Sid": "Escalation",
                    "Effect": "Allow",
                    "Action": [
                        "iam:PassRole",
                        "lambda:CreateFunction",
                        "iam:PutRolePolicy",
                        "sts:AssumeRole",
                    ],
                    "Resource": "*",
                }
            ]
        }
    )
    score = next(item for item in findings if item.category == "privilege-escalation-risk-score")
    assert "95/100" in score.detail
    assert score.severity == "CRITICAL"
    assert "policy modification 25" in score.detail
    assert "PassRole plus service delegation 20" in score.detail


def test_a11_does_not_treat_deny_permissions_as_grants():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Sid": "DeniedEscalation",
                "Effect": "Deny",
                "Action": [
                    "iam:PassRole",
                    "iam:PutRolePolicy",
                    "sts:AssumeRole",
                    "lambda:CreateFunction",
                ],
                "Resource": "*",
            }
        }
    )
    assert not categories(findings) & {
        "dangerous-privilege-permission",
        "role-assumption-delegation",
        "policy-modification-risk",
        "credential-lifecycle-risk",
        "privilege-escalation-path",
        "privilege-escalation-risk-score",
    }


def test_a11_matches_wildcarded_privilege_actions():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Sid": "WildcardIdentityAdmin",
                "Effect": "Allow",
                "Action": "iam:Attach*",
                "Resource": "*",
            }
        }
    )
    assert "dangerous-privilege-permission" in categories(findings)
    assert "policy-modification-risk" in categories(findings)


def test_a11_does_not_flag_unrelated_least_privilege_policy():
    findings = analyze_iam_policy(
        {
            "Statement": {
                "Sid": "ReadOnlyBucket",
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": "arn:aws:s3:::example-bucket/reports/*",
            }
        }
    )
    assert not categories(findings) & {
        "dangerous-privilege-permission",
        "role-assumption-delegation",
        "policy-modification-risk",
        "credential-lifecycle-risk",
        "privilege-escalation-path",
        "privilege-escalation-risk-score",
    }
