import json

import pytest

from devsecops.plan_analyzer import (
    analyze_plan_data,
    findings_as_dicts,
    load_plan,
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
