import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOFU = shutil.which("tofu")

NETWORK = {
    "name": "test-network",
    "address_space": "10.40.0.0/16",
    "public_subnet_cidrs": ["10.40.1.0/24"],
    "private_subnet_cidrs": ["10.40.11.0/24"],
    "public_ingress_cidrs": [],
    "flow_logging_enabled": True,
    "private_subnet_default_route_to_internet": False,
}
IDENTITY = {
    "principal_id": "test-operator",
    "allowed_actions": ["documents:read"],
    "resources": ["dataset:bronze"],
    "require_mfa": True,
    "session_duration_minutes": 60,
    "privileged": False,
    "approval_required": True,
}
STORAGE = {
    "name": "test-storage",
    "data_classification": "confidential",
    "encryption_required": True,
    "encryption_algorithm": "AES256",
    "public_access_blocked": True,
    "versioning_enabled": True,
    "tls_required": True,
    "audit_logging_enabled": True,
    "retention_days": 365,
    "customer_managed_key_required": False,
}
BASELINES = {
    "network": NETWORK,
    "identity": IDENTITY,
    "storage": STORAGE,
}


def evaluate(module, values, case):
    assert TOFU, "OpenTofu CLI is required on PATH."
    root = ROOT / "artifacts" / "a04-tests" / case
    root.mkdir(parents=True, exist_ok=True)
    source = os.path.relpath(ROOT / "infra" / "opentofu" / "modules" / module, root).replace(
        "\\", "/"
    )

    arguments = "\n".join(f"  {key} = {json.dumps(value)}" for key, value in values.items())
    (root / "main.tf").write_text(
        'terraform { required_version = ">= 1.6.0" }\n'
        f'module "subject" {{\n  source = "{source}"\n'
        f"{arguments}\n}}\n"
        'output "contract" { value = module.subject.contract }\n',
        encoding="utf-8",
    )

    def run(*args):
        return subprocess.run(
            ["tofu", *args],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    init = run("init", "-backend=false", "-input=false", "-no-color")
    assert init.returncode == 0, init.stdout + init.stderr

    plan_path = root / "test.tfplan"
    plan = run(
        "plan",
        "-input=false",
        "-refresh=false",
        "-no-color",
        f"-out={plan_path}",
    )
    if plan.returncode:
        return None, plan.stdout + plan.stderr

    shown = run("show", "-json", plan_path)
    assert shown.returncode == 0, shown.stdout + shown.stderr
    result = json.loads(shown.stdout)
    return result["planned_values"]["outputs"]["contract"]["value"], ""


@pytest.fixture(scope="session", autouse=True)
def check_cli():
    assert TOFU, "Install OpenTofu and ensure tofu is on PATH."


@pytest.mark.parametrize("module", ["network", "identity", "storage"])
def test_valid_module_produces_expected_contract(module):
    output, error = evaluate(module, BASELINES[module], f"valid-{module}")
    assert output is not None, error
    assert output["schema_version"] == 1
    expected_kinds = {
        "network": "network-security-contract",
        "identity": "identity-access-contract",
        "storage": "storage-security-contract",
    }
    assert output["kind"] == expected_kinds[module]


def test_network_contract_outputs():
    output, error = evaluate("network", NETWORK, "network-output")
    assert output is not None, error
    assert output["segments"]["public"] == ["10.40.1.0/24"]
    assert output["segments"]["private"] == ["10.40.11.0/24"]
    assert output["controls"]["flow_logging_enabled"] is True
    assert output["controls"]["no_overlapping_subnets"] is True
    assert output["controls"]["subnets_within_address_space"] is True


def test_identity_contract_outputs():
    output, error = evaluate("identity", IDENTITY, "identity-output")
    assert output is not None, error
    assert output["permissions"]["actions"] == ["documents:read"]
    assert output["controls"]["mfa_required"] is True
    assert output["controls"]["session_duration_minutes"] == 60


def test_storage_contract_outputs():
    output, error = evaluate("storage", STORAGE, "storage-output")
    assert output is not None, error
    assert output["encryption"]["required"] is True
    assert output["encryption"]["algorithm"] == "AES256"
    for control in (
        "public_access_blocked",
        "versioning_enabled",
        "tls_required",
        "audit_logging_enabled",
    ):
        assert output["controls"][control] is True


INVALID_CASES = [
    ("identity", "empty-principal", {"principal_id": ""}),
    ("identity", "wildcard-action", {"allowed_actions": ["*"]}),
    ("identity", "wildcard-resource", {"resources": ["dataset:*"]}),
    ("identity", "mfa-disabled", {"require_mfa": False}),
    ("identity", "long-session", {"session_duration_minutes": 90}),
    ("identity", "privileged-no-approval", {"privileged": True, "approval_required": False}),
    ("network", "invalid-address-space", {"address_space": "not-a-cidr"}),
    ("network", "invalid-private-cidr", {"private_subnet_cidrs": ["bad"]}),
    ("network", "no-private-subnets", {"private_subnet_cidrs": []}),
    ("network", "open-ingress", {"public_ingress_cidrs": ["0.0.0.0/0"]}),
    ("network", "private-internet-route", {"private_subnet_default_route_to_internet": True}),
    ("network", "flow-logging-disabled", {"flow_logging_enabled": False}),
    ("network", "overlapping-subnets", {"private_subnet_cidrs": ["10.40.1.128/25"]}),
    ("network", "subnet-outside-address-space", {"private_subnet_cidrs": ["10.41.0.0/24"]}),
    (
        "storage",
        "restricted-without-key",
        {"data_classification": "restricted", "customer_managed_key_required": False},
    ),
    ("storage", "encryption-disabled", {"encryption_required": False}),
    ("storage", "weak-algorithm", {"encryption_algorithm": "AES128"}),
    ("storage", "public-access", {"public_access_blocked": False}),
    ("storage", "versioning-disabled", {"versioning_enabled": False}),
    ("storage", "tls-disabled", {"tls_required": False}),
    ("storage", "audit-disabled", {"audit_logging_enabled": False}),
    ("storage", "zero-retention", {"retention_days": 0}),
    ("storage", "invalid-classification", {"data_classification": "unknown"}),
]


@pytest.mark.parametrize(
    "module,case,updates",
    INVALID_CASES,
    ids=[case[1] for case in INVALID_CASES],
)
def test_invalid_module_inputs_are_rejected(module, case, updates):
    values = dict(BASELINES[module])
    values.update(updates)
    output, error = evaluate(module, values, f"invalid-{case}")
    assert output is None, f"Invalid case {case} unexpectedly passed."
    assert error.strip(), f"Invalid case {case} returned no diagnostic."


def test_required_module_inputs_are_enforced():
    cases = [
        ("network", "missing-network-name", {"name": None}),
        ("identity", "missing-principal", {"principal_id": None}),
        ("storage", "missing-storage-name", {"name": None}),
    ]
    for module, case, updates in cases:
        values = dict(BASELINES[module])
        values.pop(next(iter(updates)))
        output, error = evaluate(module, values, case)
        assert output is None, f"{case} unexpectedly passed."
        assert error.strip()


def test_network_overlap_regression_is_present():
    source = (ROOT / "infra/opentofu/modules/network/main.tf").read_text()
    assert "overlapping_subnet_pairs" in source
    assert "no_overlapping_subnets" in source


def test_network_containment_regression_is_present():
    source = (ROOT / "infra/opentofu/modules/network/main.tf").read_text()
    assert "subnets_within_address_space" in source
    assert "Every public and private subnet must be fully contained" in source
