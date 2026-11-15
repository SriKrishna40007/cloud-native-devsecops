# OpenTofu Security Contract Modules

## Purpose
Reusable provider-neutral security contracts for network, identity and storage.

These modules represent configuration intent only. They do not provision cloud resources or enforce provider controls.

## Modules
- network: segmentation, restricted ingress and flow-logging requirements.
- identity: explicit permissions, MFA, session limits and privileged-access approval.
- storage: encryption, public-access blocking, versioning, TLS and audit logging.

## Local environment
The environments/local root composes all three modules without cloud credentials.

See environments/local/terraform.tfvars.example for sample inputs.

## Validation boundary
The network module validates IPv4 CIDR syntax, subnet containment within
the parent address space, and overlap across public and private subnet ranges.
These are configuration-contract checks; they do not prove cloud-provider
network enforcement.

## Module interfaces and defaults

### Network
Inputs: name, address_space, public_subnet_cidrs, private_subnet_cidrs,
public_ingress_cidrs, flow_logging_enabled, and
private_subnet_default_route_to_internet.

Defaults: empty public segments and ingress; flow logging enabled;
private direct internet routing disabled.

Output: contract, containing network identity, segments and security controls.

Validation: IPv4 CIDR syntax, restricted ingress, parent address-space
containment, and non-overlapping public/private subnet ranges.

### Identity
Inputs: principal_id, allowed_actions, resources, require_mfa,
session_duration_minutes, privileged, and approval_required.

Defaults: MFA enabled, session duration 60 minutes, non-privileged access,
and approval required.

Output: contract, containing principal, explicit permissions and controls.

Validation: non-empty principal, explicit non-wildcard actions/resources,
15–60 minute sessions, and approval for privileged access.

### Storage
Inputs: name, data_classification, encryption_required,
encryption_algorithm, public_access_blocked, versioning_enabled,
tls_required, audit_logging_enabled, retention_days, and
customer_managed_key_required.

Defaults: confidential classification, AES256 declaration, encryption,
public-access blocking, versioning, TLS and audit logging enabled;
365-day retention.

Output: contract, containing classification, encryption settings and controls.

Validation: approved classifications, mandatory security controls,
positive retention, and customer-managed-key requirement for restricted data.

## Safe usage requirements

1. Review the example variables before planning.
2. Keep real terraform.tfvars files, state and plan files out of Git.
3. Review every plan before considering an apply.
4. Do not interpret a successful plan as proof of provider enforcement.
5. Do not claim cloud deployment or production security without
   provider-specific implementation and evidence.

## Reproducible A04 validation

From the repository root, run `bash scripts/validate_iac.sh`.
The runner checks OpenTofu formatting, local initialization and validation, an example plan, module positive and negative tests, regression tests, Ruff lint and formatting, and Git whitespace.
It does not apply the plan, provision cloud resources, or require cloud credentials.

## A05 — Security scanning and plan risk analysis

Run Trivy IaC scanning from the repository root:

    bash scripts/scan_iac.sh

The default JSON report is written under
`artifacts/a05-validation/`. An alternate output path can be supplied
as the first argument.

Analyze an existing OpenTofu plan JSON:

    python scripts/analyze_plan.py --plan artifacts/a05-validation/local-plan.json

Use a severity threshold to return a non-zero status when findings meet
or exceed the selected severity:

    python scripts/analyze_plan.py --plan artifacts/a05-validation/local-plan.json --fail-on HIGH

Run the complete A05 validation:

    bash scripts/validate_a05.sh

The insecure fixture at
`tests/fixtures/a05/iac/insecure_security_group.tf` exists only for
regression testing. Never apply or deploy it.

Trivy previously warned that identity, network and storage variable
values were unavailable when evaluating the local root module. A clean
baseline result is not proof that every variable-dependent configuration
was evaluated.

These tools perform local analysis only. They do not apply infrastructure,
provision cloud resources or demonstrate provider enforcement.
