# A07 — Cloud IAM, Networking and Storage Security Patterns

## Purpose

Define and validate cloud-neutral security patterns for identity, network
segmentation and storage. All local examples are policy-analysis fixtures
unless explicitly supported by real provider evidence.

## Identity and least privilege

- Deny access by default.
- Grant only explicitly required actions on explicitly scoped resources.
- Avoid wildcard actions and wildcard resource scopes.
- Separate administrative, deployment, audit and workload identities.
- Prefer short-lived credentials and just-in-time elevation.
- Require review and traceability for privileged access.
- Do not embed credentials in source, plans, fixtures or logs.

## Network segmentation and exposure

- Separate public ingress, application, data and management trust zones.
- Deny unsolicited inbound traffic by default.
- Permit only documented source ranges, destination ranges and ports.
- Restrict administrative ports to approved management networks.
- Define egress requirements explicitly.
- Do not interpret unrestricted egress as unrestricted ingress.
- Require explicit justification for internet-facing services.

## Secure storage

- Disable anonymous and public access by default.
- Require encryption at rest and protected key-management practices.
- Use identity-based, least-privilege access.
- Separate read, write, administrative and audit permissions.
- Enable access logging and define retention requirements.
- Protect backups and recovery copies to the same standard as primary data.

## Required negative scenarios

- Wildcard identity actions or resources.
- Broad administrator or owner role assignments.
- Unrestricted public ingress.
- Publicly accessible storage.
- Disabled storage encryption.

## Required positive scenarios

- Explicit least-privilege identity grants.
- Restricted ingress and documented network segmentation.
- Private storage with encryption enabled.
- Explicitly scoped storage permissions.

## Provider assumptions and evidence

Cloud-neutral patterns are normative. Provider-specific names and examples
must identify the provider and must not imply live enforcement.

A local fixture or simulated plan demonstrates analyzer behaviour only.
It does not prove that an AWS, Azure, GCP or other provider account is secure.

## Acceptance mapping

- A07.1: Identity patterns are defined.
- A07.2: Network segmentation and exposure controls are defined.
- A07.3: Secure storage patterns are defined.
- A07.4: Positive and negative scenarios are tested.
- A07.5: Cloud-neutral and provider-specific assumptions are documented.
- A07.6: Simulations and examples are explicitly labelled.

## Provider-specific assumptions — illustrative examples only

The following examples explain how the cloud-neutral controls map to
provider concepts. They are design references, not implemented provider
adapters, live account checks or deployment evidence.

| Control | AWS | Microsoft Azure | Google Cloud |
|---|---|---|---|
| Identity | IAM policies, roles and resource ARNs | Microsoft Entra identities, Azure RBAC roles and scopes | IAM principals, roles and resource-level bindings |
| Network | VPC security groups and network ACLs | Virtual Network, Network Security Groups and application security groups | VPC firewall rules and subnet boundaries |
| Storage | S3 Block Public Access, bucket policies and encryption settings | Storage account network access, RBAC and encryption settings | Cloud Storage IAM, public access prevention and encryption settings |

Provider-specific interpretation must account for differences in permission
inheritance, policy evaluation, network rule precedence, resource scopes,
encryption defaults and audit capabilities.

The local evaluators consume normalized security-pattern models. They do not
currently query provider APIs, authenticate to cloud accounts, parse every
provider-specific plan schema, or prove effective permissions in a deployed
environment. Provider adapters and live enforcement require separate
implementation and evidence.

All provider references in this section are illustrative design assumptions.
A passing local test demonstrates only the behaviour of the local evaluator.
