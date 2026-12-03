# A11 — Privilege Escalation and Permission Risk

## Purpose

Detect dangerous privilege-management permissions, role-assumption and
delegation capabilities, policy modification, and combinations that may
create privilege-escalation paths. Findings are integrated with the existing
Terraform plan risk-analysis contract.

## Detection coverage

- Dangerous identity and privilege-management permissions, including policy
  attachment and inline policy writes, policy-version changes, role trust
  updates, and credential lifecycle operations.
- Role assumption through selected STS actions and role delegation through
  `iam:PassRole`.
- Policy modification capabilities that can change identity permissions or
  role trust configuration.
- Correlated combinations, including PassRole plus selected service deployment
  actions, and policy modification combined with role assumption, PassRole or
  credential-management permissions.
- A bounded policy-level risk score with disclosed signal contributions.

## Risk score

The score is a deterministic prioritization heuristic, capped at 100:

| Signal | Points |
|---|---:|
| Policy modification | 25 |
| Role assumption | 15 |
| PassRole | 20 |
| Credential lifecycle | 20 |
| PassRole plus service delegation | 20 |
| Policy modification plus role assumption, PassRole or credentials | 15 |

Severity thresholds are MEDIUM below 40, HIGH from 40 to 69, and CRITICAL
from 70. The score is not a probability, exploitability measurement or
provider-calculated risk score.

## Provider-specific coverage and limitations

The action catalogue uses selected AWS IAM, STS, Lambda, EC2, ECS, Glue,
Step Functions and CloudFormation action names as static examples. It is not
an exhaustive AWS permission catalogue and does not cover every service,
condition key, policy type, resource-based policy, permission boundary,
session policy, organization policy or cross-account trust arrangement.

Wildcard matching is used to recognize known action names covered by the
catalogue. `NotAction` grants are not expanded into a complete action set.
The analyzer does not resolve policy variables, simulate service control
policies, prove that a target role trusts a principal, or establish that a
service can actually use a passed role.

Cross-statement correlations identify potential combinations within a policy.
They do not prove that all conditions, principals, resources and runtime
preconditions align to make an escalation path reachable.

No AWS account, provider API, cloud deployment or live policy simulator is
used. Provider-native policy validation and effective-permission analysis
remain necessary for deployment decisions.

## Acceptance mapping

- A11.1: Sensitive identity, policy-management and credential actions are
  detected and tied to their source statements.
- A11.2: STS role assumption and PassRole delegation capabilities are reported.
- A11.3: Policy writes, attachment, version and trust-policy modification
  capabilities are reported.
- A11.4: Selected risky capabilities are correlated and assigned an
  explainable, bounded score.
- A11.5: Tests cover positive, negative, wildcard, Deny and combination cases.
- A11.6: Provider-specific action coverage and static-analysis limitations
  are documented.

## Review guidance

Separate identity administration from workload deployment. Restrict
PassRole to specific role ARNs and approved services. Restrict role assumption
to approved principals and target roles. Protect policy mutation and
credential lifecycle operations with dedicated administrative controls.
Validate effective permissions with provider-native tooling before deployment.
