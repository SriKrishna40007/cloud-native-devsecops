# A11 — Acceptance Evidence

Date: 26 November 2026
Milestone: A11 — Privilege escalation and permission risk
Repository: `cloud-native-devsecops`
Branch at validation: `main`

## Acceptance outcome

All six A11 detailed acceptance gates are accepted.

| Gate | Acceptance evidence |
|---|---|
| A11.1 | Static action catalogue detects selected dangerous identity, privilege-management and credential lifecycle permissions and associates findings with source statements. |
| A11.2 | Selected STS role-assumption and `iam:PassRole` delegation permissions are detected. |
| A11.3 | Selected policy attachment, policy write/version and role trust modification capabilities are detected. |
| A11.4 | Correlated permission signals produce findings and a deterministic, capped, explainable policy-level risk score. |
| A11.5 | IAM tests cover positive and negative policies, wildcard matching, Deny handling, unrelated least-privilege policies and correlated combinations. Terraform plan integration is tested. |
| A11.6 | Documentation records selected AWS IAM, STS, Lambda, EC2, ECS, Glue, Step Functions and CloudFormation action coverage and known limitations. |

## Validation results

- Focused IAM policy and plan-analyzer tests: **81 passed**.
- Full Project A test suite: **255 passed**.
- `ruff check .`: passed.
- `ruff format --check .`: passed; 31 files already formatted.
- `git diff --check`: passed.

## Risk scoring

The score is a deterministic prioritization heuristic capped at 100. Signal contributions and severity thresholds are documented in `docs/A11-PRIVILEGE-ESCALATION-AND-PERMISSION-RISK.md`. The tested example score is 95/100.

## Scope and limitations

The action catalogue is a selected static AWS example catalogue, not an exhaustive provider permission model. The analyzer does not call AWS APIs, simulate effective permissions, prove trust relationships or establish runtime exploitability. Cross-statement correlations are potential combinations only; conditions, principals, resources and runtime preconditions may not align. Provider-native validation remains necessary before deployment decisions.

## Acceptance decision

A11 is accepted based on implementation, focused and full-suite test results, lint and formatting checks, integration coverage, and documented provider-specific scope and limitations.

No commit, push, cloud deployment or live AWS validation was performed as part of this acceptance.
