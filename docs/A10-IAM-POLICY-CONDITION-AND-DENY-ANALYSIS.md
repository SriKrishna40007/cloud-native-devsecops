# A10 — IAM Policy Conditions and Allow/Deny Analysis

## Purpose

Document the local static IAM policy analyzer, its condition checks,
Allow/Deny interaction analysis, findings and limitations.

## Policy structure

The analyzer accepts a policy JSON object or JSON-encoded document containing
one or more statements. It validates statement effects, action scope, resource
scope, principals and supported condition structures.

The implementation uses AWS IAM policy syntax as an illustrative policy
format. It does not connect to AWS or establish effective permissions in a
deployed account.

## Condition analysis

The analyzer validates supported condition operators and requires condition
keys to map to scalar values or lists of scalar values.

Supported operator families include:
- String equality, inequality and pattern matching.
- ARN equality, inequality and pattern matching.
- Boolean and Null conditions.
- Numeric comparisons.
- Date comparisons.
- IP address and binary comparisons.
- ForAnyValue and ForAllValues set qualifiers.
- IfExists suffix handling.

The static findings identify:
- Wildcard matching in StringLike and ArnLike condition patterns.
- IfExists conditions whose behaviour depends on context-key presence.
- Null=true conditions matching when a context key is absent.
- Directly contradictory StringEquals and StringNotEquals values on the same key.

Condition analysis is deliberately bounded. It does not implement the complete
AWS condition-key catalogue, policy-variable substitution, request context,
all set-operator semantics, or the full provider evaluation algorithm.
Unrecognised operators and malformed structures are rejected rather than
silently treated as successfully evaluated.

## Allow and Deny interaction

The analyzer compares explicit Allow and Deny statements using conservative
static pattern-overlap checks for actions, resources and principals.

It then compares condition structures:
- Identical conditions or an unconditional statement are treated as
  potentially compatible.
- Directly contradictory equality conditions are treated as incompatible.
- Other condition combinations are reported as indeterminate when overlap
  cannot be established statically.

An overlap finding means the statements may interact. It is not proof that a
request is allowed or denied. Explicit Deny takes precedence under AWS IAM
evaluation, but the actual result depends on policy type, applicable policy
layers, principal, resource, request context and other evaluation rules.

The analyzer does not claim to reproduce the complete AWS policy evaluation
engine. Provider-side simulation or live evidence is required to establish
effective permissions.

## Findings and remediation

Findings identify the affected statement or statement pair, severity,
description and recommended remediation. Plan analysis preserves detailed
findings and emits one resource-level privilege summary where applicable.

Reviewers should:
- Replace wildcard grants with explicit actions and resource scopes.
- Restrict principals to approved identities.
- Review NotAction and NotResource carefully.
- Remove contradictory or unnecessarily broad conditions.
- Review Allow and Deny statements together.
- Verify effective permissions with provider-native evaluation where available.

## Acceptance mapping

- A10.1: Policy documents are parsed and normalized.
- A10.2: Wildcard actions and resources are analysed.
- A10.3: Action and resource scoping are analysed.
- A10.4: Supported conditions and selected condition combinations are analysed.
- A10.5: Explicit Deny and Allow statement interactions are analysed.
- A10.6: Findings identify affected statements and explain risks and remediation.

## Limitations

This is a local static analyzer. It does not authenticate to cloud accounts,
query provider APIs, evaluate every IAM policy feature, or prove deployed
effective permissions. Static overlap findings are risk indicators and require
contextual review.
