"""IAM policy-document analysis for least privilege and privilege risk."""

import json
from collections.abc import Mapping
from typing import Any

from devsecops.security_patterns import PatternFinding

_PRIVILEGE_MANAGEMENT_ACTIONS = {
    "iam:passrole",
    "iam:attachrolepolicy",
    "iam:putrolepolicy",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:updaterole",
    "iam:updateassumerolepolicy",
    "iam:attachuserpolicy",
    "iam:putuserpolicy",
    "iam:createaccesskey",
}

_WILDCARD_SEVERITY = "CRITICAL"


def _as_strings(value: Any, field: str) -> tuple[str, ...]:
    if isinstance(value, str):
        values = (value,)
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        values = tuple(value)
    else:
        raise ValueError(f"{field} must be a string or a list of strings")

    if not values or any(not item.strip() for item in values):
        raise ValueError(f"{field} must contain non-empty values")

    return values


def _contains_wildcard(value: str) -> bool:
    return "*" in value or "?" in value


def _is_broad_resource_wildcard(value: str) -> bool:
    """Identify unrestricted and broad ARN resource scopes."""
    if value.strip() == "*":
        return True
    if not value.startswith("arn:"):
        return _contains_wildcard(value)

    arn_parts = value.split(":", 5)
    if len(arn_parts) < 6:
        return True

    # Wildcards in partition, service, region, or account broaden the scope.
    if any(_contains_wildcard(part) for part in arn_parts[1:5]):
        return True

    resource = arn_parts[5]
    if not _contains_wildcard(resource):
        return False

    # A root-level resource wildcard is broader than a nested path wildcard.
    return resource.endswith("/*") and "/" not in resource[:-2]


def _principal_values(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        if not value.strip():
            raise ValueError("Principal must not be empty")
        return (value,)

    if isinstance(value, list):
        if not value or not all(isinstance(item, str) and item.strip() for item in value):
            raise ValueError("Principal list must contain non-empty strings")
        return tuple(value)

    if isinstance(value, Mapping):
        if not value:
            raise ValueError("Principal mapping must not be empty")
        values: list[str] = []
        for item in value.values():
            values.extend(_principal_values(item))
        if not values:
            raise ValueError("Principal mapping must contain identities")
        return tuple(values)

    raise ValueError("Principal must be a string, list, or mapping")


_CONDITION_OPERATORS = {
    "StringEquals",
    "StringNotEquals",
    "StringEqualsIgnoreCase",
    "StringNotEqualsIgnoreCase",
    "StringLike",
    "StringNotLike",
    "ArnEquals",
    "ArnNotEquals",
    "ArnLike",
    "ArnNotLike",
    "Bool",
    "Null",
    "NumericEquals",
    "NumericNotEquals",
    "NumericLessThan",
    "NumericLessThanEquals",
    "NumericGreaterThan",
    "NumericGreaterThanEquals",
    "DateEquals",
    "DateNotEquals",
    "DateLessThan",
    "DateLessThanEquals",
    "DateGreaterThan",
    "DateGreaterThanEquals",
    "IpAddress",
    "NotIpAddress",
    "BinaryEquals",
}
_EQUALITY_OPERATORS = {"StringEquals", "ArnEquals", "NumericEquals", "DateEquals"}


def _parse_conditions(value: Any, subject: str) -> dict[str, dict[str, tuple[Any, ...]]]:
    """Validate the supported IAM Condition structure without simulating AWS."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValueError(f"{subject} Condition must be an object")

    parsed: dict[str, dict[str, tuple[Any, ...]]] = {}
    for raw_operator, entries in value.items():
        if not isinstance(raw_operator, str) or not raw_operator.strip():
            raise ValueError(f"{subject} Condition operator must be a non-empty string")

        operator = raw_operator
        if operator.startswith(("ForAnyValue:", "ForAllValues:")):
            operator = operator.split(":", 1)[1]
        if operator.endswith("IfExists"):
            operator = operator[:-8]
        if operator not in _CONDITION_OPERATORS:
            raise ValueError(f"{subject} uses unsupported Condition operator: {raw_operator}")

        if not isinstance(entries, Mapping) or not entries:
            raise ValueError(f"{subject} Condition operator {raw_operator} must map keys to values")

        parsed_entries: dict[str, tuple[Any, ...]] = {}
        for key, raw_values in entries.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError(f"{subject} Condition keys must be non-empty strings")
            values = raw_values if isinstance(raw_values, list) else [raw_values]
            if not values or any(
                item is None
                or isinstance(item, (dict, list))
                or not isinstance(item, (str, bool, int, float))
                for item in values
            ):
                raise ValueError(f"{subject} Condition values for {key} are malformed")
            parsed_entries[key] = tuple(values)
        parsed[raw_operator] = parsed_entries
    return parsed


def _condition_findings(
    conditions: dict[str, dict[str, tuple[Any, ...]]],
    subject: str,
) -> list[PatternFinding]:
    results: list[PatternFinding] = []
    for raw_operator, entries in conditions.items():
        base_operator = raw_operator
        if base_operator.startswith(("ForAnyValue:", "ForAllValues:")):
            base_operator = base_operator.split(":", 1)[1]
        has_if_exists = base_operator.endswith("IfExists")
        if has_if_exists:
            base_operator = base_operator[:-8]

        for key, values in entries.items():
            if has_if_exists:
                results.append(
                    _finding(
                        "condition-if-exists",
                        "MEDIUM",
                        subject,
                        f"Condition {raw_operator} on {key} is conditional on the key "
                        "being present; "
                        "the static analyzer cannot establish that the key always exists.",
                        "Confirm the context key is reliably supplied and use a stricter condition "
                        "operator where appropriate.",
                    )
                )

            if base_operator == "Null" and any(str(item).casefold() == "true" for item in values):
                results.append(
                    _finding(
                        "condition-null-true",
                        "HIGH",
                        subject,
                        f"Condition Null=true on {key} matches when the context key is absent.",
                        "Verify that missing context values cannot bypass "
                        "the intended restriction.",
                    )
                )

            if base_operator in {"StringLike", "ArnLike", "StringNotLike", "ArnNotLike"}:
                if any("*" in str(item) or "?" in str(item) for item in values):
                    results.append(
                        _finding(
                            "condition-broad-match",
                            "MEDIUM",
                            subject,
                            f"Condition {raw_operator} on {key} contains wildcard matching.",
                            "Narrow wildcard patterns and verify the resulting match set.",
                        )
                    )

    # Detect a directly contradictory StringEquals / StringNotEquals pair
    # on the same context key. Other operator combinations remain uncertain.
    equals = conditions.get("StringEquals", {})
    not_equals = conditions.get("StringNotEquals", {})
    for key in equals.keys() & not_equals.keys():
        if set(map(str, equals[key])) & set(map(str, not_equals[key])):
            results.append(
                _finding(
                    "condition-combination",
                    "HIGH",
                    subject,
                    f"StringEquals and StringNotEquals impose contradictory values on {key}.",
                    "Resolve the contradictory conditions and test the intended policy behaviour.",
                )
            )
    return results


def _patterns_overlap(left: tuple[str, ...], right: tuple[str, ...]) -> bool:
    from fnmatch import fnmatchcase

    return any(fnmatchcase(a, b) or fnmatchcase(b, a) for a in left for b in right)


def _condition_overlap(
    allow: dict[str, dict[str, tuple[Any, ...]]],
    deny: dict[str, dict[str, tuple[Any, ...]]],
) -> str:
    """Return compatible, incompatible, or indeterminate for static comparison."""
    if allow == deny:
        return "compatible"
    if not allow or not deny:
        return "compatible"

    for operator in _EQUALITY_OPERATORS:
        allow_entries = allow.get(operator, {})
        deny_entries = deny.get(operator, {})
        for key in allow_entries.keys() & deny_entries.keys():
            if not (set(map(str, allow_entries[key])) & set(map(str, deny_entries[key]))):
                return "incompatible"

    for key in allow.get("StringEquals", {}).keys() & deny.get("StringNotEquals", {}).keys():
        if set(map(str, allow["StringEquals"][key])) & set(map(str, deny["StringNotEquals"][key])):
            return "incompatible"
    for key in deny.get("StringEquals", {}).keys() & allow.get("StringNotEquals", {}).keys():
        if set(map(str, deny["StringEquals"][key])) & set(map(str, allow["StringNotEquals"][key])):
            return "incompatible"

    return "indeterminate"


def _statement_scope_overlap(left: dict[str, Any], right: dict[str, Any]) -> bool:
    """Conservative action/resource/principal overlap check."""
    for field in ("actions", "resources", "principals"):
        left_values = left[field]
        right_values = right[field]
        if left_values is None or right_values is None:
            continue
        if not _patterns_overlap(left_values, right_values):
            return False
    return True


_A11_POLICY_MODIFICATION_ACTIONS = {
    "iam:attachgrouppolicy",
    "iam:attachrolepolicy",
    "iam:attachuserpolicy",
    "iam:putgrouppolicy",
    "iam:putrolepolicy",
    "iam:putuserpolicy",
    "iam:createpolicy",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:updateassumerolepolicy",
}

_A11_ROLE_ASSUMPTION_ACTIONS = {
    "sts:assumerole",
    "sts:assumerolewithsaml",
    "sts:assumerolewithwebidentity",
}

_A11_PASSROLE_ACTIONS = {"iam:passrole"}

_A11_CREDENTIAL_ACTIONS = {
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:createservicespecificcredential",
    "iam:resetservicespecificcredential",
}

_A11_SERVICE_DELEGATION_ACTIONS = {
    "lambda:createfunction",
    "lambda:updatefunctioncode",
    "lambda:updatefunctionconfiguration",
    "ec2:runinstances",
    "ecs:runtask",
    "ecs:registertaskdefinition",
    "glue:createjob",
    "glue:updatejob",
    "states:updatestatemachine",
    "cloudformation:createstack",
    "cloudformation:updatestack",
}


def _match_a11_actions(
    statements: list[dict[str, Any]],
    known_actions: set[str],
) -> dict[str, set[str]]:
    """Match explicit Allow grants, including wildcard action patterns."""
    from fnmatch import fnmatchcase

    matches: dict[str, set[str]] = {}
    for statement in statements:
        if statement["effect"] != "Allow" or statement["actions"] is None:
            continue

        subject = statement["subject"]
        for grant in statement["actions"]:
            # A global wildcard is already reported by A10. Do not infer
            # every catalogue capability from it; service-scoped wildcards
            # such as iam:* still match the known action catalogue.
            if grant.strip() == "*":
                continue
            for known_action in known_actions:
                if fnmatchcase(known_action.casefold(), grant.casefold()):
                    matches.setdefault(subject, set()).add(known_action)

    return matches


def _privilege_risk_findings(
    statements: list[dict[str, Any]],
) -> list[PatternFinding]:
    """Correlate known privilege-risk capabilities without simulating IAM."""
    policy_changes = _match_a11_actions(statements, _A11_POLICY_MODIFICATION_ACTIONS)
    role_assumption = _match_a11_actions(statements, _A11_ROLE_ASSUMPTION_ACTIONS)
    pass_role = _match_a11_actions(statements, _A11_PASSROLE_ACTIONS)
    credentials = _match_a11_actions(statements, _A11_CREDENTIAL_ACTIONS)
    service_delegation = _match_a11_actions(statements, _A11_SERVICE_DELEGATION_ACTIONS)

    results: list[PatternFinding] = []

    # A11.1 — report sensitive permissions statement by statement.
    dangerous_by_subject: dict[str, set[str]] = {}
    for group in (policy_changes, role_assumption, pass_role, credentials):
        for subject, actions in group.items():
            dangerous_by_subject.setdefault(subject, set()).update(actions)

    for subject, actions in sorted(dangerous_by_subject.items()):
        results.append(
            _finding(
                "dangerous-privilege-permission",
                "HIGH",
                subject,
                "The Allow statement grants sensitive identity, credential, "
                "role-assumption, or policy-management actions: "
                + ", ".join(sorted(actions))
                + ".",
                "Remove unnecessary privilege-management permissions and "
                "separate identity administration from workload permissions.",
            )
        )

    # A11.2 — distinguish role assumption and PassRole delegation capabilities.
    delegation_by_subject: dict[str, set[str]] = {}
    for group in (role_assumption, pass_role):
        for subject, actions in group.items():
            delegation_by_subject.setdefault(subject, set()).update(actions)

    for subject, actions in sorted(delegation_by_subject.items()):
        results.append(
            _finding(
                "role-assumption-delegation",
                "HIGH",
                subject,
                "The Allow statement grants role assumption or role-passing "
                "capabilities: " + ", ".join(sorted(actions)) + ". "
                "Actual trust, target-role permissions, service configuration "
                "and request context are not established by this static check.",
                "Restrict trusted principals, target roles and passed-role "
                "resources. Review the target role trust policy and service "
                "permissions together.",
            )
        )

    # A11.3 — identify policy mutation and credential lifecycle permissions.
    for subject, actions in sorted(policy_changes.items()):
        results.append(
            _finding(
                "policy-modification-risk",
                "HIGH",
                subject,
                "The Allow statement can create or modify identity policies "
                "or role trust configuration: " + ", ".join(sorted(actions)) + ".",
                "Restrict policy-writing permissions to a separately governed "
                "administrative role and protect default policy-version changes.",
            )
        )

    for subject, actions in sorted(credentials.items()):
        results.append(
            _finding(
                "credential-lifecycle-risk",
                "HIGH",
                subject,
                "The Allow statement can create or modify long-lived identity "
                "credentials: " + ", ".join(sorted(actions)) + ".",
                "Prefer short-lived credentials and tightly restrict credential "
                "creation, rotation and reset operations.",
            )
        )

    # A11.4 — correlate combinations across Allow statements in this policy.
    policy_subjects = set(policy_changes)
    assumption_subjects = set(role_assumption)
    passrole_subjects = set(pass_role)
    credential_subjects = set(credentials)
    service_subjects = set(service_delegation)

    has_passrole_service_pair = bool(passrole_subjects and service_subjects)
    has_policy_escalation_pair = bool(
        policy_subjects and (assumption_subjects or passrole_subjects or credential_subjects)
    )

    if has_passrole_service_pair or has_policy_escalation_pair:
        path_subjects = (
            policy_subjects
            | assumption_subjects
            | passrole_subjects
            | credential_subjects
            | (service_subjects if has_passrole_service_pair else set())
        )
        results.append(
            _finding(
                "privilege-escalation-path",
                "CRITICAL" if has_policy_escalation_pair and has_passrole_service_pair else "HIGH",
                " / ".join(sorted(path_subjects)),
                "Potential privilege-escalation combination detected. "
                "The policy combines "
                + (
                    "PassRole with service deployment or execution permissions"
                    if has_passrole_service_pair
                    else ""
                )
                + (" and " if has_passrole_service_pair and has_policy_escalation_pair else "")
                + (
                    "policy modification with role assumption, PassRole, or "
                    "credential-management permissions"
                    if has_policy_escalation_pair
                    else ""
                )
                + ". These are correlated capabilities, not proof that a "
                "complete exploitable path is reachable.",
                "Separate policy administration, role delegation and workload "
                "deployment. Restrict each capability to approved resources "
                "and validate effective permissions with provider-native tools.",
            )
        )

    # Explainable bounded score. Each independent capability contributes once.
    score = (
        (25 if policy_changes else 0)
        + (15 if role_assumption else 0)
        + (20 if pass_role else 0)
        + (20 if credentials else 0)
        + (20 if has_passrole_service_pair else 0)
        + (15 if has_policy_escalation_pair else 0)
    )
    score = min(score, 100)

    if score:
        severity = "CRITICAL" if score >= 70 else "HIGH" if score >= 40 else "MEDIUM"
        score_subjects = (
            policy_subjects
            | assumption_subjects
            | passrole_subjects
            | credential_subjects
            | (service_subjects if has_passrole_service_pair else set())
        )
        results.append(
            _finding(
                "privilege-escalation-risk-score",
                severity,
                " / ".join(sorted(score_subjects)),
                f"Explainable policy-level privilege-risk score: {score}/100. "
                f"Contributions: policy modification "
                f"{25 if policy_changes else 0}, role assumption "
                f"{15 if role_assumption else 0}, PassRole "
                f"{20 if pass_role else 0}, credential lifecycle "
                f"{20 if credentials else 0}, PassRole plus service delegation "
                f"{20 if has_passrole_service_pair else 0}, and correlated "
                f"policy escalation combination "
                f"{15 if has_policy_escalation_pair else 0}. "
                "The score is a prioritization heuristic, not a probability "
                "or proof of exploitability.",
                "Review the contributing detailed findings and validate "
                "effective permissions, trust relationships and conditions.",
            )
        )

    return results


def _finding(
    category: str,
    severity: str,
    subject: str,
    detail: str,
    remediation: str,
) -> PatternFinding:
    return PatternFinding(
        category=category,
        severity=severity,
        subject=subject,
        detail=detail,
        remediation=remediation,
    )


def analyze_iam_policy(
    document: Mapping[str, Any] | str,
) -> list[PatternFinding]:
    """Analyze an IAM policy document without contacting a cloud provider.

    This is a conservative static analyzer. A reported capability is a risk
    indicator, not proof that an exploit path is reachable.
    """
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError as exc:
            raise ValueError("Policy document must contain valid JSON") from exc

    if not isinstance(document, Mapping):
        raise ValueError("Policy document must be a JSON object")

    statements = document.get("Statement")
    if isinstance(statements, Mapping):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise ValueError("Policy document must contain a non-empty Statement")

    findings: list[PatternFinding] = []
    analysed_statements: list[dict[str, Any]] = []

    for index, statement in enumerate(statements):
        if not isinstance(statement, Mapping):
            raise ValueError(f"Statement {index} must be an object")

        effect = statement.get("Effect")
        if not isinstance(effect, str) or effect not in {"Allow", "Deny"}:
            raise ValueError(f"Statement {index} Effect must be Allow or Deny")

        has_action = "Action" in statement
        has_not_action = "NotAction" in statement
        if has_action == has_not_action:
            raise ValueError(f"Statement {index} must define exactly one of Action or NotAction")

        has_resource = "Resource" in statement
        has_not_resource = "NotResource" in statement
        if has_resource and has_not_resource:
            raise ValueError(f"Statement {index} cannot define both Resource and NotResource")
        if not has_resource and not has_not_resource and "Principal" not in statement:
            raise ValueError(f"Statement {index} must define Resource, NotResource, or Principal")

        action_field = "Action" if has_action else "NotAction"

        actions = _as_strings(statement[action_field], action_field)
        subject_value = statement.get("Sid")
        subject = (
            subject_value
            if isinstance(subject_value, str) and subject_value.strip()
            else f"statement[{index}]"
        )

        resource_field = "Resource" if "Resource" in statement else "NotResource"
        resources = (
            _as_strings(statement[resource_field], resource_field)
            if resource_field in statement
            else ()
        )

        principal_values = (
            _principal_values(statement["Principal"]) if "Principal" in statement else ()
        )

        conditions = _parse_conditions(statement.get("Condition"), subject)
        findings.extend(_condition_findings(conditions, subject))

        analysed_statements.append(
            {
                "effect": effect,
                "subject": subject,
                "actions": None if action_field == "NotAction" else actions,
                "resources": (
                    None
                    if resource_field == "NotResource" or resource_field not in statement
                    else resources
                ),
                "principals": principal_values or None,
                "conditions": conditions,
            }
        )

        # Deny statements are analysed for interactions below, but never
        # treated as permission grants in the wildcard/privilege checks.
        if effect == "Deny":
            continue

        if action_field == "NotAction":
            findings.append(
                _finding(
                    "broad-not-action",
                    "HIGH",
                    subject,
                    "An Allow statement uses NotAction, potentially granting "
                    "every action except the listed exclusions.",
                    "Prefer an explicit allow-list of required actions.",
                )
            )
        else:
            wildcard_actions = [action for action in actions if _contains_wildcard(action)]
            if wildcard_actions:
                severity = (
                    _WILDCARD_SEVERITY
                    if any(action.strip() == "*" for action in wildcard_actions)
                    else "HIGH"
                )
                findings.append(
                    _finding(
                        "wildcard-actions",
                        severity,
                        subject,
                        "The Allow statement contains wildcard actions.",
                        "Replace wildcard patterns with explicitly required actions.",
                    )
                )

        if resource_field == "NotResource":
            findings.append(
                _finding(
                    "broad-not-resource",
                    "HIGH",
                    subject,
                    "An Allow statement uses NotResource, potentially applying "
                    "permissions to every resource except listed exclusions.",
                    "Prefer explicit resource identifiers and narrow resource scopes.",
                )
            )
        else:
            wildcard_resources = [
                resource for resource in resources if _is_broad_resource_wildcard(resource)
            ]
            if wildcard_resources:
                severity = (
                    _WILDCARD_SEVERITY
                    if any(resource.strip() == "*" for resource in wildcard_resources)
                    else "HIGH"
                )
                findings.append(
                    _finding(
                        "wildcard-resources",
                        severity,
                        subject,
                        "The Allow statement contains wildcard resource scopes.",
                        "Restrict permissions to explicitly identified resources.",
                    )
                )

        if any(value.strip() == "*" for value in principal_values):
            findings.append(
                _finding(
                    "unrestricted-principal",
                    "CRITICAL",
                    subject,
                    "The Allow statement trusts an unrestricted principal.",
                    "Restrict the principal to explicitly approved identities.",
                )
            )

        privileged_actions = (
            {
                action.casefold()
                for action in actions
                if action.casefold() in _PRIVILEGE_MANAGEMENT_ACTIONS
            }
            if action_field == "Action"
            else set()
        )
        if privileged_actions:
            findings.append(
                _finding(
                    "privilege-management-capability",
                    "HIGH",
                    subject,
                    "The policy grants sensitive identity or role-management "
                    "capabilities that may enable privilege escalation.",
                    "Separate identity administration from workload permissions "
                    "and restrict these actions to approved administrators.",
                )
            )

    findings.extend(_privilege_risk_findings(analysed_statements))

    # Compare each explicit Deny with Allow statements. This is a
    # conservative static overlap check, not an AWS policy simulator.
    allows = [item for item in analysed_statements if item["effect"] == "Allow"]
    denies = [item for item in analysed_statements if item["effect"] == "Deny"]
    for deny in denies:
        for allow in allows:
            if not _statement_scope_overlap(deny, allow):
                continue
            condition_status = _condition_overlap(allow["conditions"], deny["conditions"])
            if condition_status == "incompatible":
                continue

            certainty = (
                "The condition structures are identical or one statement is unconditional."
                if condition_status == "compatible"
                else "Condition compatibility is indeterminate; provider evaluation is required."
            )
            findings.append(
                _finding(
                    "explicit-deny-overlap",
                    "MEDIUM" if condition_status == "compatible" else "LOW",
                    f"{deny['subject']} / {allow['subject']}",
                    "An explicit Deny may overlap an Allow for the same action, resource, "
                    f"and potentially the same principal. {certainty}",
                    "Review both statements together, including principal, resource, action, "
                    "and condition context. Confirm effective permissions with the provider.",
                )
            )

    return findings
