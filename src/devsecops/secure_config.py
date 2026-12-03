"""Security configuration controls for encryption, key management and secrets."""

import re
from collections.abc import Mapping
from dataclasses import dataclass

from devsecops.security_patterns import PatternFinding

_SECRET_NAME = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|signing[_-]?key|encryption[_-]?key|auth[_-]?header)",
    re.IGNORECASE,
)
_ENV_REFERENCE = re.compile(r"\$\{[A-Z][A-Z0-9_]*\}")


@dataclass(frozen=True)
class SecurityConfiguration:
    """Declarative security settings with secure-by-default values."""

    environment: str = "local"
    debug: bool = False
    encryption_at_rest: bool = True
    tls_required: bool = True
    allow_insecure_tls: bool = False
    key_management_mode: str = "managed"
    key_rotation_days: int = 90


def evaluate_security_configuration(
    configuration: SecurityConfiguration,
    *,
    settings: Mapping[str, object] | None = None,
) -> list[PatternFinding]:
    """Return security findings without exposing configured secret values."""
    if not isinstance(configuration, SecurityConfiguration):
        raise TypeError("configuration must be SecurityConfiguration")

    findings: list[PatternFinding] = []

    def add(
        category: str,
        severity: str,
        subject: str,
        detail: str,
        remediation: str,
    ) -> None:
        findings.append(
            PatternFinding(
                category=category,
                severity=severity,
                subject=subject,
                detail=detail,
                remediation=remediation,
            )
        )

    invalid_fields = []
    for field in ("debug", "encryption_at_rest", "tls_required", "allow_insecure_tls"):
        if not isinstance(getattr(configuration, field), bool):
            invalid_fields.append(field)

    if not isinstance(configuration.environment, str):
        invalid_fields.append("environment")

    if not isinstance(configuration.key_management_mode, str):
        invalid_fields.append("key_management_mode")

    if invalid_fields:
        add(
            "invalid-security-configuration",
            "HIGH",
            "configuration",
            "One or more security configuration fields have invalid types.",
            "Use the declared string and boolean types for security settings.",
        )

    if (
        isinstance(configuration.encryption_at_rest, bool)
        and configuration.encryption_at_rest is False
    ):
        add(
            "encryption-at-rest-disabled",
            "CRITICAL",
            "storage",
            "Encryption at rest is not explicitly enabled.",
            "Require encryption for persisted sensitive data.",
        )

    if isinstance(configuration.tls_required, bool) and not configuration.tls_required:
        add(
            "transport-encryption-disabled",
            "CRITICAL",
            "transport",
            "Encrypted transport is not explicitly required.",
            "Require TLS for network communications.",
        )

    if isinstance(configuration.allow_insecure_tls, bool) and configuration.allow_insecure_tls:
        add(
            "insecure-tls-allowed",
            "CRITICAL",
            "transport",
            "Insecure TLS verification is permitted.",
            "Keep certificate verification enabled.",
        )

    if (
        isinstance(configuration.environment, str)
        and configuration.environment.strip().casefold() == "production"
        and isinstance(configuration.debug, bool)
        and configuration.debug is True
    ):
        add(
            "production-debug-enabled",
            "HIGH",
            "application",
            "Debug mode is enabled in production.",
            "Disable debug mode in production environments.",
        )

    if isinstance(
        configuration.key_management_mode, str
    ) and configuration.key_management_mode.strip().casefold() not in {"managed", "external"}:
        add(
            "invalid-key-management-mode",
            "HIGH",
            "key-management",
            "Key management must use a declared managed or external mode.",
            "Select and document an approved key-management boundary.",
        )

    rotation = configuration.key_rotation_days
    if isinstance(rotation, bool) or not isinstance(rotation, int) or not 1 <= rotation <= 365:
        add(
            "invalid-key-rotation-period",
            "HIGH",
            "key-management",
            "The key rotation period must be between 1 and 365 days.",
            "Define a valid rotation interval and enforce its operational process.",
        )

    if settings is not None and not isinstance(settings, Mapping):
        raise TypeError("settings must be a mapping")

    for name, value in settings.items() if settings is not None else ():
        if not isinstance(name, str) or not _SECRET_NAME.search(name):
            continue

        if not isinstance(value, str) or not _ENV_REFERENCE.fullmatch(value):
            add(
                "hard-coded-secret",
                "CRITICAL",
                name,
                "A sensitive configuration value is not an environment reference.",
                "Inject the secret through a protected environment variable or secret manager.",
            )

    return findings
