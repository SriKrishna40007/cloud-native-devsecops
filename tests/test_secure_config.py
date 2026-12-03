from devsecops.secure_config import (
    SecurityConfiguration,
    evaluate_security_configuration,
)


def categories(findings):
    return {finding.category for finding in findings}


def test_secure_defaults_produce_no_findings():
    assert evaluate_security_configuration(SecurityConfiguration()) == []


def test_detects_disabled_encryption_and_transport_protection():
    findings = evaluate_security_configuration(
        SecurityConfiguration(
            encryption_at_rest=False,
            tls_required=False,
        )
    )

    assert categories(findings) == {
        "encryption-at-rest-disabled",
        "transport-encryption-disabled",
    }


def test_detects_insecure_tls_configuration():
    findings = evaluate_security_configuration(SecurityConfiguration(allow_insecure_tls=True))

    assert "insecure-tls-allowed" in categories(findings)


def test_production_debug_mode_is_rejected():
    findings = evaluate_security_configuration(
        SecurityConfiguration(environment="production", debug=True)
    )

    assert "production-debug-enabled" in categories(findings)


def test_local_debug_mode_is_not_a_production_violation():
    assert (
        evaluate_security_configuration(SecurityConfiguration(environment="local", debug=True))
        == []
    )


def test_rejects_invalid_key_management_and_rotation():
    findings = evaluate_security_configuration(
        SecurityConfiguration(
            key_management_mode="unknown",
            key_rotation_days=0,
        )
    )

    assert categories(findings) == {
        "invalid-key-management-mode",
        "invalid-key-rotation-period",
    }


def test_rejects_boolean_rotation_interval():
    findings = evaluate_security_configuration(SecurityConfiguration(key_rotation_days=True))

    assert "invalid-key-rotation-period" in categories(findings)


def test_accepts_environment_referenced_secrets():
    findings = evaluate_security_configuration(
        SecurityConfiguration(),
        settings={
            "API_TOKEN": "${API_TOKEN}",
            "database_password": "${DATABASE_PASSWORD}",
        },
    )

    assert findings == []


def test_detects_hard_coded_sensitive_configuration():
    findings = evaluate_security_configuration(
        SecurityConfiguration(),
        settings={
            "API_TOKEN": "example-sensitive-value",
            "database_password": "another-sensitive-value",
        },
    )

    assert len(findings) == 2
    assert categories(findings) == {"hard-coded-secret"}
    assert all(
        "example-sensitive-value" not in finding.detail
        and "another-sensitive-value" not in finding.detail
        for finding in findings
    )


def test_rejects_empty_or_missing_secret_references():
    findings = evaluate_security_configuration(
        SecurityConfiguration(),
        settings={
            "API_TOKEN": "",
            "DATABASE_PASSWORD": None,
        },
    )

    assert len(findings) == 2
    assert categories(findings) == {"hard-coded-secret"}


def test_ignores_non_sensitive_configuration_values():
    findings = evaluate_security_configuration(
        SecurityConfiguration(),
        settings={
            "LOG_LEVEL": "DEBUG",
            "ARTIFACTS_DIR": "./artifacts",
        },
    )

    assert findings == []


def test_rejects_invalid_security_configuration_types():
    findings = evaluate_security_configuration(
        SecurityConfiguration(
            environment=123,
            debug="true",
            encryption_at_rest="true",
            tls_required=1,
            allow_insecure_tls="false",
            key_management_mode=["managed"],
        )
    )

    assert "invalid-security-configuration" in categories(findings)


def test_detects_additional_sensitive_setting_names():
    findings = evaluate_security_configuration(
        SecurityConfiguration(),
        settings={
            "SIGNING_KEY": "private-signing-value",
            "ENCRYPTION_KEY": "private-encryption-value",
            "AUTH_HEADER": "Bearer sensitive-token",
        },
    )

    assert len(findings) == 3
    assert categories(findings) == {"hard-coded-secret"}
    assert all(
        "private-signing-value" not in finding.detail
        and "private-encryption-value" not in finding.detail
        and "sensitive-token" not in finding.detail
        for finding in findings
    )


def test_rejects_non_mapping_settings():
    try:
        evaluate_security_configuration(
            SecurityConfiguration(),
            settings=["API_TOKEN=secret"],
        )
    except TypeError:
        pass
    else:
        raise AssertionError("Non-mapping settings must be rejected")
