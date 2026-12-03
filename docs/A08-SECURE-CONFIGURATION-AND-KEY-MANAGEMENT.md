# A08 — Secure Configuration and Key Management

## Purpose

Define secure configuration expectations for local security tooling and
infrastructure examples. The local evaluator validates declared settings;
it does not prove that a deployed provider or operating system enforces them.

## Encryption at rest

- Encrypt sensitive persistent data and protected backups.
- Select storage encryption controls appropriate to the storage technology.
- Protect encryption keys separately from the data they protect.
- Restrict key access to explicitly authorised identities.
- Do not treat a configuration flag as proof that underlying storage is encrypted.

## Encryption in transit

- Require TLS for network communication carrying credentials or sensitive data.
- Reject insecure TLS verification in production configurations.
- Do not disable certificate validation to work around trust-chain errors.
- Use current, supported TLS configurations in deployed environments.

## Key management and rotation

Key-management models include:
- Application-managed keys, where the application is responsible for key
  generation, protection, access control and rotation.
- Platform-managed keys, where the storage or platform service manages key
  lifecycle operations.
- Customer-managed keys, where an authorised customer controls key policy,
  rotation and access.

Rotation should be planned according to key purpose, exposure risk, operational
requirements and the capabilities of the selected key-management system.
Rotation must include a safe transition strategy for data or artifacts that
remain protected by previous key versions.

A local configuration evaluator can validate declared key-management mode and
rotation settings. It cannot prove that keys are stored in a hardware security
module, that rotation occurred, or that a provider's key policy is effective.

## Secret handling

- Do not hard-code credentials, tokens, passwords or private keys.
- Use environment-based references or an approved secret-management facility.
- Never include secret values in findings, diagnostic messages or committed
  test fixtures.
- Redact sensitive values before logging.
- Avoid placing secrets in command-line arguments or shell history.

## Configuration validation

The local evaluator checks:
- Encryption-at-rest and transport-encryption declarations.
- Insecure TLS allowances.
- Production debug configuration.
- Key-management mode and rotation interval.
- Sensitive values embedded directly in settings.

A passing evaluation demonstrates only that the supplied configuration
satisfies the implemented checks.

## Local-lab limitations

This project uses local fixtures and static validation. It does not:
- Provision or inspect live cloud encryption services.
- Verify actual disk, database, object-store or backup encryption.
- Create, store, rotate or revoke production cryptographic keys.
- Validate a live certificate chain or external TLS endpoint.
- Prove operating-system or provider enforcement.

Provider-specific claims require corresponding live provider evidence.

## Acceptance mapping

- A08.1: Encryption-at-rest and in-transit controls are defined.
- A08.2: Key-management models and rotation concepts are documented.
- A08.3: Hard-coded credentials and sensitive values are discouraged and checked.
- A08.4: Secure configuration defaults are validated by automated tests.
- A08.5: Insecure encryption and configuration scenarios have negative tests.
- A08.6: Local-lab limitations are explicitly documented.
