"""Regression tests for dependency lock and vulnerability policy validation."""

import pytest

from scripts.verify_dependencies import (
    DependencyValidationError,
    evaluate_findings,
    validate_index_url,
    validate_lock,
)


def write_lock(tmp_path, content):
    path = tmp_path / "requirements.lock"
    path.write_text(content, encoding="utf-8")
    return path


def test_accepts_exact_pin_with_sha256_hash(tmp_path):
    lock = write_lock(
        tmp_path,
        "sample-package==1.2.3 \\\n    --hash=sha256:" + "a" * 64 + "\n",
    )

    result = validate_lock(lock)

    assert len(result) == 1
    assert result[0]["name"] == "sample-package"
    assert result[0]["version"] == "1.2.3"
    assert result[0]["hashes"] == ["a" * 64]


def test_rejects_unhashed_dependency(tmp_path):
    lock = write_lock(tmp_path, "sample-package==1.2.3 \\\n")

    with pytest.raises(DependencyValidationError, match="no SHA-256"):
        validate_lock(lock)


def test_rejects_unpinned_dependency(tmp_path):
    lock = write_lock(tmp_path, "sample-package>=1.2.3\n")

    with pytest.raises(DependencyValidationError, match="invalid"):
        validate_lock(lock)


def test_rejects_duplicate_normalized_package_names(tmp_path):
    lock = write_lock(
        tmp_path,
        "sample_package==1.2.3 \\\n"
        "    --hash=sha256:" + "a" * 64 + "\n"
        "sample-package==1.2.4 \\\n"
        "    --hash=sha256:" + "b" * 64 + "\n",
    )

    with pytest.raises(DependencyValidationError, match="duplicate"):
        validate_lock(lock)


def test_rejects_hash_without_package(tmp_path):
    lock = write_lock(tmp_path, "--hash=sha256:" + "a" * 64 + "\n")

    with pytest.raises(DependencyValidationError, match="unassociated"):
        validate_lock(lock)


def test_accepts_only_approved_https_pypi_index():
    assert validate_index_url("https://pypi.org/simple") == "https://pypi.org/simple"
    assert validate_index_url("https://pypi.org/simple/") == "https://pypi.org/simple"


@pytest.mark.parametrize(
    "source",
    [
        "http://pypi.org/simple",
        "https://example.com/simple",
        "https://user:password@pypi.org/simple",
        "https://pypi.org/other",
        "https://pypi.org/simple?extra=1",
    ],
)
def test_rejects_unapproved_package_sources(source):
    with pytest.raises(DependencyValidationError, match="Unapproved"):
        validate_index_url(source)


def test_clean_findings_are_acceptable():
    result = evaluate_findings({"findings": []})

    assert result["release_allowed"] is True
    assert result["blocker_count"] == 0


def test_low_and_medium_findings_are_reported_but_do_not_block():
    result = evaluate_findings(
        {
            "findings": [
                {"package": "alpha", "version": "1.0", "id": "ADV-LOW", "cvss_score": 2.5},
                {"package": "beta", "version": "2.0", "id": "ADV-MED", "cvss_score": 5.5},
            ]
        }
    )

    assert result["release_allowed"] is True
    assert [item["severity"] for item in result["findings"]] == ["low", "medium"]
    assert [item["remediation_days"] for item in result["findings"]] == [90, 30]


@pytest.mark.parametrize(
    ("score", "severity", "days"),
    [
        (9.8, "critical", 0),
        (7.5, "high", 7),
    ],
)
def test_critical_and_high_findings_block_release(score, severity, days):
    result = evaluate_findings(
        {
            "findings": [
                {
                    "package": "vulnerable-package",
                    "version": "1.0",
                    "id": "ADV-BLOCK",
                    "cvss_score": score,
                }
            ]
        }
    )

    assert result["release_allowed"] is False
    assert result["blocker_count"] == 1
    assert result["findings"][0]["severity"] == severity
    assert result["findings"][0]["remediation_days"] == days


@pytest.mark.parametrize("score", [None, "high", -1, 11, True])
def test_unknown_or_invalid_cvss_severity_blocks_release(score):
    result = evaluate_findings(
        {
            "findings": [
                {
                    "package": "untriaged-package",
                    "version": "1.0",
                    "id": "ADV-UNKNOWN",
                    "cvss_score": score,
                }
            ]
        }
    )

    assert result["release_allowed"] is False
    assert result["findings"][0]["severity"] == "unknown"


def test_rejects_malformed_findings_document():
    with pytest.raises(DependencyValidationError, match="findings list"):
        evaluate_findings({"vulnerabilities": []})


def test_rejects_incomplete_finding():
    with pytest.raises(DependencyValidationError, match="requires"):
        evaluate_findings({"findings": [{"package": "alpha", "version": "1.0"}]})
