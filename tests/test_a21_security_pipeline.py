import json
from pathlib import Path

import pytest

from scripts.a21_security_pipeline import (
    PipelineError,
    evaluate_policy,
    normalize_iac,
    normalize_sast,
    normalize_sca,
    read_json,
    severity_from_value,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "a21"
POLICY = json.loads((ROOT / "policies" / "a21-security-policy.json").read_text(encoding="utf-8"))


def test_severity_mapping_from_cvss_and_labels():
    assert severity_from_value(9.8) == "CRITICAL"
    assert severity_from_value(8.0) == "HIGH"
    assert severity_from_value(5.5) == "MEDIUM"
    assert severity_from_value(2.0) == "LOW"
    assert severity_from_value("critical") == "CRITICAL"
    assert severity_from_value(None) == "UNKNOWN"
    assert severity_from_value("not-a-severity") == "UNKNOWN"


def test_sast_findings_are_normalized_as_high():
    document = json.loads((FIXTURES / "sast-findings.json").read_text())
    findings = normalize_sast(document)

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "S105"
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["line"] == 4


def test_sca_findings_preserve_cvss_and_fail_closed_on_missing_severity():
    document = json.loads((FIXTURES / "sca-findings.json").read_text())
    findings = normalize_sca(document)

    assert len(findings) == 2
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[1]["severity"] == "UNKNOWN"
    assert findings[1]["rule_id"] == "PYSEC-A21-TEST-UNKNOWN"


def test_sca_deduplicates_same_advisory_but_preserves_distinct_ids():
    document = {
        "dependencies": [
            {
                "name": "setuptools",
                "version": "80.9.0",
                "vulns": [
                    {
                        "id": "PYSEC-2026-3447",
                        "aliases": ["CVE-2026-59890"],
                        "description": "First representation.",
                        "fix_versions": ["83.0.0"],
                    },
                    {
                        "id": "PYSEC-2026-3447",
                        "aliases": ["CVE-2026-59890"],
                        "description": "Duplicate representation.",
                        "fix_versions": ["83.0.0"],
                    },
                    {
                        "id": "GHSA-xmj3-9gf7-h52w",
                        "aliases": ["CVE-2026-00000"],
                        "description": "A distinct advisory.",
                        "fix_versions": ["84.1.0"],
                    },
                ],
            }
        ]
    }

    findings = normalize_sca(document)

    assert len(findings) == 2
    assert {finding["rule_id"] for finding in findings} == {
        "PYSEC-2026-3447",
        "GHSA-xmj3-9gf7-h52w",
    }
    assert all(finding["severity"] == "UNKNOWN" for finding in findings)


def test_iac_findings_preserve_resource_severity_and_location():
    document = json.loads((FIXTURES / "iac-findings.json").read_text())
    findings = normalize_iac(document)

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["resource"] == "synthetic_resource.example"
    assert findings[0]["line_start"] == 8


def test_policy_blocks_critical_high_and_unknown():
    findings = [
        {"source": "sast", "severity": "HIGH"},
        {"source": "sca", "severity": "CRITICAL"},
        {"source": "sca", "severity": "UNKNOWN"},
    ]

    result = evaluate_policy(findings, POLICY)

    assert result["release_allowed"] is False
    assert result["blocker_count"] == 3
    assert result["warning_count"] == 0


def test_policy_warns_on_medium_and_low():
    findings = [
        {"source": "iac", "severity": "MEDIUM"},
        {"source": "iac", "severity": "LOW"},
    ]

    result = evaluate_policy(findings, POLICY)

    assert result["release_allowed"] is True
    assert result["blocker_count"] == 0
    assert result["warning_count"] == 2


def test_clean_scanner_reports_allow_release():
    result = evaluate_policy([], POLICY)

    assert result["finding_count"] == 0
    assert result["release_allowed"] is True


@pytest.mark.parametrize(
    ("normalizer", "document"),
    [
        (normalize_sast, {}),
        (normalize_sca, {"invalid": True}),
        (normalize_iac, {"Results": {}}),
    ],
)
def test_malformed_scanner_output_is_rejected(normalizer, document):
    with pytest.raises(PipelineError):
        normalizer(document)


def test_unknown_severity_is_not_silently_accepted():
    findings = [{"source": "test", "severity": "UNCLASSIFIED"}]

    result = evaluate_policy(findings, POLICY)

    assert result["release_allowed"] is False
    assert result["blocker_count"] == 1
    assert findings[0]["severity"] == "UNKNOWN"


def test_invalid_json_file_is_rejected(tmp_path):
    invalid = tmp_path / "invalid.json"
    invalid.write_text("{invalid", encoding="utf-8")

    with pytest.raises(PipelineError, match="valid JSON"):
        read_json(invalid)
