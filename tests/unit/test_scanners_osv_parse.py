"""Tests for OSV-scanner JSON output parsing (no subprocess)."""

from __future__ import annotations

from repo_security_suite.normalize.finding import Category, Severity
from repo_security_suite.scanners.osv_scanner import _parse_osv_output


def test_parses_vuln_with_high_severity() -> None:
    raw = {
        "results": [
            {
                "source": {"path": "package.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {
                            "name": "lodash",
                            "version": "4.17.20",
                            "ecosystem": "npm",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-jf85-cpcp-j695",
                                "summary": "Prototype Pollution in lodash",
                                "severity": [{"score": "HIGH"}],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = list(_parse_osv_output("r", raw))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == Category.vuln
    assert f.severity == Severity.high
    assert f.package == "lodash"
    assert "GHSA-jf85-cpcp-j695" in f.advisory_ids


def test_mal_id_promoted_to_malicious_category_critical() -> None:
    raw = {
        "results": [
            {
                "source": {"path": "package.json"},
                "packages": [
                    {
                        "package": {"name": "evilpkg", "version": "1.0.0", "ecosystem": "npm"},
                        "vulnerabilities": [
                            {
                                "id": "MAL-2026-0001",
                                "summary": "malicious package",
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = list(_parse_osv_output("r", raw))
    assert findings[0].category == Category.malicious_package
    assert findings[0].severity == Severity.critical


def test_empty_output_yields_nothing() -> None:
    assert list(_parse_osv_output("r", {})) == []
    assert list(_parse_osv_output("r", {"results": []})) == []
