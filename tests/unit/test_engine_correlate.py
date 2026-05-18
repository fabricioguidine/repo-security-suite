from __future__ import annotations

from repo_security_suite.engine.correlate import correlate
from repo_security_suite.normalize.finding import (
    Category,
    FindingSource,
    Severity,
    make_finding,
)


def test_correlate_merges_same_advisory() -> None:
    a = make_finding(
        repo="r",
        category=Category.vuln,
        severity=Severity.high,
        summary="a",
        package="lodash",
        version="4.0.0",
        advisory_ids=["GHSA-1"],
        sources=[FindingSource(scanner="osv")],
    )
    b = make_finding(
        repo="r",
        category=Category.vuln,
        severity=Severity.critical,
        summary="b",
        package="lodash",
        version="4.0.0",
        advisory_ids=["GHSA-1"],
        sources=[FindingSource(scanner="ioc")],
    )
    merged = correlate([a, b])
    assert len(merged) == 1
    assert merged[0].severity == Severity.critical
    assert len(merged[0].sources) == 2


def test_correlate_sorts_by_severity() -> None:
    lo = make_finding(
        repo="r",
        category=Category.install_hook,
        severity=Severity.low,
        summary="lo",
    )
    hi = make_finding(
        repo="r",
        category=Category.malicious_package,
        severity=Severity.critical,
        summary="hi",
        package="x",
        version="1",
    )
    out = correlate([lo, hi])
    assert out[0].severity == Severity.critical
