from __future__ import annotations

from pathlib import Path

from repo_security_suite.normalize.finding import (
    SEVERITY_ORDER,
    Category,
    Severity,
    make_finding,
)


def test_make_finding_stable_id() -> None:
    f1 = make_finding(
        repo="r",
        category=Category.vuln,
        severity=Severity.high,
        summary="x",
        package="lodash",
        version="4.0.0",
        advisory_ids=["GHSA-1", "GHSA-2"],
    )
    f2 = make_finding(
        repo="r",
        category=Category.vuln,
        severity=Severity.high,
        summary="x",
        package="lodash",
        version="4.0.0",
        advisory_ids=["GHSA-2", "GHSA-1"],  # different order
    )
    assert f1.id == f2.id


def test_severity_ordering() -> None:
    assert SEVERITY_ORDER[Severity.critical] > SEVERITY_ORDER[Severity.high]
    assert SEVERITY_ORDER[Severity.high] > SEVERITY_ORDER[Severity.medium]


def test_evidence_path_in_id(tmp_path: Path) -> None:
    a = make_finding(
        repo="r",
        category=Category.install_hook,
        severity=Severity.high,
        summary="x",
        evidence_path=tmp_path / "a.json",
    )
    b = make_finding(
        repo="r",
        category=Category.install_hook,
        severity=Severity.high,
        summary="x",
        evidence_path=tmp_path / "b.json",
    )
    assert a.id != b.id
