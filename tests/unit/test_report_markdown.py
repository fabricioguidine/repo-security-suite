from __future__ import annotations

from pathlib import Path

from repo_security_suite.normalize.finding import (
    Category,
    FindingSource,
    Severity,
    make_finding,
)
from repo_security_suite.report.markdown import write_repo_markdown, write_run_markdown


def test_run_markdown_no_findings(tmp_path: Path) -> None:
    out = write_run_markdown(tmp_path, github_user="alice", results={"alpha": [], "beta": []})
    body = out.read_text(encoding="utf-8")
    assert "alice" in body
    assert "Repos scanned:** 2" in body
    assert "Total findings:** 0" in body
    assert "_No findings._" in body


def test_run_markdown_with_findings(tmp_path: Path) -> None:
    crit = make_finding(
        repo="alpha",
        category=Category.malicious_package,
        severity=Severity.critical,
        summary="evilpkg@1.0.0 is malicious",
        package="evilpkg",
        version="1.0.0",
        advisory_ids=["MAL-2026-0001"],
        sources=[FindingSource(scanner="ioc")],
    )
    mid = make_finding(
        repo="alpha",
        category=Category.install_hook,
        severity=Severity.medium,
        summary="suspicious postinstall script",
    )
    out = write_run_markdown(
        tmp_path, github_user="alice", results={"alpha": [crit, mid], "beta": []}
    )
    body = out.read_text(encoding="utf-8")
    assert "Critical | 1" in body
    assert "Medium | 1" in body
    assert "evilpkg" in body
    # Critical must appear in the top row (above medium)
    crit_idx = body.index("evilpkg")
    med_idx = body.index("suspicious postinstall script")
    assert crit_idx < med_idx


def test_repo_markdown_emits_detail_block(tmp_path: Path) -> None:
    f = make_finding(
        repo="alpha",
        category=Category.malicious_package,
        severity=Severity.critical,
        summary="bad",
        package="evilpkg",
        version="1.0.0",
        advisory_ids=["MAL-X"],
        detail="long detail body here",
        evidence_path=tmp_path / "package.json",
        sources=[FindingSource(scanner="ioc")],
    )
    out = write_repo_markdown(tmp_path, "alpha", [f])
    body = out.read_text(encoding="utf-8")
    assert "## Finding details" in body
    assert "long detail body here" in body
    assert "Detected by" in body
