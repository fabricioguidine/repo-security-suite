from __future__ import annotations

from pathlib import Path

from repo_security_suite.normalize.finding import (
    Category,
    FindingSource,
    Severity,
    make_finding,
)
from repo_security_suite.patch.planner import PatchStatus, plan_one


def test_plan_one_requirements_clean_bump(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("httpx==0.27.0\nrequests==2.31.0  # safe\n", encoding="utf-8")
    finding = make_finding(
        repo="r",
        category=Category.vuln,
        severity=Severity.high,
        summary="CVE-x",
        ecosystem="pypi",
        package="httpx",
        version="0.27.0",
        evidence_path=req,
        fix_target="0.27.2",
        sources=[FindingSource(scanner="osv-scanner")],
    )
    plan = plan_one(finding)
    assert plan is not None
    assert plan.status == PatchStatus.clean_bump
    assert plan.target_version == "0.27.2"
    assert plan.diff is not None
    assert "-httpx==0.27.0" in plan.diff
    assert "+httpx==0.27.2" in plan.diff


def test_plan_one_lockfile_unsupported(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text('[[package]]\nname = "x"\nversion = "1.0.0"\n', encoding="utf-8")
    finding = make_finding(
        repo="r",
        category=Category.vuln,
        severity=Severity.high,
        summary="CVE-x",
        ecosystem="pypi",
        package="x",
        version="1.0.0",
        evidence_path=lock,
        fix_target="1.0.1",
    )
    plan = plan_one(finding)
    assert plan is not None
    assert plan.status == PatchStatus.unsupported_lockfile


def test_plan_one_no_fix_known(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("foo==1.0.0\n", encoding="utf-8")
    finding = make_finding(
        repo="r",
        category=Category.vuln,
        severity=Severity.medium,
        summary="x",
        ecosystem="pypi",
        package="foo",
        version="1.0.0",
        evidence_path=req,
    )
    plan = plan_one(finding)
    assert plan is not None
    assert plan.status == PatchStatus.no_fix_known


def test_plan_one_derives_fix_from_osv_raw(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("foo==1.0.0\n", encoding="utf-8")
    finding = make_finding(
        repo="r",
        category=Category.vuln,
        severity=Severity.high,
        summary="x",
        ecosystem="pypi",
        package="foo",
        version="1.0.0",
        evidence_path=req,
        sources=[
            FindingSource(
                scanner="osv-scanner",
                raw={
                    "affected": [
                        {"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.5"}]}]}
                    ]
                },
            )
        ],
    )
    plan = plan_one(finding)
    assert plan is not None
    assert plan.status == PatchStatus.clean_bump
    assert plan.target_version == "1.0.5"


def test_plan_one_package_json(tmp_path: Path) -> None:
    pj = tmp_path / "package.json"
    pj.write_text(
        '{\n  "dependencies": {\n    "axios": "^0.30.4"\n  }\n}\n',
        encoding="utf-8",
    )
    finding = make_finding(
        repo="r",
        category=Category.malicious_package,
        severity=Severity.critical,
        summary="trojanized",
        ecosystem="npm",
        package="axios",
        version="0.30.4",
        evidence_path=pj,
        fix_target="0.30.5",
    )
    plan = plan_one(finding)
    assert plan is not None
    assert plan.status == PatchStatus.clean_bump
    assert plan.diff and '"axios": "^0.30.5"' in plan.diff
