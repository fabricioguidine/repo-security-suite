"""End-to-end patch planning on synthetic findings backed by manifests."""

from __future__ import annotations

import json
from pathlib import Path

from repo_security_suite.normalize.finding import (
    Category,
    FindingSource,
    Severity,
    make_finding,
)
from repo_security_suite.patch.diff_only import emit_run_diffs
from repo_security_suite.patch.planner import PatchStatus, plan_all


def test_axios_fix_produces_clean_bump_diff(tmp_path: Path) -> None:
    pj = tmp_path / "package.json"
    pj.write_text(
        json.dumps(
            {"name": "x", "dependencies": {"axios": "0.30.4"}},
            indent=2,
        ),
        encoding="utf-8",
    )
    finding = make_finding(
        repo="x",
        category=Category.malicious_package,
        severity=Severity.critical,
        summary="axios@0.30.4 trojanized",
        ecosystem="npm",
        package="axios",
        version="0.30.4",
        evidence_path=pj,
        fix_target="0.30.5",
        sources=[FindingSource(scanner="ioc")],
    )
    plans = plan_all([finding])
    assert len(plans) == 1
    plan = plans[0]
    assert plan.status == PatchStatus.clean_bump
    assert plan.diff is not None
    assert '-    "axios": "0.30.4"' in plan.diff
    assert '+    "axios": "0.30.5"' in plan.diff

    out = tmp_path / "run"
    written = emit_run_diffs(out, plans)
    assert "x" in written
    body = written["x"].read_text(encoding="utf-8")
    assert "axios@0.30.4 -> 0.30.5" in body


def test_lockfile_evidence_marks_unsupported(tmp_path: Path) -> None:
    lock = tmp_path / "package-lock.json"
    lock.write_text("{}", encoding="utf-8")
    finding = make_finding(
        repo="x",
        category=Category.vuln,
        severity=Severity.high,
        summary="vulnerable transitive",
        ecosystem="npm",
        package="foo",
        version="1.0.0",
        evidence_path=lock,
        fix_target="1.0.1",
    )
    plan = plan_all([finding])[0]
    assert plan.status == PatchStatus.unsupported_lockfile
