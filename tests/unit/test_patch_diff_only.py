from __future__ import annotations

from pathlib import Path

from repo_security_suite.patch.diff_only import emit_run_diffs
from repo_security_suite.patch.planner import PatchPlan, PatchStatus


def test_emit_run_diffs_groups_by_repo(tmp_path: Path) -> None:
    diff_httpx = (
        "--- a/requirements.txt\n+++ b/requirements.txt\n@@\n-httpx==0.27.0\n+httpx==0.27.2\n"
    )
    diff_requests = (
        "--- a/requirements.txt\n+++ b/requirements.txt\n@@\n-requests==2.31.0\n+requests==2.32.0\n"
    )
    plans = [
        PatchPlan(
            finding_id="a",
            repo="alpha",
            package="httpx",
            current_version="0.27.0",
            target_version="0.27.2",
            status=PatchStatus.clean_bump,
            diff=diff_httpx,
        ),
        PatchPlan(
            finding_id="b",
            repo="alpha",
            package="requests",
            current_version="2.31.0",
            target_version="2.32.0",
            status=PatchStatus.clean_bump,
            diff=diff_requests,
        ),
        PatchPlan(
            finding_id="c",
            repo="beta",
            package="x",
            current_version="1.0",
            target_version="1.1",
            status=PatchStatus.manual_review,
        ),
    ]
    written = emit_run_diffs(tmp_path, plans)
    assert set(written) == {"alpha"}
    body = written["alpha"].read_text(encoding="utf-8")
    assert "httpx@0.27.0 -> 0.27.2" in body
    assert "requests@2.31.0 -> 2.32.0" in body
