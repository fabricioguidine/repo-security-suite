from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from repo_security_suite.commands.deps import report as report_cmd
from repo_security_suite.config import Settings


def _write_run(reports_dir: Path, ts: str, findings_by_repo: dict[str, list[dict]]) -> Path:
    run = reports_dir / ts
    run.mkdir(parents=True, exist_ok=True)
    (run / "index.json").write_text(
        json.dumps(
            {
                "generated_at": datetime.now(UTC).isoformat(),
                "github_user": "alice",
                "totals": {},
                "repos": [],
            }
        ),
        encoding="utf-8",
    )
    for repo, findings in findings_by_repo.items():
        (run / f"{repo}.json").write_text(
            json.dumps({"repo": repo, "findings": findings}, indent=2),
            encoding="utf-8",
        )
    return run


def test_report_renders_last_run(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    _write_run(settings.reports_dir, "2026-05-17_120000", {"alpha": [], "beta": []})
    finding_dict = {
        "id": "vuln-abc",
        "category": "vuln",
        "severity": "high",
        "repo": "alpha",
        "summary": "boom",
        "advisory_ids": ["GHSA-1"],
        "package": "lodash",
        "version": "4.0.0",
    }
    _write_run(settings.reports_dir, "2026-05-17_130000", {"alpha": [finding_dict], "beta": []})
    code = report_cmd.run(settings, render_last=True)
    assert code == 0
    latest = settings.reports_dir / "2026-05-17_130000"
    assert (latest / "report.md").exists()
    assert (latest / "alpha.md").exists()
    body = (latest / "report.md").read_text(encoding="utf-8")
    assert "High | 1" in body


def test_report_returns_1_when_no_runs(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    code = report_cmd.run(settings, render_last=True)
    assert code == 1
