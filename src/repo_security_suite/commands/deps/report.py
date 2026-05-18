from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from repo_security_suite.config import Settings
from repo_security_suite.inventory.orchestrator import load_inventory
from repo_security_suite.logging_ import console, get_logger
from repo_security_suite.normalize.finding import Finding
from repo_security_suite.report.markdown import write_repo_markdown, write_run_markdown

log = get_logger(__name__)


def run(settings: Settings, *, render_last: bool = False, run_date: str | None = None) -> int:
    target = _resolve_run_dir(settings, render_last=render_last, run_date=run_date)
    if target is None:
        console().print("[yellow]no report runs found; run `rss deps scan` first[/yellow]")
        return 1

    results = _load_run(target)
    if not results:
        console().print(f"[yellow]no per-repo reports found under {target}[/yellow]")
        return 1

    snapshot = load_inventory(settings)
    github_user = snapshot.github_user if snapshot else settings.github_user
    write_run_markdown(target, github_user=github_user, results=results)
    for repo_name, findings in results.items():
        write_repo_markdown(target, repo_name, findings)
    console().print(
        f"rendered markdown for [bold]{len(results)}[/bold] repos in [bold]{target}[/bold]"
    )
    return 0


def _resolve_run_dir(settings: Settings, *, render_last: bool, run_date: str | None) -> Path | None:
    reports = settings.reports_dir
    if not reports.exists():
        return None
    if run_date:
        candidate = reports / run_date
        return candidate if candidate.exists() else None
    runs = sorted(
        (p for p in reports.iterdir() if p.is_dir() and (p / "index.json").exists()),
        key=lambda p: p.name,
    )
    if not runs:
        return None
    if render_last:
        return runs[-1]
    return runs[-1]


def _load_run(run_dir: Path) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    for json_path in sorted(run_dir.glob("*.json")):
        if json_path.name == "index.json":
            continue
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("could not load %s: %s", json_path, exc)
            continue
        repo = data.get("repo") or json_path.stem
        raw_findings = data.get("findings") or []
        if not isinstance(raw_findings, list):
            continue
        findings: list[Finding] = []
        for raw in raw_findings:
            try:
                findings.append(Finding.model_validate(raw))
            except ValueError as exc:
                log.warning("invalid finding in %s: %s", json_path, exc)
        out[repo] = findings
    return out


def now_iso() -> str:
    return datetime.now(UTC).isoformat()
