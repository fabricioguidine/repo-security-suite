from __future__ import annotations

import json
from pathlib import Path

from rich.table import Table

from repo_security_suite.config import Settings
from repo_security_suite.logging_ import console, get_logger
from repo_security_suite.normalize.finding import Finding
from repo_security_suite.patch.diff_only import emit_run_diffs
from repo_security_suite.patch.planner import PatchPlan, PatchStatus, plan_all

_STATUS_STYLE: dict[str, str] = {
    PatchStatus.clean_bump: "green",
    PatchStatus.bump_range_widening: "yellow",
    PatchStatus.manual_review: "yellow",
    PatchStatus.unsupported_lockfile: "dim",
    PatchStatus.no_fix_known: "red",
}

log = get_logger(__name__)


def run(
    settings: Settings,
    *,
    dry_run: bool = True,
    apply: bool = False,
    repo_filter: str | None = None,
    strategy: str = "clean-only",
) -> int:
    if apply:
        console().print(
            "[red]--apply is disabled in v1[/red] until we have real findings to validate "
            "the clean-bump rate. The plan file (prancy-toasting-bird.md) gates --apply on "
            ">=80% of OSV fixes producing clean single-package lockfile diffs. "
            "Use --dry-run to emit .patch files and apply them with `git apply`."
        )
        return 2
    _ = dry_run, strategy

    run_dir = _resolve_last_run(settings)
    if run_dir is None:
        console().print("[yellow]no scan run found; run `rss deps scan --all` first[/yellow]")
        return 1

    findings = _load_findings(run_dir, repo_filter=repo_filter)
    if not findings:
        console().print(f"[green]no findings in {run_dir.name}; nothing to patch[/green]")
        return 0

    plans = plan_all(findings)
    written = emit_run_diffs(run_dir, plans)
    _render(plans, written)
    return 0


def _resolve_last_run(settings: Settings) -> Path | None:
    if not settings.reports_dir.exists():
        return None
    runs = sorted(
        (p for p in settings.reports_dir.iterdir() if p.is_dir() and (p / "index.json").exists()),
        key=lambda p: p.name,
    )
    return runs[-1] if runs else None


def _load_findings(run_dir: Path, *, repo_filter: str | None) -> list[Finding]:
    out: list[Finding] = []
    for path in run_dir.glob("*.json"):
        if path.name == "index.json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("could not load %s: %s", path, exc)
            continue
        repo = data.get("repo") or path.stem
        if repo_filter and repo.lower() != repo_filter.lower():
            continue
        raw_list = data.get("findings") or []
        if not isinstance(raw_list, list):
            continue
        for raw in raw_list:
            try:
                out.append(Finding.model_validate(raw))
            except ValueError as exc:
                log.warning("invalid finding in %s: %s", path, exc)
    return out


def _render(plans: list[PatchPlan], written: dict[str, Path]) -> None:
    if not plans:
        console().print("[green]no patch plans generated; nothing to do[/green]")
        return

    summary: dict[str, int] = {}
    for p in plans:
        summary[p.status] = summary.get(p.status, 0) + 1

    table = Table(title="patch plans (dry-run)", show_lines=False)
    table.add_column("repo", style="bold")
    table.add_column("package")
    table.add_column("current")
    table.add_column("target")
    table.add_column("status")
    table.add_column("notes", overflow="fold")
    for p in plans:
        style = _status_style(p.status)
        table.add_row(
            p.repo,
            p.package or "-",
            p.current_version or "-",
            p.target_version or "-",
            f"[{style}]{p.status}[/]",
            p.notes,
        )
    console().print(table)
    totals = " ".join(f"{k}={v}" for k, v in sorted(summary.items()))
    console().print(f"[dim]totals:[/dim] {totals}")
    if written:
        console().print("[bold]patch files written:[/bold]")
        for repo, path in sorted(written.items()):
            console().print(f"  {repo}: {path}")
        console().print(
            "[dim]apply manually with `git apply <repo>.patch` inside each repo, "
            "or open the file to review the proposed change.[/dim]"
        )


def _status_style(status: str) -> str:
    return _STATUS_STYLE.get(status, "white")
