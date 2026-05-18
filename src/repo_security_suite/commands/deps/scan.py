from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from rich.table import Table

from repo_security_suite.config import Settings
from repo_security_suite.engine.pipeline import build_default_scanners, run_dir, run_scan
from repo_security_suite.inventory.orchestrator import collect_inventory, load_inventory
from repo_security_suite.inventory.types import InventorySnapshot, Repo
from repo_security_suite.logging_ import console, get_logger
from repo_security_suite.normalize.finding import SEVERITY_ORDER, Finding
from repo_security_suite.report.markdown import write_repo_markdown, write_run_markdown

log = get_logger(__name__)


def run(
    settings: Settings,
    *,
    repo_filter: str | None = None,
    scan_all: bool = False,
    ecosystem_filter: str | None = None,
    offline: bool = False,
    skip_osv: bool = False,
) -> int:
    _ = offline  # placeholder; offline behaviour will be exercised by feed registry later
    snapshot = load_inventory(settings)
    if snapshot is None:
        console().print("[yellow]no inventory cache; running `inventory` first[/yellow]")
        snapshot = collect_inventory(settings)

    repos = _select_repos(snapshot, repo_filter=repo_filter, scan_all=scan_all)
    if ecosystem_filter:
        wanted = {e.strip().lower() for e in ecosystem_filter.split(",") if e.strip()}
        repos = [r for r in repos if r.stack and (r.stack.ecosystems & wanted)]
    if not repos:
        console().print("[yellow]no repos matched the filter[/yellow]")
        return 0

    scanners, store = build_default_scanners(settings, enable_osv=not skip_osv)
    if not store.total_entries:
        console().print(
            "[yellow]known-bad store is empty; run `rss deps fetch-feeds` first[/yellow]"
        )

    results = run_scan(repos, scanners, settings)
    run_path = _persist(settings, snapshot, results)
    _render_summary(results, run_path, store_size=store.total_entries)

    if any(f.severity in {"critical", "high"} for fs in results.values() for f in fs):
        return 1
    return 0


def _select_repos(
    snapshot: InventorySnapshot, *, repo_filter: str | None, scan_all: bool
) -> list[Repo]:
    if repo_filter:
        return [r for r in snapshot.repos if r.name.lower() == repo_filter.lower()]
    if scan_all:
        return [r for r in snapshot.repos if r.has_local]
    return [r for r in snapshot.repos if r.has_local]


def _persist(
    settings: Settings, snapshot: InventorySnapshot, results: dict[str, list[Finding]]
) -> Path:
    settings.ensure_dirs()
    sub = run_dir()
    out_dir = settings.reports_dir / sub
    out_dir.mkdir(parents=True, exist_ok=True)
    for repo_name, findings in results.items():
        per_repo = out_dir / f"{repo_name}.json"
        per_repo.write_text(
            json.dumps(
                {
                    "repo": repo_name,
                    "generated_at": datetime.now(UTC).isoformat(),
                    "findings": [f.model_dump(mode="json") for f in findings],
                },
                indent=2,
                default=str,
            ),
            encoding="utf-8",
        )
    index = {
        "generated_at": datetime.now(UTC).isoformat(),
        "github_user": snapshot.github_user,
        "totals": {
            "repos_scanned": len(results),
            "total_findings": sum(len(v) for v in results.values()),
            "by_severity": _severity_totals(results),
        },
        "repos": [
            {
                "name": name,
                "finding_count": len(findings),
                "max_severity": _max_severity(findings),
                "report": f"{name}.json",
            }
            for name, findings in sorted(results.items())
        ],
    }
    (out_dir / "index.json").write_text(json.dumps(index, indent=2), encoding="utf-8")
    write_run_markdown(out_dir, github_user=snapshot.github_user, results=results)
    for repo_name, findings in results.items():
        write_repo_markdown(out_dir, repo_name, findings)
    return out_dir


def _severity_totals(results: dict[str, list[Finding]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for findings in results.values():
        for f in findings:
            out[f.severity] = out.get(f.severity, 0) + 1
    return out


def _max_severity(findings: list[Finding]) -> str | None:
    if not findings:
        return None
    return max(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity


def _render_summary(results: dict[str, list[Finding]], run_path: Path, store_size: int) -> None:
    table = Table(title=f"scan · {run_path.name}", show_lines=False)
    table.add_column("repo", style="bold")
    table.add_column("findings", justify="right")
    table.add_column("crit", justify="right", style="red")
    table.add_column("high", justify="right", style="bright_red")
    table.add_column("med", justify="right", style="yellow")
    table.add_column("low", justify="right", style="dim")
    table.add_column("max")
    for name, findings in sorted(results.items()):
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        max_sev = _max_severity(findings) or "-"
        table.add_row(
            name,
            str(len(findings)),
            str(counts["critical"]),
            str(counts["high"]),
            str(counts["medium"]),
            str(counts["low"]),
            max_sev,
        )
    console().print(table)
    totals = _severity_totals(results)
    summary = " ".join(f"{k}={v}" for k, v in sorted(totals.items()))
    console().print(
        f"[dim]known-bad entries loaded:[/dim] {store_size}    "
        f"[dim]severity totals:[/dim] {summary or '(none)'}"
    )
    console().print(f"[dim]reports written to[/dim] [bold]{run_path}[/bold]")
