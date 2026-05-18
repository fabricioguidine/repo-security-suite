from __future__ import annotations

from rich.table import Table

from repo_security_suite.config import Settings
from repo_security_suite.feeds.base import FeedResult
from repo_security_suite.feeds.registry import run_all
from repo_security_suite.logging_ import console, get_logger

log = get_logger(__name__)


def run(settings: Settings, *, force: bool = False) -> int:
    results = run_all(settings, force=force)
    _render(results)
    return 1 if any(r.status == "error" for r in results) else 0


def _render(results: list[FeedResult]) -> None:
    table = Table(title="feeds", show_lines=False)
    table.add_column("feed", style="bold")
    table.add_column("status")
    table.add_column("items", justify="right")
    table.add_column("detail", overflow="fold")
    table.add_column("payload", overflow="fold", style="dim")

    style = {"ok": "green", "skipped": "yellow", "error": "red"}
    glyph = {"ok": "OK", "skipped": "SKIP", "error": "FAIL"}
    for r in results:
        table.add_row(
            r.name,
            f"[{style[r.status]}]{glyph[r.status]}[/]",
            str(r.item_count) if r.status != "error" else "-",
            r.detail or "",
            str(r.payload_path) if r.payload_path else "",
        )
    console().print(table)
    ok = sum(1 for r in results if r.status == "ok")
    skipped = sum(1 for r in results if r.status == "skipped")
    failed = sum(1 for r in results if r.status == "error")
    console().print(
        f"[dim]totals:[/dim] {len(results)} feeds (ok={ok}, skipped={skipped}, error={failed})"
    )
