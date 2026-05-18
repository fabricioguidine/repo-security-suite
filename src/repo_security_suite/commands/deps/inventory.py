from __future__ import annotations

from rich.table import Table

from repo_security_suite.config import Settings
from repo_security_suite.inventory.orchestrator import collect_inventory
from repo_security_suite.inventory.types import InventorySnapshot
from repo_security_suite.logging_ import console, get_logger

log = get_logger(__name__)


def run(settings: Settings, *, skip_remote: bool = False) -> int:
    snapshot = collect_inventory(settings, skip_remote=skip_remote)
    _render(snapshot)
    console().print(f"\n[dim]written to[/dim] [bold]{settings.inventory_cache_path}[/bold]")
    return 0


def _render(snapshot: InventorySnapshot) -> None:
    table = Table(title=f"inventory · {snapshot.github_user}", show_lines=False)
    table.add_column("repo", style="bold")
    table.add_column("remote")
    table.add_column("local")
    table.add_column("lang")
    table.add_column("ecosystems", overflow="fold")
    table.add_column("locks")
    table.add_column("flags")

    for r in snapshot.repos:
        remote = "[green]y[/]" if r.has_remote else "-"
        local = "[green]y[/]" if r.has_local else "-"
        lang = r.primary_language or "-"
        ecos = ",".join(sorted(r.stack.ecosystems)) if r.stack else "-"
        locks = ",".join(sorted(r.stack.lockfile_ecosystems)) if r.stack else "-"
        flags = []
        if r.is_fork:
            flags.append("[yellow]fork[/]")
        if r.is_archived:
            flags.append("[yellow]archived[/]")
        table.add_row(r.name, remote, local, lang, ecos, locks or "-", " ".join(flags))

    console().print(table)
    console().print(
        f"[dim]totals:[/dim] {len(snapshot.repos)} repos "
        f"(remote={snapshot.remote_count}, local={snapshot.local_count})"
    )
