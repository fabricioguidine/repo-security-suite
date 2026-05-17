from __future__ import annotations

from typing import Annotated

import typer

from breach_radar import __version__
from breach_radar.commands import doctor as doctor_cmd
from breach_radar.commands import fetch_feeds as fetch_feeds_cmd
from breach_radar.commands import inventory as inventory_cmd
from breach_radar.commands import patch as patch_cmd
from breach_radar.commands import report as report_cmd
from breach_radar.commands import scan as scan_cmd
from breach_radar.config import load_settings
from breach_radar.logging_ import configure, console

app = typer.Typer(
    name="breach-radar",
    help="Supply-chain compromise scanner + safe patcher.",
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"breach-radar {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Enable debug logging.")] = False,
    _version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = None,
) -> None:
    configure(verbose=verbose)


@app.command()
def doctor() -> None:
    """Check environment: git, osv-scanner, GITHUB_TOKEN, feed reachability."""
    settings = load_settings()
    raise typer.Exit(code=doctor_cmd.run(settings))


@app.command()
def inventory(
    skip_remote: Annotated[
        bool,
        typer.Option("--skip-remote", help="Do not query GitHub; only walk local roots."),
    ] = False,
) -> None:
    """List repos (remote via GitHub API + local under configured roots)."""
    settings = load_settings()
    raise typer.Exit(code=inventory_cmd.run(settings, skip_remote=skip_remote))


@app.command("fetch-feeds")
def fetch_feeds(
    force: Annotated[bool, typer.Option("--force", help="Ignore TTL, refresh every feed.")] = False,
) -> None:
    """Refresh threat feeds into the local state DB."""
    settings = load_settings()
    raise typer.Exit(code=fetch_feeds_cmd.run(settings, force=force))


@app.command()
def scan(
    repo: Annotated[str | None, typer.Option("--repo", help="Scan a single repo by name.")] = None,
    scan_all: Annotated[
        bool, typer.Option("--all", help="Scan every repo from inventory.")
    ] = False,
    ecosystem: Annotated[
        str | None,
        typer.Option("--ecosystem", help="Comma-separated ecosystems: npm,pypi,cargo,go,maven,..."),
    ] = None,
    offline: Annotated[bool, typer.Option("--offline", help="Skip feed refresh.")] = False,
    skip_osv: Annotated[
        bool,
        typer.Option("--skip-osv", help="Do not run osv-scanner (skip binary download)."),
    ] = False,
) -> None:
    """Run scanners across selected repos and correlate findings."""
    settings = load_settings()
    raise typer.Exit(
        code=scan_cmd.run(
            settings,
            repo_filter=repo,
            scan_all=scan_all,
            ecosystem_filter=ecosystem,
            offline=offline,
            skip_osv=skip_osv,
        )
    )


@app.command()
def report(
    last: Annotated[
        bool, typer.Option("--last", help="Rerender the most recent run (default).")
    ] = False,
    date: Annotated[
        str | None,
        typer.Option("--date", help="Rerender a run by timestamp directory name."),
    ] = None,
) -> None:
    """Rerender an existing run; no new scan."""
    settings = load_settings()
    raise typer.Exit(code=report_cmd.run(settings, render_last=last, run_date=date))


@app.command()
def patch(
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Emit .patch files only (default).")
    ] = True,
    apply: Annotated[
        bool,
        typer.Option("--apply", help="Apply patches on a new branch (gated; v1 stub)."),
    ] = False,
    repo: Annotated[str | None, typer.Option("--repo", help="Patch a single repo by name.")] = None,
    strategy: Annotated[
        str,
        typer.Option(
            "--strategy",
            help="clean-only | allow-range-widening",
            case_sensitive=False,
        ),
    ] = "clean-only",
) -> None:
    """Plan and (optionally) apply patches for findings."""
    settings = load_settings()
    raise typer.Exit(
        code=patch_cmd.run(
            settings,
            dry_run=dry_run,
            apply=apply,
            repo_filter=repo,
            strategy=strategy,
        )
    )


def _not_implemented(name: str) -> int:
    console().print(f"[yellow]{name}[/yellow] not implemented yet - coming in the next phase.")
    return 2
