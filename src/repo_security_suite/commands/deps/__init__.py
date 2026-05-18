from __future__ import annotations

from typing import Annotated

import typer

from repo_security_suite.commands.deps import doctor as doctor_cmd
from repo_security_suite.commands.deps import fetch_feeds as fetch_feeds_cmd
from repo_security_suite.commands.deps import inventory as inventory_cmd
from repo_security_suite.commands.deps import patch as patch_cmd
from repo_security_suite.commands.deps import report as report_cmd
from repo_security_suite.commands.deps import scan as scan_cmd
from repo_security_suite.config import load_settings

app = typer.Typer(
    name="deps",
    help="Supply-chain compromise scanner: lockfiles, manifests, install hooks, IoCs.",
    no_args_is_help=True,
    add_completion=False,
)


@app.command("doctor")
def _doctor() -> None:
    """Check environment: git, osv-scanner, GITHUB_TOKEN, feed reachability."""
    settings = load_settings()
    raise typer.Exit(code=doctor_cmd.run(settings))


@app.command("inventory")
def _inventory(
    skip_remote: Annotated[
        bool,
        typer.Option("--skip-remote", help="Do not query GitHub; only walk local roots."),
    ] = False,
) -> None:
    """List repos (remote via GitHub API + local under configured roots)."""
    settings = load_settings()
    raise typer.Exit(code=inventory_cmd.run(settings, skip_remote=skip_remote))


@app.command("fetch-feeds")
def _fetch_feeds(
    force: Annotated[bool, typer.Option("--force", help="Ignore TTL, refresh every feed.")] = False,
) -> None:
    """Refresh threat feeds into the local state DB."""
    settings = load_settings()
    raise typer.Exit(code=fetch_feeds_cmd.run(settings, force=force))


@app.command("scan")
def _scan(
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


@app.command("report")
def _report(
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


@app.command("patch")
def _patch(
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
