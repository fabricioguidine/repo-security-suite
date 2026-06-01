from __future__ import annotations

from typing import Annotated

import typer

from repo_security_suite.commands.secrets import install as install_cmd
from repo_security_suite.commands.secrets import purge as purge_cmd
from repo_security_suite.commands.secrets import scan as scan_cmd
from repo_security_suite.config import load_settings

app = typer.Typer(
    name="secrets",
    help="Secret leak scanner. Uses gitleaks when available, else a portable native engine.",
    no_args_is_help=True,
    add_completion=False,
)


@app.command("install")
def _install() -> None:
    """Install gitleaks binary + git-filter-repo for the secret-scanning workflow."""
    settings = load_settings()
    raise typer.Exit(code=install_cmd.run(settings))


@app.command("scan")
def _scan(
    remote: Annotated[
        bool,
        typer.Option(
            "--remote",
            help="Also fetch and scan every repo accessible to $GITHUB_TOKEN (gitleaks backend).",
        ),
    ] = False,
    owned_only: Annotated[
        bool,
        typer.Option("--owned-only", help="With --remote, restrict to repos owned by the user."),
    ] = False,
    local_root: Annotated[
        str | None,
        typer.Option(
            "--local-root",
            help="Directory tree to walk for local clones (default ~/Documents/repos).",
        ),
    ] = None,
    native: Annotated[
        bool,
        typer.Option(
            "--native",
            help="Force the portable Python scanner instead of gitleaks (cross-platform).",
        ),
    ] = False,
) -> None:
    """Scan local clones (and optionally remote repos) for leaked secrets.

    Prefers gitleaks when both PowerShell and the gitleaks binary are present;
    otherwise falls back to a portable, dependency-free Python scanner.
    """
    settings = load_settings()
    raise typer.Exit(
        code=scan_cmd.run(
            settings,
            remote=remote,
            owned_only=owned_only,
            local_root=local_root,
            native=native,
        )
    )


@app.command("purge")
def _purge(
    repo: Annotated[str, typer.Option("--repo", help="Path to local clone of the repo to clean.")],
    secret: Annotated[str, typer.Option("--secret", help="Exact literal string to redact.")],
    rotated: Annotated[
        bool,
        typer.Option(
            "--rotated",
            help="Required confirmation that the secret has been revoked at the provider.",
        ),
    ] = False,
    push: Annotated[
        bool,
        typer.Option(
            "--push",
            help="Force-push every ref after rewriting (prompts before pushing).",
        ),
    ] = False,
) -> None:
    """Redact a confirmed-leaked secret from a repo's entire git history."""
    settings = load_settings()
    raise typer.Exit(
        code=purge_cmd.run(
            settings,
            repo=repo,
            secret=secret,
            rotated=rotated,
            push=push,
        )
    )
