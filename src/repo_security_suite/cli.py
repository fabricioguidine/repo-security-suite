from __future__ import annotations

from typing import Annotated

import typer

from repo_security_suite import __version__
from repo_security_suite.commands.deps import app as deps_app
from repo_security_suite.commands.secrets import app as secrets_app
from repo_security_suite.logging_ import configure

app = typer.Typer(
    name="rss",
    help="repo-security-suite: leak scanning (secrets) + supply-chain scanning (deps).",
    no_args_is_help=True,
    add_completion=False,
)
app.add_typer(deps_app, name="deps")
app.add_typer(secrets_app, name="secrets")


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"repo-security-suite {__version__}")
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
