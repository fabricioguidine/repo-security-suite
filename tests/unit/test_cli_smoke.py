from __future__ import annotations

from typer.testing import CliRunner

from repo_security_suite.cli import app


def test_version_flag() -> None:
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "repo-security-suite" in result.stdout


def test_help_lists_top_level_subapps() -> None:
    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0
    for sub in ("deps", "secrets"):
        assert sub in result.stdout


def test_deps_help_lists_subcommands() -> None:
    result = CliRunner().invoke(app, ["deps", "--help"])
    assert result.exit_code == 0
    for sub in ("doctor", "inventory", "fetch-feeds", "scan", "report", "patch"):
        assert sub in result.stdout


def test_secrets_help_lists_subcommands() -> None:
    result = CliRunner().invoke(app, ["secrets", "--help"])
    assert result.exit_code == 0
    for sub in ("install", "scan", "purge"):
        assert sub in result.stdout


def test_apply_is_gated() -> None:
    result = CliRunner().invoke(app, ["deps", "patch", "--apply"])
    assert result.exit_code == 2
    assert "--apply is disabled" in result.stdout
