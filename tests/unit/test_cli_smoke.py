from __future__ import annotations

from typer.testing import CliRunner

from breach_radar.cli import app


def test_version_flag() -> None:
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "breach-radar" in result.stdout


def test_help_lists_subcommands() -> None:
    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0
    for sub in ("doctor", "inventory", "fetch-feeds", "scan", "report", "patch"):
        assert sub in result.stdout


def test_apply_is_gated() -> None:
    result = CliRunner().invoke(app, ["patch", "--apply"])
    assert result.exit_code == 2
    assert "--apply is disabled" in result.stdout
