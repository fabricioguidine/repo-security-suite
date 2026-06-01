"""End-to-end secret-scanning tests.

Builds synthetic file trees seeded with FAKE/DUMMY secrets, runs the real
portable scanner (public API + the `rss secrets scan --native` CLI via a
subprocess using sys.executable), and asserts it flags planted items, ignores
placeholder-only repos, and emits the documented report format. Hermetic and
OS-agnostic: no network, no external binaries.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from repo_security_suite.cli import app
from repo_security_suite.scanners.secret_patterns import scan_path
from tests.fixtures.malicious_repos import (
    make_clean_secret_repo,
    make_secret_leak_repo,
)


def test_scan_path_flags_planted_secrets(tmp_path: Path) -> None:
    repo = make_secret_leak_repo(tmp_path)
    report = scan_path(repo)

    rule_ids = {f.rule_id for f in report.findings}
    assert "aws-access-key-id" in rule_ids
    assert "aws-secret-access-key" in rule_ids
    assert "github-pat" in rule_ids
    assert "private-key" in rule_ids
    assert report.total >= 4
    assert report.files_scanned >= 3


def test_scan_path_redacts_and_never_leaks_raw_value(tmp_path: Path) -> None:
    repo = make_secret_leak_repo(tmp_path)
    report = scan_path(repo)

    pat = "ghp_0123456789abcdefABCDEF0123456789zzzz"
    assert any(f.rule_id == "github-pat" for f in report.findings)
    for f in report.findings:
        assert f.redacted != pat
        assert "*" in f.redacted or len(f.redacted) <= 8


def test_clean_repo_yields_no_findings(tmp_path: Path) -> None:
    repo = make_clean_secret_repo(tmp_path)
    report = scan_path(repo)
    assert report.findings == []
    assert report.files_scanned >= 1


def test_report_format_round_trips(tmp_path: Path) -> None:
    repo = make_secret_leak_repo(tmp_path)
    report = scan_path(repo)
    payload = report.as_dict()

    assert set(payload) == {"root", "files_scanned", "total", "findings"}
    assert payload["total"] == len(payload["findings"])
    for item in payload["findings"]:
        assert set(item) == {"rule_id", "description", "file", "line", "redacted"}
        # file paths are reported posix-relative regardless of host OS
        assert "\\" not in item["file"]
        assert isinstance(item["line"], int)
    # serialisable
    assert json.loads(json.dumps(payload))["total"] == report.total


def test_cli_native_scan_writes_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project_root = tmp_path / "project"
    project_root.mkdir()
    victims = tmp_path / "victims"
    make_secret_leak_repo(victims)

    monkeypatch.setenv("RSS_PROJECT_ROOT", str(project_root))
    result = CliRunner().invoke(app, ["secrets", "scan", "--native", "--local-root", str(victims)])
    assert result.exit_code == 1  # findings present
    report_path = project_root / "reports" / "secrets-victims.json"
    assert report_path.exists()
    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["total"] >= 4
    assert any(f["rule_id"] == "aws-access-key-id" for f in data["findings"])


def test_cli_native_scan_clean_root_exits_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project_root = tmp_path / "project"
    project_root.mkdir()
    clean = tmp_path / "clean"
    make_clean_secret_repo(clean)

    monkeypatch.setenv("RSS_PROJECT_ROOT", str(project_root))
    result = CliRunner().invoke(app, ["secrets", "scan", "--native", "--local-root", str(clean)])
    assert result.exit_code == 0


def test_cli_via_subprocess_module_entrypoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Drive the real installed CLI through `python -m` to exercise the full
    process boundary (argv parsing, stdout encoding) on the host OS."""
    project_root = tmp_path / "project"
    project_root.mkdir()
    victims = tmp_path / "victims"
    make_secret_leak_repo(victims)

    env = {
        **dict(__import__("os").environ),
        "RSS_PROJECT_ROOT": str(project_root),
        "PYTHONIOENCODING": "utf-8",
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "repo_security_suite",
            "secrets",
            "scan",
            "--native",
            "--local-root",
            str(victims),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 1, proc.stderr
    assert (project_root / "reports" / "secrets-victims.json").exists()
