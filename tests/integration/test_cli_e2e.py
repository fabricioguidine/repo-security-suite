"""CLI-level smoke tests that exercise the command wrappers end-to-end."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from repo_security_suite.cli import app
from tests.fixtures.malicious_repos import (
    make_axios_attack_repo,
    make_clean_repo,
    seed_known_bad_feeds,
)


def _git_available() -> bool:
    return shutil.which("git") is not None


@pytest.fixture(autouse=True)
def isolate_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point rss at a tmp project root so it never touches the real cache."""
    project_root = tmp_path / "project"
    project_root.mkdir()
    monkeypatch.setenv("RSS_PROJECT_ROOT", str(project_root))
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    return project_root


def test_doctor_command_runs(isolate_settings: Path) -> None:
    result = CliRunner().invoke(app, ["deps", "doctor"])
    assert result.exit_code in {0, 1}
    assert "git" in result.stdout


@pytest.mark.skipif(not _git_available(), reason="git required")
def test_inventory_skip_remote_lists_local_repos(
    isolate_settings: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repos_root = tmp_path / "repos"
    repos_root.mkdir()
    sub = repos_root / "alpha"
    sub.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(sub)], check=True, capture_output=True)
    monkeypatch.setenv("RSS_LOCAL_ROOTS", f'["{repos_root.as_posix()}"]')
    result = CliRunner().invoke(app, ["deps", "inventory", "--skip-remote"])
    assert result.exit_code == 0
    inv = isolate_settings / ".cache" / "inventory.json"
    assert inv.exists()
    data = json.loads(inv.read_text(encoding="utf-8"))
    assert any(r["name"] == "alpha" for r in data["repos"])


def test_scan_emits_reports_and_finds_axios(isolate_settings: Path, tmp_path: Path) -> None:
    seed_known_bad_feeds(isolate_settings / ".cache")
    repo = make_axios_attack_repo(tmp_path / "victims")
    # Seed inventory directly so scan doesn't try to query GitHub
    cache = isolate_settings / ".cache"
    cache.mkdir(parents=True, exist_ok=True)
    inv = {
        "generated_at": "2026-05-17T00:00:00Z",
        "github_user": "alice",
        "local_roots": [],
        "repos": [
            {
                "name": "axios-victim",
                "has_local": True,
                "has_remote": False,
                "is_fork": False,
                "is_archived": False,
                "advisory_ids": [],
                "local_checkouts": [{"path": repo.as_posix()}],
            }
        ],
    }
    (cache / "inventory.json").write_text(json.dumps(inv), encoding="utf-8")

    result = CliRunner().invoke(app, ["deps", "scan", "--all", "--skip-osv"])
    assert result.exit_code == 1  # findings present
    reports = list((isolate_settings / "reports").iterdir())
    assert reports
    latest = max(reports, key=lambda p: p.name)
    per_repo = latest / "axios-victim.json"
    assert per_repo.exists()
    data = json.loads(per_repo.read_text(encoding="utf-8"))
    assert any(f["package"] == "axios" for f in data["findings"])
    # Report markdown was also written
    assert (latest / "report.md").exists()
    assert (latest / "axios-victim.md").exists()


def test_patch_dry_run_after_scan(isolate_settings: Path, tmp_path: Path) -> None:
    seed_known_bad_feeds(isolate_settings / ".cache")
    repo = make_axios_attack_repo(tmp_path / "victims")
    cache = isolate_settings / ".cache"
    cache.mkdir(parents=True, exist_ok=True)
    inv = {
        "generated_at": "2026-05-17T00:00:00Z",
        "github_user": "alice",
        "local_roots": [],
        "repos": [
            {
                "name": "axios-victim",
                "has_local": True,
                "has_remote": False,
                "is_fork": False,
                "is_archived": False,
                "local_checkouts": [{"path": repo.as_posix()}],
            }
        ],
    }
    (cache / "inventory.json").write_text(json.dumps(inv), encoding="utf-8")
    scan_result = CliRunner().invoke(app, ["deps", "scan", "--all", "--skip-osv"])
    assert scan_result.exit_code == 1

    # patch --dry-run should produce a plan; without a fix_target it'll be no_fix_known
    patch_result = CliRunner().invoke(app, ["deps", "patch", "--dry-run"])
    assert patch_result.exit_code == 0


def test_report_after_scan(isolate_settings: Path, tmp_path: Path) -> None:
    seed_known_bad_feeds(isolate_settings / ".cache")
    repo = make_clean_repo(tmp_path / "victims")
    cache = isolate_settings / ".cache"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "inventory.json").write_text(
        json.dumps(
            {
                "generated_at": "2026-05-17T00:00:00Z",
                "github_user": "alice",
                "local_roots": [],
                "repos": [
                    {
                        "name": "clean-project",
                        "has_local": True,
                        "has_remote": False,
                        "is_fork": False,
                        "is_archived": False,
                        "local_checkouts": [{"path": repo.as_posix()}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    scan_result = CliRunner().invoke(app, ["deps", "scan", "--all", "--skip-osv"])
    assert scan_result.exit_code == 0
    report_result = CliRunner().invoke(app, ["deps", "report", "--last"])
    assert report_result.exit_code == 0
    runs = list((isolate_settings / "reports").iterdir())
    latest = max(runs, key=lambda p: p.name)
    body = (latest / "report.md").read_text(encoding="utf-8")
    assert "Repos scanned:** 1" in body


def test_patch_apply_is_gated(isolate_settings: Path) -> None:
    # Run scan first so there's *something* to patch against (even nothing)
    cache = isolate_settings / ".cache"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "inventory.json").write_text(
        json.dumps(
            {
                "generated_at": "2026-05-17T00:00:00Z",
                "github_user": "alice",
                "local_roots": [],
                "repos": [],
            }
        ),
        encoding="utf-8",
    )
    result = CliRunner().invoke(app, ["deps", "patch", "--apply"])
    assert result.exit_code == 2
    assert "disabled in v1" in result.stdout
