from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from repo_security_suite.config import Settings
from repo_security_suite.inventory.orchestrator import (
    collect_inventory,
    load_inventory,
)


def _git_available() -> bool:
    return shutil.which("git") is not None


def _make_repo(path: Path, name: str, with_pyproject: bool = False) -> Path:
    repo = path / name
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "-q", "-b", "main", str(repo)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "remote", "add", "origin", f"https://x/{name}.git"],
        check=True,
        capture_output=True,
    )
    if with_pyproject:
        (repo / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
        (repo / "uv.lock").write_text("", encoding="utf-8")
    return repo


@pytest.mark.skipif(not _git_available(), reason="git not on PATH")
def test_collect_inventory_local_only(tmp_path: Path) -> None:
    roots = tmp_path / "repos"
    roots.mkdir()
    _make_repo(roots, "alpha", with_pyproject=True)
    _make_repo(roots, "beta")
    settings = Settings(project_root=tmp_path, local_roots=[roots])
    snapshot = collect_inventory(settings, skip_remote=True)
    assert snapshot.local_count == 2
    assert snapshot.remote_count == 0
    alpha = next(r for r in snapshot.repos if r.name == "alpha")
    assert alpha.stack is not None
    assert "pypi" in alpha.stack.ecosystems
    assert "pypi" in alpha.stack.lockfile_ecosystems


@pytest.mark.skipif(not _git_available(), reason="git not on PATH")
def test_inventory_round_trip(tmp_path: Path) -> None:
    roots = tmp_path / "repos"
    roots.mkdir()
    _make_repo(roots, "gamma")
    settings = Settings(project_root=tmp_path, local_roots=[roots])
    written = collect_inventory(settings, skip_remote=True)
    reloaded = load_inventory(settings)
    assert reloaded is not None
    assert [r.name for r in reloaded.repos] == [r.name for r in written.repos]
