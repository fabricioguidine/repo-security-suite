from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from repo_security_suite.inventory.local import discover_checkouts, name_for_checkout


def _git_available() -> bool:
    return shutil.which("git") is not None


def _make_repo(path: Path, remote_url: str | None = None) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "-q", "-b", "main", str(path)],
        check=True,
        capture_output=True,
    )
    if remote_url:
        subprocess.run(
            ["git", "-C", str(path), "remote", "add", "origin", remote_url],
            check=True,
            capture_output=True,
        )


@pytest.mark.skipif(not _git_available(), reason="git not on PATH")
def test_discover_single_repo(tmp_path: Path) -> None:
    repo = tmp_path / "alpha"
    _make_repo(repo, "https://github.com/foo/alpha.git")
    found = discover_checkouts([tmp_path])
    assert len(found) == 1
    assert found[0].path == repo.resolve()
    assert found[0].remote_url == "https://github.com/foo/alpha.git"
    assert found[0].default_branch == "main"


@pytest.mark.skipif(not _git_available(), reason="git not on PATH")
def test_discover_multiple_repos_dedup(tmp_path: Path) -> None:
    _make_repo(tmp_path / "alpha")
    _make_repo(tmp_path / "beta")
    found = discover_checkouts([tmp_path, tmp_path])  # duplicate root
    names = sorted(p.path.name for p in found)
    assert names == ["alpha", "beta"]


@pytest.mark.skipif(not _git_available(), reason="git not on PATH")
def test_name_from_remote(tmp_path: Path) -> None:
    repo = tmp_path / "mirror"
    _make_repo(repo, "git@github.com:owner/real-name.git")
    found = discover_checkouts([tmp_path])
    assert len(found) == 1
    assert name_for_checkout(found[0]) == "real-name"


@pytest.mark.skipif(not _git_available(), reason="git not on PATH")
def test_name_falls_back_to_dir(tmp_path: Path) -> None:
    repo = tmp_path / "no-remote"
    _make_repo(repo)
    found = discover_checkouts([tmp_path])
    assert len(found) == 1
    assert name_for_checkout(found[0]) == "no-remote"


def test_discover_skips_missing_root(tmp_path: Path) -> None:
    assert discover_checkouts([tmp_path / "does-not-exist"]) == []
