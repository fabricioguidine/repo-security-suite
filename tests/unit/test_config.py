from __future__ import annotations

from pathlib import Path

from repo_security_suite.config import Settings


def test_settings_defaults_resolve_dirs(tmp_path: Path) -> None:
    s = Settings(project_root=tmp_path)
    s.ensure_dirs()
    assert s.cache_dir == tmp_path / ".cache"
    assert s.reports_dir == tmp_path / "reports"
    assert s.bin_dir == tmp_path / "bin"
    assert s.state_db_path == tmp_path / ".cache" / "repo-security-suite.db"
    assert s.inventory_cache_path == tmp_path / ".cache" / "inventory.json"
    assert (tmp_path / ".cache" / "clones").exists()


def test_settings_overrides(tmp_path: Path) -> None:
    custom = tmp_path / "custom-cache"
    s = Settings(project_root=tmp_path, cache_dir_override=custom)
    s.ensure_dirs()
    assert s.cache_dir == custom
    assert s.state_db_path == custom / "repo-security-suite.db"


def test_settings_github_user_default() -> None:
    s = Settings()
    assert s.github_user == "fabricioguidine"
