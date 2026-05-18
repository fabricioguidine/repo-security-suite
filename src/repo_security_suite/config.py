from __future__ import annotations

import tomllib
from pathlib import Path

from platformdirs import user_config_dir
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_local_roots() -> list[Path]:
    home = Path.home()
    candidates = [
        home / "Documents" / "repos",
        home / "source" / "repos",
        home / "repos",
        home / "projects",
        home / "dev",
    ]
    return [p for p in candidates if p.exists()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="RSS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    github_user: str = "fabricioguidine"
    github_token: str | None = Field(default=None, alias="GITHUB_TOKEN")

    project_root: Path = Field(default_factory=lambda: Path(__file__).resolve().parents[2])
    local_roots: list[Path] = Field(default_factory=_default_local_roots)

    cache_dir_override: Path | None = None
    reports_dir_override: Path | None = None
    bin_dir_override: Path | None = None

    osv_scanner_version: str = "1.9.1"

    feed_ttl_osv_mal_seconds: int = 3600
    feed_ttl_ghsa_seconds: int = 21600
    feed_ttl_shai_hulud_seconds: int = 21600
    feed_ttl_vendor_rss_seconds: int = 86400
    feed_ttl_known_bad_seconds: int = 3600
    max_feed_age_seconds: int = 86400

    scan_concurrency: int = 4
    scan_per_repo_timeout_seconds: int = 600

    @property
    def cache_dir(self) -> Path:
        return self.cache_dir_override or (self.project_root / ".cache")

    @property
    def reports_dir(self) -> Path:
        return self.reports_dir_override or (self.project_root / "reports")

    @property
    def bin_dir(self) -> Path:
        return self.bin_dir_override or (self.project_root / "bin")

    @property
    def state_db_path(self) -> Path:
        return self.cache_dir / "repo-security-suite.db"

    @property
    def inventory_cache_path(self) -> Path:
        return self.cache_dir / "inventory.json"

    @property
    def clones_dir(self) -> Path:
        return self.cache_dir / "clones"

    def ensure_dirs(self) -> None:
        for d in (self.cache_dir, self.reports_dir, self.bin_dir, self.clones_dir):
            d.mkdir(parents=True, exist_ok=True)


def _config_file_paths() -> list[Path]:
    return [
        Path(user_config_dir("repo-security-suite", appauthor=False)) / "config.toml",
        Path.home() / ".config" / "repo-security-suite" / "config.toml",
    ]


def load_settings() -> Settings:
    overrides: dict[str, object] = {}
    for path in _config_file_paths():
        if path.exists():
            with path.open("rb") as fh:
                overrides.update(tomllib.load(fh))
            break
    return Settings(**overrides)  # type: ignore[arg-type]
