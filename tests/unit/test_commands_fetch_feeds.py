from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from repo_security_suite.commands.deps import fetch_feeds as fetch_feeds_cmd
from repo_security_suite.commands.deps import fetch_feeds as fetch_feeds_module
from repo_security_suite.config import Settings
from repo_security_suite.feeds.base import FeedResult


@dataclass
class FakeFeed:
    name: str = "fake"
    ttl_seconds: int = 3600
    fail: bool = False

    def fetch(self, settings: Settings, *, force: bool = False) -> FeedResult:
        _ = force
        if self.fail:
            raise RuntimeError("boom")
        path = settings.cache_dir / "feeds" / self.name / "data.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
        return FeedResult(
            name=self.name,
            status="ok",
            fetched_at=datetime.now(UTC),
            item_count=1,
            payload_path=path,
            detail="ok",
        )


def test_fetch_feeds_command_runs_and_returns_zero(tmp_path: Path, monkeypatch: object) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    monkeypatch.setattr(  # type: ignore[attr-defined]
        fetch_feeds_module, "run_all", lambda *a, **kw: [FakeFeed().fetch(settings)]
    )
    code = fetch_feeds_cmd.run(settings)
    assert code == 0


def test_fetch_feeds_command_returns_one_on_error(tmp_path: Path, monkeypatch: object) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()

    def fake_run(*_a: object, **_kw: object) -> list[FeedResult]:
        return [
            FeedResult(
                name="bad",
                status="error",
                fetched_at=datetime.now(UTC),
                error="boom",
                detail="error: boom",
            )
        ]

    monkeypatch.setattr(fetch_feeds_module, "run_all", fake_run)  # type: ignore[attr-defined]
    code = fetch_feeds_cmd.run(settings)
    assert code == 1
