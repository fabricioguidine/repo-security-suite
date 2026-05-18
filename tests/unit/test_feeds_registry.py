from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from repo_security_suite.config import Settings
from repo_security_suite.feeds.base import FeedResult
from repo_security_suite.feeds.registry import _is_stale, default_feeds, run_all
from repo_security_suite.inventory.types import InventorySnapshot
from repo_security_suite.state.db import FeedRecord, get_engine, open_session


@dataclass
class FakeFeed:
    name: str = "fake"
    ttl_seconds: int = 3600
    item_count: int = 7
    failures: int = 0
    calls: int = 0

    def fetch(self, settings: Settings, *, force: bool = False) -> FeedResult:
        _ = force
        self.calls += 1
        if self.failures > 0:
            self.failures -= 1
            raise RuntimeError("boom")
        path = settings.cache_dir / "feeds" / self.name / "data.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
        return FeedResult(
            name=self.name,
            status="ok",
            fetched_at=datetime.now(UTC),
            item_count=self.item_count,
            payload_path=path,
            detail=f"{self.item_count} entries",
        )


def test_is_stale_logic() -> None:
    now = datetime.now(UTC)
    fresh = now - timedelta(seconds=10)
    stale = now - timedelta(seconds=5000)
    assert _is_stale(fresh, ttl_seconds=3600, now=now) is False
    assert _is_stale(stale, ttl_seconds=3600, now=now) is True


def test_run_all_writes_state_and_skips_within_ttl(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    feed = FakeFeed(ttl_seconds=3600)

    first = run_all(settings, feeds=[feed])
    assert first[0].status == "ok"
    assert feed.calls == 1

    # Second invocation should skip due to TTL
    second = run_all(settings, feeds=[feed])
    assert second[0].status == "skipped"
    assert feed.calls == 1

    # --force bypasses TTL
    third = run_all(settings, feeds=[feed], force=True)
    assert third[0].status == "ok"
    assert feed.calls == 2

    # Verify state row exists
    engine = get_engine(settings.state_db_path)
    with open_session(engine) as s:
        row = s.get(FeedRecord, "fake")
    assert row is not None
    assert row.item_count == 7


def test_run_all_records_errors(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    feed = FakeFeed(failures=1)
    results = run_all(settings, feeds=[feed])
    assert results[0].status == "error"

    engine = get_engine(settings.state_db_path)
    with open_session(engine) as s:
        row = s.get(FeedRecord, "fake")
    assert row is not None
    assert row.last_error is not None


def test_default_feeds_uses_inventory_ecosystems(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    snapshot = InventorySnapshot(
        generated_at=datetime.now(UTC),
        github_user="x",
        local_roots=[],
        repos=[],
    )
    # No stacks: falls back to npm+pypi defaults
    feeds = default_feeds(settings, snapshot)
    names = [f.name for f in feeds]
    assert "osv-mal-npm" in names
    assert "osv-mal-pypi" in names
    assert "ghsa" in names
    assert "shai-hulud-detect" in names
