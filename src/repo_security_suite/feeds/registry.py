from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from sqlmodel import Session

from repo_security_suite.config import Settings
from repo_security_suite.feeds.base import Feed, FeedResult
from repo_security_suite.feeds.ghsa import GhsaFeed
from repo_security_suite.feeds.osv_mal import OsvMalFeed, supported_ecosystems
from repo_security_suite.feeds.shai_hulud import ShaiHuludFeed
from repo_security_suite.inventory.orchestrator import load_inventory
from repo_security_suite.inventory.types import InventorySnapshot
from repo_security_suite.logging_ import get_logger
from repo_security_suite.state.db import FeedRecord, get_engine, open_session

log = get_logger(__name__)


def default_feeds(settings: Settings, inventory: InventorySnapshot | None = None) -> list[Feed]:
    feeds: list[Feed] = []
    eco_supported = supported_ecosystems()
    target_ecosystems = _ecosystems_for(inventory)
    for eco in sorted(target_ecosystems & eco_supported):
        feeds.append(
            OsvMalFeed(
                ecosystem=eco,
                ttl_seconds=settings.feed_ttl_osv_mal_seconds,
            )
        )
    feeds.append(GhsaFeed(ttl_seconds=settings.feed_ttl_ghsa_seconds))
    feeds.append(ShaiHuludFeed(ttl_seconds=settings.feed_ttl_shai_hulud_seconds))
    return feeds


def _ecosystems_for(inventory: InventorySnapshot | None) -> set[str]:
    if inventory is None:
        return {"npm", "pypi"}
    out: set[str] = set()
    for repo in inventory.repos:
        if repo.stack is None:
            continue
        out.update(repo.stack.ecosystems)
    return out or {"npm", "pypi"}


def run_all(
    settings: Settings,
    feeds: list[Feed] | None = None,
    *,
    force: bool = False,
) -> list[FeedResult]:
    settings.ensure_dirs()
    inventory = load_inventory(settings)
    feeds = feeds if feeds is not None else default_feeds(settings, inventory)
    engine = get_engine(settings.state_db_path)
    results: list[FeedResult] = []
    now = datetime.now(UTC)

    try:
        with open_session(engine) as session:
            for feed in feeds:
                existing = session.get(FeedRecord, feed.name)
                if (
                    not force
                    and existing
                    and not _is_stale(existing.fetched_at, feed.ttl_seconds, now)
                ):
                    log.info("feed %s within TTL, skipping", feed.name)
                    results.append(
                        FeedResult(
                            name=feed.name,
                            status="skipped",
                            fetched_at=existing.fetched_at,
                            item_count=existing.item_count,
                            payload_path=_optional_path(existing.payload_path),
                            etag=existing.etag,
                            detail="within TTL",
                        )
                    )
                    continue

                try:
                    result = feed.fetch(settings, force=force)
                except Exception as exc:
                    log.warning("feed %s failed: %s", feed.name, exc)
                    error_result = FeedResult(
                        name=feed.name,
                        status="error",
                        fetched_at=now,
                        error=str(exc),
                        detail=f"error: {exc}",
                    )
                    _upsert(session, error_result)
                    results.append(error_result)
                    continue

                _upsert(session, result)
                results.append(result)

            session.commit()
    finally:
        engine.dispose()

    return results


def _is_stale(fetched_at: datetime, ttl_seconds: int, now: datetime) -> bool:
    if fetched_at.tzinfo is None:
        fetched_at = fetched_at.replace(tzinfo=UTC)
    return (now - fetched_at).total_seconds() >= ttl_seconds


def _optional_path(value: str | None) -> Path | None:
    return Path(value) if value else None


def _upsert(session: Session, result: FeedResult) -> None:
    existing = session.get(FeedRecord, result.name)
    payload_path_str = str(result.payload_path) if result.payload_path else None
    if existing is None:
        session.add(
            FeedRecord(
                name=result.name,
                etag=result.etag,
                last_modified=result.last_modified,
                fetched_at=result.fetched_at,
                payload_path=payload_path_str,
                item_count=result.item_count,
                last_error=result.error,
            )
        )
        return
    existing.etag = result.etag if result.etag is not None else existing.etag
    existing.last_modified = result.last_modified or existing.last_modified
    if result.status != "error":
        existing.fetched_at = result.fetched_at
        existing.payload_path = payload_path_str or existing.payload_path
        existing.item_count = result.item_count
        existing.last_error = None
    else:
        existing.last_error = result.error
    session.add(existing)
