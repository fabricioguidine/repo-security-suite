from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from repo_security_suite.state.db import FeedRecord, get_engine, open_session


def test_engine_creates_tables(tmp_path: Path) -> None:
    engine = get_engine(tmp_path / "state.db")
    try:
        assert (tmp_path / "state.db").exists()
        with open_session(engine) as s:
            s.add(
                FeedRecord(
                    name="test",
                    fetched_at=datetime.now(UTC),
                    item_count=42,
                )
            )
            s.commit()
            got = s.get(FeedRecord, "test")
        assert got is not None
        assert got.item_count == 42
    finally:
        engine.dispose()
