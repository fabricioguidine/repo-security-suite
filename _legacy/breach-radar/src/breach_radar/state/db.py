from __future__ import annotations

from datetime import datetime
from pathlib import Path

from sqlalchemy import Engine
from sqlmodel import Field, Session, SQLModel, create_engine


class FeedRecord(SQLModel, table=True):
    __tablename__ = "feeds"

    name: str = Field(primary_key=True)
    etag: str | None = None
    last_modified: str | None = None
    fetched_at: datetime
    payload_path: str | None = None
    item_count: int = 0
    last_error: str | None = None


def get_engine(db_path: Path) -> Engine:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite:///{db_path}", echo=False)
    SQLModel.metadata.create_all(engine)
    return engine


def open_session(engine: Engine) -> Session:
    return Session(engine)
