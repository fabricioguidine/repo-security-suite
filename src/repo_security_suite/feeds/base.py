from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

from repo_security_suite.config import Settings

FeedStatus = Literal["ok", "skipped", "error"]


@dataclass
class FeedResult:
    name: str
    status: FeedStatus
    fetched_at: datetime
    item_count: int = 0
    payload_path: Path | None = None
    etag: str | None = None
    last_modified: str | None = None
    detail: str = ""
    error: str | None = None
    extras: dict[str, object] = field(default_factory=dict)


@runtime_checkable
class Feed(Protocol):
    name: str
    ttl_seconds: int

    def fetch(self, settings: Settings, *, force: bool = False) -> FeedResult: ...
