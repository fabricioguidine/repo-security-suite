from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

import httpx

from repo_security_suite.config import Settings
from repo_security_suite.feeds.base import FeedResult
from repo_security_suite.feeds.storage import feed_dir, write_json
from repo_security_suite.logging_ import get_logger

log = get_logger(__name__)

_USER_AGENT = "repo-security-suite (+https://github.com/fabricioguidine/repo-security-suite)"
_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')

_HTTP_NOT_MODIFIED = 304
_HTTP_FORBIDDEN = 403
_HTTP_ERROR_THRESHOLD = 400


class GhsaFeedError(RuntimeError):
    pass


class GhsaFeed:
    name = "ghsa"

    def __init__(self, ttl_seconds: int = 21600, max_pages: int = 5) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_pages = max_pages

    def fetch(
        self,
        settings: Settings,
        *,
        force: bool = False,
        client: httpx.Client | None = None,
    ) -> FeedResult:
        _ = force
        own_client = client is None
        http = client or httpx.Client(timeout=30.0, follow_redirects=True)
        try:
            advisories, page_count, etag = _fetch_pages(http, settings.github_token, self.max_pages)
        finally:
            if own_client:
                http.close()

        target = feed_dir(settings, self.name) / "advisories.json"
        write_json(
            target,
            {
                "fetched_at": datetime.now(UTC).isoformat(),
                "count": len(advisories),
                "pages": page_count,
                "advisories": advisories,
            },
        )
        log.info("ghsa: %d advisories across %d pages", len(advisories), page_count)
        return FeedResult(
            name=self.name,
            status="ok",
            fetched_at=datetime.now(UTC),
            item_count=len(advisories),
            payload_path=target,
            etag=etag,
            detail=f"{len(advisories)} advisories ({page_count} pages)",
        )


def _build_headers(token: str | None) -> dict[str, str]:
    h = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": _USER_AGENT,
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _next_link(value: str | None) -> str | None:
    if not value:
        return None
    m = _LINK_NEXT_RE.search(value)
    return m.group(1) if m else None


def _fetch_pages(
    http: httpx.Client, token: str | None, max_pages: int
) -> tuple[list[dict[str, Any]], int, str | None]:
    url: str | None = "https://api.github.com/advisories?type=reviewed&per_page=100"
    advisories: list[dict[str, Any]] = []
    last_etag: str | None = None
    pages = 0
    while url is not None and pages < max_pages:
        pages += 1
        resp = http.get(url, headers=_build_headers(token))
        if resp.status_code == _HTTP_NOT_MODIFIED:
            log.debug("ghsa page %d not modified", pages)
            break
        if resp.status_code == _HTTP_FORBIDDEN and "rate limit" in resp.text.lower():
            raise GhsaFeedError("GHSA API rate-limited (set GITHUB_TOKEN to raise limits)")
        if resp.status_code >= _HTTP_ERROR_THRESHOLD:
            raise GhsaFeedError(f"GHSA HTTP {resp.status_code}: {resp.text[:200]}")
        page_data = resp.json()
        if isinstance(page_data, list):
            advisories.extend(page_data)
        last_etag = resp.headers.get("ETag", last_etag)
        url = _next_link(resp.headers.get("Link"))
    return advisories, pages, last_etag
