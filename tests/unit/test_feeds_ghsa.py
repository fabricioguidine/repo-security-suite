from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from repo_security_suite.config import Settings
from repo_security_suite.feeds.ghsa import GhsaFeed, GhsaFeedError


def _advisory(ghsa_id: str) -> dict[str, object]:
    return {
        "ghsa_id": ghsa_id,
        "summary": f"summary for {ghsa_id}",
        "severity": "high",
    }


def test_ghsa_paginates_and_caps(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()

    page_payloads = [
        [_advisory("GHSA-1"), _advisory("GHSA-2")],
        [_advisory("GHSA-3")],
        [_advisory("GHSA-4")],  # would exceed cap if max_pages=2
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        page_param = request.url.params.get("page", "1")
        idx = int(page_param) - 1
        if idx >= len(page_payloads):
            return httpx.Response(200, json=[])
        body = page_payloads[idx]
        headers: dict[str, str] = {"ETag": f'W/"p{idx + 1}"'}
        if idx + 1 < len(page_payloads):
            next_url = str(request.url.copy_set_param("page", str(idx + 2)))
            headers["Link"] = f'<{next_url}>; rel="next"'
        return httpx.Response(200, json=body, headers=headers)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    feed = GhsaFeed(max_pages=2)
    result = feed.fetch(settings, client=client)
    client.close()

    assert result.status == "ok"
    assert result.item_count == 3
    assert result.etag == 'W/"p2"'
    data = json.loads(Path(result.payload_path).read_text(encoding="utf-8"))  # type: ignore[arg-type]
    ids = [a["ghsa_id"] for a in data["advisories"]]
    assert ids == ["GHSA-1", "GHSA-2", "GHSA-3"]


def test_ghsa_rate_limit(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"message": "API rate limit exceeded"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    feed = GhsaFeed()
    with pytest.raises(GhsaFeedError):
        feed.fetch(settings, client=client)
    client.close()
