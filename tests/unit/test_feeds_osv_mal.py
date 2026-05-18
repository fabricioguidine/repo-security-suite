from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest

from repo_security_suite.config import Settings
from repo_security_suite.feeds.osv_mal import OsvMalFeed


def _make_zip(entries: dict[str, dict[str, object]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, payload in entries.items():
            zf.writestr(name, json.dumps(payload))
    return buf.getvalue()


def test_osv_mal_extracts_only_mal_entries(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    zip_bytes = _make_zip(
        {
            "MAL-2026-0001.json": {
                "id": "MAL-2026-0001",
                "modified": "2026-05-12T00:00:00Z",
                "summary": "fake evil package",
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "evilpkg"},
                        "versions": ["1.0.0", "1.0.1"],
                    }
                ],
            },
            "GHSA-aaaa-bbbb-cccc.json": {
                "id": "GHSA-aaaa-bbbb-cccc",
                "summary": "regular advisory, not malicious",
            },
            "MAL-2026-0002.json": {
                "id": "MAL-2026-0002",
                "affected": [
                    {"package": {"ecosystem": "npm", "name": "evilpkg2"}, "versions": ["2.0.0"]}
                ],
            },
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=zip_bytes)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    feed = OsvMalFeed("npm")
    result = feed.fetch(settings, client=client)
    client.close()

    assert result.status == "ok"
    assert result.item_count == 2
    assert result.payload_path is not None
    data = json.loads(Path(result.payload_path).read_text(encoding="utf-8"))
    ids = sorted(e["id"] for e in data["entries"])
    assert ids == ["MAL-2026-0001", "MAL-2026-0002"]


def test_osv_mal_unsupported_ecosystem_raises() -> None:
    with pytest.raises(ValueError, match="unsupported"):
        OsvMalFeed("brainfuck")
