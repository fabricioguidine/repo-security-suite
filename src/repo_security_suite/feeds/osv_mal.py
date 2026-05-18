from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime

import httpx

from repo_security_suite.config import Settings
from repo_security_suite.feeds.base import FeedResult
from repo_security_suite.feeds.storage import feed_dir, write_json
from repo_security_suite.logging_ import get_logger

log = get_logger(__name__)

GCS_URL_TEMPLATE = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"

# Map rss deps ecosystem labels to OSV's canonical names used in GCS paths.
ECOSYSTEM_TO_OSV: dict[str, str] = {
    "npm": "npm",
    "pypi": "PyPI",
    "cargo": "crates.io",
    "go": "Go",
    "maven": "Maven",
    "gradle": "Maven",
    "composer": "Packagist",
    "ruby": "RubyGems",
    "dotnet": "NuGet",
}


def supported_ecosystems() -> frozenset[str]:
    return frozenset(ECOSYSTEM_TO_OSV)


class OsvMalFeed:
    def __init__(self, ecosystem: str, ttl_seconds: int = 3600) -> None:
        if ecosystem not in ECOSYSTEM_TO_OSV:
            raise ValueError(f"unsupported ecosystem for OSV MAL: {ecosystem}")
        self.ecosystem = ecosystem
        self.osv_name = ECOSYSTEM_TO_OSV[ecosystem]
        self.name = f"osv-mal-{ecosystem}"
        self.ttl_seconds = ttl_seconds

    def fetch(
        self,
        settings: Settings,
        *,
        force: bool = False,
        client: httpx.Client | None = None,
    ) -> FeedResult:
        _ = force
        url = GCS_URL_TEMPLATE.format(ecosystem=self.osv_name)
        own_client = client is None
        http = client or httpx.Client(timeout=60.0, follow_redirects=True)
        try:
            resp = http.get(url)
            resp.raise_for_status()
            entries = list(_extract_mal_entries(resp.content))
        finally:
            if own_client:
                http.close()

        target = feed_dir(settings, self.name) / "malicious.json"
        write_json(
            target,
            {
                "ecosystem": self.ecosystem,
                "osv_name": self.osv_name,
                "fetched_at": datetime.now(UTC).isoformat(),
                "count": len(entries),
                "entries": entries,
            },
        )
        log.info("osv-mal[%s]: %d MAL- entries", self.ecosystem, len(entries))
        return FeedResult(
            name=self.name,
            status="ok",
            fetched_at=datetime.now(UTC),
            item_count=len(entries),
            payload_path=target,
            detail=f"{self.osv_name} → {len(entries)} MAL- entries",
        )


def _extract_mal_entries(content: bytes) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        for info in zf.infolist():
            name = info.filename
            if not name.endswith(".json"):
                continue
            base = name.rsplit("/", 1)[-1]
            if not base.startswith("MAL-"):
                continue
            try:
                with zf.open(info) as fh:
                    data = json.load(fh)
            except (json.JSONDecodeError, KeyError):
                continue
            out.append(_compact_osv_entry(data))
    return out


def _compact_osv_entry(raw: dict[str, object]) -> dict[str, object]:
    """Keep only fields useful to scanners; drop verbose prose."""
    affected_pkgs: list[dict[str, object]] = []
    affected_raw = raw.get("affected")
    if isinstance(affected_raw, list):
        for aff in affected_raw:
            if not isinstance(aff, dict):
                continue
            pkg_raw = aff.get("package")
            pkg: dict[str, object] = pkg_raw if isinstance(pkg_raw, dict) else {}
            versions_raw = aff.get("versions")
            versions: list[object] = versions_raw if isinstance(versions_raw, list) else []
            affected_pkgs.append(
                {
                    "ecosystem": pkg.get("ecosystem"),
                    "name": pkg.get("name"),
                    "purl": pkg.get("purl"),
                    "versions": versions,
                }
            )
    return {
        "id": raw.get("id"),
        "modified": raw.get("modified"),
        "published": raw.get("published"),
        "summary": raw.get("summary"),
        "aliases": raw.get("aliases", []),
        "affected": affected_pkgs,
    }
