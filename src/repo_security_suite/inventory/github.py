from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from repo_security_suite.config import Settings
from repo_security_suite.inventory.types import Repo
from repo_security_suite.logging_ import get_logger

log = get_logger(__name__)

_USER_AGENT = "repo-security-suite (+https://github.com/fabricioguidine/repo-security-suite)"
_PER_PAGE = 100
_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')

_HTTP_NOT_MODIFIED = 304
_HTTP_FORBIDDEN = 403
_HTTP_ERROR_THRESHOLD = 400


def _etag_cache_path(settings: Settings, user: str) -> Path:
    return settings.cache_dir / f"etag-github-{user}.json"


def _load_etag_cache(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            data: dict[str, Any] = json.load(fh)
            return data
    except (OSError, json.JSONDecodeError):
        return {}


def _save_etag_cache(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    tmp.replace(path)


def _build_headers(token: str | None, etag: str | None) -> dict[str, str]:
    h: dict[str, str] = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": _USER_AGENT,
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    if etag:
        h["If-None-Match"] = etag
    return h


def _next_link(link_header: str | None) -> str | None:
    if not link_header:
        return None
    m = _LINK_NEXT_RE.search(link_header)
    return m.group(1) if m else None


def _payload_to_repo(payload: dict[str, Any]) -> Repo:
    return Repo(
        name=payload["name"],
        full_name=payload.get("full_name"),
        description=payload.get("description"),
        primary_language=payload.get("language"),
        is_fork=bool(payload.get("fork", False)),
        is_archived=bool(payload.get("archived", False)),
        default_branch=payload.get("default_branch"),
        html_url=payload.get("html_url"),
        clone_url=payload.get("clone_url"),
        updated_at=_parse_iso(payload.get("updated_at")),
        has_remote=True,
    )


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


class GitHubInventoryError(RuntimeError):
    pass


def list_user_repos(settings: Settings, client: httpx.Client | None = None) -> list[Repo]:
    own_client = client is None
    http = client or httpx.Client(timeout=20.0, follow_redirects=True)
    try:
        return _list_user_repos(settings, http)
    finally:
        if own_client:
            http.close()


def _list_user_repos(settings: Settings, http: httpx.Client) -> list[Repo]:
    user = settings.github_user
    cache_path = _etag_cache_path(settings, user)
    cache = _load_etag_cache(cache_path)

    url: str | None = (
        f"https://api.github.com/users/{user}/repos?per_page={_PER_PAGE}&sort=updated&type=owner"
    )
    repos: list[Repo] = []
    page = 0
    not_modified_pages = 0

    while url is not None:
        page += 1
        page_etag = cache.get("page_etags", {}).get(str(page))
        headers = _build_headers(settings.github_token, page_etag)
        resp = http.get(url, headers=headers)
        if resp.status_code == _HTTP_NOT_MODIFIED:
            log.debug("github page %d not modified", page)
            not_modified_pages += 1
            cached_page = cache.get("pages", {}).get(str(page), [])
            repos.extend(_payload_to_repo(p) for p in cached_page)
            url = cache.get("next_links", {}).get(str(page))
            continue
        if resp.status_code == _HTTP_FORBIDDEN and "rate limit" in resp.text.lower():
            raise GitHubInventoryError(
                "GitHub API rate-limited. Set $env:GITHUB_TOKEN to raise the limit."
            )
        if resp.status_code >= _HTTP_ERROR_THRESHOLD:
            raise GitHubInventoryError(f"GitHub API error {resp.status_code}: {resp.text[:200]}")

        payloads: list[dict[str, Any]] = resp.json()
        repos.extend(_payload_to_repo(p) for p in payloads)

        cache.setdefault("page_etags", {})[str(page)] = resp.headers.get("ETag", "")
        cache.setdefault("pages", {})[str(page)] = payloads
        next_url = _next_link(resp.headers.get("Link"))
        cache.setdefault("next_links", {})[str(page)] = next_url
        url = next_url

    cache["repos"] = [r.model_dump(mode="json") for r in repos]
    cache["fetched_at"] = datetime.now(UTC).isoformat()
    _save_etag_cache(cache_path, cache)

    log.info(
        "github inventory: %d repos (%d pages, %d cached-unchanged)",
        len(repos),
        page,
        not_modified_pages,
    )
    return repos
