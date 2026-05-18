from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from repo_security_suite.config import Settings
from repo_security_suite.inventory.github import GitHubInventoryError, list_user_repos


def _repo_payload(name: str, **overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "name": name,
        "full_name": f"fabricioguidine/{name}",
        "description": f"{name} desc",
        "language": "Python",
        "fork": False,
        "archived": False,
        "default_branch": "main",
        "html_url": f"https://github.com/fabricioguidine/{name}",
        "clone_url": f"https://github.com/fabricioguidine/{name}.git",
        "updated_at": "2026-05-01T12:00:00Z",
    }
    base.update(overrides)
    return base


def _make_transport(
    pages: list[list[dict[str, object]]],
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params.get("page", "1"))
        idx = page - 1
        if idx >= len(pages):
            return httpx.Response(200, json=[])
        body = pages[idx]
        headers: dict[str, str] = {"ETag": f'W/"page{page}"'}
        if idx + 1 < len(pages):
            next_url = str(request.url.copy_set_param("page", str(page + 1)))
            headers["Link"] = f'<{next_url}>; rel="next"'
        return httpx.Response(200, json=body, headers=headers)

    return httpx.MockTransport(handler)


def test_list_user_repos_paginates(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    pages = [
        [_repo_payload("alpha"), _repo_payload("beta")],
        [_repo_payload("gamma", archived=True)],
    ]
    client = httpx.Client(transport=_make_transport(pages))
    repos = list_user_repos(settings, client=client)
    client.close()
    names = [r.name for r in repos]
    assert names == ["alpha", "beta", "gamma"]
    archived = next(r for r in repos if r.name == "gamma")
    assert archived.is_archived is True
    assert archived.has_remote is True

    # second invocation should reuse cache via 304
    def handler304(request: httpx.Request) -> httpx.Response:
        return httpx.Response(304, headers={"ETag": request.headers["If-None-Match"]})

    client2 = httpx.Client(transport=httpx.MockTransport(handler304))
    cached = list_user_repos(settings, client=client2)
    client2.close()
    assert [r.name for r in cached] == ["alpha", "beta", "gamma"]


def test_rate_limit_raises(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"message": "API rate limit exceeded"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubInventoryError):
        list_user_repos(settings, client=client)
    client.close()


def test_cache_file_written(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    pages = [[_repo_payload("alpha")]]
    client = httpx.Client(transport=_make_transport(pages))
    list_user_repos(settings, client=client)
    client.close()
    cache_path = settings.cache_dir / "etag-github-fabricioguidine.json"
    assert cache_path.exists()
    data = json.loads(cache_path.read_text(encoding="utf-8"))
    assert "page_etags" in data
    assert data["page_etags"]["1"].startswith('W/"page')
