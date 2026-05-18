from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from repo_security_suite.config import Settings
from repo_security_suite.inventory import github as gh
from repo_security_suite.inventory import local as loc
from repo_security_suite.inventory.types import (
    InventorySnapshot,
    LocalCheckout,
    Repo,
)
from repo_security_suite.logging_ import get_logger
from repo_security_suite.stacks.detect import detect_stack

log = get_logger(__name__)


def collect_inventory(
    settings: Settings,
    *,
    detect_stacks: bool = True,
    skip_remote: bool = False,
) -> InventorySnapshot:
    settings.ensure_dirs()

    remote_repos: list[Repo] = []
    if not skip_remote:
        try:
            remote_repos = gh.list_user_repos(settings)
        except gh.GitHubInventoryError as exc:
            log.warning("github inventory failed: %s", exc)

    checkouts = loc.discover_checkouts(settings.local_roots)

    merged = _merge(remote_repos, checkouts)

    if detect_stacks:
        for r in merged:
            primary = r.primary_local_path
            if primary is not None and primary.exists():
                r.stack = detect_stack(primary)

    snapshot = InventorySnapshot(
        generated_at=datetime.now(UTC),
        github_user=settings.github_user,
        local_roots=list(settings.local_roots),
        repos=sorted(merged, key=lambda r: r.name.lower()),
    )
    _persist(snapshot, settings.inventory_cache_path)
    return snapshot


def _merge(remote: list[Repo], checkouts: list[LocalCheckout]) -> list[Repo]:
    by_name: dict[str, Repo] = {r.name.lower(): r for r in remote}

    for c in checkouts:
        candidate_name = loc.name_for_checkout(c)
        key = candidate_name.lower()
        if key in by_name:
            target = by_name[key]
            target.has_local = True
            target.local_checkouts.append(c)
            continue
        # local-only repo
        new_repo = Repo(
            name=candidate_name,
            description=None,
            primary_language=None,
            is_fork=False,
            is_archived=False,
            default_branch=c.default_branch,
            clone_url=c.remote_url,
            html_url=None,
            has_remote=False,
            has_local=True,
            local_checkouts=[c],
        )
        by_name[key] = new_repo

    return list(by_name.values())


def _persist(snapshot: InventorySnapshot, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(snapshot.model_dump_json(indent=2))
    tmp.replace(path)


def load_inventory(settings: Settings) -> InventorySnapshot | None:
    path = settings.inventory_cache_path
    if not path.exists():
        return None
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        return InventorySnapshot.model_validate(data)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        log.warning("failed to load cached inventory: %s", exc)
        return None
