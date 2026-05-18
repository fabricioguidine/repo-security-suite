from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from repo_security_suite.config import Settings
from repo_security_suite.feeds.base import FeedResult
from repo_security_suite.feeds.storage import feed_dir, write_json
from repo_security_suite.logging_ import get_logger

log = get_logger(__name__)

REPO_URL = "https://github.com/Cobenian/shai-hulud-detect.git"

_PKG_VER_RE = re.compile(r"(?P<scope>@[\w.-]+/)?(?P<name>[\w.-]+)\s*[@:=]\s*(?P<ver>\d[\w.\-+]*)")


class ShaiHuludFeedError(RuntimeError):
    pass


class ShaiHuludFeed:
    name = "shai-hulud-detect"

    def __init__(self, ttl_seconds: int = 21600) -> None:
        self.ttl_seconds = ttl_seconds

    def fetch(
        self,
        settings: Settings,
        *,
        force: bool = False,
    ) -> FeedResult:
        _ = force
        target_dir = feed_dir(settings, self.name)
        repo_dir = target_dir / "repo"
        _git_sync(repo_dir)
        compromised = _collect_compromised(repo_dir)
        payload_path = target_dir / "compromised.json"
        write_json(
            payload_path,
            {
                "fetched_at": datetime.now(UTC).isoformat(),
                "source": REPO_URL,
                "count": len(compromised),
                "compromised": compromised,
            },
        )
        log.info("shai-hulud: %d compromised package@version entries", len(compromised))
        return FeedResult(
            name=self.name,
            status="ok",
            fetched_at=datetime.now(UTC),
            item_count=len(compromised),
            payload_path=payload_path,
            detail=f"{len(compromised)} package@version IoCs",
        )


def _git() -> str:
    git = shutil.which("git")
    if not git:
        raise ShaiHuludFeedError("git not on PATH")
    return git


def _git_sync(repo_dir: Path) -> None:
    if (repo_dir / ".git").exists() and _try_refresh(repo_dir):
        return
    repo_dir.parent.mkdir(parents=True, exist_ok=True)
    if repo_dir.exists():
        shutil.rmtree(repo_dir, ignore_errors=True)
    try:
        subprocess.run(
            [_git(), "clone", "--depth", "1", REPO_URL, str(repo_dir)],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.CalledProcessError as exc:
        raise ShaiHuludFeedError(f"git clone failed: {exc.stderr.strip()[:200]}") from exc


def _try_refresh(repo_dir: Path) -> bool:
    try:
        subprocess.run(
            [_git(), "-C", str(repo_dir), "fetch", "--depth", "1", "origin"],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        subprocess.run(
            [_git(), "-C", str(repo_dir), "reset", "--hard", "FETCH_HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except subprocess.CalledProcessError as exc:
        log.warning("shai-hulud git refresh failed: %s", exc.stderr.strip()[:200])
        return False
    return True


def _collect_compromised(repo_dir: Path) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for path in _iter_data_files(repo_dir):
        for entry in _parse_file(path):
            key = (entry["package"].lower(), entry["version"])
            if key in seen:
                continue
            seen.add(key)
            out.append(entry)
    return out


def _iter_data_files(repo_dir: Path) -> Iterable[Path]:
    candidate_suffixes = {".json", ".txt", ".csv", ".md"}
    for path in repo_dir.rglob("*"):
        if not path.is_file():
            continue
        if ".git" in path.parts:
            continue
        if path.suffix.lower() in candidate_suffixes:
            yield path


def _parse_file(path: Path) -> Iterable[dict[str, str]]:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return
    if path.suffix.lower() == ".json":
        yield from _parse_json(text, path)
        return
    yield from _parse_text(text, path)


def _parse_json(text: str, path: Path) -> Iterable[dict[str, str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    yield from _walk_json(data, path)


def _walk_json(node: object, path: Path) -> Iterable[dict[str, str]]:
    if isinstance(node, dict):
        name = node.get("name") or node.get("package") or node.get("pkg")
        version = node.get("version") or node.get("ver") or node.get("v")
        if isinstance(name, str) and isinstance(version, str):
            yield {"package": name, "version": version, "source": path.name}
        for v in node.values():
            yield from _walk_json(v, path)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_json(item, path)


def _parse_text(text: str, path: Path) -> Iterable[dict[str, str]]:
    for line in text.splitlines():
        m = _PKG_VER_RE.search(line)
        if not m:
            continue
        name = (m.group("scope") or "") + m.group("name")
        yield {"package": name, "version": m.group("ver"), "source": path.name}
