from __future__ import annotations

import configparser
import subprocess
from collections.abc import Iterable
from pathlib import Path

from repo_security_suite.inventory.types import LocalCheckout
from repo_security_suite.logging_ import get_logger

log = get_logger(__name__)

_SKIP_TOPLEVEL = frozenset(
    {
        "AppData",
        "OneDrive",
        ".cache",
        ".cargo",
        ".rustup",
        ".npm",
        ".nuget",
        ".gradle",
        "node_modules",
        ".vscode",
        ".idea",
        ".local",
        ".dotnet",
    }
)


def _read_remote_url(git_dir: Path) -> str | None:
    cfg_path = git_dir / "config"
    if not cfg_path.exists():
        return None
    parser = configparser.ConfigParser(strict=False)
    try:
        parser.read(cfg_path, encoding="utf-8")
    except (configparser.Error, OSError, UnicodeDecodeError):
        return None
    for section in parser.sections():
        if section.startswith('remote "origin"') or section == 'remote "origin"':
            return parser.get(section, "url", fallback=None)
    # Fall back to any remote if origin missing.
    for section in parser.sections():
        if section.startswith("remote "):
            return parser.get(section, "url", fallback=None)
    return None


def _read_default_branch(git_dir: Path) -> str | None:
    head = git_dir / "HEAD"
    if not head.exists():
        return None
    try:
        text = head.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    if text.startswith("ref: refs/heads/"):
        return text[len("ref: refs/heads/") :]
    return None


def _read_last_commit_iso(repo_path: Path) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo_path), "log", "-1", "--format=%cI"],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        return None
    iso = out.stdout.strip()
    return iso or None


def _repo_name_from_remote(url: str | None) -> str | None:
    if not url:
        return None
    cleaned = url.strip()
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    if "/" in cleaned:
        return cleaned.rsplit("/", 1)[-1] or None
    if ":" in cleaned:
        return cleaned.rsplit(":", 1)[-1] or None
    return None


def discover_checkouts(
    roots: Iterable[Path],
    max_depth: int = 6,
) -> list[LocalCheckout]:
    seen: set[Path] = set()
    out: list[LocalCheckout] = []
    for root in roots:
        if not root.exists():
            continue
        for path in _walk_for_git(root, max_depth=max_depth):
            resolved = path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            git_dir = resolved / ".git"
            if git_dir.is_file():
                # worktree pointer (.git is a file) — skip for v1
                continue
            checkout = LocalCheckout(
                path=resolved,
                remote_url=_read_remote_url(git_dir),
                default_branch=_read_default_branch(git_dir),
                last_commit_iso=_read_last_commit_iso(resolved),
            )
            out.append(checkout)
    return out


def _walk_for_git(root: Path, max_depth: int) -> Iterable[Path]:
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            entries = list(cur.iterdir())
        except (PermissionError, OSError):
            continue
        names = {e.name for e in entries if e.is_dir()}
        if ".git" in names:
            yield cur
            # do not descend into a repo's own .git or subprojects we'd duplicate
            continue
        if depth >= max_depth:
            continue
        for entry in entries:
            try:
                if not entry.is_dir():
                    continue
            except OSError:
                continue
            if entry.is_symlink():
                continue
            if entry.name in _SKIP_TOPLEVEL:
                continue
            if entry.name.startswith(".") and entry.name not in {".github"}:
                continue
            stack.append((entry, depth + 1))


def name_for_checkout(checkout: LocalCheckout) -> str:
    return _repo_name_from_remote(checkout.remote_url) or checkout.path.name
