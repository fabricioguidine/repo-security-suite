from __future__ import annotations

import fnmatch
from pathlib import Path

from repo_security_suite.inventory.types import ManifestHit, StackProfile
from repo_security_suite.stacks.manifests import MANIFEST_PATTERNS, PRUNE_DIR_NAMES


def _matches(name: str, glob: str) -> bool:
    return fnmatch.fnmatchcase(name, glob)


def _scan_directory(repo_path: Path, max_depth: int = 8) -> list[ManifestHit]:
    hits: list[ManifestHit] = []
    base = repo_path.resolve()

    # Walk with manual depth tracking so we can prune cheaply.
    stack: list[tuple[Path, int]] = [(base, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            entries = list(cur.iterdir())
        except (PermissionError, OSError):
            continue

        for entry in entries:
            try:
                is_dir = entry.is_dir()
            except OSError:
                continue
            if is_dir:
                if entry.name in PRUNE_DIR_NAMES:
                    continue
                # Avoid following symlinks out of the repo.
                if entry.is_symlink():
                    continue
                if depth < max_depth:
                    stack.append((entry, depth + 1))
                continue

            name = entry.name
            rel = entry.relative_to(base).as_posix()
            for pat in MANIFEST_PATTERNS:
                target = pat.glob
                if "/" in target:
                    if fnmatch.fnmatchcase(rel, target):
                        hits.append(ManifestHit(path=entry, ecosystem=pat.ecosystem, role=pat.role))
                        break
                elif _matches(name, target):
                    hits.append(ManifestHit(path=entry, ecosystem=pat.ecosystem, role=pat.role))
                    break
    return hits


def detect_stack(repo_path: Path, max_depth: int = 8) -> StackProfile:
    hits = _scan_directory(repo_path, max_depth=max_depth)
    ecosystems = {h.ecosystem for h in hits}
    lockfile_ecosystems = {h.ecosystem for h in hits if h.role == "lockfile"}
    return StackProfile(
        repo_path=repo_path,
        hits=hits,
        ecosystems=ecosystems,
        lockfile_ecosystems=lockfile_ecosystems,
    )
