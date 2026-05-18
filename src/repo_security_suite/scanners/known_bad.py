"""Loads the merged known-bad set from Phase-3 feed payloads."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from repo_security_suite.config import Settings
from repo_security_suite.logging_ import get_logger

log = get_logger(__name__)

# Ecosystem name normalization: OSV uses canonical names, rss deps uses lower.
_OSV_TO_LOCAL: dict[str, str] = {
    "npm": "npm",
    "PyPI": "pypi",
    "crates.io": "cargo",
    "Go": "go",
    "Maven": "maven",
    "Packagist": "composer",
    "RubyGems": "ruby",
    "NuGet": "dotnet",
}


class KnownBadStore:
    """Fast lookup for known-malicious package@version pairs."""

    def __init__(self) -> None:
        # ecosystem -> package_name_lower -> {version -> [advisory_ids]}
        self._index: dict[str, dict[str, dict[str, list[str]]]] = defaultdict(
            lambda: defaultdict(lambda: defaultdict(list))
        )
        # ecosystem-agnostic IoCs (Shai-Hulud "package@version" without strong ecosystem context)
        self._loose: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        self._loaded_sources: list[str] = []

    @property
    def loaded_sources(self) -> list[str]:
        return list(self._loaded_sources)

    @property
    def total_entries(self) -> int:
        n = 0
        for eco in self._index.values():
            for versions in eco.values():
                n += sum(len(v) for v in versions.values())
        for pkg in self._loose.values():
            n += sum(len(v) for v in pkg.values())
        return n

    def lookup(self, ecosystem: str | None, package: str, version: str) -> list[str]:
        """Return advisory ids that mark this package@version as malicious."""
        hits: list[str] = []
        pkg_lower = package.lower()
        if ecosystem:
            versions = self._index.get(ecosystem, {}).get(pkg_lower, {})
            hits.extend(versions.get(version, []))
        hits.extend(self._loose.get(pkg_lower, {}).get(version, []))
        return sorted(set(hits))

    def add_osv_entry(self, ecosystem: str, entry: dict[str, Any]) -> None:
        advisory_id = str(entry.get("id") or "")
        if not advisory_id:
            return
        affected = entry.get("affected") or []
        if not isinstance(affected, list):
            return
        for aff in affected:
            if not isinstance(aff, dict):
                continue
            pkg = aff.get("name")
            if not isinstance(pkg, str):
                continue
            versions = aff.get("versions") or []
            if not isinstance(versions, list):
                continue
            for v in versions:
                if not isinstance(v, str):
                    continue
                self._index[ecosystem][pkg.lower()][v].append(advisory_id)

    def add_loose_entry(self, package: str, version: str, source: str) -> None:
        self._loose[package.lower()][version].append(source)


def load_known_bad(settings: Settings) -> KnownBadStore:
    store = KnownBadStore()
    feeds_root = settings.cache_dir / "feeds"
    if not feeds_root.exists():
        log.warning("no feeds cache present; KnownBadStore is empty")
        return store

    for child in feeds_root.iterdir():
        name = child.name
        if name.startswith("osv-mal-"):
            ecosystem = name.removeprefix("osv-mal-")
            payload = child / "malicious.json"
            _load_osv_mal_file(store, ecosystem, payload)
        elif name == "shai-hulud-detect":
            payload = child / "compromised.json"
            _load_shai_hulud_file(store, payload)
    return store


def _load_osv_mal_file(store: KnownBadStore, ecosystem: str, path: Path) -> None:
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log.warning("failed to load %s: %s", path, exc)
        return
    entries = data.get("entries") or []
    if not isinstance(entries, list):
        return
    for entry in entries:
        if isinstance(entry, dict):
            store.add_osv_entry(ecosystem, entry)
    store._loaded_sources.append(f"osv-mal:{ecosystem}({len(entries)})")


def _load_shai_hulud_file(store: KnownBadStore, path: Path) -> None:
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log.warning("failed to load %s: %s", path, exc)
        return
    entries = data.get("compromised") or []
    if not isinstance(entries, list):
        return
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        pkg = entry.get("package")
        ver = entry.get("version")
        src = entry.get("source", "shai-hulud-detect")
        if isinstance(pkg, str) and isinstance(ver, str):
            store.add_loose_entry(pkg, ver, f"shai-hulud:{src}")
    store._loaded_sources.append(f"shai-hulud({len(entries)})")
