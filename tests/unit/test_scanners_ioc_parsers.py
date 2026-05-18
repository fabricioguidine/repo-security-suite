"""Tests for the manifest/lockfile parsers inside the IoC scanner."""

from __future__ import annotations

import json
from pathlib import Path

from repo_security_suite.config import Settings
from repo_security_suite.inventory.types import ManifestHit, StackProfile
from repo_security_suite.scanners.ioc import IocScanner
from repo_security_suite.scanners.known_bad import KnownBadStore


def _store_with(name: str, version: str) -> KnownBadStore:
    store = KnownBadStore()
    store.add_loose_entry(name, version, "test-fixture")
    return store


def _scan(tmp_path: Path, hit_path: Path, ecosystem: str, store: KnownBadStore) -> list:
    stack = StackProfile(
        repo_path=tmp_path,
        hits=[ManifestHit(path=hit_path, ecosystem=ecosystem, role="manifest")],
        ecosystems={ecosystem},
    )
    settings = Settings(project_root=tmp_path)
    return IocScanner(store).scan("r", tmp_path, stack, settings)


def test_uv_lock_parser_detects_package(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text(
        "[[package]]\n"
        'name = "evilpkg"\n'
        'version = "1.0.0"\n'
        "\n"
        "[[package]]\n"
        'name = "safe"\n'
        'version = "2.0.0"\n',
        encoding="utf-8",
    )
    findings = _scan(tmp_path, lock, "pypi", _store_with("evilpkg", "1.0.0"))
    pkg_hits = [f for f in findings if f.package == "evilpkg"]
    assert pkg_hits


def test_poetry_lock_parser(tmp_path: Path) -> None:
    lock = tmp_path / "poetry.lock"
    lock.write_text(
        '[[package]]\nname = "bad"\nversion = "0.1.2"\n',
        encoding="utf-8",
    )
    findings = _scan(tmp_path, lock, "pypi", _store_with("bad", "0.1.2"))
    assert any(f.package == "bad" for f in findings)


def test_package_lock_parser_handles_scoped_names(tmp_path: Path) -> None:
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "name": "x",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "x", "version": "1.0.0"},
                    "node_modules/@scope/badpkg": {"version": "2.3.4"},
                    "node_modules/lodash": {"version": "4.0.0"},
                },
            }
        ),
        encoding="utf-8",
    )
    findings = _scan(tmp_path, lock, "npm", _store_with("@scope/badpkg", "2.3.4"))
    assert any(f.package == "@scope/badpkg" for f in findings)


def test_requirements_parser_ignores_comments(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(
        "# This is a comment\nevilpkg==1.0.0\n-e .\n# end\n",
        encoding="utf-8",
    )
    findings = _scan(tmp_path, req, "pypi", _store_with("evilpkg", "1.0.0"))
    assert any(f.package == "evilpkg" for f in findings)


def test_requirements_subdir_pattern(tmp_path: Path) -> None:
    req = tmp_path / "requirements-dev.txt"
    req.write_text("evilpkg==1.0.0\n", encoding="utf-8")
    findings = _scan(tmp_path, req, "pypi", _store_with("evilpkg", "1.0.0"))
    assert any(f.package == "evilpkg" for f in findings)
