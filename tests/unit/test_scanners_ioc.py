from __future__ import annotations

import json
from pathlib import Path

from repo_security_suite.config import Settings
from repo_security_suite.inventory.types import ManifestHit, StackProfile
from repo_security_suite.normalize.finding import Category, Severity
from repo_security_suite.scanners.ioc import IocScanner
from repo_security_suite.scanners.known_bad import KnownBadStore, load_known_bad


def _seed_feed_files(settings: Settings) -> None:
    feeds = settings.cache_dir / "feeds"
    npm_dir = feeds / "osv-mal-npm"
    npm_dir.mkdir(parents=True, exist_ok=True)
    (npm_dir / "malicious.json").write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "id": "MAL-2026-0001",
                        "affected": [
                            {"name": "evilpkg", "versions": ["1.0.0"]},
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    sh_dir = feeds / "shai-hulud-detect"
    sh_dir.mkdir(parents=True, exist_ok=True)
    (sh_dir / "compromised.json").write_text(
        json.dumps(
            {"compromised": [{"package": "@scope/bad", "version": "2.3.4", "source": "list.txt"}]}
        ),
        encoding="utf-8",
    )


def test_load_known_bad(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    _seed_feed_files(settings)
    store = load_known_bad(settings)
    assert store.lookup("npm", "evilpkg", "1.0.0") == ["MAL-2026-0001"]
    assert store.lookup("npm", "evilpkg", "2.0.0") == []
    # Loose entries (Shai-Hulud) match regardless of ecosystem
    loose = store.lookup("npm", "@scope/bad", "2.3.4")
    assert loose and loose[0].startswith("shai-hulud:")


def test_ioc_scanner_detects_malicious_package(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    _seed_feed_files(settings)
    repo = tmp_path / "repo"
    repo.mkdir()
    pj = repo / "package.json"
    pj.write_text(
        json.dumps(
            {
                "name": "victim",
                "dependencies": {"evilpkg": "1.0.0", "react": "18.2.0"},
            }
        ),
        encoding="utf-8",
    )
    stack = StackProfile(
        repo_path=repo,
        hits=[ManifestHit(path=pj, ecosystem="npm", role="manifest")],
        ecosystems={"npm"},
    )
    scanner = IocScanner(load_known_bad(settings))
    findings = scanner.scan("victim", repo, stack, settings)
    crits = [f for f in findings if f.category == Category.malicious_package]
    assert len(crits) == 1
    assert crits[0].severity == Severity.critical
    assert crits[0].package == "evilpkg"


def test_ioc_file_scan_catches_domain(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path)
    settings.ensure_dirs()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text("{}", encoding="utf-8")
    bad = repo / "config.js"
    bad.write_text("const c2 = 'https://sfrclak.com/x';\n", encoding="utf-8")
    stack = StackProfile(
        repo_path=repo,
        hits=[ManifestHit(path=repo / "package.json", ecosystem="npm", role="manifest")],
        ecosystems={"npm"},
    )
    scanner = IocScanner(KnownBadStore())
    findings = scanner.scan("victim", repo, stack, settings)
    domain_hits = [f for f in findings if f.category == Category.ioc_match]
    assert domain_hits
    assert any("sfrclak.com" in f.summary for f in domain_hits)
