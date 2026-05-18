"""End-to-end pipeline tests with synthetic compromised repos."""

from __future__ import annotations

from pathlib import Path

import pytest

from repo_security_suite.config import Settings
from repo_security_suite.engine.pipeline import build_default_scanners, scan_repo
from repo_security_suite.inventory.types import LocalCheckout, Repo
from repo_security_suite.normalize.finding import Category, Severity
from repo_security_suite.stacks.detect import detect_stack
from tests.fixtures.malicious_repos import (
    make_axios_attack_repo,
    make_clean_repo,
    make_install_hook_repo,
    make_ioc_file_repo,
    seed_known_bad_feeds,
)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    s = Settings(project_root=tmp_path)
    s.ensure_dirs()
    seed_known_bad_feeds(s.cache_dir)
    return s


def _build_repo(repo_path: Path) -> Repo:
    return Repo(
        name=repo_path.name,
        has_local=True,
        local_checkouts=[LocalCheckout(path=repo_path)],
        stack=detect_stack(repo_path),
    )


def test_axios_compromise_detected(tmp_path: Path, settings: Settings) -> None:
    repo_path = make_axios_attack_repo(tmp_path)
    repo = _build_repo(repo_path)
    scanners, _ = build_default_scanners(settings, enable_osv=False)
    findings = scan_repo(repo, scanners, settings)
    mal = [f for f in findings if f.category == Category.malicious_package]
    assert len(mal) == 1
    assert mal[0].severity == Severity.critical
    assert mal[0].package == "axios"
    assert mal[0].version == "0.30.4"
    assert "MAL-2026-AXIOS-0001" in mal[0].advisory_ids


def test_install_hook_detected(tmp_path: Path, settings: Settings) -> None:
    repo_path = make_install_hook_repo(tmp_path)
    repo = _build_repo(repo_path)
    scanners, _ = build_default_scanners(settings, enable_osv=False)
    findings = scan_repo(repo, scanners, settings)
    hooks = [f for f in findings if f.category == Category.install_hook]
    assert len(hooks) == 1
    assert hooks[0].severity == Severity.high
    assert "curl" in hooks[0].detail


def test_ioc_domain_detected(tmp_path: Path, settings: Settings) -> None:
    repo_path = make_ioc_file_repo(tmp_path)
    repo = _build_repo(repo_path)
    scanners, _ = build_default_scanners(settings, enable_osv=False)
    findings = scan_repo(repo, scanners, settings)
    iocs = [f for f in findings if f.category == Category.ioc_match]
    assert iocs
    assert any("sfrclak.com" in f.summary for f in iocs)


def test_clean_repo_yields_zero_findings(tmp_path: Path, settings: Settings) -> None:
    repo_path = make_clean_repo(tmp_path)
    repo = _build_repo(repo_path)
    scanners, _ = build_default_scanners(settings, enable_osv=False)
    findings = scan_repo(repo, scanners, settings)
    assert findings == []
