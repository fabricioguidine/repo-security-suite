"""Per-repo scan orchestrator."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from breach_radar.config import Settings
from breach_radar.engine.correlate import correlate
from breach_radar.inventory.types import Repo
from breach_radar.logging_ import get_logger
from breach_radar.normalize.finding import Finding
from breach_radar.scanners.base import Scanner
from breach_radar.scanners.install_hooks import InstallHooksScanner
from breach_radar.scanners.ioc import IocScanner
from breach_radar.scanners.known_bad import KnownBadStore, load_known_bad
from breach_radar.scanners.osv_scanner import (
    OsvScannerError,
    OsvScannerWrapper,
    ensure_binary,
)
from breach_radar.stacks.detect import detect_stack

log = get_logger(__name__)


def build_default_scanners(
    settings: Settings,
    *,
    enable_osv: bool = True,
) -> tuple[list[Scanner], KnownBadStore]:
    store = load_known_bad(settings)
    scanners: list[Scanner] = [
        IocScanner(store),
        InstallHooksScanner(),
    ]
    if enable_osv:
        try:
            binary = ensure_binary(settings)
        except OsvScannerError as exc:
            log.warning("osv-scanner unavailable, skipping: %s", exc)
        else:
            scanners.append(OsvScannerWrapper(binary))
    return scanners, store


def scan_repo(
    repo: Repo,
    scanners: list[Scanner],
    settings: Settings,
) -> list[Finding]:
    primary = repo.primary_local_path
    if primary is None or not primary.exists():
        log.info("skipping %s: no local checkout", repo.name)
        return []
    stack = repo.stack or detect_stack(primary)
    findings: list[Finding] = []
    for scanner in scanners:
        if not scanner.applies_to(stack):
            log.debug("scanner %s does not apply to %s", scanner.name, repo.name)
            continue
        try:
            scanner_findings = scanner.scan(repo.name, primary, stack, settings)
        except Exception as exc:
            log.warning("scanner %s failed on %s: %s", scanner.name, repo.name, exc)
            continue
        findings.extend(scanner_findings)
    return correlate(findings)


def run_scan(
    repos: Iterable[Repo],
    scanners: list[Scanner],
    settings: Settings,
) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    for repo in repos:
        log.info("scanning %s", repo.name)
        out[repo.name] = scan_repo(repo, scanners, settings)
    return out


def run_dir() -> Path:
    return Path(datetime.now(UTC).strftime("%Y-%m-%d_%H%M%S"))
