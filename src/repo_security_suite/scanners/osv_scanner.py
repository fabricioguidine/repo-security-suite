"""Wraps the official Google osv-scanner binary."""

from __future__ import annotations

import json
import platform
import shutil
import stat
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx

from repo_security_suite.config import Settings
from repo_security_suite.inventory.types import StackProfile
from repo_security_suite.logging_ import get_logger
from repo_security_suite.normalize.finding import (
    Category,
    Finding,
    FindingSource,
    Severity,
    make_finding,
)

log = get_logger(__name__)


class OsvScannerError(RuntimeError):
    pass


def _binary_url(version: str) -> str:
    sys_name = sys.platform
    machine = platform.machine().lower()
    arch_map = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
    arch = arch_map.get(machine, "amd64")
    if sys_name.startswith("win"):
        platform_tag = f"windows_{arch}"
        ext = ".exe"
    elif sys_name == "darwin":
        platform_tag = f"darwin_{arch}"
        ext = ""
    else:
        platform_tag = f"linux_{arch}"
        ext = ""
    return (
        f"https://github.com/google/osv-scanner/releases/download/v{version}/"
        f"osv-scanner_{version}_{platform_tag}{ext}"
    )


def _binary_name() -> str:
    return "osv-scanner.exe" if sys.platform.startswith("win") else "osv-scanner"


def ensure_binary(settings: Settings) -> Path:
    """Resolve or download osv-scanner; returns the absolute binary path."""
    target = settings.bin_dir / _binary_name()
    if target.exists():
        return target
    on_path = shutil.which("osv-scanner")
    if on_path:
        return Path(on_path)
    url = _binary_url(settings.osv_scanner_version)
    settings.bin_dir.mkdir(parents=True, exist_ok=True)
    log.info("downloading osv-scanner from %s", url)
    try:
        with httpx.stream("GET", url, timeout=120.0, follow_redirects=True) as resp:
            resp.raise_for_status()
            tmp = target.with_suffix(target.suffix + ".part")
            with tmp.open("wb") as fh:
                for chunk in resp.iter_bytes(chunk_size=1024 * 256):
                    fh.write(chunk)
            tmp.replace(target)
    except httpx.HTTPError as exc:
        raise OsvScannerError(f"download failed: {exc}") from exc
    if not sys.platform.startswith("win"):
        target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    log.info("osv-scanner installed at %s", target)
    return target


SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.critical,
    "HIGH": Severity.high,
    "MEDIUM": Severity.medium,
    "MODERATE": Severity.medium,
    "LOW": Severity.low,
}


class OsvScannerWrapper:
    name = "osv-scanner"

    def __init__(self, binary: Path) -> None:
        self.binary = binary

    def applies_to(self, stack: StackProfile | None) -> bool:
        return stack is not None and bool(stack.ecosystems)

    def scan(
        self,
        repo_name: str,
        repo_path: Path,
        stack: StackProfile | None,
        settings: Settings,
    ) -> list[Finding]:
        _ = settings, stack
        try:
            raw = _run_osv(self.binary, repo_path)
        except OsvScannerError as exc:
            log.warning("osv-scanner failed on %s: %s", repo_name, exc)
            return []
        return list(_parse_osv_output(repo_name, raw))


def _run_osv(binary: Path, repo_path: Path) -> dict[str, Any]:
    cmd = [
        str(binary),
        "--format=json",
        "--recursive",
        str(repo_path),
    ]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
    except subprocess.TimeoutExpired as exc:
        raise OsvScannerError("osv-scanner timed out (300s)") from exc
    except FileNotFoundError as exc:
        raise OsvScannerError(f"osv-scanner binary not found: {binary}") from exc
    # osv-scanner returns non-zero when findings exist; that's not a process failure.
    if not result.stdout.strip():
        if result.returncode != 0:
            raise OsvScannerError(
                f"osv-scanner exited {result.returncode}: {result.stderr.strip()[:200]}"
            )
        return {}
    try:
        return json.loads(result.stdout)  # type: ignore[no-any-return]
    except json.JSONDecodeError as exc:
        raise OsvScannerError(f"could not parse osv-scanner JSON output: {exc}") from exc


def _parse_osv_output(repo: str, raw: dict[str, Any]) -> Iterator[Finding]:
    results = raw.get("results") or []
    if not isinstance(results, list):
        return
    for res in results:
        if not isinstance(res, dict):
            continue
        source = res.get("source") or {}
        source_path = source.get("path") if isinstance(source, dict) else None
        ecosystem_from_source = (source.get("type") if isinstance(source, dict) else None) or None
        packages = res.get("packages") or []
        if not isinstance(packages, list):
            continue
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            pkg_info = pkg.get("package") or {}
            name = pkg_info.get("name")
            version = pkg_info.get("version")
            ecosystem = (pkg_info.get("ecosystem") or ecosystem_from_source or "").lower() or None
            vulns = pkg.get("vulnerabilities") or []
            if not isinstance(vulns, list):
                continue
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                advisory_id = str(v.get("id") or "")
                aliases_raw = v.get("aliases") or []
                aliases = [a for a in aliases_raw if isinstance(a, str)]
                severity = _derive_severity(v, advisory_id)
                summary = v.get("summary") or v.get("details", "")[:200] or advisory_id
                yield make_finding(
                    repo=repo,
                    category=(
                        Category.malicious_package
                        if advisory_id.startswith("MAL-")
                        else Category.vuln
                    ),
                    severity=severity,
                    ecosystem=ecosystem,
                    package=name if isinstance(name, str) else None,
                    version=version if isinstance(version, str) else None,
                    advisory_ids=[advisory_id, *aliases] if advisory_id else aliases,
                    summary=summary,
                    detail=(v.get("details") or "")[:600],
                    evidence_path=Path(source_path) if isinstance(source_path, str) else None,
                    sources=[
                        FindingSource(
                            scanner="osv-scanner",
                            advisory_id=advisory_id or None,
                            raw={"severity": v.get("severity")},
                        )
                    ],
                )


def _derive_severity(vuln: dict[str, Any], advisory_id: str) -> Severity:
    if advisory_id.startswith("MAL-"):
        return Severity.critical
    severity_field = vuln.get("severity")
    if isinstance(severity_field, list) and severity_field:
        first = severity_field[0]
        if isinstance(first, dict):
            score = first.get("score") or ""
            mapped = SEVERITY_MAP.get(score.upper())
            if mapped:
                return mapped
    db_specific = vuln.get("database_specific")
    if isinstance(db_specific, dict):
        cvss = db_specific.get("severity")
        if isinstance(cvss, str):
            mapped = SEVERITY_MAP.get(cvss.upper())
            if mapped:
                return mapped
    return Severity.medium
