"""IoC scanner: matches installed package@version against the known-bad set."""

from __future__ import annotations

import json
import re
from pathlib import Path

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
from repo_security_suite.scanners.known_bad import KnownBadStore

log = get_logger(__name__)

# IoCs from the public threat-research record (URLs and IPs published in vendor blogs).
SUSPICIOUS_DOMAINS = frozenset(
    {
        "sfrclak.com",
        "axiosc2.com",
    }
)
SUSPICIOUS_IPS = frozenset(
    {
        "142.11.206.73",
    }
)
# SHA256 of WAVESHAPER setup.js dropper (Axios March 2026 incident)
SUSPICIOUS_HASHES = frozenset(
    {
        "e10b1fa84f1d6481625f741b69892780140d4e0e7769e7491e5f4d894c2e0e09",
    }
)


_PKG_VER_PEP508 = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+]+)\s*$")

_MAX_DETAIL_SOURCES = 5
_MIN_NODE_MODULES_PARTS = 2


class IocScanner:
    name = "ioc"

    def __init__(self, store: KnownBadStore) -> None:
        self.store = store

    def applies_to(self, stack: StackProfile | None) -> bool:
        return stack is not None and bool(stack.hits)

    def scan(
        self,
        repo_name: str,
        repo_path: Path,
        stack: StackProfile | None,
        settings: Settings,
    ) -> list[Finding]:
        _ = settings
        if stack is None:
            return []
        findings: list[Finding] = []
        for installed in _enumerate_installed(stack):
            ids = self.store.lookup(installed.ecosystem, installed.package, installed.version)
            if not ids:
                continue
            findings.append(
                make_finding(
                    repo=repo_name,
                    category=Category.malicious_package,
                    severity=Severity.critical,
                    ecosystem=installed.ecosystem,
                    package=installed.package,
                    version=installed.version,
                    advisory_ids=ids,
                    summary=(
                        f"installed package {installed.package}@{installed.version} matches "
                        f"a known-malicious entry"
                    ),
                    detail=(
                        f"source(s): {', '.join(ids[:_MAX_DETAIL_SOURCES])}"
                        f"{' ...' if len(ids) > _MAX_DETAIL_SOURCES else ''}"
                    ),
                    evidence_path=installed.evidence,
                    sources=[
                        FindingSource(
                            scanner=self.name,
                            advisory_id=ids[0],
                            raw={"all_ids": ids},
                        )
                    ],
                )
            )

        findings.extend(_scan_for_iocs_in_files(repo_name, repo_path, stack))
        return findings


class _Installed:
    __slots__ = ("ecosystem", "evidence", "package", "version")

    def __init__(self, ecosystem: str, package: str, version: str, evidence: Path) -> None:
        self.ecosystem = ecosystem
        self.package = package
        self.version = version
        self.evidence = evidence


def _enumerate_installed(stack: StackProfile) -> list[_Installed]:
    out: list[_Installed] = []
    for hit in stack.hits:
        if hit.ecosystem == "npm" and hit.path.name == "package.json":
            out.extend(_parse_package_json(hit.path))
        elif hit.ecosystem == "npm" and hit.path.name == "package-lock.json":
            out.extend(_parse_package_lock(hit.path))
        elif hit.ecosystem == "pypi" and hit.path.name.startswith("requirements"):
            out.extend(_parse_requirements(hit.path))
        elif hit.ecosystem == "pypi" and hit.path.name == "uv.lock":
            out.extend(_parse_uv_lock(hit.path))
        elif hit.ecosystem == "pypi" and hit.path.name == "poetry.lock":
            out.extend(_parse_poetry_lock(hit.path))
    return out


def _parse_package_json(path: Path) -> list[_Installed]:
    out: list[_Installed] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return out
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, version in deps.items():
            if isinstance(name, str) and isinstance(version, str):
                clean = version.lstrip("^~>=<")
                if clean:
                    out.append(_Installed("npm", name, clean, path))
    return out


def _parse_package_lock(path: Path) -> list[_Installed]:
    out: list[_Installed] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return out
    packages = data.get("packages")
    if isinstance(packages, dict):
        for spec_path, meta in packages.items():
            if spec_path == "":
                continue
            if not isinstance(meta, dict):
                continue
            name = meta.get("name") or _name_from_node_modules_path(spec_path)
            version = meta.get("version")
            if isinstance(name, str) and isinstance(version, str):
                out.append(_Installed("npm", name, version, path))
    return out


def _name_from_node_modules_path(spec: str) -> str | None:
    # "node_modules/@scope/pkg/node_modules/@inner/x" -> "@inner/x"
    parts = spec.split("node_modules/")
    if len(parts) < _MIN_NODE_MODULES_PARTS:
        return None
    tail = parts[-1].rstrip("/")
    if tail.startswith("@"):
        first, _, rest = tail.partition("/")
        second, _, _ = rest.partition("/")
        return f"{first}/{second}"
    return tail.split("/", 1)[0]


def _parse_requirements(path: Path) -> list[_Installed]:
    out: list[_Installed] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return out
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _PKG_VER_PEP508.match(line)
        if m:
            out.append(_Installed("pypi", m.group(1), m.group(2), path))
    return out


def _parse_uv_lock(path: Path) -> list[_Installed]:
    out: list[_Installed] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return out
    # uv.lock is TOML; we parse minimally with regex for [[package]] name/version blocks
    pkg_re = re.compile(
        r'\[\[package\]\][^\[]*?name\s*=\s*"([^"]+)"[^\[]*?version\s*=\s*"([^"]+)"',
        re.DOTALL,
    )
    for name, version in pkg_re.findall(text):
        out.append(_Installed("pypi", name, version, path))
    return out


def _parse_poetry_lock(path: Path) -> list[_Installed]:
    out: list[_Installed] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return out
    pkg_re = re.compile(
        r'\[\[package\]\][^\[]*?name\s*=\s*"([^"]+)"[^\[]*?version\s*=\s*"([^"]+)"',
        re.DOTALL,
    )
    for name, version in pkg_re.findall(text):
        out.append(_Installed("pypi", name, version, path))
    return out


_FILE_SCAN_SUFFIXES = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".py", ".yml", ".yaml", ".json", ".sh", ".ps1"}
)
_FILE_SCAN_MAX_BYTES = 512 * 1024


def _scan_for_iocs_in_files(repo: str, repo_path: Path, stack: StackProfile) -> list[Finding]:
    _ = stack
    needles_domains = SUSPICIOUS_DOMAINS | SUSPICIOUS_IPS
    needles_hashes = SUSPICIOUS_HASHES
    if not needles_domains and not needles_hashes:
        return []
    findings: list[Finding] = []
    for path in _candidate_files(repo_path.resolve()):
        findings.extend(_scan_file(repo, path, needles_domains, needles_hashes))
    return findings


def _candidate_files(base: Path) -> list[Path]:
    skip_segments = ("node_modules", ".git", ".venv", "venv")
    candidates: list[Path] = []
    for path in base.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix.lower() not in _FILE_SCAN_SUFFIXES:
            continue
        if any(seg in path.parts for seg in skip_segments):
            continue
        try:
            if path.stat().st_size > _FILE_SCAN_MAX_BYTES:
                continue
        except OSError:
            continue
        candidates.append(path)
    return candidates


def _scan_file(
    repo: str,
    path: Path,
    needles_domains: frozenset[str],
    needles_hashes: frozenset[str],
) -> list[Finding]:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    findings: list[Finding] = []
    lowered = text.lower()
    for needle in needles_domains:
        if needle in lowered:
            findings.append(
                make_finding(
                    repo=repo,
                    category=Category.ioc_match,
                    severity=Severity.critical,
                    summary=f"file references published IoC '{needle}'",
                    detail=f"matched in {path.name}",
                    evidence_path=path,
                    sources=[FindingSource(scanner="ioc", raw={"needle": needle})],
                )
            )
    for h in needles_hashes:
        if h in text:
            findings.append(
                make_finding(
                    repo=repo,
                    category=Category.ioc_match,
                    severity=Severity.critical,
                    summary=f"file contains published malicious SHA256 '{h[:16]}...'",
                    detail=f"matched in {path.name}",
                    evidence_path=path,
                    sources=[FindingSource(scanner="ioc", raw={"sha256": h})],
                )
            )
    return findings
