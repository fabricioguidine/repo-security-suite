"""Audits package install/build hooks for suspicious commands."""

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

log = get_logger(__name__)

SUSPICIOUS_TOKENS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bcurl\b"), "uses curl"),
    (re.compile(r"\bwget\b"), "uses wget"),
    (re.compile(r"\beval\b"), "uses eval"),
    (re.compile(r"\bbase64\b"), "decodes base64 payload"),
    (re.compile(r"node\s+-e\b"), "inline node -e payload"),
    (re.compile(r"python\s+-c\b"), "inline python -c payload"),
    (re.compile(r"\bsh\s+-c\b"), "inline sh -c payload"),
    (re.compile(r"powershell\s+-(enc|encodedcommand)\b", re.IGNORECASE), "encoded PowerShell"),
    (re.compile(r"https?://[^\s\"']+\.(sh|ps1|exe|bat|py|js)\b"), "downloads remote executable"),
    (re.compile(r"\bsetup\.mjs\b"), "Bun-runtime setup.mjs loader pattern (SAP CAP-JS IoC)"),
)

INSTALL_HOOK_FIELDS = (
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "preprepare",
    "postprepare",
)


class InstallHooksScanner:
    name = "install-hooks"

    def applies_to(self, stack: StackProfile | None) -> bool:
        if stack is None:
            return False
        return any(eco in stack.ecosystems for eco in ("npm", "pypi", "cargo"))

    def scan(
        self,
        repo_name: str,
        repo_path: Path,
        stack: StackProfile | None,
        settings: Settings,
    ) -> list[Finding]:
        _ = settings, repo_path
        if stack is None:
            return []
        out: list[Finding] = []
        for hit in stack.hits:
            if hit.path.name == "package.json":
                out.extend(_scan_package_json(repo_name, hit.path))
            elif hit.path.name == "setup.py":
                out.extend(_scan_setup_py(repo_name, hit.path))
            elif hit.path.name == "pyproject.toml":
                out.extend(_scan_pyproject(repo_name, hit.path))
            elif hit.path.name == "Cargo.toml":
                out.extend(_scan_cargo_toml(repo_name, hit.path))
            elif hit.path.name == ".npmrc":
                out.extend(_scan_npmrc(repo_name, hit.path))
        return out


def _scan_text(text: str) -> list[str]:
    reasons: list[str] = []
    for pattern, reason in SUSPICIOUS_TOKENS:
        if pattern.search(text):
            reasons.append(reason)
    return reasons


def _scan_package_json(repo: str, path: Path) -> list[Finding]:
    out: list[Finding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return out
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return out
    for field in INSTALL_HOOK_FIELDS:
        value = scripts.get(field)
        if not isinstance(value, str):
            continue
        reasons = _scan_text(value)
        if not reasons:
            continue
        out.append(
            make_finding(
                repo=repo,
                category=Category.install_hook,
                severity=Severity.high,
                summary=f"package.json '{field}' script looks suspicious",
                detail=f"{', '.join(reasons)} -- script: {value[:200]}",
                evidence_path=path,
                sources=[
                    FindingSource(
                        scanner="install-hooks",
                        raw={"field": field, "script": value, "reasons": reasons},
                    )
                ],
            )
        )
    return out


_SETUP_CMDCLASS_RE = re.compile(r"cmdclass\s*=", re.IGNORECASE)


def _scan_setup_py(repo: str, path: Path) -> list[Finding]:
    out: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return out
    if not _SETUP_CMDCLASS_RE.search(text):
        return out
    reasons = _scan_text(text)
    severity = Severity.medium if not reasons else Severity.high
    out.append(
        make_finding(
            repo=repo,
            category=Category.install_hook,
            severity=severity,
            summary="setup.py overrides cmdclass (runs custom code at install time)",
            detail="; ".join(reasons) if reasons else "no suspicious tokens but worth review",
            evidence_path=path,
            sources=[FindingSource(scanner="install-hooks", raw={"reasons": reasons})],
        )
    )
    return out


def _scan_pyproject(repo: str, path: Path) -> list[Finding]:
    out: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return out
    if "[tool.poetry.scripts]" not in text and "[project.scripts]" not in text:
        return out
    reasons = _scan_text(text)
    if not reasons:
        return out
    out.append(
        make_finding(
            repo=repo,
            category=Category.install_hook,
            severity=Severity.medium,
            summary="pyproject.toml scripts table contains suspicious tokens",
            detail="; ".join(reasons),
            evidence_path=path,
            sources=[FindingSource(scanner="install-hooks", raw={"reasons": reasons})],
        )
    )
    return out


_CARGO_BUILD_RE = re.compile(r"^\s*build\s*=\s*\"([^\"]+)\"", re.MULTILINE)


def _scan_cargo_toml(repo: str, path: Path) -> list[Finding]:
    out: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return out
    match = _CARGO_BUILD_RE.search(text)
    if not match:
        return out
    out.append(
        make_finding(
            repo=repo,
            category=Category.install_hook,
            severity=Severity.low,
            summary=f"Cargo.toml references custom build script '{match.group(1)}'",
            detail="custom build.rs runs arbitrary code at compile time; review its content",
            evidence_path=path,
            sources=[FindingSource(scanner="install-hooks", raw={"build_script": match.group(1)})],
        )
    )
    return out


_CUSTOM_REGISTRY_RE = re.compile(
    r"^\s*(?:registry|@[\w-]+:registry)\s*=\s*(https?://[^\s]+)",
    re.MULTILINE,
)
_OFFICIAL_REGISTRIES = (
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "registry.npm.taobao.org",
)


def _scan_npmrc(repo: str, path: Path) -> list[Finding]:
    out: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return out
    for match in _CUSTOM_REGISTRY_RE.finditer(text):
        url = match.group(1)
        if any(official in url for official in _OFFICIAL_REGISTRIES):
            continue
        out.append(
            make_finding(
                repo=repo,
                category=Category.install_hook,
                severity=Severity.medium,
                summary=f".npmrc points npm at unofficial registry '{url}'",
                detail=(
                    "custom registries can serve trojanized packages; verify this is intentional"
                ),
                evidence_path=path,
                sources=[FindingSource(scanner="install-hooks", raw={"registry": url})],
            )
        )
    return out
