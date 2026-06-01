"""Portable, dependency-free secret scanner.

Used as the cross-platform engine for ``rss secrets scan`` when the gitleaks
binary is unavailable (Linux/macOS/Windows without a local gitleaks install).
Walks a directory tree, applies a curated set of high-confidence regexes, and
returns redacted findings. No git history, no network, no external binaries.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

# Directories and file types that never contain real, scannable secrets or are
# too large/binary to be worth reading.
_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "out",
        ".cache",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_SKIP_SUFFIXES = frozenset(
    {
        ".min.js",
        ".min.css",
        ".lock",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".pdf",
        ".zip",
        ".gz",
        ".whl",
        ".so",
        ".dll",
        ".exe",
    }
)
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_LINE_LEN = 4096
_MIN_REDACT_LEN = 8


@dataclass(frozen=True)
class Rule:
    rule_id: str
    description: str
    pattern: re.Pattern[str]


# High-confidence rules. Each capturing group (if present) marks the sensitive
# span that gets redacted in the report; otherwise the whole match is redacted.
_RULES: tuple[Rule, ...] = (
    Rule(
        "aws-access-key-id",
        "AWS Access Key ID",
        re.compile(r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z0-9]{16})\b"),
    ),
    Rule(
        "aws-secret-access-key",
        "AWS Secret Access Key",
        re.compile(r"(?i)aws_?secret_?access_?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"),
    ),
    Rule(
        "github-pat",
        "GitHub Personal Access Token",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,255})\b"),
    ),
    Rule(
        "private-key",
        "PEM private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    Rule(
        "slack-token",
        "Slack token",
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    ),
    Rule(
        "stripe-secret-key",
        "Stripe secret key",
        re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{16,})\b"),
    ),
    Rule(
        "google-api-key",
        "Google API key",
        re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
    ),
    Rule(
        "generic-assigned-secret",
        "Generic high-entropy secret assignment",
        re.compile(
            r"(?i)(?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*"
            r"['\"]([A-Za-z0-9_\-/+=]{20,})['\"]"
        ),
    ),
)

# Values that look like secrets but are documented placeholders. Mirrors the
# allowlist philosophy in .gitleaks.toml so the native engine agrees with it.
_ALLOWLIST = re.compile(
    r"(?i)(?:your|my|fake|sample|dummy|placeholder|example|test|demo|changeme|xxxx+|"
    r"\.\.\.|<[^>]+>)"
)


@dataclass(frozen=True)
class SecretFinding:
    rule_id: str
    description: str
    path: Path
    line: int
    redacted: str

    def as_dict(self, root: Path) -> dict[str, object]:
        try:
            rel = self.path.relative_to(root).as_posix()
        except ValueError:
            rel = self.path.as_posix()
        return {
            "rule_id": self.rule_id,
            "description": self.description,
            "file": rel,
            "line": self.line,
            "redacted": self.redacted,
        }


@dataclass
class SecretScanReport:
    root: Path
    findings: list[SecretFinding] = field(default_factory=list)
    files_scanned: int = 0

    @property
    def total(self) -> int:
        return len(self.findings)

    def as_dict(self) -> dict[str, object]:
        return {
            "root": self.root.as_posix(),
            "files_scanned": self.files_scanned,
            "total": self.total,
            "findings": [f.as_dict(self.root) for f in self.findings],
        }


def _redact(value: str) -> str:
    if len(value) <= _MIN_REDACT_LEN:
        return "*" * len(value)
    return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"


def _should_skip_file(path: Path) -> bool:
    name = path.name.lower()
    return any(name.endswith(suffix) for suffix in _SKIP_SUFFIXES)


def _iter_files(root: Path) -> Iterator[Path]:
    for path in sorted(root.rglob("*")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file() or _should_skip_file(path):
            continue
        yield path


def _scan_text(path: Path, text: str) -> Iterator[SecretFinding]:
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > _MAX_LINE_LEN:
            continue
        for rule in _RULES:
            match = rule.pattern.search(line)
            if match is None:
                continue
            captured = match.group(match.lastindex) if match.lastindex else match.group(0)
            if _ALLOWLIST.search(captured):
                continue
            yield SecretFinding(
                rule_id=rule.rule_id,
                description=rule.description,
                path=path,
                line=lineno,
                redacted=_redact(captured),
            )


def scan_path(root: Path) -> SecretScanReport:
    """Recursively scan ``root`` for leaked secrets. Hermetic and OS-agnostic."""
    report = SecretScanReport(root=root)
    for path in _iter_files(root):
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        report.files_scanned += 1
        report.findings.extend(_scan_text(path, text))
    return report
