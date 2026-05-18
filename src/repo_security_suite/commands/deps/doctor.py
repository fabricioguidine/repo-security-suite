from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Literal

import httpx
from rich.table import Table

from repo_security_suite.config import Settings
from repo_security_suite.logging_ import console, get_logger

log = get_logger(__name__)

Status = Literal["ok", "warn", "fail"]

_HTTP_ERROR_THRESHOLD = 400


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    detail: str


def _git_check() -> Check:
    git = shutil.which("git")
    if git is None:
        return Check("git", "fail", "not found on PATH")
    try:
        out = subprocess.run(
            [git, "--version"], capture_output=True, text=True, check=True, timeout=10
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        return Check("git", "fail", f"git --version failed: {exc}")
    return Check("git", "ok", out.stdout.strip())


def _osv_scanner_check(settings: Settings) -> Check:
    candidates = [
        settings.bin_dir / "osv-scanner.exe",
        settings.bin_dir / "osv-scanner",
    ]
    for path in candidates:
        if path.exists():
            return Check("osv-scanner", "ok", f"local: {path}")
    on_path = shutil.which("osv-scanner")
    if on_path:
        return Check("osv-scanner", "ok", f"on PATH: {on_path}")
    return Check(
        "osv-scanner",
        "warn",
        f"missing - will be auto-downloaded to {settings.bin_dir} on first scan",
    )


def _token_check(settings: Settings) -> Check:
    if settings.github_token:
        return Check("GITHUB_TOKEN", "ok", "set (raises API rate limit to 5000/h)")
    return Check(
        "GITHUB_TOKEN",
        "warn",
        "unset - public scan still works but limited to 60 API req/h",
    )


def _feed_reachability_check() -> Check:
    targets = {
        "OSV.dev": "https://api.osv.dev/v1/vulns/GHSA-jr5f-v2jv-69x6",
        "GitHub API": "https://api.github.com/zen",
        "raw.githubusercontent.com": (
            "https://raw.githubusercontent.com/Cobenian/shai-hulud-detect/main/README.md"
        ),
    }
    failures: list[str] = []
    with httpx.Client(timeout=8.0, follow_redirects=True) as client:
        for label, url in targets.items():
            try:
                resp = client.get(url)
                if resp.status_code >= _HTTP_ERROR_THRESHOLD:
                    failures.append(f"{label} -> HTTP {resp.status_code}")
            except httpx.HTTPError as exc:
                failures.append(f"{label} -> {type(exc).__name__}")
    if failures:
        return Check("feed reachability", "warn", "; ".join(failures))
    return Check("feed reachability", "ok", f"{len(targets)}/{len(targets)} endpoints reachable")


def _dirs_check(settings: Settings) -> Check:
    settings.ensure_dirs()
    detail = (
        f"cache={settings.cache_dir.name} "
        f"reports={settings.reports_dir.name} "
        f"bin={settings.bin_dir.name}"
    )
    return Check("directories", "ok", detail)


def run(settings: Settings) -> int:
    checks = [
        _git_check(),
        _osv_scanner_check(settings),
        _token_check(settings),
        _dirs_check(settings),
        _feed_reachability_check(),
    ]

    table = Table(title="rss deps doctor", show_lines=False)
    table.add_column("check", style="bold")
    table.add_column("status")
    table.add_column("detail", overflow="fold")

    style_map = {"ok": "green", "warn": "yellow", "fail": "red"}
    glyph_map = {"ok": "OK", "warn": "WARN", "fail": "FAIL"}
    for c in checks:
        table.add_row(c.name, f"[{style_map[c.status]}]{glyph_map[c.status]}[/]", c.detail)

    console().print(table)

    if any(c.status == "fail" for c in checks):
        return 1
    return 0
