from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from repo_security_suite.config import Settings
from repo_security_suite.logging_ import console, get_logger
from repo_security_suite.scanners.secret_patterns import SecretScanReport, scan_path

log = get_logger(__name__)

_SCRIPT = "scripts/secret-scan.ps1"


def _gitleaks_binary(settings: Settings) -> Path | None:
    name = "gitleaks.exe" if os.name == "nt" else "gitleaks"
    local = settings.bin_dir / name
    if local.exists():
        return local
    on_path = shutil.which("gitleaks")
    return Path(on_path) if on_path else None


def _powershell() -> str | None:
    return shutil.which("pwsh") or shutil.which("powershell")


def _local_scan_roots(settings: Settings, local_root: str | None) -> list[Path]:
    if local_root:
        return [Path(local_root)]
    return [r for r in settings.local_roots if r.exists()]


def _render_native(report: SecretScanReport, report_path: Path) -> None:
    console().print(f"\n[bold]secret scan[/bold] · {report.root}")
    console().print(f"  files scanned: {report.files_scanned}")
    if report.total == 0:
        console().print("  [green]no secrets found[/green]")
    else:
        console().print(f"  [yellow]{report.total} potential secret(s)[/yellow]")
        for f in report.findings:
            rel = f.as_dict(report.root)["file"]
            console().print(f"    [red]{f.rule_id}[/red] {rel}:{f.line} → {f.redacted}")
    console().print(f"[dim]report written to[/dim] [bold]{report_path}[/bold]")


def _run_native(settings: Settings, local_root: str | None) -> int:
    roots = _local_scan_roots(settings, local_root)
    if not roots:
        console().print("[yellow]no local repo roots found; pass --local-root <path>[/yellow]")
        return 0
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    found = 0
    for root in roots:
        report = scan_path(root)
        found += report.total
        report_path = settings.reports_dir / f"secrets-{root.name}.json"
        report_path.write_text(json.dumps(report.as_dict(), indent=2), encoding="utf-8")
        _render_native(report, report_path)
    return 1 if found else 0


def _run_gitleaks(
    settings: Settings,
    pwsh: str,
    *,
    remote: bool,
    owned_only: bool,
    local_root: str | None,
) -> int:
    script = settings.project_root / _SCRIPT
    if not script.exists():
        console().print(f"[red]scan script missing at {script}[/red]")
        return 2

    cmd: list[str] = [
        pwsh,
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script),
    ]
    if local_root:
        cmd += ["-LocalRoot", local_root]
    if remote:
        cmd += ["-Remote"]
    if owned_only:
        cmd += ["-OwnedOnly"]

    env = os.environ.copy()
    if settings.github_token and "GITHUB_TOKEN" not in env:
        env["GITHUB_TOKEN"] = settings.github_token

    log.info("running %s via %s", script, pwsh)
    result = subprocess.run(cmd, check=False, env=env)
    return result.returncode


def run(
    settings: Settings,
    *,
    remote: bool,
    owned_only: bool,
    local_root: str | None,
    native: bool = False,
) -> int:
    pwsh = _powershell()
    gitleaks = _gitleaks_binary(settings)

    if native or pwsh is None or gitleaks is None:
        if remote:
            console().print(
                "[yellow]--remote is only supported by the gitleaks backend; "
                "scanning local roots only[/yellow]"
            )
        log.info("using portable native secret scanner")
        return _run_native(settings, local_root)

    return _run_gitleaks(
        settings,
        pwsh,
        remote=remote,
        owned_only=owned_only,
        local_root=local_root,
    )
