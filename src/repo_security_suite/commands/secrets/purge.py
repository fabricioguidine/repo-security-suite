from __future__ import annotations

import shutil
import subprocess

from repo_security_suite.config import Settings
from repo_security_suite.logging_ import console, get_logger

log = get_logger(__name__)

_SCRIPT = "scripts/secret-purge.ps1"


def run(
    settings: Settings,
    *,
    repo: str,
    secret: str,
    rotated: bool,
    push: bool,
) -> int:
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if pwsh is None:
        console().print("[red]neither pwsh nor powershell found on PATH[/red]")
        return 2

    if not rotated:
        console().print(
            "[red]refusing to run without --rotated. "
            "Revoke the secret at the provider first.[/red]"
        )
        return 2

    script = settings.project_root / _SCRIPT
    if not script.exists():
        console().print(f"[red]purge script missing at {script}[/red]")
        return 2

    cmd: list[str] = [
        pwsh,
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script),
        "-Repo",
        repo,
        "-Secret",
        secret,
        "-SecretRotated",
    ]
    if push:
        cmd += ["-Push"]

    log.info("running %s via %s", script, pwsh)
    result = subprocess.run(cmd, check=False)
    return result.returncode
