from __future__ import annotations

import os
import shutil
import subprocess

from repo_security_suite.config import Settings
from repo_security_suite.logging_ import console, get_logger

log = get_logger(__name__)

_SCRIPT = "scripts/secret-scan.ps1"


def run(
    settings: Settings,
    *,
    remote: bool,
    owned_only: bool,
    local_root: str | None,
) -> int:
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if pwsh is None:
        console().print("[red]neither pwsh nor powershell found on PATH[/red]")
        return 2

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
