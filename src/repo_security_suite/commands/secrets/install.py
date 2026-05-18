from __future__ import annotations

import shutil
import subprocess

from repo_security_suite.config import Settings
from repo_security_suite.logging_ import console, get_logger

log = get_logger(__name__)

_SCRIPT = "scripts/install-tools.ps1"


def run(settings: Settings) -> int:
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if pwsh is None:
        console().print("[red]neither pwsh nor powershell found on PATH[/red]")
        return 2

    script = settings.project_root / _SCRIPT
    if not script.exists():
        console().print(f"[red]install script missing at {script}[/red]")
        return 2

    log.info("running %s via %s", script, pwsh)
    result = subprocess.run(
        [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        check=False,
    )
    return result.returncode
