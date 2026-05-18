from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from repo_security_suite.logging_ import get_logger

log = get_logger(__name__)


class CloneError(RuntimeError):
    pass


def _git() -> str:
    git = shutil.which("git")
    if not git:
        raise CloneError("git not on PATH")
    return git


def ensure_shallow_clone(clone_url: str, dest: Path, default_branch: str | None = None) -> Path:
    """Clone (or refresh) a shallow copy at *dest*.

    Used by the scan phase. Phase-2 callers may rely on this lazily.
    """
    dest = dest.resolve()
    if dest.exists() and (dest / ".git").exists():
        _refresh_existing(dest, default_branch)
        return dest

    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = [_git(), "clone", "--depth", "1", "--single-branch"]
    if default_branch:
        cmd += ["--branch", default_branch]
    cmd += [clone_url, str(dest)]
    log.info("cloning %s -> %s", clone_url, dest)
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=120)
    except subprocess.CalledProcessError as exc:
        raise CloneError(f"git clone failed: {exc.stderr.strip()[:300]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise CloneError(f"git clone timed out after 120s for {clone_url}") from exc
    return dest


def _refresh_existing(dest: Path, default_branch: str | None) -> None:
    branch = default_branch or "HEAD"
    fetch_cmd = [_git(), "-C", str(dest), "fetch", "--depth", "1", "origin", branch]
    try:
        subprocess.run(fetch_cmd, check=True, capture_output=True, text=True, timeout=60)
        reset_cmd = [_git(), "-C", str(dest), "reset", "--hard", f"origin/{branch}"]
        subprocess.run(reset_cmd, check=True, capture_output=True, text=True, timeout=30)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        log.warning("refresh failed for %s: %s", dest, exc)
