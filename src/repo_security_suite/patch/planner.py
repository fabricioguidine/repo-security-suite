"""Builds PatchPlan objects from Finding objects."""

from __future__ import annotations

import difflib
import re
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from repo_security_suite.logging_ import get_logger
from repo_security_suite.normalize.finding import Finding

ManifestRewriter = Callable[[str, str, str, str], str | None]

log = get_logger(__name__)


class PatchStatus(StrEnum):
    clean_bump = "clean_bump"
    bump_range_widening = "bump_range_widening"
    manual_review = "manual_review"
    unsupported_lockfile = "unsupported_lockfile"
    no_fix_known = "no_fix_known"


class PatchPlan(BaseModel):
    finding_id: str
    repo: str
    ecosystem: str | None = None
    package: str | None = None
    current_version: str | None = None
    target_version: str | None = None
    manifest_path: Path | None = None
    status: PatchStatus
    notes: str = ""
    diff: str | None = None
    sources: list[str] = Field(default_factory=list)


def plan_all(findings: list[Finding]) -> list[PatchPlan]:
    return [plan_one(f) for f in findings]


def plan_one(finding: Finding) -> PatchPlan:
    def _plan(
        status: PatchStatus,
        notes: str,
        *,
        target: str | None = None,
        manifest: Path | None = None,
        diff: str | None = None,
    ) -> PatchPlan:
        return PatchPlan(
            finding_id=finding.id,
            repo=finding.repo,
            ecosystem=finding.ecosystem,
            package=finding.package,
            current_version=finding.version,
            target_version=target,
            manifest_path=manifest,
            status=status,
            notes=notes,
            diff=diff,
        )

    if finding.package is None or finding.version is None:
        return _plan(
            PatchStatus.manual_review,
            "no package/version on finding; manual review required",
        )
    target = finding.fix_target or _derive_fix_target(finding)
    manifest = finding.evidence_path
    if target is None:
        return _plan(
            PatchStatus.no_fix_known,
            "no fix version published; track upstream advisory and revisit later",
            manifest=manifest,
        )
    if manifest is None or not manifest.exists():
        return _plan(
            PatchStatus.manual_review,
            f"no manifest path recorded; bump {finding.package} to {target} manually",
            target=target,
        )
    if _is_lockfile(manifest):
        return _plan(
            PatchStatus.unsupported_lockfile,
            (
                f"finding evidence is a lockfile ({manifest.name}); "
                "v1 does not rewrite lockfiles. Run the package manager update manually."
            ),
            target=target,
            manifest=manifest,
        )
    rewriter = _REWRITERS_BY_MANIFEST.get(manifest.name)
    if rewriter is None:
        return _plan(
            PatchStatus.manual_review,
            f"no rewriter for manifest type {manifest.name}",
            target=target,
            manifest=manifest,
        )
    diff = _make_diff(manifest, finding.package, finding.version, target, rewriter)
    if diff is None:
        return _plan(
            PatchStatus.manual_review,
            (
                f"could not rewrite {manifest.name} for {finding.package}: "
                "version pin not found in the expected form"
            ),
            target=target,
            manifest=manifest,
        )
    return _plan(
        PatchStatus.clean_bump,
        f"single-line bump in {manifest.name}",
        target=target,
        manifest=manifest,
        diff=diff,
    )


def _derive_fix_target(finding: Finding) -> str | None:
    for source in finding.sources:
        raw = source.raw if isinstance(source.raw, dict) else {}
        target = _scan_raw_for_fix(raw)
        if target:
            return target
    return None


def _scan_raw_for_fix(raw: dict[str, Any]) -> str | None:
    affected = raw.get("affected")
    if isinstance(affected, list):
        for aff in affected:
            if not isinstance(aff, dict):
                continue
            ranges = aff.get("ranges") or []
            if not isinstance(ranges, list):
                continue
            for r in ranges:
                if not isinstance(r, dict):
                    continue
                events = r.get("events") or []
                if not isinstance(events, list):
                    continue
                for evt in events:
                    if not isinstance(evt, dict):
                        continue
                    fixed = evt.get("fixed")
                    if isinstance(fixed, str):
                        return fixed
    return None


_LOCKFILES = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
        "Cargo.lock",
        "go.sum",
        "Gemfile.lock",
        "composer.lock",
        "packages.lock.json",
        "gradle.lockfile",
    }
)


def _is_lockfile(path: Path) -> bool:
    return path.name in _LOCKFILES


def _make_diff(
    manifest: Path,
    package: str,
    old_version: str,
    new_version: str,
    rewriter: ManifestRewriter,
) -> str | None:
    try:
        original = manifest.read_text(encoding="utf-8")
    except OSError:
        return None
    patched = rewriter(original, package, old_version, new_version)
    if patched is None or patched == original:
        return None
    diff_iter = difflib.unified_diff(
        original.splitlines(keepends=True),
        patched.splitlines(keepends=True),
        fromfile=f"a/{manifest.name}",
        tofile=f"b/{manifest.name}",
        lineterm="",
    )
    return "".join(diff_iter)


def _rewrite_requirements(text: str, package: str, old: str, new: str) -> str | None:
    pattern = re.compile(rf"(?m)^(\s*){re.escape(package)}(\s*==\s*){re.escape(old)}(\s*(?:#.*)?)$")
    rewritten, count = pattern.subn(rf"\g<1>{package}\g<2>{new}\g<3>", text)
    if count == 0:
        return None
    return str(rewritten)


def _rewrite_package_json(text: str, package: str, old: str, new: str) -> str | None:
    # Match: "pkg": "^old" / "~old" / "old" inside JSON value
    pattern = re.compile(
        rf'("{re.escape(package)}"\s*:\s*")(?P<prefix>[~^>=<]*){re.escape(old)}(")'
    )
    rewritten, count = pattern.subn(rf"\g<1>\g<prefix>{new}\g<3>", text)
    if count == 0:
        return None
    return str(rewritten)


def _rewrite_pyproject(text: str, package: str, old: str, new: str) -> str | None:
    # Handle PEP-621 dependencies = [...] and Poetry tables; conservative substitution.
    line_pattern = re.compile(
        rf'(?m)^(\s*[\'"]?){re.escape(package)}'
        rf'(\s*(?:==|>=)?\s*){re.escape(old)}([\'"]?\s*,?\s*)$'
    )
    rewritten, count = line_pattern.subn(rf"\g<1>{package}\g<2>{new}\g<3>", text)
    if count > 0:
        return str(rewritten)
    return None


_REWRITERS_BY_MANIFEST: dict[str, ManifestRewriter] = {
    "requirements.txt": _rewrite_requirements,
    "package.json": _rewrite_package_json,
    "pyproject.toml": _rewrite_pyproject,
}


_ = Any  # imported for future use; mypy-safe
