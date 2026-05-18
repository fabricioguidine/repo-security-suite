from __future__ import annotations

import hashlib
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, Field


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


SEVERITY_ORDER: dict[str, int] = {
    Severity.critical: 4,
    Severity.high: 3,
    Severity.medium: 2,
    Severity.low: 1,
    Severity.info: 0,
}


class FixStatus(StrEnum):
    clean_bump = "clean_bump"
    bump_range_widening = "bump_range_widening"
    manual_review = "manual_review"
    unsupported_lockfile = "unsupported_lockfile"
    none_known = "none_known"


class Category(StrEnum):
    vuln = "vuln"
    malicious_package = "malicious-package"
    install_hook = "install-hook"
    ioc_match = "ioc-match"
    integrity = "integrity"
    typosquat = "typosquat"
    suspicious_workflow = "suspicious-workflow"


class FindingSource(BaseModel):
    scanner: str
    advisory_id: str | None = None
    raw: dict[str, object] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str
    category: Category
    severity: Severity
    repo: str
    ecosystem: str | None = None
    package: str | None = None
    version: str | None = None
    advisory_ids: list[str] = Field(default_factory=list)
    summary: str
    detail: str = ""
    evidence_path: Path | None = None
    fix_target: str | None = None
    fix_status: FixStatus = FixStatus.none_known
    sources: list[FindingSource] = Field(default_factory=list)


def make_finding(
    *,
    repo: str,
    category: Category,
    severity: Severity,
    summary: str,
    ecosystem: str | None = None,
    package: str | None = None,
    version: str | None = None,
    advisory_ids: list[str] | None = None,
    detail: str = "",
    evidence_path: Path | None = None,
    fix_target: str | None = None,
    fix_status: FixStatus = FixStatus.none_known,
    sources: list[FindingSource] | None = None,
) -> Finding:
    advisory_ids = sorted(set(advisory_ids or []))
    key = "|".join(
        [
            category.value,
            repo,
            ecosystem or "",
            package or "",
            version or "",
            ",".join(advisory_ids),
            (str(evidence_path) if evidence_path else ""),
        ]
    )
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return Finding(
        id=f"{category.value}-{digest}",
        category=category,
        severity=severity,
        repo=repo,
        ecosystem=ecosystem,
        package=package,
        version=version,
        advisory_ids=advisory_ids,
        summary=summary,
        detail=detail,
        evidence_path=evidence_path,
        fix_target=fix_target,
        fix_status=fix_status,
        sources=sources or [],
    )
