"""Deduplicate and merge findings from multiple scanners."""

from __future__ import annotations

from collections import defaultdict

from repo_security_suite.normalize.finding import SEVERITY_ORDER, Finding, FindingSource


def correlate(findings: list[Finding]) -> list[Finding]:
    """Merge findings that point at the same package@version+advisory."""
    grouped: dict[str, list[Finding]] = defaultdict(list)
    standalone: list[Finding] = []
    for f in findings:
        if f.advisory_ids and f.package and f.version:
            key = f"{f.repo}|{f.ecosystem or ''}|{f.package}|{f.version}|{f.advisory_ids[0]}"
            grouped[key].append(f)
        else:
            standalone.append(f)

    merged: list[Finding] = []
    for items in grouped.values():
        if len(items) == 1:
            merged.append(items[0])
            continue
        merged.append(_merge(items))
    merged.extend(standalone)
    merged.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.repo, f.package or "", f.id))
    return merged


def _merge(items: list[Finding]) -> Finding:
    primary = max(items, key=lambda f: SEVERITY_ORDER[f.severity])
    sources: list[FindingSource] = []
    advisory_ids: set[str] = set()
    for f in items:
        sources.extend(f.sources)
        advisory_ids.update(f.advisory_ids)
    primary = primary.model_copy(
        update={
            "sources": sources,
            "advisory_ids": sorted(advisory_ids),
            "detail": " | ".join(sorted({f.detail for f in items if f.detail}))[:1000],
        }
    )
    return primary
