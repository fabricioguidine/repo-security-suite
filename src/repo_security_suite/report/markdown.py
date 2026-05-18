from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from repo_security_suite.normalize.finding import SEVERITY_ORDER, Finding, Severity

_MAX_ADVISORY_IDS_IN_TABLE = 3

_SEVERITY_LABEL = {
    Severity.critical: "Critical",
    Severity.high: "High",
    Severity.medium: "Medium",
    Severity.low: "Low",
    Severity.info: "Info",
}


def write_run_markdown(
    out_dir: Path,
    *,
    github_user: str,
    results: dict[str, list[Finding]],
    generated_at: datetime | None = None,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    timestamp = generated_at or datetime.now(UTC)

    lines: list[str] = []
    lines.append(f"# rss deps report — {out_dir.name}")
    lines.append("")
    lines.append(f"- **User:** `{github_user}`")
    lines.append(f"- **Generated:** {timestamp.isoformat()}")
    lines.append(f"- **Repos scanned:** {len(results)}")
    total = sum(len(v) for v in results.values())
    lines.append(f"- **Total findings:** {total}")
    lines.append("")

    sev_counts = _severity_counts(results)
    lines.append("## Severity totals")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|------:|")
    for sev in (Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info):
        lines.append(f"| {_SEVERITY_LABEL[sev]} | {sev_counts.get(sev, 0)} |")
    lines.append("")

    lines.append("## Per-repo summary")
    lines.append("")
    lines.append("| Repo | Findings | Max severity |")
    lines.append("|------|---------:|--------------|")
    for name in sorted(results):
        findings = results[name]
        max_sev = _max_severity_label(findings)
        lines.append(f"| [{name}](#{_anchor(name)}) | {len(findings)} | {max_sev} |")
    lines.append("")

    for name in sorted(results):
        findings = results[name]
        lines.append(f"## {name}")
        lines.append("")
        if not findings:
            lines.append("_No findings._")
            lines.append("")
            continue
        lines.extend(_render_findings_table(findings))
        lines.append("")

    target = out_dir / "report.md"
    target.write_text("\n".join(lines), encoding="utf-8")
    return target


def write_repo_markdown(
    out_dir: Path,
    repo_name: str,
    findings: list[Finding],
    *,
    generated_at: datetime | None = None,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    lines.append(f"# {repo_name}")
    lines.append("")
    timestamp = (generated_at or datetime.now(UTC)).isoformat()
    lines.append(f"_Generated: {timestamp}_")
    lines.append("")
    if not findings:
        lines.append("**No findings.** This repo passed all scanners.")
    else:
        lines.append(f"**Total findings:** {len(findings)}")
        lines.append("")
        lines.extend(_render_findings_table(findings))
        lines.append("")
        lines.append("## Finding details")
        lines.append("")
        for f in findings:
            lines.extend(_render_finding_detail(f))
    target = out_dir / f"{repo_name}.md"
    target.write_text("\n".join(lines), encoding="utf-8")
    return target


def _severity_counts(results: dict[str, list[Finding]]) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for findings in results.values():
        for f in findings:
            out[f.severity] += 1
    return out


def _max_severity_label(findings: list[Finding]) -> str:
    if not findings:
        return "—"
    sev = max(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity
    return _SEVERITY_LABEL.get(Severity(sev), sev)


def _render_findings_table(findings: list[Finding]) -> list[str]:
    sorted_findings = sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.category, f.package or ""),
    )
    out: list[str] = []
    out.append("| Severity | Category | Package | Version | Advisory | Summary |")
    out.append("|----------|----------|---------|---------|----------|---------|")
    for f in sorted_findings:
        advisory = ", ".join(f.advisory_ids[:_MAX_ADVISORY_IDS_IN_TABLE])
        if len(f.advisory_ids) > _MAX_ADVISORY_IDS_IN_TABLE:
            advisory += " ..."
        out.append(
            "| {sev} | {cat} | {pkg} | {ver} | {adv} | {sum} |".format(
                sev=_SEVERITY_LABEL.get(Severity(f.severity), f.severity),
                cat=f.category,
                pkg=_md_escape(f.package or "—"),
                ver=_md_escape(f.version or "—"),
                adv=_md_escape(advisory or "—"),
                sum=_md_escape(f.summary)[:140],
            )
        )
    return out


def _render_finding_detail(f: Finding) -> list[str]:
    out: list[str] = []
    title = f"{_SEVERITY_LABEL.get(Severity(f.severity), f.severity)} — {f.summary[:120]}"
    out.append(f"### {title}")
    out.append("")
    out.append(f"- **ID:** `{f.id}`")
    out.append(f"- **Category:** `{f.category}`")
    if f.ecosystem:
        out.append(f"- **Ecosystem:** `{f.ecosystem}`")
    if f.package:
        out.append(f"- **Package:** `{f.package}@{f.version or '?'}`")
    if f.advisory_ids:
        out.append(f"- **Advisories:** {', '.join(f'`{a}`' for a in f.advisory_ids)}")
    if f.evidence_path:
        out.append(f"- **Evidence:** `{f.evidence_path}`")
    if f.fix_target:
        out.append(f"- **Suggested fix:** bump to `{f.fix_target}` ({f.fix_status})")
    if f.sources:
        scanners = sorted({s.scanner for s in f.sources})
        out.append(f"- **Detected by:** {', '.join(f'`{s}`' for s in scanners)}")
    if f.detail:
        out.append("")
        out.append("```")
        out.append(f.detail[:1200])
        out.append("```")
    out.append("")
    return out


def _anchor(text: str) -> str:
    return text.lower().replace(" ", "-").replace(".", "")


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()
