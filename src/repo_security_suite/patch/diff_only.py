from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from repo_security_suite.patch.planner import PatchPlan, PatchStatus


def emit_run_diffs(out_dir: Path, plans: list[PatchPlan]) -> dict[str, Path]:
    """Write a `.patch` file per repo containing all clean-bump diffs.

    Returns a mapping repo_name -> patch path. Repos with no clean bumps are
    omitted.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    by_repo: dict[str, list[PatchPlan]] = defaultdict(list)
    for plan in plans:
        if plan.status == PatchStatus.clean_bump and plan.diff:
            by_repo[plan.repo].append(plan)

    written: dict[str, Path] = {}
    for repo_name, repo_plans in by_repo.items():
        path = out_dir / f"{repo_name}.patch"
        lines: list[str] = []
        for plan in repo_plans:
            if plan.diff is None:
                continue
            lines.append(
                f"# {plan.package}@{plan.current_version} -> {plan.target_version} "
                f"(finding {plan.finding_id})\n"
            )
            lines.append(plan.diff)
            if not plan.diff.endswith("\n"):
                lines.append("\n")
        path.write_text("".join(lines), encoding="utf-8")
        written[repo_name] = path
    return written
