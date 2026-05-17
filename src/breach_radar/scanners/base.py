from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from breach_radar.config import Settings
from breach_radar.inventory.types import StackProfile
from breach_radar.normalize.finding import Finding


@runtime_checkable
class Scanner(Protocol):
    name: str

    def applies_to(self, stack: StackProfile | None) -> bool: ...

    def scan(
        self,
        repo_name: str,
        repo_path: Path,
        stack: StackProfile | None,
        settings: Settings,
    ) -> list[Finding]: ...
