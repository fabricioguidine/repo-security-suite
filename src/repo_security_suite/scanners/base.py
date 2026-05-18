from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from repo_security_suite.config import Settings
from repo_security_suite.inventory.types import StackProfile
from repo_security_suite.normalize.finding import Finding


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
