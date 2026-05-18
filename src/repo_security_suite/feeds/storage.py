from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from repo_security_suite.config import Settings


def feed_dir(settings: Settings, name: str) -> Path:
    d = settings.cache_dir / "feeds" / name
    d.mkdir(parents=True, exist_ok=True)
    return d


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, default=str, ensure_ascii=False)
    tmp.replace(path)


def read_json(path: Path) -> Any:
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)
