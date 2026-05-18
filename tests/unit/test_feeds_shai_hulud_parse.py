"""Parsing tests for shai_hulud feed (no git clone required)."""

from __future__ import annotations

import json
from pathlib import Path

from repo_security_suite.feeds.shai_hulud import _collect_compromised


def test_collect_compromised_dedupes_and_picks_up_json_and_text(tmp_path: Path) -> None:
    (tmp_path / "compromised-packages.txt").write_text(
        "evilpkg@1.0.0\n@scope/foo@2.3.4\n# comment line\nbroken line no version\n",
        encoding="utf-8",
    )
    (tmp_path / "data.json").write_text(
        json.dumps(
            [
                {"package": "evilpkg", "version": "1.0.0"},
                {"package": "another", "version": "9.9.9"},
            ]
        ),
        encoding="utf-8",
    )
    out = _collect_compromised(tmp_path)
    names = {(e["package"].lower(), e["version"]) for e in out}
    assert ("evilpkg", "1.0.0") in names
    assert ("@scope/foo", "2.3.4") in names
    assert ("another", "9.9.9") in names
    # dedup: evilpkg@1.0.0 only once
    assert sum(1 for n in names if n == ("evilpkg", "1.0.0")) == 1
