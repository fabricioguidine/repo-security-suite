from __future__ import annotations

import logging
import os
from functools import lru_cache

from rich.console import Console
from rich.logging import RichHandler


@lru_cache(maxsize=1)
def console() -> Console:
    return Console(stderr=False, soft_wrap=False, highlight=False)


def configure(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose or os.environ.get("BREACH_RADAR_DEBUG") else logging.INFO
    handler = RichHandler(
        console=console(),
        show_time=False,
        show_path=False,
        markup=True,
        rich_tracebacks=True,
    )
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[handler],
        force=True,
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
