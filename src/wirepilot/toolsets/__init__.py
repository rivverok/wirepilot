"""Protocol tool groups. Every module in this package that defines

    def register(tool, conn, manager) -> None

is loaded by tools.build_toolbox(). `tool` is the decorator that adds a function to the
toolbox (MCP, web API and CLI all see it); `conn(connection_id)` returns an open
Connection; `manager` is the ConnectionManager. Optional third-party libraries must be
imported inside the tool functions, never at module level, so a missing extra only
disables its own tools.
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import Any, Callable


def describe(name: str) -> str:
    """First paragraph of a toolset module's docstring."""
    mod = importlib.import_module(f"{__name__}.{name}")
    return " ".join((mod.__doc__ or "").strip().split("\n\n")[0].split())


def available() -> list[str]:
    return sorted(m.name for m in pkgutil.iter_modules(__path__) if not m.name.startswith("_"))


def register_all(tool: Callable[..., Any], conn: Callable[[str], Any], manager: Any, only: list[str] | None = None) -> list[str]:
    """Load every toolset, or only those named in `only`."""
    loaded = []
    if only is not None:
        unknown = set(only) - set(available())
        if unknown:
            raise ValueError(f"unknown toolsets {sorted(unknown)}; available: {available()}")
    for info in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):
        if info.name.startswith("_") or (only is not None and info.name not in only):
            continue
        mod = importlib.import_module(f"{__name__}.{info.name}")
        reg = getattr(mod, "register", None)
        if reg:
            reg(tool, conn, manager)
            loaded.append(info.name)
    return loaded
