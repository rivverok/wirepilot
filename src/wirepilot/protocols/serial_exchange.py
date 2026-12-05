"""Small helpers shared by the legacy serial PLC / drive protocols (Host Link, FX, PPI, ...).

`exchange` wraps Connection.transact for request/response protocols: it keeps reading
after transact returns when only our own echo has arrived so far (2-wire RS-485 adapters
without echo suppression) or the reply is still incomplete.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from ..connection import Connection


def exchange(
    c: "Connection",
    data: bytes,
    complete: Callable[[bytes], bool],
    timeout: float = 1.0,
    strip_echo: bool = True,
    reply_may_equal_request: bool = False,
) -> bytes:
    """Send `data`, return the reply bytes (possibly incomplete or empty on timeout).

    A reply identical to the request (Host Link SC/TS, ...) is accepted when an echo copy
    was already stripped or the line is known not to echo. When a single copy arrives on a
    line whose echo is unknown or on, it may be only the echo: keep reading; if nothing
    else comes, accept it only when `reply_may_equal_request` and the line is not known to echo.
    """
    t_end = time.monotonic() + timeout
    r = c.transact(data, timeout=timeout, complete=complete, strip_echo=strip_echo)
    rx = r["rx"]
    single_copy = False
    if strip_echo and rx == data and not r["echo_stripped"] and c.echo is not False:
        single_copy = True
        rx = b""
    while not complete(rx):
        remaining = t_end - time.monotonic()
        if remaining <= 0:
            break
        chunk = c.read(timeout=remaining, idle=0.05)
        if not chunk:
            break
        rx += chunk
        if strip_echo and rx.startswith(data) and len(rx) > len(data) and not single_copy:
            rx = rx[len(data):]
    if single_copy and not rx and reply_may_equal_request and c.echo is not True:
        rx = data
    return rx


def line_settings(c: "Connection") -> str:
    """'9600 7E2' for messages about the current line settings."""
    d = c.transport.describe()
    if "baudrate" in d:
        return f"{d.get('baudrate')} {d.get('framing', '')}".strip()
    return d.get("kind", "?")
