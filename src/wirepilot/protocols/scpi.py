"""SCPI instruments (bench supplies, meters, scopes) over serial, USB-serial or raw TCP port 5025."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..connection import Connection


def query(conn: "Connection", command: str, terminator: bytes = b"\n", timeout: float = 2.0) -> str:
    res = conn.transact(command.encode() + terminator, timeout=timeout, until=b"\n", strip_echo=False)
    return res["rx"].decode("latin-1").strip()


def write(conn: "Connection", command: str, terminator: bytes = b"\n") -> None:
    conn.write(command.encode() + terminator)


def identify(conn: "Connection", timeout: float = 2.0) -> dict[str, Any]:
    idn = query(conn, "*IDN?", timeout=timeout)
    parts = [p.strip() for p in idn.split(",")]
    out: dict[str, Any] = {"raw": idn}
    if len(parts) >= 4:
        out.update(manufacturer=parts[0], model=parts[1], serial=parts[2], firmware=parts[3])
    elif not idn:
        out["hint"] = "No reply. Check terminator (\\n vs \\r\\n), baud, and that the instrument's remote interface is set to this port. Some instruments need SYST:REM first."
    return out


def drain_errors(conn: "Connection", max_errors: int = 20) -> list[str]:
    errs = []
    for _ in range(max_errors):
        e = query(conn, "SYST:ERR?")
        if not e or e.startswith(("+0", "0,")):
            break
        errs.append(e)
    return errs
