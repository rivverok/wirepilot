"""GPIB (IEEE-488) through a Prologix GPIB-USB or GPIB-ETHERNET controller, or an AR488.

The controller is a text bridge: lines starting with "++" configure the controller, every
other line is sent to the instrument at the current address. Prologix GPIB-USB appears
as a USB serial port (FTDI; the baud rate setting is ignored, use 115200 8N1);
GPIB-ETHERNET listens on TCP port 1234. AR488 (Arduino-based, open source) implements
the same ++ command set over its USB serial port (default 115200 baud), with extras.

Controller commands used here (Prologix GPIB-USB manual, version 6):
  ++mode 1         controller mode (0 = device mode)
  ++addr N         instrument primary address 0-30
  ++auto 0|1       1 = read automatically after every command (only for query-only use)
  ++eos 0..3       terminator appended to commands: 0 CR+LF, 1 CR, 2 LF, 3 none
  ++eoi 0|1        assert EOI with the last byte sent
  ++read eoi       read from the instrument until EOI (or ++read with a char / timeout)
  ++read_tmo_ms N  read timeout 1-3000 ms
  ++ver            controller version string
  ++clr            Selected Device Clear to the current address
  ++spoll [N]      serial poll, returns the status byte as a decimal number
  ++loc            return the instrument to local (front panel) control
  ++ifc            Interface Clear: make the controller the controller-in-charge
  ++trg            Group Execute Trigger

Binary data sent to an instrument must have CR, LF, ESC and '+' escaped with ESC (27);
plain SCPI text needs no escaping. Read replies end with LF here because "++eot" is not
used: replies are collected until the instrument's own terminator or the line goes quiet.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

EOS = {"crlf": 0, "cr": 1, "lf": 2, "none": 3}
CONTROL_ACTIONS = ("clr", "spoll", "loc", "ifc", "trg", "ver", "rst")


class GpibError(ProtocolError):
    pass


def escape_binary(data: bytes) -> bytes:
    out = bytearray()
    for b in data:
        if b in (0x0A, 0x0D, 0x1B, 0x2B):
            out.append(0x1B)
        out.append(b)
    return bytes(out)


def command(conn: "Connection", cmd: str) -> None:
    """Send one ++ controller command (no reply expected)."""
    if not cmd.startswith("++"):
        cmd = "++" + cmd
    conn.write(cmd.encode("ascii") + b"\n")


def controller_query(conn: "Connection", cmd: str, timeout: float = 1.0) -> str:
    """Send a ++ command that answers (++ver, ++spoll, ++addr) and return the line."""
    if not cmd.startswith("++"):
        cmd = "++" + cmd
    r = conn.transact(cmd.encode("ascii") + b"\n", timeout=timeout, until=b"\n", strip_echo=False, idle=0.3)
    return r["rx"].decode("latin-1").strip()


def setup(conn: "Connection", eos: str = "lf", eoi: bool = True, read_timeout_ms: int = 500) -> dict[str, Any]:
    """Put the controller in a known state: controller mode, manual reads, terminator, EOI."""
    if eos not in EOS:
        raise ValueError(f"eos must be one of {', '.join(EOS)}")
    conn.flush_input()
    for c in ("++mode 1", "++auto 0", f"++eos {EOS[eos]}", f"++eoi {1 if eoi else 0}", f"++read_tmo_ms {int(read_timeout_ms)}"):
        command(conn, c)
        time.sleep(0.02)
    ver = controller_query(conn, "++ver")
    if not ver:
        raise GpibError(
            "the controller did not answer ++ver. Check: correct COM port (Prologix GPIB-USB is an FTDI port) or TCP port 1234 for GPIB-ETHERNET; "
            "nothing else has the port open; for AR488 wait ~2 s after opening (the Arduino resets) and check its baud rate (115200 by default)."
        )
    kind = "AR488" if "AR488" in ver.upper() else ("Prologix" if "PROLOGIX" in ver.upper() else "unknown (++ compatible)")
    return {"version": ver, "controller": kind, "eos": eos, "eoi": eoi, "read_timeout_ms": read_timeout_ms}


def select(conn: "Connection", address: int, secondary: int | None = None) -> None:
    if not 0 <= address <= 30:
        raise ValueError("GPIB primary address must be 0-30")
    cmd = f"++addr {address}"
    if secondary is not None:
        if not 0 <= secondary <= 30:
            raise ValueError("GPIB secondary address must be 0-30 (sent as 96-126)")
        cmd += f" {96 + secondary}"
    command(conn, cmd)


def query(conn: "Connection", address: int, text: str, read: bool | None = None, timeout: float = 2.0, select_address: bool = True) -> dict[str, Any]:
    """Send `text` to the instrument at `address`; read the reply when `read` (default: when
    the command contains '?')."""
    if select_address:
        select(conn, address)
    do_read = ("?" in text) if read is None else read
    payload = text.encode("latin-1")
    if b"\n" in payload or b"\r" in payload:
        raise ValueError("command text must not contain CR/LF (the controller adds the terminator set by ++eos)")
    if payload.startswith(b"++"):
        raise ValueError("text starting with ++ is a controller command; use gpib_control")
    conn.flush_input()
    conn.write(payload + b"\n")
    if not do_read:
        return {"address": address, "sent": text}
    time.sleep(0.01)
    r = conn.transact(b"++read eoi\n", timeout=timeout, until=b"\n", strip_echo=False, idle=0.3)
    reply = r["rx"].decode("latin-1").rstrip("\r\n")
    out: dict[str, Any] = {"address": address, "sent": text, "reply": reply, "elapsed_ms": r["elapsed_ms"]}
    if not reply:
        out["hint"] = (
            f"no reply from GPIB address {address}. Check the instrument's GPIB address (front panel / menu), that its interface is set to GPIB (not RS-232/USB), "
            "the cable is seated, and that the command is a query. Older non-SCPI instruments use their own commands (try ID? or the manual)."
        )
    return out


def control(conn: "Connection", action: str, address: int | None = None, timeout: float = 1.0) -> dict[str, Any]:
    action = action.lower().lstrip("+")
    if action not in CONTROL_ACTIONS:
        raise ValueError(f"action must be one of {', '.join(CONTROL_ACTIONS)}")
    if action in ("clr", "loc", "trg") and address is not None:
        select(conn, address)
    if action == "ver":
        return {"action": action, "reply": controller_query(conn, "++ver", timeout)}
    if action == "spoll":
        reply = controller_query(conn, f"++spoll {address}" if address is not None else "++spoll", timeout)
        out: dict[str, Any] = {"action": action, "reply": reply}
        if reply.isdigit():
            stb = int(reply)
            out["status_byte"] = stb
            out["bits"] = {"RQS/MSS (bit 6)": bool(stb & 0x40), "ESB (bit 5)": bool(stb & 0x20), "MAV message available (bit 4)": bool(stb & 0x10), "error queue (bit 2, SCPI)": bool(stb & 0x04)}
        return out
    command(conn, f"++{action}")
    if action == "rst":
        time.sleep(6)  # the controller reboots
    return {"action": action, "sent": f"++{action}", **({"address": address} if address is not None else {})}


def scan(conn: "Connection", first: int = 1, last: int = 30, probe: str = "*IDN?", timeout: float = 0.6) -> list[dict[str, Any]]:
    """Ask every address for *IDN? and list the ones that answer."""
    found = []
    command(conn, f"++read_tmo_ms {max(100, int(timeout * 1000) - 150)}")
    for a in range(first, last + 1):
        r = query(conn, a, probe, read=True, timeout=timeout)
        if r.get("reply"):
            found.append({"address": a, "reply": r["reply"]})
    return found
