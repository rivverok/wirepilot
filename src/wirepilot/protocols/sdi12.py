"""SDI-12 (environmental sensors), per the SDI-12 Specification v1.4 (SDI-12 Support Group).

Physical: one data wire (+12 V, ground), 1200 baud 7E1, negative logic at 5 V. A PC needs
either a dedicated SDI-12 adapter or a USB-serial UART plus an SDI-12 level/direction
circuit. The datalogger (us) wakes sensors with a BREAK of >= 12 ms, then >= 8.33 ms of
marking, then sends the command. Sensors answer within 15 ms; replies end with CR LF.

Two ways to connect (``line`` argument):
  direct   USB-serial + level circuit: this module sets 1200 7E1 and makes the break.
           Most such circuits echo our command back; it is removed from the reply.
  adapter  Dedicated adapters that take the command as text and make the break
           themselves (for example the open-source Arduino "SDI-12 USB adapter", default
           9600 baud): just the command is sent and the reply read. Line settings are
           left as opened.

Commands (a = address '0'-'9', 'a'-'z', 'A'-'Z'):
  a!     acknowledge active        -> a<CR><LF>
  aI!    identify                  -> a ll cccccccc mmmmmm vvv xxx...  (version, vendor 8,
                                      model 6, model version 3, optional up to 13)
  aM!    start measurement         -> a ttt n   (ttt seconds, n values 0-9); when ttt > 0
                                      the sensor sends a service request "a<CR><LF>" when ready
  aMn!   additional measurements M1..M9
  aMC!   measurement with CRC      -> D replies carry a 3-character CRC before CR LF
  aC!    concurrent measurement    -> a ttt nn  (no service request; wait ttt seconds)
  aDn!   send data D0..D9          -> a+1.23-4.5...  values with sign
  aRn!   continuous measurement    -> values immediately (aRCn! with CRC)
  ?!     address query (only one sensor on the bus)
  aAb!   change address a -> b     -> b<CR><LF>
  aV!    verification (like M, sensor-specific results)

CRC: CRC-16/ARC (poly 0xA001 reflected, init 0) over the reply from the address up to the
last value, sent as three characters 0x40 | bits 15-12, 0x40 | bits 11-6, 0x40 | bits 5-0.
Example from the specification (section 4.4.12): "0+3.14OqZ<CR><LF>".
"""

from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .serial_break import send_break

if TYPE_CHECKING:
    from ..connection import Connection

ADDRESSES = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_VALUE = re.compile(r"[+-]\d*\.?\d*")


class Sdi12Error(ProtocolError):
    pass


def crc16_arc(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def crc_chars(data: bytes) -> str:
    c = crc16_arc(data)
    return "".join(chr(0x40 | v) for v in (c >> 12, (c >> 6) & 0x3F, c & 0x3F))


def check_crc(reply: str) -> tuple[bool, str]:
    """reply without CR LF. Returns (ok, body without the CRC)."""
    if len(reply) < 4:
        return False, reply
    body, got = reply[:-3], reply[-3:]
    return crc_chars(body.encode("ascii", "replace")) == got, body


def parse_values(text: str) -> list[float]:
    """'0+1.23-4.5+7' (address already removed) -> [1.23, -4.5, 7.0]."""
    vals = []
    for m in _VALUE.findall(text):
        if m in ("+", "-", "+.", "-."):
            continue
        try:
            vals.append(float(m))
        except ValueError:
            pass
    return vals


def parse_identification(reply: str) -> dict[str, Any]:
    if len(reply) < 20:
        raise Sdi12Error(f"identification reply too short ({reply!r}); expected address, version, vendor (8), model (6), version (3)")
    v = reply[1:3]
    return {
        "address": reply[0],
        "sdi12_version": f"{v[0]}.{v[1]}" if v.isdigit() else v,
        "vendor": reply[3:11].strip(),
        "model": reply[11:17].strip(),
        "model_version": reply[17:20].strip(),
        "optional": reply[20:].strip(),
    }


def check_address(a: str) -> str:
    if len(a) != 1 or a not in ADDRESSES:
        raise ValueError(f"SDI-12 address must be one character 0-9, a-z or A-Z, got {a!r}")
    return a


class Sdi12:
    def __init__(self, conn: "Connection", line: str = "direct", retries: int = 2, timeout: float = 0.5):
        if line not in ("direct", "adapter"):
            raise ValueError("line must be direct or adapter")
        self.conn = conn
        self.line = line
        self.retries = retries
        self.timeout = timeout
        self.log: list[dict[str, Any]] = []
        if line == "direct":
            try:
                conn.transport.configure(baudrate=1200, framing="7E1")
            except Exception as e:
                raise Sdi12Error(f"cannot set 1200 baud 7E1 ({e}); SDI-12 direct mode needs a serial port") from e

    def _wake(self) -> None:
        send_break(self.conn, 0.015)
        time.sleep(0.010)  # marking >= 8.33 ms

    def command(self, cmd: str, timeout: float | None = None) -> str:
        """Send one command (e.g. '0I!') and return the reply line without CR LF ('' when silent)."""
        if not cmd.endswith("!"):
            raise ValueError("SDI-12 commands end with '!' (for example 0I! or 0M!)")
        raw = cmd.encode("ascii")
        for attempt in range(self.retries + 1):
            if self.line == "direct":
                self.conn.flush_input()
                self._wake()
            # Echo is removed here, not by Connection.transact: its echo logic can end the read
            # when only the echo has arrived and the sensor has not started answering yet.
            r = self.conn.transact(raw, timeout=timeout or self.timeout, until=b"\n", strip_echo=False, idle=None)
            rx = r["rx"].lstrip(b"\x00\xff")  # a break can be read back as 0x00
            if rx.startswith(raw):
                rx = rx[len(raw):]
            text = rx.decode("ascii", "replace").strip("\r\n\x00 ")
            self.log.append({"command": cmd, "reply": text, "attempt": attempt + 1})
            if text:
                return text
        return ""

    def wait_service_request(self, address: str, seconds: float) -> bool:
        """Wait up to `seconds` for the sensor's service request 'a<CR><LF>'."""
        deadline = time.monotonic() + seconds
        buf = b""
        while time.monotonic() < deadline:
            buf += self.conn.read(timeout=min(0.5, max(deadline - time.monotonic(), 0.01)), until=b"\n")
            if buf.strip(b"\r\n\x00 ").decode("ascii", "replace") == address:
                return True
            if buf.endswith(b"\n"):
                buf = b""
        return False

    def identify(self, address: str) -> dict[str, Any]:
        r = self.command(f"{check_address(address)}I!")
        if not r:
            raise Sdi12Error(self._silent(address))
        return parse_identification(r)

    def acknowledge(self, address: str) -> bool:
        return self.command(f"{check_address(address)}!") == address

    def _silent(self, address: str) -> str:
        return (
            f"no reply from SDI-12 address {address!r}. Check: sensor powered (+12 V) and grounded with the adapter; data wire on the adapter's SDI-12 terminal; "
            "address (try sdi12_scan or ?! with a single sensor); direct mode needs 1200 7E1 and a level circuit; adapter mode needs line='adapter' and the adapter's baud."
        )

    def measure(self, address: str, kind: str = "M", index: int = 0, crc: bool = False) -> dict[str, Any]:
        """Run a measurement: M (with service request), C (concurrent), V (verify), or R (continuous)."""
        check_address(address)
        kind = kind.upper()
        if kind not in ("M", "C", "R", "V"):
            raise ValueError("kind must be M, C, R or V")
        if not 0 <= index <= 9:
            raise ValueError("index must be 0-9 (M1..M9, R0..R9)")
        suffix = ("C" if crc and kind != "V" else "") + (str(index) if index or kind == "R" else "")
        cmd = f"{address}{kind}{suffix}!"
        out: dict[str, Any] = {"command": cmd}
        if kind == "R":
            r = self.command(cmd)
            if not r:
                raise Sdi12Error(self._silent(address))
            return {**out, **self._data_reply(r, address, crc), "log": self.log}
        r = self.command(cmd)
        if not r:
            raise Sdi12Error(self._silent(address))
        if not r.startswith(address) or not r[1:].isdigit() or len(r) < 5:
            raise Sdi12Error(f"unexpected reply {r!r} to {cmd}; expected 'atttn' (address, 3-digit seconds, value count)")
        ttt = int(r[1:4])
        n = int(r[4:])
        out.update(wait_s=ttt, expected_values=n)
        if ttt:
            if kind == "C":
                time.sleep(ttt)
                out["service_request"] = None
            else:
                out["service_request"] = self.wait_service_request(address, ttt + 1.0)
        values: list[float] = []
        crc_ok: list[bool] = []
        for d in range(10):
            if len(values) >= n:
                break
            rr = self.command(f"{address}D{d}!")
            if not rr:
                break
            part = self._data_reply(rr, address, crc)
            if "crc_ok" in part:
                crc_ok.append(part["crc_ok"])
            if not part["values"]:
                break
            values.extend(part["values"])
        out["values"] = values
        if crc:
            out["crc_ok"] = all(crc_ok) if crc_ok else None
        if len(values) < n:
            out["warning"] = f"expected {n} values, got {len(values)}"
        out["log"] = self.log
        return out

    def _data_reply(self, reply: str, address: str, crc: bool) -> dict[str, Any]:
        if not reply.startswith(address):
            raise Sdi12Error(f"data reply {reply!r} does not start with address {address!r}")
        out: dict[str, Any] = {}
        body = reply
        if crc:
            ok, body = check_crc(reply)
            out["crc_ok"] = ok
        out["values"] = parse_values(body[1:])
        out["raw"] = reply
        return out

    def change_address(self, old: str, new: str) -> dict[str, Any]:
        check_address(old)
        check_address(new)
        r = self.command(f"{old}A{new}!", timeout=1.0)
        if r != new:
            raise Sdi12Error(f"address change {old} -> {new} not confirmed (reply {r!r}). The sensor answers with the new address when it accepts.")
        return {"old": old, "new": new, "reply": r}

    def query_address(self) -> str:
        r = self.command("?!")
        if not r:
            raise Sdi12Error("no reply to ?! (address query). It only works with exactly one sensor connected.")
        return r[0]

    def scan(self, addresses: str = "0123456789") -> list[dict[str, Any]]:
        found = []
        old_retries = self.retries
        self.retries = 0
        try:
            for a in addresses:
                if self.acknowledge(a):
                    item: dict[str, Any] = {"address": a}
                    try:
                        item.update(self.identify(a))
                    except Sdi12Error as e:
                        item["identify_error"] = str(e)
                    found.append(item)
        finally:
            self.retries = old_retries
        return found
