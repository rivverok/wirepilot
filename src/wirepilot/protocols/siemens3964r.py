"""Siemens 3964R point-to-point procedure, with RK 512 fetch/send headers on top.

3964R (CP 340/341/441, S5 CP 524/544, many third-party devices; RS-232, RS-422 or 20 mA):
  sender   STX                         receiver  DLE   (within QVZ, acknowledgement delay)
  sender   data (DLE doubled) DLE ETX BCC
  receiver DLE (accepted) or NAK (rejected)            (within QVZ)
  BCC = XOR of every byte after STX up to and including ETX, with the doubled DLEs.
  The BCC itself is not doubled. 3964 (without R) is the same without BCC.
Timeouts: QVZ 2 s (3964R; 550 ms for 3964), ZVZ 220 ms character delay.
Retries: 6 connection attempts, 6 transmission attempts (CP 341 defaults).
Conflict: both sides send STX at once. The low-priority side gives way: it answers the
partner's STX with DLE, receives that telegram, then retries its own. The high-priority
side ignores the partner's STX and keeps waiting for DLE. The two partners must have
different priorities; this tool defaults to low priority (the PLC's CP usually high).

RK 512 command telegram header (10 bytes), then data for SEND:
  00 00 cmd('A' SEND / 'E' FETCH) type('D' DB, 'X' DX, 'E' inputs, 'A' outputs, 'M' flags,
  'T' timers, 'Z' counters) DB/address-high DW/address-low len-high len-low
  coordination-flag-byte (FF = none) coordination-flag-bit<<4 | CPU (FF = none)
  Length is in words for D/X/T/Z, in bytes for E/A/M. At most 128 data bytes per telegram;
  RK 512 has continuation telegrams (FF 00 ...) for more, but this module instead splits
  longer transfers into separate commands with increasing offsets.
Reaction telegram: 00 00 00 error(1) [data for FETCH]; continuation reactions start FF.
Sources: SIMATIC CP 340 / CP 341 manuals (3964(R) procedure and RK 512 computer link).
The meaning of RK 512 error numbers is not tabulated here: look the number up in the
CP 341 manual's reaction-telegram error table. Not yet exercised against real hardware.
"""

from __future__ import annotations

import struct
import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .serial_exchange import line_settings

if TYPE_CHECKING:
    from ..connection import Connection

STX, ETX, DLE, NAK = 0x02, 0x03, 0x10, 0x15
DEFAULT_LINE = "9600 8E1"
QVZ = 2.0
ZVZ = 0.22


class S3964RError(ProtocolError):
    pass


def bcc(data: bytes) -> int:
    x = 0
    for b in data:
        x ^= b
    return x


def stuff(data: bytes) -> bytes:
    return data.replace(bytes([DLE]), bytes([DLE, DLE]))


def telegram_body(data: bytes, with_bcc: bool = True) -> bytes:
    """What follows STX/DLE: stuffed data, DLE ETX, BCC."""
    body = stuff(data) + bytes([DLE, ETX])
    return body + (bytes([bcc(body)]) if with_bcc else b"")


def unstuff_telegram(raw: bytes, with_bcc: bool = True) -> bytes:
    """Inverse of telegram_body (raw = everything after the receiver's DLE). Checks BCC."""
    out = bytearray()
    i = 0
    while i < len(raw):
        b = raw[i]
        if b == DLE:
            if i + 1 >= len(raw):
                raise S3964RError("telegram ends after a single DLE")
            n = raw[i + 1]
            if n == DLE:
                out.append(DLE)
                i += 2
                continue
            if n == ETX:
                if with_bcc:
                    if i + 2 >= len(raw):
                        raise S3964RError("BCC missing after DLE ETX")
                    if bcc(raw[: i + 2]) != raw[i + 2]:
                        raise S3964RError(f"BCC mismatch: got 0x{raw[i + 2]:02X}, computed 0x{bcc(raw[: i + 2]):02X}")
                return bytes(out)
            raise S3964RError(f"DLE followed by 0x{n:02X} inside a telegram")
        out.append(b)
        i += 1
    raise S3964RError("telegram has no DLE ETX")


class S3964R:
    """3964R link over a Connection (point to point, RS-232/422). Uses write/read byte by byte."""

    def __init__(self, conn: "Connection", priority: str = "low", bcc: bool = True, qvz: float = QVZ, zvz: float = ZVZ, retries: int = 6):
        if priority not in ("low", "high"):
            raise ValueError("priority must be 'low' or 'high'")
        self.c = conn
        self.priority = priority
        self.with_bcc = bcc
        self.qvz, self.zvz, self.retries = qvz, zvz, retries
        #: Telegrams the partner sent us while we were trying to send (conflict resolution).
        self.received: list[bytes] = []

    def _byte(self, timeout: float) -> int | None:
        b = self.c.read(max_bytes=1, timeout=timeout)
        return b[0] if b else None

    def _hint(self) -> str:
        return (
            f"Check: line settings (now {line_settings(self.c)}; must match the partner, 3964R is often {DEFAULT_LINE}), "
            "that the partner's interface runs 3964R (not ASCII / printer driver), cable (RS-232 null-modem, RS-422 pairs), "
            "and that the two sides have different priorities."
        )

    # -- send -------------------------------------------------------------
    def send(self, data: bytes) -> dict[str, Any]:
        attempts = 0
        conflicts = 0
        last = ""
        while attempts < self.retries:
            attempts += 1
            self.c.flush_input()
            self.c.write(bytes([STX]))
            reply = self._await_dle()
            if reply == "conflict":
                conflicts += 1
                attempts -= 1  # a conflict is not a failed attempt
                if conflicts > self.retries:
                    raise S3964RError("too many STX conflicts: both sides think they have priority? " + self._hint())
                continue
            if reply != "dle":
                last = "no DLE after STX within QVZ" if reply == "timeout" else f"partner answered {reply} to STX"
                time.sleep(0.05)
                continue
            self.c.write(telegram_body(data, self.with_bcc))
            ack = self._byte(self.qvz)
            if ack == DLE:
                return {"sent": len(data), "attempts": attempts, "conflicts": conflicts, "received_during_conflict": [r.hex(" ") for r in self.received]}
            last = "partner rejected the telegram (NAK)" if ack == NAK else ("no acknowledgement after DLE ETX" if ack is None else f"partner answered 0x{ack:02X} after DLE ETX")
            time.sleep(0.05)
        raise S3964RError(f"3964R send failed after {attempts} attempts: {last}. " + self._hint())

    def _await_dle(self) -> str:
        deadline = time.monotonic() + self.qvz
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "timeout"
            b = self._byte(remaining)
            if b is None:
                return "timeout"
            if b == DLE:
                return "dle"
            if b == NAK:
                return "NAK"
            if b == STX:
                if self.priority == "low":
                    # Give way: receive the partner's telegram, then retry ours.
                    self.c.write(bytes([DLE]))
                    self.received.append(self._receive_after_dle())
                    return "conflict"
                continue  # high priority: ignore their STX, keep waiting for DLE
            # anything else is noise: keep waiting

    # -- receive ------------------------------------------------------------
    def _receive_after_dle(self) -> bytes:
        raw = bytearray()
        while True:
            b = self._byte(self.zvz)
            if b is None:
                self.c.write(bytes([NAK]))
                raise S3964RError(f"character delay timeout (ZVZ {self.zvz * 1000:.0f} ms) inside a telegram after {len(raw)} bytes")
            raw.append(b)
            # end: DLE ETX (+ BCC) where the DLE is not the second half of a doubled DLE
            if len(raw) >= 2 and raw[-2] == DLE and raw[-1] == ETX:
                k = len(raw) - 2
                run = 0
                while k >= 0 and raw[k] == DLE:
                    run += 1
                    k -= 1
                if run % 2 == 1:
                    if self.with_bcc:
                        x = self._byte(self.zvz)
                        if x is None:
                            self.c.write(bytes([NAK]))
                            raise S3964RError("BCC missing after DLE ETX (ZVZ timeout)")
                        raw.append(x)
                    try:
                        data = unstuff_telegram(bytes(raw), self.with_bcc)
                    except S3964RError:
                        self.c.write(bytes([NAK]))
                        raise
                    self.c.write(bytes([DLE]))
                    return data

    def receive(self, timeout: float = 5.0) -> bytes | None:
        """Wait for the partner's STX, accept and return its telegram (None if nothing came)."""
        if self.received:
            return self.received.pop(0)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            b = self._byte(remaining)
            if b is None:
                return None
            if b == STX:
                self.c.write(bytes([DLE]))
                return self._receive_after_dle()


# --------------------------------------------------------------------------- RK 512

RK_TYPES = {"DB": "D", "D": "D", "DX": "X", "X": "X", "I": "E", "E": "E", "Q": "A", "A": "A", "M": "M", "T": "T", "Z": "Z", "C": "Z"}
MAX_DATA = 128


def rk512_header(cmd: str, area: str, db_or_addr: int, offset: int, length: int, coord_byte: int = 0xFF, coord_bit_cpu: int = 0xFF) -> bytes:
    """cmd 'A' SEND or 'E' FETCH. For DB: db_or_addr = DB number (0-255), offset = data word (0-255).
    For I/Q/M: db_or_addr is ignored and offset is the byte address (0-65535)."""
    t = RK_TYPES.get(area.upper())
    if t is None:
        raise ValueError(f"RK 512 area must be one of {', '.join(RK_TYPES)}")
    if t in ("D", "X"):
        if not (0 <= db_or_addr <= 255 and 0 <= offset <= 255):
            raise ValueError("DB number and data word offset must each be 0-255 in an RK 512 header")
        b5, b6 = db_or_addr, offset
    else:
        b5, b6 = (offset >> 8) & 0xFF, offset & 0xFF
    return bytes([0x00, 0x00, ord(cmd), ord(t), b5, b6]) + struct.pack(">H", length) + bytes([coord_byte, coord_bit_cpu])


def parse_reaction(tel: bytes) -> dict[str, Any]:
    if len(tel) < 4 or tel[0] not in (0x00, 0xFF) or tel[1] != 0 or tel[2] != 0:
        raise S3964RError(f"not an RK 512 reaction telegram: {tel.hex(' ')}")
    return {"continuation": tel[0] == 0xFF, "error": tel[3], "data": tel[4:]}


class RK512:
    def __init__(self, link: S3964R, reaction_timeout: float = 5.0):
        self.link = link
        self.reaction_timeout = reaction_timeout

    def _reaction(self) -> dict[str, Any]:
        tel = self.link.receive(self.reaction_timeout)
        if tel is None:
            raise S3964RError(
                "the partner accepted the RK 512 command but sent no reaction telegram: check it is configured for RK 512 (not plain 3964R) and that the DB/area exists"
            )
        r = parse_reaction(tel)
        if r["error"]:
            raise S3964RError(f"RK 512 reaction error number 0x{r['error']:02X} (look it up in the CP 341 manual, RK 512 error numbers in the reaction telegram)")
        return r

    def fetch(self, area: str, db: int, offset: int, count: int) -> bytes:
        """Read `count` words (DB/DX/T/Z) or bytes (I/Q/M). Transfers above 128 bytes are
        split into separate FETCH commands (no continuation telegrams)."""
        words = RK_TYPES.get(area.upper(), "") in ("D", "X", "T", "Z")
        step = MAX_DATA // 2 if words else MAX_DATA
        out = bytearray()
        done = 0
        while done < count:
            n = min(step, count - done)
            self.link.send(rk512_header("E", area, db, offset + done, n))
            want = n * 2 if words else n
            data = self._reaction()["data"]
            if len(data) < want:
                raise S3964RError(f"reaction telegram carried {len(data)} bytes, expected {want}")
            out += data[:want]
            done += n
        return bytes(out)

    def send(self, area: str, db: int, offset: int, data: bytes) -> dict[str, Any]:
        """Write words (DB/DX/T/Z, big-endian byte pairs) or bytes (I/Q/M). Split into
        separate SEND commands of at most 128 bytes."""
        words = RK_TYPES.get(area.upper(), "") in ("D", "X", "T", "Z")
        if words and len(data) % 2:
            raise ValueError("DB data must be a whole number of words")
        telegrams = 0
        for i in range(0, len(data), MAX_DATA):
            ch = data[i : i + MAX_DATA]
            unit_off = i // 2 if words else i
            self.link.send(rk512_header("A", area, db, offset + unit_off, len(ch) // 2 if words else len(ch)) + ch)
            self._reaction()
            telegrams += 1
        return {"sent_bytes": len(data), "telegrams": telegrams}
