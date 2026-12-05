"""Mitsubishi MELSEC FX: programming port protocol and computer link (dedicated protocol).

1. Programming port (FX0/FX0N/FX1S/FX1N/FX2N/FX3U mini-DIN 8, RS-422; USB-SC09-FX or
   FX-USB-AW cable; 9600 7E1):
     ENQ (0x05)                                  -> ACK (0x06)  link check
     STX '0' addr(4 hex) n(2 hex) ETX sum(2)     -> STX data(2n hex) ETX sum   read n bytes
     STX '1' addr(4) n(2) data(2n) ETX sum       -> ACK / NAK                  write n bytes
     STX '7' bitaddr(4, low byte first) ETX sum  -> ACK / NAK                  force ON
     STX '8' bitaddr(4, low byte first) ETX sum  -> ACK / NAK                  force OFF
     STX 'E00' addr(4) n(2) ETX sum / 'E10' ...                              extended read/write
   sum = low byte of the sum of the characters after STX up to and including ETX, as 2 hex digits.
   Data bytes of words are little-endian (low byte first): D0 = 0x1234 reads as "3412".

   Device address table: the widely circulated FX0N/FX2N programming-port table used by
   open-source FX tools (e.g. the "FX serial protocol" notes and fxplc-style libraries).
   Byte addresses for read/write, bit addresses for force. D >= 1024 uses the extended
   'E00'/'E10' commands at 0x4000 + 2n (FX2N/FX3U); that part is less well documented and
   is marked unverified.

2. Computer link / dedicated protocol format 1 and 4 (FX-485-BD, FX2N-485-BD, FX3U-485-BD,
   FX-485ADP; station numbers 00-0F; settings in D8120/D8121 or PLC parameters):
     ENQ station(2 hex) pc(2 hex, "FF") cmd(2) wait(1 hex, x10 ms) chars sum(2) [CR LF in format 4]
   commands BR (bit read), WR (word read), BW (bit write), WW (word write);
   device = 5 characters: letter + 4 digits (X/Y octal, others decimal), e.g. D0100, M0012,
   X0017; two-letter devices use 3 digits (TN000 timer value, CN000 counter value, TS000, CS000).
   Replies: STX station pc data ETX sum, ACK station pc, NAK station pc error(2 hex).
   sum = low byte of the sum of the characters from station number through the last character
   before the sum (ETX included in replies). Source: Mitsubishi FX Series User's Manual -
   Data Communication Edition (computer link chapter).

Not yet exercised against a real PLC.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .serial_exchange import exchange, line_settings

if TYPE_CHECKING:
    from ..connection import Connection

STX, ETX, EOT, ENQ, ACK, NAK = 0x02, 0x03, 0x04, 0x05, 0x06, 0x15
CR, LF = 0x0D, 0x0A
DEFAULT_LINE = "9600 7E1"


class FxError(ProtocolError):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


def fx_sum(chars: bytes) -> bytes:
    return f"{sum(chars) & 0xFF:02X}".encode()


# --------------------------------------------------------------------------- devices


def parse_device(device: str) -> tuple[str, int]:
    """'D100' -> ('D', 100); 'X17' -> ('X', 0o17) (X/Y numbers are octal); 'M8000' -> ('M', 8000)."""
    m = re.fullmatch(r"\s*([A-Za-z]{1,2})\s*([0-9]+)\s*", device)
    if not m:
        raise ValueError(f"device must look like D100, M8000, X17, Y0, S0, T5, C10: got {device!r}")
    kind, num = m.group(1).upper(), m.group(2)
    if kind in ("X", "Y"):
        if re.search(r"[89]", num):
            raise ValueError(f"{kind} numbers are octal on FX PLCs ({kind}0-{kind}7, {kind}10-{kind}17 ...): {device!r}")
        return kind, int(num, 8)
    return kind, int(num)


def byte_address(device: str) -> tuple[int, bool, bool]:
    """Programming-port byte address for reading/writing `device`.
    Returns (address, is_word_device, extended_command)."""
    kind, n = parse_device(device)
    if kind == "D":
        if n >= 8000:
            return 0x0E00 + 2 * (n - 8000), True, False
        if n < 1024:
            return 0x1000 + 2 * n, True, False
        return 0x4000 + 2 * n, True, True  # unverified: FX2N/FX3U extended area
    if kind == "T" or kind == "TN":
        return 0x0800 + 2 * n, True, False  # timer present values
    if kind == "C" or kind == "CN":
        if n >= 200:
            return 0x0C00 + 4 * (n - 200), True, False  # 32-bit counters C200-C255
        return 0x0A00 + 2 * n, True, False
    if kind == "M":
        if n >= 8000:
            return 0x01E0 + (n - 8000) // 8, False, False
        return 0x0100 + n // 8, False, False
    if kind == "S":
        return 0x0000 + n // 8, False, False
    if kind == "X":
        return 0x0080 + n // 8, False, False
    if kind == "Y":
        return 0x00A0 + n // 8, False, False
    if kind == "TS":
        return 0x00C0 + n // 8, False, False  # timer contacts
    if kind == "CS":
        return 0x01C0 + n // 8, False, False  # counter contacts
    raise ValueError(f"unsupported FX device {device!r} (D, M, S, X, Y, T, C, TS, CS)")


def bit_address(device: str) -> int:
    """Programming-port bit address used by force ON/OFF ('7'/'8')."""
    kind, n = parse_device(device)
    if kind == "S":
        return 0x0000 + n
    if kind == "X":
        return 0x0400 + n
    if kind == "Y":
        return 0x0500 + n
    if kind in ("T", "TS"):
        return 0x0600 + n
    if kind == "M":
        return 0x0F00 + (n - 8000) if n >= 8000 else 0x0800 + n
    if kind in ("C", "CS"):
        return 0x0E00 + n
    raise ValueError(f"force works on bit devices S, X, Y, T, M, C: got {device!r}")


# --------------------------------------------------------------------------- programming port frames


def frame(cmd: str, payload: str = "") -> bytes:
    body = (cmd + payload).encode("ascii") + bytes([ETX])
    return bytes([STX]) + body + fx_sum(body)


def read_frame(address: int, nbytes: int, extended: bool = False) -> bytes:
    if not 1 <= nbytes <= 64:
        raise ValueError("read 1-64 bytes per request")
    return frame("E00" if extended else "0", f"{address:04X}{nbytes:02X}")


def write_frame(address: int, data: bytes, extended: bool = False) -> bytes:
    if not 1 <= len(data) <= 64:
        raise ValueError("write 1-64 bytes per request")
    return frame("E10" if extended else "1", f"{address:04X}{len(data):02X}" + data.hex().upper())


def force_frame(bit_addr: int, on: bool) -> bytes:
    # Bit address goes low byte first ("Y0" 0x0500 -> "0005").
    return frame("7" if on else "8", f"{bit_addr & 0xFF:02X}{bit_addr >> 8:02X}")


def parse_data_reply(raw: bytes) -> bytes:
    if raw[:1] == bytes([NAK]):
        raise FxError("PLC answered NAK: address or length not accepted by this model, or the PLC saw a sum/parity error", NAK)
    if len(raw) < 4 or raw[0] != STX or ETX not in raw:
        raise FxError(f"malformed reply {raw!r}")
    e = raw.index(ETX)
    body, got = raw[1 : e + 1], raw[e + 1 : e + 3]
    if fx_sum(body) != got.upper():
        raise FxError(f"sum check mismatch in reply {raw!r} (got {got!r}, computed {fx_sum(body)!r})")
    try:
        return bytes.fromhex(body[:-1].decode("ascii"))
    except ValueError as e2:
        raise FxError(f"reply data is not hex: {raw!r}") from e2


def _data_complete(b: bytes) -> bool:
    if b[:1] in (bytes([NAK]), bytes([ACK])):
        return True
    if b[:1] == bytes([STX]) and ETX in b:
        return len(b) >= b.index(ETX) + 3
    return False


class FxPortClient:
    """FX programming port. Call `enq()` first to check the link."""

    def __init__(self, conn: "Connection", timeout: float = 1.0):
        self.c = conn
        self.timeout = timeout

    def _no_reply(self) -> FxError:
        return FxError(
            f"no reply from the FX programming port. Check: line settings (now {line_settings(self.c)}, required {DEFAULT_LINE}), "
            "cable (USB-SC09-FX / FX-USB-AW, RS-422 mini-DIN; FX3U-USB-BD shows up as its own COM port), "
            "and that no programming tool (GX Works) holds the port."
        )

    def _x(self, req: bytes) -> bytes:
        raw = exchange(self.c, req, complete=_data_complete, timeout=self.timeout)
        if not raw:
            raise self._no_reply()
        return raw

    def enq(self) -> dict[str, Any]:
        raw = self._x(bytes([ENQ]))
        if raw[:1] != bytes([ACK]):
            raise FxError(f"ENQ answered with {raw!r} instead of ACK (0x06)")
        return {"ack": True}

    def read_bytes(self, address: int, nbytes: int, extended: bool = False) -> bytes:
        data = parse_data_reply(self._x(read_frame(address, nbytes, extended)))
        if len(data) != nbytes:
            raise FxError(f"asked for {nbytes} bytes, got {len(data)}")
        return data

    def write_bytes(self, address: int, data: bytes, extended: bool = False) -> None:
        raw = self._x(write_frame(address, data, extended))
        if raw[:1] == bytes([NAK]):
            raise FxError("write refused (NAK): address not writable on this model, or the PLC saw a sum/parity error", NAK)
        if raw[:1] != bytes([ACK]):
            raise FxError(f"unexpected reply to write: {raw!r}")

    def read(self, device: str, count: int = 1) -> dict[str, Any]:
        """Words for D/T/C (32-bit for C200-C255), bits for X/Y/M/S/TS/CS."""
        addr, is_word, ext = byte_address(device)
        kind, n = parse_device(device)
        if is_word:
            size = 4 if kind in ("C", "CN") and n >= 200 else 2
            raw = self.read_bytes(addr, size * count, ext)
            vals = [int.from_bytes(raw[i : i + size], "little") for i in range(0, len(raw), size)]
            return {"device": device, "address": f"0x{addr:04X}", "values": vals}
        first_bit = n % 8
        nbytes = (first_bit + count + 7) // 8
        raw = self.read_bytes(addr, nbytes, ext)
        bits = [(raw[(first_bit + i) // 8] >> ((first_bit + i) % 8)) & 1 for i in range(count)]
        return {"device": device, "address": f"0x{addr:04X}", "bits": bits}

    def write_words(self, device: str, values: list[int]) -> dict[str, Any]:
        addr, is_word, ext = byte_address(device)
        kind, n = parse_device(device)
        if not is_word:
            raise ValueError("write_words is for word devices D, T, C; use force for bits")
        size = 4 if kind in ("C", "CN") and n >= 200 else 2
        data = b"".join((v & ((1 << (8 * size)) - 1)).to_bytes(size, "little") for v in values)
        self.write_bytes(addr, data, ext)
        return {"device": device, "address": f"0x{addr:04X}", "written": len(values)}

    def force(self, device: str, on: bool) -> dict[str, Any]:
        addr = bit_address(device)
        raw = self._x(force_frame(addr, on))
        if raw[:1] != bytes([ACK]):
            raise FxError(f"force {'ON' if on else 'OFF'} of {device} not acknowledged: {raw!r}")
        return {"device": device, "bit_address": f"0x{addr:04X}", "state": "ON" if on else "OFF"}


# --------------------------------------------------------------------------- computer link (format 1 / 4)

#: NAK error codes, FX Data Communication manual (computer link). Verify for your model.
LINK_ERRORS = {
    0x02: "sum check error",
    0x03: "protocol error (command format)",
    0x06: "character area error",
    0x07: "character error (device or value not valid)",
    0x0A: "PC number error",
    0x10: "PC number error",
    0x18: "remote error",
}


def link_device(device: str) -> str:
    """5-character device field: 'D100' -> 'D0100', 'X17' -> 'X0017', 'TN5' -> 'TN005'."""
    m = re.fullmatch(r"\s*([A-Za-z]{1,2})\s*([0-9]+)\s*", device)
    if not m:
        raise ValueError(f"device must look like D100, M12, X17, TN5: got {device!r}")
    kind, num = m.group(1).upper(), m.group(2)
    if kind in ("X", "Y") and re.search(r"[89]", num):
        raise ValueError(f"{kind} numbers are octal: {device!r}")
    width = 5 - len(kind)
    if len(num.lstrip("0") or "0") > width:
        raise ValueError(f"device number too long for the 5-character field: {device!r}")
    return kind + num.zfill(width)


def link_frame(station: int, cmd: str, chars: str, wait: int = 0, pc: int = 0xFF, fmt: int = 1, sum_check: bool = True) -> bytes:
    if not 0 <= station <= 0x0F:
        raise ValueError("station number 0-15 (00-0F)")
    if not 0 <= wait <= 15:
        raise ValueError("message wait 0-15 (x10 ms)")
    body = f"{station:02X}{pc:02X}{cmd}{wait:X}{chars}".encode("ascii")
    out = bytes([ENQ]) + body + (fx_sum(body) if sum_check else b"")
    return out + (b"\r\n" if fmt == 4 else b"")


def _link_complete(fmt: int):
    def done(b: bytes) -> bool:
        if not b:
            return False
        if fmt == 4:
            return b.endswith(b"\r\n")
        if b[0] == ACK:
            return len(b) >= 5
        if b[0] == NAK:
            return len(b) >= 7
        if b[0] == STX and ETX in b:
            return len(b) >= b.index(ETX) + 3
        return False

    return done


def parse_link_reply(raw: bytes, station: int, sum_check: bool = True) -> dict[str, Any]:
    r = raw.rstrip(b"\r\n")
    if not r:
        raise FxError("empty reply")
    head = r[1:5].decode("ascii", "replace")
    if r[0] == ACK:
        return {"ack": True, "station": head[:2]}
    if r[0] == NAK:
        code = int(r[5:7], 16) if len(r) >= 7 else None
        name = LINK_ERRORS.get(code or -1, "unknown error")
        raise FxError(f"computer link NAK from station {head[:2]}: error {code:02X} {name}" if code is not None else f"computer link NAK: {raw!r}", code)
    if r[0] != STX or ETX not in r:
        raise FxError(f"malformed computer link reply {raw!r}")
    e = r.index(ETX)
    if sum_check:
        got = r[e + 1 : e + 3]
        if fx_sum(r[1 : e + 1]) != got.upper():
            raise FxError(f"sum check mismatch in reply {raw!r}")
    if head[:2] != f"{station:02X}":
        raise FxError(f"reply from station {head[:2]}, expected {station:02X}")
    return {"station": head[:2], "data": r[5:e].decode("ascii")}


class FxLinkClient:
    def __init__(self, conn: "Connection", station: int = 0, pc: int = 0xFF, fmt: int = 1, wait: int = 0, sum_check: bool = True, timeout: float = 1.0):
        if fmt not in (1, 4):
            raise ValueError("format must be 1 or 4")
        self.c, self.station, self.pc, self.fmt, self.wait, self.sum_check, self.timeout = conn, station, pc, fmt, wait, sum_check, timeout

    def _x(self, cmd: str, chars: str) -> dict[str, Any]:
        req = link_frame(self.station, cmd, chars, self.wait, self.pc, self.fmt, self.sum_check)
        raw = exchange(self.c, req, complete=_link_complete(self.fmt), timeout=self.timeout)
        if not raw:
            raise FxError(
                f"no reply from computer link station {self.station:02X}. Check: line settings (now {line_settings(self.c)}; must match D8120 / PLC parameters, often 9600 7E1), "
                f"station number (D8121), format {self.fmt} vs the PLC setting, sum check on/off, RS-485 A/B wiring and termination, and that the port is set to dedicated protocol (computer link)."
            )
        return parse_link_reply(raw, self.station, self.sum_check)

    def read_bits(self, device: str, count: int) -> list[int]:
        if not 1 <= count <= 256:
            raise ValueError("count 1-256")
        d = self._x("BR", f"{link_device(device)}{count % 256:02X}")["data"]
        if len(d) != count:
            raise FxError(f"asked for {count} bits, got {len(d)} characters")
        return [1 if ch == "1" else 0 for ch in d]

    def read_words(self, device: str, count: int) -> list[int]:
        if not 1 <= count <= 64:
            raise ValueError("count 1-64 words")
        d = self._x("WR", f"{link_device(device)}{count:02X}")["data"]
        if len(d) != 4 * count:
            raise FxError(f"asked for {count} words, got {len(d)} characters")
        return [int(d[i : i + 4], 16) for i in range(0, len(d), 4)]

    def write_bits(self, device: str, bits: list[int]) -> dict[str, Any]:
        if not 1 <= len(bits) <= 160:
            raise ValueError("1-160 bits")
        self._x("BW", f"{link_device(device)}{len(bits) % 256:02X}" + "".join("1" if b else "0" for b in bits))
        return {"written": len(bits)}

    def write_words(self, device: str, values: list[int]) -> dict[str, Any]:
        if not 1 <= len(values) <= 64:
            raise ValueError("1-64 words")
        self._x("WW", f"{link_device(device)}{len(values):02X}" + "".join(f"{v & 0xFFFF:04X}" for v in values))
        return {"written": len(values)}
