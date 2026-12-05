"""Mitsubishi inverter protocol (computer link) for FR-E700/E800, FR-D700, FR-A700/A800, FR-F800.

Frames (ASCII, from the FR-E700/E800 instruction manuals, "Mitsubishi inverter protocol"):
  write  (A)  ENQ station(2 hex) code(2 hex) wait(1 hex, x10 ms) data(4 hex) sum(2) [CR]
  write  (A') same with 2-digit data (run command FA, ...)
  read   (B)  ENQ station code wait sum [CR]
  reply  (C)  ACK station [CR]                      write accepted
  reply  (D)  NAK station error(1 char) [CR]        write refused
  reply  (E)  STX station data(4) ETX sum [CR]      read data (E': 2 digits)
  reply  (F)  NAK station error [CR]
  after a read the computer confirms with ACK station [CR] (G) or NAK station [CR] (H).
sum = low byte of the sum of the ASCII codes from the station number to the end of the data
(ENQ/STX and ETX excluded). Manual examples: ENQ "01E1107AD" sum "F4"; STX "011770" ETX sum "30".
The wait digit is present only when Pr.123 (PU port) / Pr.337 (RS-485 terminals) = 9999
(the default); with a fixed waiting time in the parameter, pass wait=None to leave it out.
The CR/LF after each frame follows Pr.124 / Pr.341 (default 1 = CR).

Defaults on the PU connector: Pr.117 station 0, Pr.118 19200 baud, Pr.119 = 1 (8 data
bits, 2 stop bits), Pr.120 = 2 (even parity) -> 19200 8E2. Pr.122 communication check:
9999 disables the loss-of-communication trip. Not yet exercised against a real inverter.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .serial_exchange import exchange, line_settings

if TYPE_CHECKING:
    from ..connection import Connection

STX, ETX, ENQ, ACK, NAK, CR = 0x02, 0x03, 0x05, 0x06, 0x15, 0x0D
DEFAULT_LINE = "19200 8E2"

ERRORS = {
    "0": "computer NAK error (the inverter got NAK from us too many times)",
    "1": "parity error (check Pr.120 parity)",
    "2": "sum check error",
    "3": "protocol error (frame format, waiting-time digit present/absent vs Pr.123)",
    "4": "framing error (check stop bits / data length Pr.119)",
    "5": "overrun error",
    "7": "character error (character not accepted)",
    "A": "mode error (write attempted outside NET operation mode or while running: check Pr.79 / Pr.340)",
    "B": "instruction code error",
    "C": "data range error",
}

#: Common instruction codes (FR-E700/E800). Read codes: 4-digit data unless noted.
CODES = {
    "operation_mode_read": "7B",
    "operation_mode_write": "FB",
    "output_frequency": "6F",
    "output_current": "70",
    "output_voltage": "71",
    "status_monitor": "7A",
    "run_command": "FA",
    "set_frequency_read_ram": "6D",
    "set_frequency_read_eeprom": "6E",
    "set_frequency_write_ram": "ED",
    "set_frequency_write_eeprom": "EE",
}
OPERATION_MODES = {0x0000: "NET (network) operation", 0x0001: "external operation", 0x0002: "PU operation"}
STATUS_BITS = {0: "RUN (running)", 1: "forward running", 2: "reverse running", 3: "SU (up to frequency)", 4: "OL (overload)", 6: "FU (frequency detection)", 7: "ABC (fault)"}
RUN_BITS = {"stop": 0x00, "forward": 0x02, "reverse": 0x04}


class MitsuInverterError(ProtocolError):
    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        self.code = code


def sum_check(chars: str) -> str:
    return f"{sum(chars.encode('ascii')) & 0xFF:02X}"


def _term(cr_lf: int) -> bytes:
    return {0: b"", 1: b"\r", 2: b"\r\n"}[cr_lf]


def build_read(station: int, code: str, wait: int | None = 0, cr_lf: int = 1) -> bytes:
    body = f"{station:02X}{code.upper()}" + ("" if wait is None else f"{wait:X}")
    return bytes([ENQ]) + (body + sum_check(body)).encode() + _term(cr_lf)


def build_write(station: int, code: str, data: int, digits: int = 4, wait: int | None = 0, cr_lf: int = 1) -> bytes:
    if digits not in (2, 4, 6):
        raise ValueError("data digits 2, 4 or 6")
    body = f"{station:02X}{code.upper()}" + ("" if wait is None else f"{wait:X}") + f"{data & ((1 << (4 * digits)) - 1):0{digits}X}"
    return bytes([ENQ]) + (body + sum_check(body)).encode() + _term(cr_lf)


def _complete(cr_lf: int):
    def done(b: bytes) -> bool:
        if not b:
            return False
        if cr_lf:
            return b.endswith(_term(cr_lf)) and len(b) >= 3
        if b[0] == ACK:
            return len(b) >= 3
        if b[0] == NAK:
            return len(b) >= 4
        if b[0] == STX and ETX in b:
            return len(b) >= b.index(ETX) + 3
        return False

    return done


def parse_reply(raw: bytes, station: int) -> dict[str, Any]:
    r = raw.rstrip(b"\r\n")
    if not r:
        raise MitsuInverterError("empty reply")
    st = r[1:3].decode("ascii", "replace")
    if st.upper() != f"{station:02X}":
        raise MitsuInverterError(f"reply from station {st}, expected {station:02X}")
    if r[0] == ACK:
        return {"ack": True}
    if r[0] == NAK:
        code = chr(r[3]) if len(r) > 3 else "?"
        raise MitsuInverterError(f"inverter NAK, error {code}: {ERRORS.get(code.upper(), 'unknown error code')}", code)
    if r[0] != STX or ETX not in r:
        raise MitsuInverterError(f"malformed reply {raw!r}")
    e = r.index(ETX)
    chars = r[1:e].decode("ascii")
    got = r[e + 1 : e + 3].decode("ascii", "replace")
    if sum_check(chars) != got.upper():
        raise MitsuInverterError(f"sum check mismatch in reply {raw!r} (got {got}, computed {sum_check(chars)})")
    return {"data": chars[2:], "value": int(chars[2:], 16)}


class MitsuInverter:
    def __init__(self, conn: "Connection", station: int = 0, wait: int | None = 0, cr_lf: int = 1, timeout: float = 1.0):
        if not 0 <= station <= 31:
            raise ValueError("station number 0-31")
        if cr_lf not in (0, 1, 2):
            raise ValueError("cr_lf 0 (none), 1 (CR) or 2 (CR LF), as in Pr.124")
        self.c, self.station, self.wait, self.cr_lf, self.timeout = conn, station, wait, cr_lf, timeout

    def _x(self, req: bytes) -> bytes:
        raw = exchange(self.c, req, complete=_complete(self.cr_lf), timeout=self.timeout)
        if not raw:
            raise MitsuInverterError(
                f"no reply from inverter station {self.station}. Check: line settings (now {line_settings(self.c)}, PU-port default {DEFAULT_LINE}: Pr.118/119/120), "
                "station number (Pr.117 PU port / Pr.331 RS-485 terminals), protocol = Mitsubishi inverter protocol (Pr.549 = 0), CR/LF setting (Pr.124), "
                "waiting-time digit (Pr.123 = 9999 means it is in the frame), RS-485 pairs (PU connector: SDA/SDB/RDA/RDB, 4-wire)."
            )
        return raw

    def read(self, code: str) -> dict[str, Any]:
        r = parse_reply(self._x(build_read(self.station, code, self.wait, self.cr_lf)), self.station)
        # confirm reception (format G); the inverter does not answer it
        conf = bytes([ACK]) + f"{self.station:02X}".encode() + _term(self.cr_lf)
        self.c.write(conf)
        if self.c.echo:
            self.c.read(timeout=0.2, until=conf)  # swallow our own echo so it is not taken as the next reply
        return {"code": code.upper(), **r}

    def write(self, code: str, data: int, digits: int = 4) -> dict[str, Any]:
        parse_reply(self._x(build_write(self.station, code, data, digits, self.wait, self.cr_lf)), self.station)
        return {"code": code.upper(), "written": f"{data:0{digits}X}"}

    def status(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        s = self.read(CODES["status_monitor"])["value"]
        out["status_byte"] = f"0x{s & 0xFF:02X}"
        out["status"] = [name for bit, name in STATUS_BITS.items() if s >> bit & 1]
        m = self.read(CODES["operation_mode_read"])["value"]
        out["operation_mode"] = OPERATION_MODES.get(m, f"0x{m:04X}")
        out["output_frequency_hz"] = self.read(CODES["output_frequency"])["value"] / 100
        out["output_current_a"] = self.read(CODES["output_current"])["value"] / 100
        out["output_voltage_v"] = self.read(CODES["output_voltage"])["value"] / 10
        return out
