"""Danfoss FC protocol (VLT AutomationDrive FC 301/302, VLT HVAC FC 102, AQUA FC 202, Micro Drive FC 51 ...).

Telegram: STX(0x02) LGE ADR data BCC
  LGE  = number of bytes after LGE: data bytes + ADR + BCC (6 for 4 data bytes, 14 for 12)
  ADR  = address 1-31 sent as is ("format 1-31"; bit 5 = broadcast), or 0x80 | address for
         addresses 1-126 ("format 1-126")
  data = [PKE IND PWEhigh PWElow] PCD1 PCD2       (parameter block of 8 bytes is optional)
         PKE: AK in bits 12-15, PNU (parameter number without the dash, 3-41 -> 341) in bits 0-11
         PCD1: control word CTW (to drive) / status word STW (from drive)
         PCD2: bus reference REF / main actual value MAV; 0x4000 = 100 % of the reference range
  BCC  = XOR of every preceding byte, STX included (same rule as Siemens USS)
Examples from the FC 300 design guide (FC protocol chapter): write 4-14 = 100.0 Hz uses
PKE E19E (AK 14 = write word to RAM and EEPROM, PNU 414), PWE 000003E8; read 3-41 uses PKE 1155.
Parameter values are integers scaled by the parameter's conversion index (e.g. -2: 1000 = 10.00).

Line: drive parameter 8-30 Protocol = FC, 8-31 Address (default 1), 8-32 Baud (default 9600),
8-33 Parity / stop bits (default even parity, 1 stop bit). Not yet exercised against a real drive.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from ..checksums import xor8
from . import ProtocolError
from .serial_exchange import exchange, line_settings

if TYPE_CHECKING:
    from ..connection import Connection

STX = 0x02
DEFAULT_LINE = "9600 8E1"

AK_REQUEST = {"none": 0, "read": 1, "write_ram_word": 2, "write_ram_dword": 3, "write_eeprom_dword": 13, "write_eeprom_word": 14, "text": 15}
AK_RESPONSE = {0: "no response", 1: "value transferred (word)", 2: "value transferred (double word)", 7: "command cannot be performed", 15: "text transferred"}
#: Error numbers returned in PWE low with AK 7 (FC 300 design guide).
PARAM_ERRORS = {
    0: "illegal parameter number",
    1: "parameter cannot be changed",
    2: "upper or lower limit exceeded",
    3: "subindex corrupted",
    4: "no array",
    5: "wrong data type",
    11: "no parameter write access (wrong mode, e.g. drive running or not in the active set-up)",
    17: "not allowed while running",
    18: "other error",
    130: "no bus access for this parameter",
    131: "data change not possible because factory setup is selected",
}

#: FC profile control word bits (parameter 8-10 Control profile = FC profile).
CTW_BITS = {
    0: "reference select bit 0",
    1: "reference select bit 1",
    2: "no DC brake (0 = DC brake)",
    3: "no coast (0 = coast stop)",
    4: "no quick stop (0 = quick stop)",
    5: "no freeze output (0 = hold output frequency)",
    6: "ramp start (0 = ramp stop)",
    7: "reset (rising edge)",
    8: "jog",
    9: "ramp 2 (0 = ramp 1)",
    10: "data valid",
    11: "relay 01",
    12: "relay 04",
    13: "set-up select bit 0",
    14: "set-up select bit 1",
    15: "reverse",
}
CTW_START = 0x047C
CTW_STOP = 0x043C
CTW_COAST = 0x0434
CTW_RESET = 0x04BC

#: FC profile status word bits, meaning when the bit is 1.
STW_BITS = {
    0: "control ready",
    1: "drive ready",
    2: "enabled (0 = coasting)",
    3: "trip",
    4: "error (no trip)",
    5: "reserved",
    6: "trip lock",
    7: "warning",
    8: "speed = reference",
    9: "bus control (0 = local operation)",
    10: "within frequency limit",
    11: "running",
    12: "drive OK (0 = stopped, auto start)",
    13: "voltage exceeded",
    14: "torque exceeded",
    15: "thermal / timer exceeded",
}


class DanfossError(ProtocolError):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


def pnu_from_text(parameter: str | int) -> int:
    """'3-41' -> 341, '16-13' -> 1613, 341 -> 341."""
    if isinstance(parameter, int):
        return parameter
    s = str(parameter).strip()
    if "-" in s:
        a, b = s.split("-", 1)
        return int(a) * 100 + int(b)
    return int(s)


def adr_byte(address: int, broadcast: bool = False) -> int:
    if broadcast:
        return 0x20
    if 1 <= address <= 31:
        return address
    if 1 <= address <= 126:
        return 0x80 | address
    raise ValueError("Danfoss FC address must be 1-126")


def build(address: int, pcd: tuple[int, int] = (0, 0), pkw: tuple[int, int, int] | None = None, broadcast: bool = False) -> bytes:
    """pkw = (PKE, IND, PWE as 32-bit). Without pkw a 4-data-byte telegram is sent."""
    data = b""
    if pkw is not None:
        pke, ind, pwe = pkw
        data = struct.pack(">HHI", pke & 0xFFFF, ind & 0xFFFF, pwe & 0xFFFFFFFF)
    data += struct.pack(">HH", pcd[0] & 0xFFFF, pcd[1] & 0xFFFF)
    body = bytes([STX, len(data) + 2, adr_byte(address, broadcast)]) + data
    return body + bytes([xor8(body)])


def pke(ak: int, pnu: int) -> int:
    if not 0 <= pnu <= 0x0FFF:
        raise ValueError("parameter number must be 0-4095 (e.g. 3-41 -> 341)")
    return (ak << 12) | pnu


def expected_length(buf: bytes) -> int | None:
    if len(buf) >= 2 and buf[0] == STX:
        return buf[1] + 2
    return None


def decode_bits(word: int, table: dict[int, str]) -> list[str]:
    return [name for bit, name in table.items() if word >> bit & 1]


def parse(frame: bytes) -> dict[str, Any]:
    if len(frame) < 4 or frame[0] != STX:
        raise DanfossError(f"FC telegram must start with STX 0x02: {frame.hex(' ')}")
    n = frame[1] + 2
    if len(frame) < n:
        raise DanfossError(f"telegram shorter than LGE={frame[1]} says: {frame.hex(' ')}")
    frame = frame[:n]
    if xor8(frame[:-1]) != frame[-1]:
        raise DanfossError(f"bad BCC in {frame.hex(' ')}: noise, or parity mismatch (FC default {DEFAULT_LINE})")
    adr = frame[2]
    data = frame[3:-1]
    out: dict[str, Any] = {"address": adr & 0x7F if adr & 0x80 else adr & 0x1F, "raw": frame.hex(" ")}
    if len(data) >= 12:
        p, ind, pwe = struct.unpack(">HHI", data[:8])
        ak = p >> 12
        out["pkw"] = {"ak": ak, "ak_meaning": AK_RESPONSE.get(ak, "?"), "pnu": p & 0x0FFF, "ind": ind, "pwe": pwe}
        data = data[8:]
    if len(data) >= 4:
        stw, mav = struct.unpack(">HH", data[:4])
        out["status_word"] = f"0x{stw:04X}"
        out["status"] = decode_bits(stw, STW_BITS)
        out["main_actual_value"] = mav
        out["main_actual_percent"] = round(struct.unpack(">h", struct.pack(">H", mav))[0] * 100 / 0x4000, 2)
    return out


class DanfossFC:
    def __init__(self, conn: "Connection", address: int = 1, timeout: float = 0.5):
        self.c, self.address, self.timeout = conn, address, timeout

    def _x(self, frame: bytes) -> dict[str, Any]:
        raw = exchange(self.c, frame, complete=lambda b: (n := expected_length(b)) is not None and len(b) >= n, timeout=self.timeout)
        if not raw:
            raise DanfossError(
                f"no reply from Danfoss FC drive at address {self.address}. Check: line settings (now {line_settings(self.c)}, FC default {DEFAULT_LINE}), "
                "8-30 Protocol = FC (not Modbus RTU), 8-31 address, 8-32 baud, RS-485 on terminals 68 (+) / 69 (-) with 61 common, bus termination switch."
            )
        r = parse(raw)
        if r["address"] != self.address:
            raise DanfossError(f"reply from address {r['address']}, expected {self.address}")
        return r

    def transact(self, pcd: tuple[int, int] = (0, 0), pkw: tuple[int, int, int] | None = None) -> dict[str, Any]:
        return self._x(build(self.address, pcd, pkw))

    def _check(self, r: dict[str, Any], what: str) -> dict[str, Any]:
        k = r.get("pkw")
        if not k:
            raise DanfossError(f"{what}: the drive answered without a parameter block")
        if k["ak"] == 7:
            code = k["pwe"] & 0xFFFF
            raise DanfossError(f"{what} refused: error {code} {PARAM_ERRORS.get(code, 'unknown error')}", code)
        return k

    def read_parameter(self, parameter: str | int, index: int = 0, pcd: tuple[int, int] = (0, 0)) -> dict[str, Any]:
        pnu = pnu_from_text(parameter)
        r = self.transact(pcd, (pke(AK_REQUEST["read"], pnu), index & 0xFF, 0))
        k = self._check(r, f"read of parameter {parameter}")
        v = k["pwe"]
        signed = v - (1 << 32) if v & 0x80000000 else v
        return {"parameter": parameter, "pnu": pnu, "index": index, "value": v, "value_signed": signed, "ak": k["ak"], "ak_meaning": k["ak_meaning"], "status_word": r.get("status_word"), "status": r.get("status")}

    def write_parameter(self, parameter: str | int, value: int, index: int = 0, eeprom: bool = False, dword: bool = False, pcd: tuple[int, int] = (0, 0)) -> dict[str, Any]:
        pnu = pnu_from_text(parameter)
        ak = AK_REQUEST[("write_eeprom_" if eeprom else "write_ram_") + ("dword" if dword else "word")]
        r = self.transact(pcd, (pke(ak, pnu), index & 0xFF, value & (0xFFFFFFFF if dword else 0xFFFF)))
        k = self._check(r, f"write of parameter {parameter}")
        return {"parameter": parameter, "pnu": pnu, "written": value, "readback": k["pwe"], "ak": k["ak"], "status_word": r.get("status_word")}
