"""PCCC (Programmable Controller Communication Commands): the command layer of DF1, DH+ and
DH-485, also carried over EtherNet/IP by the Execute PCCC service (0x4B, class 0x67).
Used by MicroLogix, SLC 500 and PLC-5. Reference: Rockwell 1770-6.5.16 (DF1 Protocol and
Command Set), chapters 6-10.

Command packet (after the link layer's DST/SRC bytes): CMD, STS, TNS (UINT, little-endian), FNC, data.
Reply: CMD | 0x40, STS, TNS, [EXT STS when STS = 0xF0], data.

Commands implemented:
  CMD 0x0F FNC 0xA2  SLC/MicroLogix protected typed logical read, 3 address fields
                     data: byte count, file number, file type, element, sub-element
  CMD 0x0F FNC 0xAA  protected typed logical write, 3 address fields (same + data)
  CMD 0x0F FNC 0xAB  protected typed logical masked write (same + mask + data), for bit writes
  CMD 0x0F FNC 0x68  PLC-5 typed read  (packet offset, total transaction, system address, size)
  CMD 0x0F FNC 0x67  PLC-5 typed write (packet offset, total transaction, system address, type/data params, data)
  CMD 0x06 FNC 0x03  diagnostic status (identifies the processor)
  CMD 0x06 FNC 0x00  echo
Address fields are one byte, or 0xFF followed by a UINT when the value is >= 255.

Unverified details (from memory of the manual and open-source drivers, not checked against
a capture from a real processor): the element/sub-element mapping for I and O files (slot,
word), the PLC-5 logical binary address level layout (level 1 = 0 for the data table), the
PLC-5 type/data parameter encoding, and the diagnostic status reply layout.
"""

from __future__ import annotations

import itertools
import re
import struct
from dataclasses import dataclass
from typing import Any, Protocol

from . import ProtocolError

#: file letter -> (file type code, element size in bytes, default file number)
FILE_TYPES: dict[str, tuple[int, int, int | None]] = {
    "O": (0x8B, 2, 0),
    "I": (0x8C, 2, 1),
    "S": (0x84, 2, 2),
    "B": (0x85, 2, 3),
    "T": (0x86, 6, 4),
    "C": (0x87, 6, 5),
    "R": (0x88, 6, 6),
    "N": (0x89, 2, 7),
    "F": (0x8A, 4, 8),
    "ST": (0x8D, 84, None),
    "A": (0x8E, 2, None),
    "L": (0x91, 4, None),
}

SUB_ELEMENTS = {
    "T": {"CON": 0, "PRE": 1, "ACC": 2},
    "C": {"CON": 0, "PRE": 1, "ACC": 2},
    "R": {"CON": 0, "LEN": 1, "POS": 2},
}
CONTROL_BITS = {
    "T": {"EN": 15, "TT": 14, "DN": 13},
    "C": {"CU": 15, "CD": 14, "DN": 13, "OV": 12, "UN": 11, "UA": 10},
    "R": {"EN": 15, "EU": 14, "DN": 13, "EM": 12, "ER": 11, "UL": 10, "IN": 9, "FD": 8},
}

#: STS byte. Low nibble: local (link) errors; high nibble: remote errors (1770-6.5.16 ch. 8).
STS_LOCAL = {
    0x01: "destination node is out of buffer space",
    0x02: "cannot guarantee delivery: link layer (the remote node did not ACK the command)",
    0x03: "duplicate token holder detected",
    0x04: "local port is disconnected",
    0x05: "application layer timed out waiting for a response",
    0x06: "duplicate node detected",
    0x07: "station is offline",
    0x08: "hardware fault",
}
STS_REMOTE = {
    0x10: "illegal command or format",
    0x20: "host has a problem and will not communicate",
    0x30: "remote node host is missing, disconnected or shut down",
    0x40: "host could not complete the function due to a hardware fault",
    0x50: "addressing problem or memory protect rungs",
    0x60: "function not allowed due to command protection selection",
    0x70: "processor is in program mode",
    0x80: "compatibility mode file missing or communication zone problem",
    0x90: "remote node cannot buffer the command",
    0xA0: "wait ACK (1775-KA buffer full)",
    0xB0: "remote node problem due to download",
    0xC0: "wait ACK (1775-KA buffer full)",
    0xF0: "error code in the EXT STS byte",
}
EXT_STS = {
    0x01: "a field has an illegal value",
    0x02: "fewer levels specified in the address than the minimum for any address",
    0x03: "more levels specified in the address than the system supports",
    0x04: "symbol not found",
    0x05: "symbol is of improper format",
    0x06: "address does not point to something usable (file or element does not exist)",
    0x07: "file is wrong size",
    0x08: "cannot complete request, situation has changed since the start of the command",
    0x09: "data or file is too large",
    0x0A: "transaction size plus word address is too large",
    0x0B: "access denied, improper privilege",
    0x0C: "condition cannot be generated, resource is not available",
    0x0D: "condition already exists, resource is already available",
    0x0E: "command cannot be executed",
    0x0F: "histogram overflow",
    0x10: "no access",
    0x11: "illegal data type",
    0x12: "invalid parameter or invalid data",
    0x13: "address reference exists to deleted area",
    0x14: "command execution failure for unknown reason",
    0x15: "data conversion error",
    0x16: "scanner not able to communicate with 1771 rack adapter",
    0x17: "type mismatch",
    0x18: "1771 module response was not valid",
    0x19: "duplicated label",
    0x1A: "file is open; another node owns it",
    0x1B: "another node is the program owner",
    0x1E: "data table element protection violation",
    0x1F: "temporary internal problem",
}
_HINTS = {
    0x10: "the processor does not support this command (SLC/MicroLogix use typed logical read/write; PLC-5 uses typed read/write)",
    0x50: "the file or element does not exist in this processor: check the address against the data files in the program",
    0x70: "put the processor in RUN or REMOTE RUN to write",
    0x02: "check the cable, baud rate, parity, error check (CRC/BCC) and that the channel is set to DF1 full duplex",
}
_EXT_HINTS = {0x06: "check that the data file exists and is large enough (file number and element)", 0x07: "the element is past the end of the file", 0x11: "the file type letter does not match the file (e.g. N vs F)"}


class PcccError(ProtocolError):
    def __init__(self, message: str, sts: int | None = None, ext: int | None = None):
        super().__init__(message)
        self.sts = sts
        self.ext = ext


def sts_text(sts: int, ext: int | None = None) -> str:
    parts = []
    if sts & 0x0F:
        parts.append(STS_LOCAL.get(sts & 0x0F, f"local error 0x{sts & 0x0F:02X}"))
    if sts & 0xF0 and sts & 0xF0 != 0xF0:
        parts.append(STS_REMOTE.get(sts & 0xF0, f"remote error 0x{sts & 0xF0:02X}"))
    msg = f"PCCC STS 0x{sts:02X} " + "; ".join(parts)
    hint = _HINTS.get(sts & 0xF0) or _HINTS.get(sts & 0x0F)
    if sts & 0xF0 == 0xF0 and ext is not None:
        msg = f"PCCC STS 0xF0 EXT STS 0x{ext:02X} {EXT_STS.get(ext, 'unknown extended status')}"
        hint = _EXT_HINTS.get(ext)
    return msg + (f": {hint}" if hint else "")


# --------------------------------------------------------------------------- addresses


@dataclass
class PcccAddress:
    text: str
    letter: str
    file: int
    type_code: int
    element: int
    sub_element: int | None  # None = whole element
    bit: int | None
    element_size: int

    @property
    def unit_size(self) -> int:
        """Bytes read per element: a sub-element or bit read is one 16-bit word."""
        if self.sub_element is not None and self.letter in ("T", "C", "R"):
            return 2
        return self.element_size

    def to_dict(self) -> dict[str, Any]:
        return {"address": self.text, "file_type": self.letter, "file_type_code": f"0x{self.type_code:02X}", "file": self.file, "element": self.element, "sub_element": self.sub_element, "bit": self.bit}


_ADDR = re.compile(r"^(?P<letter>ST|[OISBTCRNFAL])(?P<file>\d{1,3})?(?::(?P<elem>\d{1,4}))?(?:\.(?P<sub>[A-Z]+|\d{1,2}))?(?:/(?P<bit>[A-Z]+|\d{1,4}))?$")


def parse_address(text: str) -> PcccAddress:
    """Data-table address: N7:0, F8:3, B3:0/5, B3/21, T4:0.ACC, T4:0/DN, C5:0.PRE, S:1, S:1/5,
    I:0, I:0.1/3, O:0/0, ST9:0, L10:0 (MicroLogix long), A11:0."""
    t = text.strip().upper().replace(" ", "")
    m = _ADDR.match(t)
    if not m:
        raise ValueError(f"cannot parse PCCC address {text!r}: expected forms N7:0, F8:3, B3:0/5, B3/21, T4:0.ACC, T4:0/DN, S:1, I:0.0/3, ST9:0, L10:0")
    letter = m.group("letter")
    type_code, size, default_file = FILE_TYPES[letter]
    if m.group("file") is not None:
        fnum = int(m.group("file"))
    elif default_file is not None:
        fnum = default_file
    else:
        raise ValueError(f"{text}: file number required for {letter} files (e.g. {letter}9:0)")
    elem = m.group("elem")
    sub = m.group("sub")
    bit = m.group("bit")
    if elem is None:
        # B3/21 style: bit number counted across the file
        if letter not in ("B", "N", "S", "I", "O") or bit is None or not bit.isdigit():
            raise ValueError(f"{text}: element number missing (e.g. {letter}{fnum}:0)")
        b = int(bit)
        return PcccAddress(t, letter, fnum, type_code, b // 16, 0 if letter in ("I", "O") else None, b % 16, size)
    element = int(elem)
    sub_el: int | None = None
    bitn: int | None = None
    if letter in ("T", "C", "R"):
        names = SUB_ELEMENTS[letter]
        bits = CONTROL_BITS[letter]
        for token, is_bit in ((sub, False), (bit, True)):
            if token is None:
                continue
            if token in names:
                sub_el = names[token]
            elif token in bits:
                sub_el, bitn = 0, bits[token]
            elif token.isdigit() and is_bit:
                bitn = int(token)
                sub_el = sub_el or 0
            elif token.isdigit():
                sub_el = int(token)
            else:
                raise ValueError(f"{text}: {token} is not a {letter} member (use {', '.join(list(names) + list(bits))})")
    else:
        if sub is not None:
            if not sub.isdigit():
                raise ValueError(f"{text}: '.{sub}' is only valid for T, C and R files")
            sub_el = int(sub)
        elif letter in ("I", "O"):
            sub_el = 0
        if bit is not None:
            if not bit.isdigit():
                raise ValueError(f"{text}: bit must be a number")
            bitn = int(bit)
            if letter in ("F", "ST"):
                raise ValueError(f"{text}: bit addressing is not valid for {letter} files")
            if bitn > (31 if letter == "L" else 15):
                raise ValueError(f"{text}: bit {bitn} out of range")
    return PcccAddress(t, letter, fnum, type_code, element, sub_el, bitn, size)


def _field(n: int) -> bytes:
    return bytes([n]) if n < 0xFF else b"\xff" + struct.pack("<H", n)


def slc_address_fields(a: PcccAddress) -> bytes:
    return _field(a.file) + bytes([a.type_code]) + _field(a.element) + _field(a.sub_element or 0)


# --------------------------------------------------------------------------- values


def _swap_pairs(b: bytes) -> bytes:
    b = b + (b"\x00" if len(b) % 2 else b"")
    return b"".join(b[i + 1 : i + 2] + b[i : i + 1] for i in range(0, len(b), 2))


def decode(a: PcccAddress, data: bytes, count: int = 1) -> list[Any]:
    letter = a.letter
    if a.unit_size == 2 and letter in ("T", "C", "R"):
        vals = list(struct.unpack(f"<{len(data) // 2}h", data[: len(data) // 2 * 2]))
        return vals
    if letter == "F":
        return [round(v, 7) for v in struct.unpack(f"<{len(data) // 4}f", data[: len(data) // 4 * 4])]
    if letter == "L":
        return list(struct.unpack(f"<{len(data) // 4}i", data[: len(data) // 4 * 4]))
    if letter == "N":
        return list(struct.unpack(f"<{len(data) // 2}h", data[: len(data) // 2 * 2]))
    if letter in ("B", "S", "I", "O", "A"):
        return list(struct.unpack(f"<{len(data) // 2}H", data[: len(data) // 2 * 2]))
    if letter in ("T", "C", "R"):
        out = []
        for i in range(0, len(data) - 5, 6):
            con, w1, w2 = struct.unpack("<Hhh", data[i : i + 6])
            item: dict[str, Any] = {n: bool(con >> b & 1) for n, b in CONTROL_BITS[letter].items()}
            names = SUB_ELEMENTS[letter]
            item[[k for k, v in names.items() if v == 1][0]] = w1
            item[[k for k, v in names.items() if v == 2][0]] = w2
            item["control_word"] = f"0x{con:04X}"
            out.append(item)
        return out
    if letter == "ST":
        out = []
        for i in range(0, len(data) - 1, 84):
            ln = min(struct.unpack("<H", data[i : i + 2])[0], 82)
            out.append(_swap_pairs(data[i + 2 : i + 84])[:ln].decode("latin-1"))
        return out
    return [data.hex(" ")]


def encode(a: PcccAddress, values: list[Any]) -> bytes:
    letter = a.letter
    out = b""
    for v in values:
        if letter == "F":
            out += struct.pack("<f", float(v))
        elif letter == "L":
            out += struct.pack("<i", int(v))
        elif letter == "ST":
            raw = str(v).encode("latin-1")
            if len(raw) > 82:
                raise ValueError("ST strings hold at most 82 characters")
            out += struct.pack("<H", len(raw)) + _swap_pairs(raw.ljust(82, b"\x00"))
        elif letter in ("T", "C", "R") and a.unit_size == 6:
            raise ValueError(f"write a member of {a.text} (e.g. {a.text}.PRE), not the whole element")
        else:
            iv = int(v, 0) if isinstance(v, str) else int(v)
            if not -32768 <= iv <= 65535:
                raise ValueError(f"{v} does not fit in a 16-bit word")
            out += struct.pack("<H", iv & 0xFFFF)
    return out


# --------------------------------------------------------------------------- PLC-5 helpers (unverified)


def plc5_system_address(a: PcccAddress) -> bytes:
    """PLC-5 logical binary address: mask byte (bit n set = level n+1 present) then levels.
    Data table: level 1 = 0, level 2 = file, level 3 = element, level 4 = sub-element."""
    levels = [0, a.file, a.element] + ([a.sub_element] if a.sub_element else [])
    mask = (1 << len(levels)) - 1
    return bytes([mask]) + b"".join(_field(x) for x in levels)


def _minbytes(n: int) -> bytes:
    ln = max(1, (n.bit_length() + 7) // 8)
    return n.to_bytes(ln, "little")


def type_param(type_id: int, size: int) -> bytes:
    """PCCC type/data parameter: flag byte (type in bits 4-7 or count of type bytes in 4-6 with bit 7 set;
    size in bits 0-3 or count of size bytes in 0-2 with bit 3 set), then extended type, then extended size."""
    flag = 0
    tail = b""
    if type_id <= 7:
        flag |= type_id << 4
    else:
        tb = _minbytes(type_id)
        flag |= 0x80 | (len(tb) << 4)
        tail += tb
    if size <= 7:
        flag |= size
    else:
        sb = _minbytes(size)
        flag |= 0x08 | len(sb)
        tail += sb
    return bytes([flag]) + tail


def parse_type_param(b: bytes, i: int = 0) -> tuple[int, int, int]:
    flag = b[i]
    i += 1
    if flag & 0x80:
        n = (flag >> 4) & 0x07
        type_id = int.from_bytes(b[i : i + n], "little")
        i += n
    else:
        type_id = flag >> 4
    if flag & 0x08:
        n = flag & 0x07
        size = int.from_bytes(b[i : i + n], "little")
        i += n
    else:
        size = flag & 0x07
    return type_id, size, i


PLC5_TYPE = {"B": (2, 2), "N": (4, 2), "S": (4, 2), "I": (4, 2), "O": (4, 2), "A": (4, 2), "T": (5, 6), "C": (6, 6), "R": (7, 6), "F": (8, 4)}


def plc5_data_params(a: PcccAddress, count: int) -> bytes:
    tid, size = PLC5_TYPE.get(a.letter, (4, 2))
    if a.unit_size == 2:
        tid, size = 4, 2
    elem = type_param(tid, size)
    return type_param(9, len(elem) + size * count) + elem


def strip_plc5_params(data: bytes) -> bytes:
    """Skip the type/data parameter(s) in front of PLC-5 typed read data."""
    tid, size, i = parse_type_param(data, 0)
    if tid == 9:  # array: element descriptor follows
        _t, _s, i = parse_type_param(data, i)
    return data[i:]


# --------------------------------------------------------------------------- client


class PcccLink(Protocol):
    def exchange(self, packet: bytes, timeout: float | None = None) -> bytes:
        """Send CMD,STS,TNS,FNC,data and return the reply starting at CMD."""


class PcccClient:
    _tns = itertools.count(1)

    def __init__(self, link: PcccLink, max_bytes: int = 236):
        self.link = link
        self.max_bytes = max_bytes  # SLC 5/0x typed logical read limit per request
        self.last: dict[str, Any] = {}

    def execute(self, cmd: int, fnc: int | None, data: bytes = b"", timeout: float | None = None) -> bytes:
        tns = next(self._tns) & 0xFFFF or 1
        pkt = bytes([cmd, 0]) + struct.pack("<H", tns) + (bytes([fnc]) if fnc is not None else b"") + data
        rep = self.link.exchange(pkt, timeout)
        self.last = {"pccc_tx": pkt.hex(" "), "pccc_rx": rep.hex(" ")}
        if len(rep) < 4:
            raise PcccError(f"PCCC reply too short: {rep.hex(' ')}")
        rcmd, sts, rtns = rep[0], rep[1], struct.unpack("<H", rep[2:4])[0]
        if rcmd != cmd | 0x40:
            raise PcccError(f"PCCC reply command 0x{rcmd:02X} does not answer command 0x{cmd:02X}")
        if rtns != tns:
            raise PcccError(f"PCCC reply TNS {rtns} does not match request TNS {tns} (stale reply): retry")
        if sts:
            ext = rep[4] if sts == 0xF0 and len(rep) > 4 else None
            raise PcccError(sts_text(sts, ext), sts, ext)
        return rep[4:]

    # -- SLC / MicroLogix
    def read(self, address: str, count: int = 1, plc5: bool = False) -> dict[str, Any]:
        a = parse_address(address)
        if a.bit is not None:
            count = 1
        if a.letter in ("T", "C", "R") and a.sub_element is not None and count > 1:
            raise ValueError("read one timer/counter/control member at a time (or read the whole element without .ACC/.PRE)")
        total = a.unit_size * count
        data = b""
        elem = a.element
        per = max(a.unit_size, (self.max_bytes // a.unit_size) * a.unit_size)
        while len(data) < total:
            n = min(per, total - len(data))
            sub = PcccAddress(a.text, a.letter, a.file, a.type_code, elem, a.sub_element, a.bit, a.element_size)
            if plc5:
                cnt = n // a.unit_size
                rep = self.execute(0x0F, 0x68, struct.pack("<HH", 0, cnt) + plc5_system_address(sub) + struct.pack("<H", cnt))
                chunk = strip_plc5_params(rep)
            else:
                chunk = self.execute(0x0F, 0xA2, bytes([n]) + slc_address_fields(sub))
            if not chunk:
                raise PcccError(f"{address}: processor returned no data")
            data += chunk[:n]
            elem += n // a.unit_size if a.unit_size == a.element_size else 1
        values = decode(a, data, count)
        out: dict[str, Any] = {"address": a.text, **{k: v for k, v in a.to_dict().items() if k != "address"}}
        if a.bit is not None:
            word = int(values[0]) if not isinstance(values[0], dict) else int(values[0]["control_word"], 16)
            out["value"] = bool(word >> a.bit & 1)
            out["word_value"] = word
        else:
            out["value"] = values[0] if count == 1 else values
        out["raw"] = data.hex(" ")
        return out

    def write(self, address: str, values: list[Any], plc5: bool = False) -> dict[str, Any]:
        a = parse_address(address)
        if a.bit is not None:
            on = values[0] if not isinstance(values[0], str) else values[0].lower() in ("1", "true", "on")
            size = 4 if a.letter == "L" else 2
            mask = (1 << a.bit).to_bytes(size, "little")
            val = ((1 << a.bit) if on else 0).to_bytes(size, "little")
            if plc5:
                raise PcccError("bit writes over PLC-5 typed write are not implemented: write the whole word")
            self.execute(0x0F, 0xAB, bytes([size]) + slc_address_fields(a) + mask + val)
            return {"address": a.text, "written": bool(on), "command": "masked write 0xAB"}
        payload = encode(a, values)
        if len(payload) > self.max_bytes:
            raise ValueError(f"write of {len(payload)} bytes exceeds {self.max_bytes} per request: write fewer elements")
        if plc5:
            self.execute(0x0F, 0x67, struct.pack("<HH", 0, len(values)) + plc5_system_address(a) + plc5_data_params(a, len(values)) + payload)
            cmd = "PLC-5 typed write 0x67"
        else:
            self.execute(0x0F, 0xAA, bytes([len(payload)]) + slc_address_fields(a) + payload)
            cmd = "typed logical write 0xAA"
        return {"address": a.text, "written": values if len(values) > 1 else values[0], "command": cmd}

    def diagnostic_status(self) -> dict[str, Any]:
        data = self.execute(0x06, 0x03)
        runs = [r.decode("ascii").strip() for r in re.findall(rb"[\x20-\x7e]{4,}", data)]
        return {"raw": data.hex(" "), "length": len(data), "text": runs, "note": "Layout of this reply varies by processor family; 'text' holds the printable runs (catalog number/series on SLC and MicroLogix)."}

    def echo(self, payload: bytes = b"wirepilot") -> dict[str, Any]:
        data = self.execute(0x06, 0x00, payload)
        return {"sent": payload.hex(" "), "received": data.hex(" "), "ok": data == payload}


# --------------------------------------------------------------------------- PCCC over EtherNet/IP

EXECUTE_PCCC = 0x4B
PCCC_CLASS = 0x67


class EnipPcccLink:
    """Execute PCCC (service 0x4B) to the PCCC object (class 0x67, instance 1).
    Request data: requestor ID (length USINT = 7, vendor UINT, serial UDINT), then CMD, STS, TNS, FNC, data.
    Reply data: the requestor ID echoed, then CMD|0x40, STS, TNS, [EXT STS], data.
    `cip` is a CipClient; give it a route only when the PCCC target sits behind a ControlLogix
    backplane or a 1756-DHRIO (MicroLogix, SLC 5/05 and PLC-5E take an empty route)."""

    def __init__(self, cip: Any, vendor_id: int = 0x0A1C, serial: int = 0x41494331):
        self.cip = cip
        self.vendor_id = vendor_id
        self.serial = serial

    def exchange(self, packet: bytes, timeout: float | None = None) -> bytes:
        from .cip import logical_path

        req_id = bytes([7]) + struct.pack("<HI", self.vendor_id, self.serial)
        rep = self.cip.request(EXECUTE_PCCC, logical_path(PCCC_CLASS, 1), req_id + packet)
        d = rep.data
        if not d:
            raise PcccError("Execute PCCC reply carried no data")
        n = d[0]
        return d[n:]
