"""Mitsubishi MC protocol (MELSEC communication protocol) / SLMP, 3E frame in binary and
ASCII codes over TCP or UDP, plus the 1E frame used by FX3U-ENET(-ADP) and A-compatible units.

3E binary request (multi-byte fields little-endian):

    50 00 | network 00 | PC no FF | module I/O FF 03 | station 00 | data length:2 |
    monitoring timer:2 (x 250 ms) | command:2 | subcommand:2 | request data

Data length counts from the monitoring timer to the end. The response starts with ``D0 00``,
the same routing bytes, a data length, the end code (0 = normal) and the data. Reading
D100..D102 is the manual's example::

    50 00 00 FF FF 03 00 0C 00 10 00 01 04 00 00 64 00 00 A8 03 00

3E ASCII carries the same fields as upper-case hex text (device codes as two characters,
device numbers as six digits, decimal or hex according to the device).

There is no fixed port: the MC/SLMP port is set in the PLC (GX Works2/3 Ethernet settings:
"MC protocol" / "SLMP connection module", TCP or UDP, binary or ASCII). The code setting
(binary/ASCII) must match the ``ascii`` option here, otherwise the PLC answers end code
0xC050 or nothing.

X/Y numbering: hexadecimal on Q/L/iQ-R; octal on iQ-F (FX5) and FX3 (the FX5 SLMP manual
lists X/Y as octal, as does pymcprotocol for "iQ-F"). Select with ``series``.

Device codes and end codes follow the MELSEC Communication Protocol Reference Manual
(SH-080008) and the SLMP reference, as recalled from pymcprotocol and other open
implementations. The 3E batch read example above is from the reference manual; the 1E
frame layout is from memory and not checked against a capture.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

# name: (binary code, ASCII code, number base, bit device)
DEVICES: dict[str, tuple[int, str, int, bool]] = {
    "SM": (0x91, "SM", 10, True),
    "SD": (0xA9, "SD", 10, False),
    "X": (0x9C, "X*", 16, True),
    "Y": (0x9D, "Y*", 16, True),
    "M": (0x90, "M*", 10, True),
    "L": (0x92, "L*", 10, True),
    "F": (0x93, "F*", 10, True),
    "V": (0x94, "V*", 10, True),
    "B": (0xA0, "B*", 16, True),
    "D": (0xA8, "D*", 10, False),
    "W": (0xB4, "W*", 16, False),
    "TS": (0xC1, "TS", 10, True),
    "TC": (0xC0, "TC", 10, True),
    "TN": (0xC2, "TN", 10, False),
    "SS": (0xC7, "SS", 10, True),
    "SC": (0xC6, "SC", 10, True),
    "SN": (0xC8, "SN", 10, False),
    "CS": (0xC4, "CS", 10, True),
    "CC": (0xC3, "CC", 10, True),
    "CN": (0xC5, "CN", 10, False),
    "SB": (0xA1, "SB", 16, True),
    "SW": (0xB5, "SW", 16, False),
    "S": (0x98, "S*", 10, True),
    "DX": (0xA2, "DX", 16, True),
    "DY": (0xA3, "DY", 16, True),
    "Z": (0xCC, "Z*", 10, False),
    "R": (0xAF, "R*", 10, False),
    "ZR": (0xB0, "ZR", 10, False),
}

# 1E frame device codes (2 bytes little-endian; ASCII letters, "D " = 0x4420). From memory.
DEVICES_1E = {"D": 0x4420, "R": 0x5220, "TN": 0x544E, "TS": 0x5453, "CN": 0x434E, "CS": 0x4353, "X": 0x5820, "Y": 0x5920, "M": 0x4D20, "S": 0x5320, "F": 0x4620, "B": 0x4220, "W": 0x5720}

SERIES = ("q", "l", "iqr", "fx5", "fx3")

END_CODES = {
    0x0000: "normal completion",
    0xC050: "ASCII data that cannot be converted to binary was received (the PLC port is set to ASCII and binary was sent, or the reverse): match the 'communication data code' setting",
    0xC051: "number of points out of range (word units)",
    0xC052: "number of points out of range (bit units)",
    0xC053: "number of points out of range (random read/write)",
    0xC054: "number of points out of range",
    0xC055: "write data size does not match the number of points",
    0xC056: "read/write request exceeds the maximum address of the device",
    0xC058: "request data length does not match the data after ASCII-binary conversion",
    0xC059: "command or subcommand wrong / not supported by this CPU",
    0xC05B: "the CPU cannot read or write the specified device",
    0xC05C: "request content error (e.g. bit units requested for a word device)",
    0xC05F: "the request cannot be executed on the target CPU",
    0xC060: "request content error (bit device data)",
    0xC061: "request data length does not match the number of data items",
    0xC06F: "the request was sent in a different code (ASCII/binary) than the port setting",
    0xC070: "device memory extension cannot be specified for the target station",
    0xC0B5: "the CPU cannot handle the specified data",
    0xC200: "remote password error",
    0xC201: "the port used for communication is locked by the remote password",
    0xC204: "a different device requested the remote password unlock",
}

END_HINTS = {
    0xC059: "Q/L CPUs reject iQ-R subcommands 0x0002/0x0003: use series='q'. Older QnA/A units only support some commands.",
    0xC05B: "Some CPUs refuse writes in RUN unless 'Enable online change' (write during RUN) is set in the Ethernet settings.",
    0xC056: "Check the device number and count against the CPU's device memory size.",
}


class McError(ProtocolError):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


def end_code_text(code: int) -> str:
    name = END_CODES.get(code)
    if name is None:
        if 0x4000 <= code <= 0x4FFF:
            name = "error detected by the CPU (see the CPU manual's error code list)"
        else:
            name = "unknown end code"
    hint = END_HINTS.get(code, "")
    return f"MC end code 0x{code:04X} ({name})" + (f". {hint}" if hint else "")


# --------------------------------------------------------------------------- addresses


@dataclass
class McDevice:
    name: str
    number: int
    text: str

    @property
    def code(self) -> int:
        return DEVICES[self.name][0]

    @property
    def is_bit(self) -> bool:
        return DEVICES[self.name][3]


_RE_DEV = re.compile(r"^(SM|SD|TS|TC|TN|SS|SC|SN|CS|CC|CN|SB|SW|DX|DY|ZR|X|Y|M|L|F|V|B|D|W|S|Z|R)([0-9A-F]+)$")


def number_base(name: str, series: str = "q") -> int:
    if name in ("X", "Y") and series in ("fx5", "fx3"):
        return 8
    return DEVICES[name][2]


def parse_device(text: str, series: str = "q") -> McDevice:
    """Parse "D100", "M10", "X1F", "Y20", "W1A0", "ZR1000", "SM400", "TN5", "CN3".
    X/Y/B/W/SB/SW/DX/DY numbers are hex (on FX5/FX3, X and Y are octal)."""
    series = series.lower()
    if series not in SERIES:
        raise ValueError(f"series must be one of {SERIES}")
    s = text.strip().upper().replace(" ", "")
    m = _RE_DEV.match(s)
    if not m:
        raise ValueError(f"cannot parse MC device {text!r}. Examples: D100, M10, X1F, Y20, W10, B0, R0, ZR100, SM400, SD0, TN0, CN0")
    name, num = m.group(1), m.group(2)
    base = number_base(name, series)
    try:
        n = int(num, base)
    except ValueError:
        raise ValueError(f"{text!r}: {name} numbers are {'hexadecimal' if base == 16 else 'octal' if base == 8 else 'decimal'} on this series") from None
    return McDevice(name, n, text)


# --------------------------------------------------------------------------- 3E binary


@dataclass
class Route:
    network: int = 0
    pc: int = 0xFF
    module_io: int = 0x03FF
    station: int = 0


def frame_3e(command: int, subcommand: int, data: bytes, route: Route | None = None, timer: int = 0x0010) -> bytes:
    r = route or Route()
    body = struct.pack("<HHH", timer, command, subcommand) + data
    return b"\x50\x00" + struct.pack("<BBHBH", r.network, r.pc, r.module_io, r.station, len(body)) + body


def device_spec(dev: McDevice, extended: bool = False) -> bytes:
    if extended:  # iQ-R subcommands 0x0002/0x0003: 4-byte number, 2-byte code
        return struct.pack("<IH", dev.number, dev.code)
    return dev.number.to_bytes(3, "little") + bytes([dev.code])


def complete_3e(buf: bytes) -> bool:
    return len(buf) >= 9 and len(buf) >= 9 + struct.unpack("<H", buf[7:9])[0]


def parse_3e(buf: bytes) -> tuple[int, bytes]:
    """-> (end code, data). Raises if not a 3E binary response."""
    if len(buf) < 11 or buf[:2] != b"\xD0\x00":
        raise McError(f"not an MC 3E binary response (expected D0 00): {buf[:20].hex(' ')}. If the port is set to ASCII, use ascii=true.")
    ln = struct.unpack("<H", buf[7:9])[0]
    end = struct.unpack("<H", buf[9:11])[0]
    return end, buf[11 : 9 + ln]


def pack_bits(values: list[bool]) -> bytes:
    """Bit units: 4 bits per point, first point in the high nibble."""
    out = bytearray((len(values) + 1) // 2)
    for i, v in enumerate(values):
        if v:
            out[i // 2] |= 0x10 if i % 2 == 0 else 0x01
    return bytes(out)


def unpack_bits(data: bytes, count: int) -> list[bool]:
    out = []
    for i in range(count):
        b = data[i // 2] if i // 2 < len(data) else 0
        out.append(bool((b >> 4) & 1) if i % 2 == 0 else bool(b & 1))
    return out


# --------------------------------------------------------------------------- 3E ASCII


def frame_3e_ascii(command: int, subcommand: int, data: str, route: Route | None = None, timer: int = 0x0010) -> bytes:
    r = route or Route()
    body = f"{timer:04X}{command:04X}{subcommand:04X}" + data
    return f"5000{r.network:02X}{r.pc:02X}{r.module_io:04X}{r.station:02X}{len(body):04X}".encode() + body.encode()


def device_spec_ascii(dev: McDevice, series: str = "q") -> str:
    code = DEVICES[dev.name][1]
    base = number_base(dev.name, series)
    if base == 16:
        num = f"{dev.number:06X}"
    elif base == 8:
        num = f"{dev.number:06o}"
    else:
        num = f"{dev.number:06d}"
    return code + num


def complete_3e_ascii(buf: bytes) -> bool:
    if len(buf) < 18:
        return False
    try:
        return len(buf) >= 18 + int(buf[14:18], 16)
    except ValueError:
        return True


def parse_3e_ascii(buf: bytes) -> tuple[int, str]:
    if len(buf) < 22 or buf[:4] != b"D000":
        raise McError(f"not an MC 3E ASCII response (expected 'D000'): {buf[:30]!r}. If the port is set to binary, use ascii=false.")
    ln = int(buf[14:18], 16)
    end = int(buf[18:22], 16)
    return end, buf[22 : 18 + ln].decode("ascii", "replace")


# --------------------------------------------------------------------------- 1E (FX3U-ENET, A-compatible)


def frame_1e(subheader: int, dev: McDevice, count: int, data: bytes = b"", timer: int = 0x000A) -> bytes:
    if dev.name not in DEVICES_1E:
        raise ValueError(f"device {dev.name} is not available in the 1E frame; use one of {sorted(DEVICES_1E)}")
    if not 1 <= count <= 256:
        raise ValueError("1E frame count must be 1..256")
    return struct.pack("<BBHIHBB", subheader, 0xFF, timer, dev.number, DEVICES_1E[dev.name], count & 0xFF, 0) + data


# --------------------------------------------------------------------------- client


class McClient:
    def __init__(self, conn: "Connection", ascii: bool = False, series: str = "q", route: Route | None = None, timeout: float = 2.0, frame: str = "3e"):
        self.conn = conn
        self.ascii = ascii
        self.series = series.lower()
        if self.series not in SERIES:
            raise ValueError(f"series must be one of {SERIES}")
        self.route = route or Route()
        self.timeout = timeout
        self.frame = frame.lower()
        if self.frame not in ("3e", "1e"):
            raise ValueError("frame must be 3e or 1e")
        self.udp = conn.transport.kind == "udp"
        self.last: dict[str, Any] = {}

    @property
    def extended(self) -> bool:
        return self.series == "iqr"

    def _xfer(self, frame: bytes, complete) -> bytes:
        if self.udp:
            f = self.conn.exchange_frame(frame, timeout=self.timeout)
            rx = f.data if f else b""
            self.last = {"tx": _show(frame, self.ascii), "rx": _show(rx, self.ascii)}
        else:
            res = self.conn.transact(frame, timeout=self.timeout, complete=complete, strip_echo=False)
            rx = res["rx"]
            self.last = {"tx": _show(frame, self.ascii), "rx": _show(rx, self.ascii), "elapsed_ms": res["elapsed_ms"]}
        if not rx:
            raise McError(
                f"no MC protocol reply within {self.timeout}s. Check that this port is configured in the PLC as an MC/SLMP port "
                f"({'UDP' if self.udp else 'TCP'}, {'ASCII' if self.ascii else 'binary'} code), and for TCP that the connection is not already used by another client."
            )
        return rx

    def call(self, command: int, subcommand: int, data: bytes = b"", ascii_data: str = "") -> bytes | str:
        if self.frame != "3e":
            raise McError("this command needs the 3E frame")
        if self.ascii:
            rx = self._xfer(frame_3e_ascii(command, subcommand, ascii_data, self.route), complete_3e_ascii)
            end, text = parse_3e_ascii(rx)
            if end:
                raise McError(f"command 0x{command:04X}: {end_code_text(end)}", end)
            return text
        rx = self._xfer(frame_3e(command, subcommand, data, self.route), complete_3e)
        end, body = parse_3e(rx)
        if end:
            raise McError(f"command 0x{command:04X}: {end_code_text(end)}", end)
        return body

    # ------------------------------------------------------------- batch read / write
    def read_words(self, dev: McDevice, count: int) -> list[int]:
        if not 1 <= count <= 960:
            raise ValueError("count must be 1..960 words per request")
        if self.frame == "1e":
            return self._1e_read(dev, count, words=True)
        sub = 0x0002 if self.extended else 0x0000
        if self.ascii:
            text = self.call(0x0401, 0x0000, ascii_data=device_spec_ascii(dev, self.series) + f"{count:04X}")
            return [int(text[i * 4 : i * 4 + 4], 16) for i in range(count)]
        body = self.call(0x0401, sub, device_spec(dev, self.extended) + struct.pack("<H", count))
        if len(body) < count * 2:
            raise McError(f"short reply: expected {count * 2} bytes, got {len(body)}")
        return list(struct.unpack(f"<{count}H", body[: count * 2]))

    def read_bits(self, dev: McDevice, count: int) -> list[bool]:
        if not 1 <= count <= 3584:
            raise ValueError("count must be 1..3584 bits per request")
        if not dev.is_bit:
            raise ValueError(f"{dev.name} is a word device; read it with unit='word'")
        if self.frame == "1e":
            return self._1e_read(dev, count, words=False)
        sub = 0x0003 if self.extended else 0x0001
        if self.ascii:
            text = self.call(0x0401, 0x0001, ascii_data=device_spec_ascii(dev, self.series) + f"{count:04X}")
            return [c == "1" for c in text[:count]]
        body = self.call(0x0401, sub, device_spec(dev, self.extended) + struct.pack("<H", count))
        return unpack_bits(body, count)

    def write_words(self, dev: McDevice, values: list[int]) -> None:
        if not values:
            raise ValueError("no values to write")
        if self.frame == "1e":
            self._1e_write(dev, values, words=True)
            return
        sub = 0x0002 if self.extended else 0x0000
        if self.ascii:
            self.call(0x1401, 0x0000, ascii_data=device_spec_ascii(dev, self.series) + f"{len(values):04X}" + "".join(f"{v & 0xFFFF:04X}" for v in values))
            return
        self.call(0x1401, sub, device_spec(dev, self.extended) + struct.pack("<H", len(values)) + b"".join(struct.pack("<H", v & 0xFFFF) for v in values))

    def write_bits(self, dev: McDevice, values: list[bool]) -> None:
        if not values:
            raise ValueError("no values to write")
        if not dev.is_bit:
            raise ValueError(f"{dev.name} is a word device; write it with unit='word'")
        if self.frame == "1e":
            self._1e_write(dev, values, words=False)
            return
        sub = 0x0003 if self.extended else 0x0001
        if self.ascii:
            self.call(0x1401, 0x0001, ascii_data=device_spec_ascii(dev, self.series) + f"{len(values):04X}" + "".join("1" if v else "0" for v in values))
            return
        self.call(0x1401, sub, device_spec(dev, self.extended) + struct.pack("<H", len(values)) + pack_bits([bool(v) for v in values]))

    def random_read(self, words: list[McDevice], dwords: list[McDevice]) -> dict[str, Any]:
        if not words and not dwords:
            raise ValueError("give at least one device")
        if len(words) + len(dwords) > 192:
            raise ValueError("at most 192 points per random read")
        if self.ascii:
            text = self.call(0x0403, 0x0000, ascii_data=f"{len(words):02X}{len(dwords):02X}" + "".join(device_spec_ascii(d, self.series) for d in words + dwords))
            w = [int(text[i * 4 : i * 4 + 4], 16) for i in range(len(words))]
            off = len(words) * 4
            dw = [int(text[off + i * 8 : off + i * 8 + 8], 16) for i in range(len(dwords))]
        else:
            sub = 0x0002 if self.extended else 0x0000
            body = self.call(0x0403, sub, bytes([len(words), len(dwords)]) + b"".join(device_spec(d, self.extended) for d in words + dwords))
            need = len(words) * 2 + len(dwords) * 4
            if len(body) < need:
                raise McError(f"short random read reply: expected {need} bytes, got {len(body)}")
            w = list(struct.unpack(f"<{len(words)}H", body[: len(words) * 2]))
            dw = list(struct.unpack(f"<{len(dwords)}I", body[len(words) * 2 : need]))
        return {"words": {d.text: v for d, v in zip(words, w)}, "dwords": {d.text: v for d, v in zip(dwords, dw)}}

    def cpu_model(self) -> dict[str, Any]:
        if self.ascii:
            text = self.call(0x0101, 0x0000)
            return {"model": text[:16].strip(), "model_code": f"0x{text[16:20]}" if len(text) >= 20 else None}
        body = self.call(0x0101, 0x0000)
        out: dict[str, Any] = {"model": body[:16].decode("ascii", "replace").strip()}
        if len(body) >= 18:
            out["model_code"] = f"0x{struct.unpack('<H', body[16:18])[0]:04X}"
        return out

    # ------------------------------------------------------------- 1E
    def _1e_call(self, frame: bytes, expect: int) -> bytes:
        rx = self._xfer(frame, lambda b: len(b) >= 2 and (b[1] != 0 or len(b) >= expect))
        if len(rx) < 2 or rx[0] != (frame[0] | 0x80):
            raise McError(f"not a 1E response to subheader 0x{frame[0]:02X}: {rx.hex(' ')}")
        if rx[1] != 0:
            detail = f", abnormal code 0x{rx[2]:02X}" if rx[1] == 0x5B and len(rx) > 2 else ""
            raise McError(f"1E complete code 0x{rx[1]:02X}{detail} (device or range not accepted, or the port is not set to MC protocol binary)", rx[1])
        return rx[2:]

    def _1e_read(self, dev: McDevice, count: int, words: bool) -> list:
        if words:
            body = self._1e_call(frame_1e(0x01, dev, count), 2 + count * 2)
            return list(struct.unpack(f"<{count}H", body[: count * 2]))
        body = self._1e_call(frame_1e(0x00, dev, count), 2 + (count + 1) // 2)
        return unpack_bits(body, count)

    def _1e_write(self, dev: McDevice, values: list, words: bool) -> None:
        if words:
            self._1e_call(frame_1e(0x03, dev, len(values), b"".join(struct.pack("<H", int(v) & 0xFFFF) for v in values)), 2)
        else:
            self._1e_call(frame_1e(0x02, dev, len(values), pack_bits([bool(v) for v in values])), 2)


def _show(b: bytes, ascii: bool) -> str:
    return b.decode("ascii", "replace") if ascii else b.hex(" ")
