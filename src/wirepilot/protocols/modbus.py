"""Modbus RTU, ASCII and TCP: frame building, parsing, a client that runs over any Connection,
and a server data model used by the simulator.

Addresses are zero-based protocol addresses. Register 40001 in a manual is
holding register address 0; 40100 is address 99. Some manuals already give
zero-based numbers: if a read returns exception 02 (illegal data address), try +/-1.
"""

from __future__ import annotations

import struct
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ..checksums import crc16_modbus, lrc
from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

FUNCTIONS = {
    1: "read coils",
    2: "read discrete inputs",
    3: "read holding registers",
    4: "read input registers",
    5: "write single coil",
    6: "write single register",
    7: "read exception status",
    8: "diagnostics",
    11: "get comm event counter",
    15: "write multiple coils",
    16: "write multiple registers",
    17: "report server id",
    22: "mask write register",
    23: "read/write multiple registers",
    43: "encapsulated interface (read device identification)",
}

EXCEPTIONS = {
    1: ("illegal function", "The device does not support this function code."),
    2: ("illegal data address", "Register/coil address not valid. Check zero- vs one-based addressing (try address-1) and the register map."),
    3: ("illegal data value", "Value or count out of range. Reduce the count (many devices cap reads at 32-125 registers)."),
    4: ("server device failure", "The device failed while performing the action."),
    5: ("acknowledge", "Accepted, long-running operation in progress."),
    6: ("server device busy", "Retry later."),
    8: ("memory parity error", ""),
    10: ("gateway path unavailable", "Gateway misconfigured or overloaded."),
    11: ("gateway target failed to respond", "Gateway reached, but the serial device behind it did not answer: check unit id, wiring, baud."),
}


class ModbusError(ProtocolError):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- PDUs


def pdu_read(fc: int, address: int, count: int) -> bytes:
    if fc not in (1, 2, 3, 4):
        raise ValueError("read function must be 1, 2, 3 or 4")
    return struct.pack(">BHH", fc, address, count)


def pdu_write_coil(address: int, value: bool) -> bytes:
    return struct.pack(">BHH", 5, address, 0xFF00 if value else 0x0000)


def pdu_write_register(address: int, value: int) -> bytes:
    return struct.pack(">BHH", 6, address, value & 0xFFFF)


def pdu_write_coils(address: int, values: list[bool]) -> bytes:
    nbytes = (len(values) + 7) // 8
    packed = bytearray(nbytes)
    for i, v in enumerate(values):
        if v:
            packed[i // 8] |= 1 << (i % 8)
    return struct.pack(">BHHB", 15, address, len(values), nbytes) + bytes(packed)


def pdu_write_registers(address: int, values: list[int]) -> bytes:
    return struct.pack(">BHHB", 16, address, len(values), len(values) * 2) + b"".join(struct.pack(">H", v & 0xFFFF) for v in values)


def pdu_diagnostics(subfunction: int = 0, data: bytes = b"\x12\x34") -> bytes:
    return struct.pack(">BH", 8, subfunction) + data


def pdu_read_device_id(read_code: int = 1, object_id: int = 0) -> bytes:
    return bytes([43, 14, read_code, object_id])


def pdu_report_server_id() -> bytes:
    return bytes([17])


# --------------------------------------------------------------------------- framing


def rtu_frame(unit: int, pdu: bytes) -> bytes:
    body = bytes([unit]) + pdu
    return body + struct.pack("<H", crc16_modbus(body))


def rtu_crc_ok(frame: bytes) -> bool:
    return len(frame) >= 4 and struct.pack("<H", crc16_modbus(frame[:-2])) == frame[-2:]


def ascii_frame(unit: int, pdu: bytes) -> bytes:
    body = bytes([unit]) + pdu
    return b":" + (body + bytes([lrc(body)])).hex().upper().encode() + b"\r\n"


def ascii_decode(frame: bytes) -> bytes:
    """':' hex... LRC CRLF -> unit+pdu (LRC checked)."""
    s = frame.strip()
    if not s.startswith(b":"):
        raise ModbusError("Modbus ASCII frame must start with ':'")
    raw = bytes.fromhex(s[1:].decode())
    if lrc(raw[:-1]) != raw[-1]:
        raise ModbusError(f"bad LRC in {frame!r}")
    return raw[:-1]


def tcp_frame(transaction_id: int, unit: int, pdu: bytes) -> bytes:
    return struct.pack(">HHHB", transaction_id & 0xFFFF, 0, len(pdu) + 1, unit) + pdu


def rtu_expected_length(buf: bytes, request_fc: int, request_pdu: bytes = b"") -> int | None:
    """Length of a complete RTU response, or None if it cannot be known yet."""
    if len(buf) < 2:
        return None
    fc = buf[1]
    if fc & 0x80:
        return 5
    if fc in (1, 2, 3, 4, 17, 23):
        return 5 + buf[2] if len(buf) >= 3 else None
    if fc in (5, 6, 15, 16):
        return 8
    if fc == 8:
        return 1 + len(request_pdu) + 2 if request_pdu else None
    if fc == 22:
        return 10
    if fc == 7:
        return 5
    if fc == 11:
        return 8
    return None  # fc 43 and others: variable, fall back to idle gap


# --------------------------------------------------------------------------- response parsing


def check_exception(pdu: bytes) -> None:
    if pdu and pdu[0] & 0x80:
        code = pdu[1] if len(pdu) > 1 else 0
        name, hint = EXCEPTIONS.get(code, ("unknown exception", ""))
        raise ModbusError(f"exception {code:02d} ({name}) for function {pdu[0] & 0x7F}. {hint}".strip(), code)


def parse_response(request_pdu: bytes, pdu: bytes) -> dict[str, Any]:
    check_exception(pdu)
    fc = pdu[0]
    if fc != request_pdu[0]:
        raise ModbusError(f"response function {fc} does not match request {request_pdu[0]}")
    if fc in (1, 2):
        count = struct.unpack(">H", request_pdu[3:5])[0]
        nbytes = pdu[1]
        bits = []
        for i in range(count):
            byte = pdu[2 + i // 8] if 2 + i // 8 < 2 + nbytes else 0
            bits.append(bool(byte >> (i % 8) & 1))
        return {"function": fc, "bits": bits}
    if fc in (3, 4, 23):
        nbytes = pdu[1]
        regs = list(struct.unpack(f">{nbytes // 2}H", pdu[2 : 2 + nbytes]))
        return {"function": fc, "registers": regs}
    if fc in (5, 6):
        addr, val = struct.unpack(">HH", pdu[1:5])
        return {"function": fc, "address": addr, "value": val}
    if fc in (15, 16):
        addr, qty = struct.unpack(">HH", pdu[1:5])
        return {"function": fc, "address": addr, "quantity": qty}
    if fc == 8:
        return {"function": fc, "subfunction": struct.unpack(">H", pdu[1:3])[0], "data": pdu[3:].hex(" "), "echo_ok": pdu == request_pdu}
    if fc == 17:
        return {"function": fc, "server_id": pdu[2 : 2 + pdu[1]].hex(" "), "ascii": pdu[2 : 2 + pdu[1]].decode("latin-1")}
    if fc == 43 and len(pdu) >= 7 and pdu[1] == 14:
        objects = {}
        names = {0: "VendorName", 1: "ProductCode", 2: "MajorMinorRevision", 3: "VendorUrl", 4: "ProductName", 5: "ModelName", 6: "UserApplicationName"}
        n = pdu[6]
        i = 7
        for _ in range(n):
            oid, ln = pdu[i], pdu[i + 1]
            objects[names.get(oid, f"object_{oid}")] = pdu[i + 2 : i + 2 + ln].decode("latin-1", "replace")
            i += 2 + ln
        return {"function": fc, "conformity": pdu[3], "more_follows": bool(pdu[4]), "objects": objects}
    return {"function": fc, "raw": pdu.hex(" ")}


def decode_registers(registers: list[int], dtype: str = "uint16", word_order: str = "big", scale: float = 1.0) -> list[Any]:
    """Interpret raw registers. dtype: uint16 int16 uint32 int32 float32 float64 ascii hex.
    word_order 'big' = high word first (Modicon standard), 'little' = low word first (many drives/meters)."""
    if dtype in ("uint16", "int16"):
        vals = [r - 0x10000 if dtype == "int16" and r & 0x8000 else r for r in registers]
        return [v * scale if scale != 1 else v for v in vals]
    if dtype == "hex":
        return [f"0x{r:04X}" for r in registers]
    if dtype == "ascii":
        return [b"".join(struct.pack(">H", r) for r in registers).decode("latin-1").rstrip("\x00")]
    width = {"uint32": 2, "int32": 2, "float32": 2, "float64": 4}[dtype]
    fmt = {"uint32": ">I", "int32": ">i", "float32": ">f", "float64": ">d"}[dtype]
    out = []
    for i in range(0, len(registers) - width + 1, width):
        words = registers[i : i + width]
        if word_order == "little":
            words = list(reversed(words))
        v = struct.unpack(fmt, b"".join(struct.pack(">H", w) for w in words))[0]
        out.append(v * scale if scale != 1 else v)
    return out


# --------------------------------------------------------------------------- client


class ModbusClient:
    """Modbus master over any Connection (serial for RTU/ASCII, TCP for Modbus TCP,
    or serial-over-TCP gateways that pass RTU frames)."""

    def __init__(self, conn: "Connection", mode: str = "rtu", unit: int = 1, timeout: float = 1.0):
        if mode not in ("rtu", "ascii", "tcp"):
            raise ValueError("mode must be rtu, ascii or tcp")
        self.conn = conn
        self.mode = mode
        self.unit = unit
        self.timeout = timeout
        self._tid = 0
        self.last: dict[str, Any] = {}

    def _inter_frame_gap(self) -> float:
        baud = self.conn.transport.describe().get("baudrate") or 9600
        # 3.5 character times (11 bits/char), floor 1.75 ms as in the spec for > 19200 baud.
        return max(3.5 * 11 / baud, 0.00175)

    def request(self, pdu: bytes, unit: int | None = None, timeout: float | None = None) -> bytes:
        unit = self.unit if unit is None else unit
        timeout = self.timeout if timeout is None else timeout
        fc = pdu[0]
        if self.mode == "rtu":
            frame = rtu_frame(unit, pdu)

            def complete(buf: bytes) -> bool:
                n = rtu_expected_length(buf, fc, pdu)
                return n is not None and len(buf) >= n

            res = self.conn.transact(frame, timeout=timeout, complete=complete, idle=max(self._inter_frame_gap() * 4, 0.02))
            rx = res["rx"]
            self.last = {"tx": frame.hex(" "), "rx": rx.hex(" "), "echo_stripped": res["echo_stripped"], "elapsed_ms": res["elapsed_ms"]}
            if unit == 0:
                return b""  # broadcast: no reply
            if not rx:
                raise ModbusError(f"no response from unit {unit} within {timeout}s (check wiring A/B, baud, parity, unit id, termination)")
            n = rtu_expected_length(rx, fc, pdu) or len(rx)
            frame_rx = rx[:n]
            if not rtu_crc_ok(frame_rx):
                raise ModbusError(f"bad CRC in response {frame_rx.hex(' ')} (noise, wrong baud/parity, or two devices answering)")
            if frame_rx[0] != unit:
                raise ModbusError(f"response from unit {frame_rx[0]}, expected {unit}")
            return frame_rx[1:-2]
        if self.mode == "ascii":
            frame = ascii_frame(unit, pdu)
            res = self.conn.transact(frame, timeout=timeout, until=b"\r\n")
            rx = res["rx"]
            self.last = {"tx": frame.decode(), "rx": rx.decode("latin-1"), "elapsed_ms": res["elapsed_ms"]}
            if not rx:
                raise ModbusError(f"no response from unit {unit} within {timeout}s")
            raw = ascii_decode(rx)
            if raw[0] != unit:
                raise ModbusError(f"response from unit {raw[0]}, expected {unit}")
            return raw[1:]
        # tcp
        self._tid = (self._tid + 1) & 0xFFFF
        frame = tcp_frame(self._tid, unit, pdu)

        def complete_tcp(buf: bytes) -> bool:
            return len(buf) >= 6 and len(buf) >= 6 + struct.unpack(">H", buf[4:6])[0]

        res = self.conn.transact(frame, timeout=timeout, complete=complete_tcp, strip_echo=False)
        rx = res["rx"]
        self.last = {"tx": frame.hex(" "), "rx": rx.hex(" "), "elapsed_ms": res["elapsed_ms"]}
        if not rx:
            raise ModbusError(f"no response within {timeout}s")
        tid, proto, ln = struct.unpack(">HHH", rx[:6])
        if tid != self._tid:
            raise ModbusError(f"transaction id {tid} does not match {self._tid}")
        return rx[7 : 6 + ln]

    def call(self, pdu: bytes, unit: int | None = None, timeout: float | None = None) -> dict[str, Any]:
        rsp = self.request(pdu, unit=unit, timeout=timeout)
        if not rsp:
            return {"broadcast": True}
        return parse_response(pdu, rsp)

    def read_registers(self, address: int, count: int, fc: int = 3, unit: int | None = None) -> list[int]:
        return self.call(pdu_read(fc, address, count), unit)["registers"]

    def read_bits(self, address: int, count: int, fc: int = 1, unit: int | None = None) -> list[bool]:
        return self.call(pdu_read(fc, address, count), unit)["bits"]

    def write_register(self, address: int, value: int, unit: int | None = None) -> dict:
        return self.call(pdu_write_register(address, value), unit)

    def write_registers(self, address: int, values: list[int], unit: int | None = None) -> dict:
        return self.call(pdu_write_registers(address, values), unit)

    def write_coil(self, address: int, value: bool, unit: int | None = None) -> dict:
        return self.call(pdu_write_coil(address, value), unit)


# --------------------------------------------------------------------------- server model (simulator)


@dataclass
class ModbusDataStore:
    holding: dict[int, int] = field(default_factory=dict)
    inputs: dict[int, int] = field(default_factory=dict)
    coils: dict[int, bool] = field(default_factory=dict)
    discrete: dict[int, bool] = field(default_factory=dict)
    size: int = 10000
    device_id: dict[int, str] = field(default_factory=lambda: {0: "wirepilot", 1: "SIM-1", 2: "0.1"})
    lock: threading.Lock = field(default_factory=threading.Lock)

    def process(self, pdu: bytes) -> bytes:
        """Handle one request PDU and return the response PDU (including exception responses)."""
        fc = pdu[0]

        def exc(code: int) -> bytes:
            return bytes([fc | 0x80, code])

        try:
            with self.lock:
                if fc in (1, 2):
                    addr, cnt = struct.unpack(">HH", pdu[1:5])
                    if not 1 <= cnt <= 2000:
                        return exc(3)
                    if addr + cnt > self.size:
                        return exc(2)
                    src = self.coils if fc == 1 else self.discrete
                    nbytes = (cnt + 7) // 8
                    out = bytearray(nbytes)
                    for i in range(cnt):
                        if src.get(addr + i):
                            out[i // 8] |= 1 << (i % 8)
                    return bytes([fc, nbytes]) + bytes(out)
                if fc in (3, 4):
                    addr, cnt = struct.unpack(">HH", pdu[1:5])
                    if not 1 <= cnt <= 125:
                        return exc(3)
                    if addr + cnt > self.size:
                        return exc(2)
                    src = self.holding if fc == 3 else self.inputs
                    return bytes([fc, cnt * 2]) + b"".join(struct.pack(">H", src.get(addr + i, 0)) for i in range(cnt))
                if fc == 5:
                    addr, val = struct.unpack(">HH", pdu[1:5])
                    if val not in (0, 0xFF00):
                        return exc(3)
                    if addr >= self.size:
                        return exc(2)
                    self.coils[addr] = val == 0xFF00
                    return pdu[:5]
                if fc == 6:
                    addr, val = struct.unpack(">HH", pdu[1:5])
                    if addr >= self.size:
                        return exc(2)
                    self.holding[addr] = val
                    return pdu[:5]
                if fc == 15:
                    addr, cnt, _nb = struct.unpack(">HHB", pdu[1:6])
                    if addr + cnt > self.size:
                        return exc(2)
                    for i in range(cnt):
                        self.coils[addr + i] = bool(pdu[6 + i // 8] >> (i % 8) & 1)
                    return pdu[:5]
                if fc == 16:
                    addr, cnt, _nb = struct.unpack(">HHB", pdu[1:6])
                    if addr + cnt > self.size:
                        return exc(2)
                    for i in range(cnt):
                        self.holding[addr + i] = struct.unpack(">H", pdu[6 + 2 * i : 8 + 2 * i])[0]
                    return pdu[:5]
                if fc == 8:
                    return pdu  # every subfunction answered as echo (sub 0 = return query data)
                if fc == 17:
                    sid = self.device_id.get(0, "").encode()
                    return bytes([17, len(sid) + 1]) + sid + b"\xff"
                if fc == 43 and len(pdu) >= 4 and pdu[1] == 14:
                    objs = b"".join(bytes([k, len(v.encode())]) + v.encode() for k, v in sorted(self.device_id.items()))
                    return bytes([43, 14, pdu[2], 0x01, 0x00, 0x00, len(self.device_id)]) + objs
        except (struct.error, IndexError):
            return exc(3)
        return exc(1)
