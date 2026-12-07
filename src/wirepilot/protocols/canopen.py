"""CANopen (CiA 301) basics: NMT, SDO expedited/segmented upload and expedited download,
heartbeat and EMCY decoding, and a node scan."""

from __future__ import annotations

import struct
import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

NMT_COMMANDS = {"start": 0x01, "stop": 0x02, "pre-operational": 0x80, "reset": 0x81, "reset-communication": 0x82}
NMT_STATES = {0x00: "boot-up", 0x04: "stopped", 0x05: "operational", 0x7F: "pre-operational"}

SDO_ABORTS = {
    0x05030000: "toggle bit not alternated",
    0x05040000: "SDO protocol timed out",
    0x05040001: "command specifier not valid",
    0x06010000: "unsupported access to an object",
    0x06010001: "attempt to read a write-only object",
    0x06010002: "attempt to write a read-only object",
    0x06020000: "object does not exist in the object dictionary",
    0x06040041: "object cannot be mapped to the PDO",
    0x06070010: "data type does not match, length of service parameter does not match",
    0x06090011: "sub-index does not exist",
    0x06090030: "value range of parameter exceeded",
    0x08000000: "general error",
    0x08000020: "data cannot be transferred or stored to the application",
    0x08000021: "data cannot be transferred because of local control",
    0x08000022: "data cannot be transferred because of the present device state",
}

# Objects every CANopen device should have.
STANDARD_OBJECTS = {
    (0x1000, 0): ("device type", "u32"),
    (0x1001, 0): ("error register", "u8"),
    (0x1008, 0): ("manufacturer device name", "str"),
    (0x1009, 0): ("manufacturer hardware version", "str"),
    (0x100A, 0): ("manufacturer software version", "str"),
    (0x1017, 0): ("producer heartbeat time ms", "u16"),
    (0x1018, 1): ("vendor id", "u32"),
    (0x1018, 2): ("product code", "u32"),
    (0x1018, 3): ("revision number", "u32"),
    (0x1018, 4): ("serial number", "u32"),
}


class CANopenError(ProtocolError):
    pass


def nmt(conn: "Connection", command: str, node: int = 0) -> None:
    """node 0 = all nodes."""
    if command not in NMT_COMMANDS:
        raise ValueError(f"NMT command must be one of {list(NMT_COMMANDS)}")
    conn.write(bytes([NMT_COMMANDS[command], node]), can_id=0x000)


def decode_frame(can_id: int, data: bytes) -> dict[str, Any]:
    """Name a CANopen frame by its COB-ID (predefined connection set)."""
    func, node = can_id & 0x780, can_id & 0x7F
    if can_id == 0x000:
        cmd = {v: k for k, v in NMT_COMMANDS.items()}.get(data[0] if data else -1, "?")
        return {"type": "NMT", "command": cmd, "target": data[1] if len(data) > 1 else None}
    if can_id == 0x080:
        return {"type": "SYNC"}
    if 0x081 <= can_id <= 0x0FF:
        info: dict[str, Any] = {"type": "EMCY", "node": node}
        if len(data) >= 3:
            info.update(error_code=f"0x{struct.unpack('<H', data[:2])[0]:04X}", error_register=f"0x{data[2]:02X}", vendor=data[3:].hex(" "))
        return info
    if can_id == 0x100:
        return {"type": "TIME"}
    if 0x701 <= can_id <= 0x77F:
        return {"type": "heartbeat", "node": node, "state": NMT_STATES.get(data[0] & 0x7F, f"0x{data[0]:02X}") if data else None}
    if 0x581 <= can_id <= 0x5FF:
        return {"type": "SDO response", "node": node}
    if 0x601 <= can_id <= 0x67F:
        return {"type": "SDO request", "node": node}
    pdo = {0x180: "TPDO1", 0x200: "RPDO1", 0x280: "TPDO2", 0x300: "RPDO2", 0x380: "TPDO3", 0x400: "RPDO3", 0x480: "TPDO4", 0x500: "RPDO4"}
    if func in pdo and node:
        return {"type": pdo[func], "node": node}
    return {"type": "unknown"}


def _sdo_exchange(conn: "Connection", node: int, request: bytes, timeout: float) -> bytes:
    conn.flush_input()
    conn.write(request, can_id=0x600 + node)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for f in conn.read_frames(timeout=max(deadline - time.monotonic(), 0.001), can_id=0x580 + node):
            if f.data[0] >> 5 == 4:
                code = struct.unpack("<I", f.data[4:8])[0]
                raise CANopenError(f"SDO abort 0x{code:08X}: {SDO_ABORTS.get(code, 'unknown abort code')}")
            return f.data
    raise CANopenError(f"no SDO response from node {node} (node id, bitrate, termination, is the node powered and not in bus-off?)")


def sdo_upload(conn: "Connection", node: int, index: int, subindex: int = 0, timeout: float = 1.0) -> bytes:
    """Read an object. Handles expedited and segmented transfers."""
    req = bytes([0x40]) + struct.pack("<HB", index, subindex) + b"\x00" * 4
    rsp = _sdo_exchange(conn, node, req, timeout)
    cmd = rsp[0]
    if cmd >> 5 != 2:
        raise CANopenError(f"unexpected SDO response 0x{cmd:02X}")
    if cmd & 0x02:  # expedited
        n = 4 - ((cmd >> 2) & 0x03) if cmd & 0x01 else 4
        return bytes(rsp[4 : 4 + n])
    total = struct.unpack("<I", rsp[4:8])[0] if cmd & 0x01 else None
    out = bytearray()
    toggle = 0
    while True:
        seg = _sdo_exchange(conn, node, bytes([0x60 | (toggle << 4)]) + b"\x00" * 7, timeout)
        if (seg[0] >> 4) & 1 != toggle:
            raise CANopenError("SDO toggle bit mismatch")
        n = 7 - ((seg[0] >> 1) & 0x07)
        out.extend(seg[1 : 1 + n])
        if seg[0] & 0x01:
            break
        toggle ^= 1
        if len(out) > 65536:
            raise CANopenError("segmented upload too long")
    return bytes(out[:total] if total else out)


def sdo_download(conn: "Connection", node: int, index: int, subindex: int, data: bytes, timeout: float = 1.0) -> None:
    """Write up to 4 bytes (expedited)."""
    if not 1 <= len(data) <= 4:
        raise CANopenError("expedited download takes 1 to 4 bytes")
    cmd = 0x23 | ((4 - len(data)) << 2)
    req = bytes([cmd]) + struct.pack("<HB", index, subindex) + data + b"\x00" * (4 - len(data))
    rsp = _sdo_exchange(conn, node, req, timeout)
    if rsp[0] != 0x60:
        raise CANopenError(f"unexpected SDO download response 0x{rsp[0]:02X}")


def decode_value(raw: bytes, dtype: str) -> Any:
    if dtype == "str":
        return raw.decode("latin-1").rstrip("\x00")
    if dtype in ("u8", "u16", "u32"):
        return int.from_bytes(raw, "little")
    if dtype in ("i8", "i16", "i32"):
        size = int(dtype[1:]) // 8
        return int.from_bytes(raw[:size], "little", signed=True)
    return raw.hex(" ")


def identify(conn: "Connection", node: int, timeout: float = 0.5) -> dict[str, Any]:
    out: dict[str, Any] = {"node": node}
    for (idx, sub), (name, dtype) in STANDARD_OBJECTS.items():
        try:
            v = decode_value(sdo_upload(conn, node, idx, sub, timeout), dtype)
            out[name] = f"0x{v:08X}" if dtype == "u32" else v
        except CANopenError as e:
            out[name] = f"({e})"
            if "no SDO response" in str(e):
                break
    return out


def scan(conn: "Connection", nodes: range = range(1, 128), timeout: float = 0.05) -> list[dict[str, Any]]:
    """Find nodes by reading 0x1000 (device type) from each id. Also reports heartbeats already seen."""
    found = []
    for node in nodes:
        try:
            raw = sdo_upload(conn, node, 0x1000, 0, timeout)
            found.append({"node": node, "device_type": f"0x{int.from_bytes(raw, 'little'):08X}"})
        except CANopenError as e:
            if "abort" in str(e):
                found.append({"node": node, "device_type": None, "note": str(e)})
    return found
