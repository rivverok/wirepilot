"""Beckhoff ADS over AMS/TCP (TCP port 48898).

Frame (little-endian):

    AMS/TCP header: 00 00 <length:4>                          (length of AMS header + data)
    AMS header:     target NetId (6) target port (2) source NetId (6) source port (2)
                    command id (2) state flags (2) data length (4) error code (4) invoke id (4)
    ADS data

State flags 0x0004 = request (ADS command), 0x0005 = response. Commands: 1 Read Device Info,
2 Read, 3 Write, 4 Read State, 5 Write Control, 9 Read/Write. Every response's data starts
with a 4-byte ADS result code.

AMS NetIds are six numbers like 192.168.1.10.1.1. By convention a TwinCAT system's NetId is
its IP address plus ".1.1", but it can be anything: read it in the TwinCAT tray icon (Router >
Change AMS NetId) or in the CX's web/Beckhoff Device Manager. AMS ports: 851 = TwinCAT 3 PLC
runtime 1 (852, 853... for further runtimes), 801 = TwinCAT 2 PLC runtime 1, 10000 = system
service.

Routes: a TwinCAT system answers ADS over TCP only from AMS NetIds that have a route in its
router. Without a route it closes the TCP connection right after the first request, or does
not answer. This client uses this PC's IP address + ".1.1" as its source NetId by default, so
the PLC needs a route with that NetId and this PC's IP address. To add one:

* On the PLC (TwinCAT 3 XAE / System Manager): SYSTEM > Routes > Static Routes > Add, enter
  this PC's IP, NetId <this PC's IP>.1.1, transport TCP/IP.
* On a CX/IPC with Windows: TwinCAT tray icon > Router > Edit Routes, same fields; on
  TwinCAT/BSD: edit /usr/local/etc/TwinCAT/3.1/Target/StaticRoutes.xml and restart TwinCAT.
* From an engineering PC with TwinCAT: "Add Route Dialog" > Broadcast Search > select the
  target > Add Route, entering the target's administrator credentials (this uses UDP 48899).

Index groups for symbols: 0xF003 get handle by name (Read/Write, write = name, read = 4-byte
handle), 0xF005 read/write value by handle, 0xF006 release handle (Write the handle), 0xF009
symbol info by name (Read/Write; returns the symbol entry with size and type name).

Layouts follow the Beckhoff Information System (ADS specification, TE1000) and pyads/
the Beckhoff ADS C++ library, from memory; the tests use frames built by hand from that
description, not a capture from a real target.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

PORT = 48898
PORT_TC3_PLC1 = 851
PORT_TC2_PLC1 = 801
PORT_SYSTEM = 10000

CMD_READ_DEVICE_INFO, CMD_READ, CMD_WRITE, CMD_READ_STATE, CMD_WRITE_CONTROL, CMD_READ_WRITE = 1, 2, 3, 4, 5, 9

IG_SYM_HNDBYNAME = 0xF003
IG_SYM_VALBYHND = 0xF005
IG_SYM_RELEASEHND = 0xF006
IG_SYM_INFOBYNAMEEX = 0xF009

ADS_STATES = {
    0: "invalid", 1: "idle", 2: "reset", 3: "init", 4: "start", 5: "run", 6: "stop", 7: "savecfg",
    8: "loadcfg", 9: "powerfailure", 10: "powergood", 11: "error", 12: "shutdown", 13: "suspend",
    14: "resume", 15: "config", 16: "reconfig", 17: "stopping", 18: "incompatible", 19: "exception",
}

ERRORS = {
    0x0000: "no error",
    0x0001: "internal error",
    0x0002: "no real-time",
    0x0003: "allocation locked: memory error",
    0x0004: "mailbox full: the ADS message could not be sent",
    0x0005: "wrong receive HMSG",
    0x0006: "target port not found: the ADS server (e.g. PLC runtime on port 851) is not running or the port is wrong",
    0x0007: "target machine not found: no route to the target NetId (check the AMS NetId and the route on the PLC)",
    0x0008: "unknown command id",
    0x0009: "invalid task id",
    0x000A: "no IO",
    0x000B: "unknown AMS command",
    0x000C: "Win32 error",
    0x000D: "port not connected",
    0x000E: "invalid AMS length",
    0x000F: "invalid AMS NetId",
    0x0010: "installation level too low (TwinCAT licence)",
    0x0011: "no debugging available",
    0x0012: "port disabled: the TwinCAT system service is not in run",
    0x0013: "port already connected",
    0x0014: "AMS sync Win32 error",
    0x0015: "AMS sync timeout",
    0x0016: "AMS sync error",
    0x0017: "no index map for AMS sync",
    0x0018: "invalid AMS port",
    0x0019: "no memory",
    0x001A: "TCP send error",
    0x001B: "host unreachable",
    0x001C: "invalid AMS fragment",
    0x001D: "TLS send error",
    0x001E: "access denied (secure ADS)",
    0x0700: "general device error",
    0x0701: "service not supported by the server",
    0x0702: "invalid index group",
    0x0703: "invalid index offset",
    0x0704: "reading or writing not permitted",
    0x0705: "parameter size not correct",
    0x0706: "invalid data values",
    0x0707: "device not ready to operate",
    0x0708: "device busy",
    0x0709: "invalid operating system context",
    0x070A: "insufficient memory",
    0x070B: "invalid parameter values",
    0x070C: "not found (files, ...)",
    0x070D: "syntax error in file or command",
    0x070E: "objects do not match",
    0x070F: "object already exists",
    0x0710: "symbol not found: check the full path, e.g. MAIN.nCounter or GVL.bStart (names are case-insensitive)",
    0x0711: "symbol version invalid (online change: release handles and get new ones)",
    0x0712: "device (server) in invalid state",
    0x0713: "AdsTransMode not supported",
    0x0714: "notification handle invalid",
    0x0715: "notification client not registered",
    0x0716: "no further notification handle",
    0x0717: "notification size too large",
    0x0718: "device not initialized",
    0x0719: "device has a timeout",
    0x071A: "interface query failed",
    0x071B: "wrong interface requested",
    0x071C: "class id invalid",
    0x071D: "object id invalid",
    0x071E: "request pending",
    0x071F: "request aborted",
    0x0720: "signal warning",
    0x0721: "invalid array index",
    0x0722: "symbol not active",
    0x0723: "access denied",
    0x0724: "missing licence",
    0x0725: "licence expired",
    0x0726: "licence exceeded",
    0x0727: "licence invalid",
    0x0740: "client error",
    0x0741: "service contains an invalid parameter",
    0x0742: "polling list is empty",
    0x0743: "var connection already in use",
    0x0744: "invoke id in use",
    0x0745: "timeout elapsed: the target did not answer in time (check the route, NetId and that the runtime is running)",
    0x0746: "error in Win32 subsystem",
    0x0747: "invalid client timeout value",
    0x0748: "ADS port not opened",
    0x0749: "no AMS address",
    0x0750: "internal error in ADS sync",
    0x0751: "hash table overflow",
    0x0752: "key not found in hash table",
    0x0753: "no more symbols in cache",
    0x0754: "invalid response received",
    0x0755: "sync port is locked",
}

# PLC type name -> (struct format, size)
TYPES = {
    "BOOL": ("<?", 1), "BYTE": ("<B", 1), "USINT": ("<B", 1), "SINT": ("<b", 1),
    "WORD": ("<H", 2), "UINT": ("<H", 2), "INT": ("<h", 2),
    "DWORD": ("<I", 4), "UDINT": ("<I", 4), "DINT": ("<i", 4),
    "LWORD": ("<Q", 8), "ULINT": ("<Q", 8), "LINT": ("<q", 8),
    "REAL": ("<f", 4), "LREAL": ("<d", 8),
    "TIME": ("<I", 4), "TOD": ("<I", 4), "TIME_OF_DAY": ("<I", 4), "DATE": ("<I", 4), "DT": ("<I", 4), "DATE_AND_TIME": ("<I", 4),
}


class AdsError(ProtocolError):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


def error_text(code: int) -> str:
    return f"ADS error 0x{code:04X} ({ERRORS.get(code, 'unknown error')})"


# --------------------------------------------------------------------------- NetId


def parse_netid(text: str) -> bytes:
    parts = text.strip().split(".")
    if len(parts) != 6:
        raise ValueError(f"AMS NetId must have 6 numbers, e.g. 192.168.1.10.1.1 (got {text!r})")
    try:
        vals = [int(p) for p in parts]
    except ValueError:
        raise ValueError(f"AMS NetId {text!r} must be numbers") from None
    if any(not 0 <= v <= 255 for v in vals):
        raise ValueError(f"AMS NetId {text!r}: numbers must be 0..255")
    return bytes(vals)


def netid_str(b: bytes) -> str:
    return ".".join(str(x) for x in b)


def netid_from_ip(ip: str) -> str:
    ipaddress.IPv4Address(ip)
    return f"{ip}.1.1"


def local_ip_for(host: str) -> str:
    """This PC's IP address on the route to host (a UDP connect sends no packet)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, 9))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


# --------------------------------------------------------------------------- frames


@dataclass
class AmsAddr:
    target_netid: str
    target_port: int
    source_netid: str
    source_port: int = 32905


def ams_frame(addr: AmsAddr, command: int, data: bytes, invoke_id: int, state_flags: int = 0x0004, error: int = 0) -> bytes:
    hdr = parse_netid(addr.target_netid) + struct.pack("<H", addr.target_port) + parse_netid(addr.source_netid) + struct.pack("<H", addr.source_port)
    hdr += struct.pack("<HHIII", command, state_flags, len(data), error, invoke_id)
    return struct.pack("<HI", 0, len(hdr) + len(data)) + hdr + data


def complete(buf: bytes) -> bool:
    return len(buf) >= 6 and len(buf) >= 6 + struct.unpack("<I", buf[2:6])[0]


@dataclass
class AmsPacket:
    target_netid: str
    target_port: int
    source_netid: str
    source_port: int
    command: int
    state_flags: int
    error: int
    invoke_id: int
    data: bytes


def parse_ams(buf: bytes) -> AmsPacket:
    if len(buf) < 38:
        raise AdsError(f"AMS reply too short ({len(buf)} bytes): {buf.hex(' ')}")
    ln = struct.unpack("<I", buf[2:6])[0]
    h = buf[6:38]
    cmd, flags, dlen, err, inv = struct.unpack("<HHIII", h[16:32])
    return AmsPacket(netid_str(h[0:6]), struct.unpack("<H", h[6:8])[0], netid_str(h[8:14]), struct.unpack("<H", h[14:16])[0], cmd, flags, err, inv, buf[38 : 6 + ln][:dlen])


def decode_value(raw: bytes, plc_type: str) -> Any:
    t = plc_type.strip().upper()
    if t.startswith("STRING"):
        return raw.split(b"\x00")[0].decode("latin-1", "replace")
    if t.startswith("WSTRING"):
        return raw.decode("utf-16-le", "replace").split("\x00")[0]
    if t.startswith("ARRAY"):
        # ARRAY [a..b] OF T
        try:
            inner = t.split(" OF ", 1)[1].strip()
        except IndexError:
            return raw.hex(" ")
        if inner in TYPES:
            fmt, size = TYPES[inner]
            return [struct.unpack(fmt, raw[i : i + size])[0] for i in range(0, len(raw) - size + 1, size)]
        return raw.hex(" ")
    if t in TYPES:
        fmt, size = TYPES[t]
        if len(raw) < size:
            raise AdsError(f"{len(raw)} bytes received, {t} needs {size}")
        return struct.unpack(fmt, raw[:size])[0]
    return raw.hex(" ")


def encode_value(value: Any, plc_type: str, size: int | None = None) -> bytes:
    t = plc_type.strip().upper()
    if t.startswith("STRING"):
        b = str(value).encode("latin-1")
        n = size if size else len(b) + 1
        if len(b) >= n:
            raise ValueError(f"string too long for {plc_type} ({n - 1} characters max)")
        return b + b"\x00" * (n - len(b))
    if t not in TYPES:
        raise ValueError(f"cannot write PLC type {plc_type!r}; known: {', '.join(sorted(TYPES))}, STRING")
    fmt, _ = TYPES[t]
    if t == "BOOL":
        return struct.pack(fmt, bool(value))
    if t in ("REAL", "LREAL"):
        return struct.pack(fmt, float(value))
    return struct.pack(fmt, int(value))


def parse_symbol_entry(data: bytes) -> dict[str, Any]:
    """AdsSymbolEntry: entryLength, iGroup, iOffs, size, dataType, flags (6 x 4 bytes),
    nameLength, typeLength, commentLength (3 x 2 bytes), then name\\0 type\\0 comment\\0."""
    if len(data) < 30:
        raise AdsError(f"symbol info too short: {data.hex(' ')}")
    _, ig, io, size, dtype, flags = struct.unpack("<6I", data[:24])
    nl, tl, cl = struct.unpack("<3H", data[24:30])
    p = 30
    name = data[p : p + nl].decode("latin-1", "replace")
    p += nl + 1
    tname = data[p : p + tl].decode("latin-1", "replace")
    p += tl + 1
    comment = data[p : p + cl].decode("latin-1", "replace")
    return {"name": name, "type": tname, "size": size, "index_group": ig, "index_offset": io, "ads_data_type": dtype, "flags": flags, "comment": comment}


# --------------------------------------------------------------------------- client


class AdsClient:
    """ADS client over a TCP Connection (open_tcp host 48898)."""

    def __init__(self, conn: "Connection", addr: AmsAddr, timeout: float = 2.0):
        self.conn = conn
        self.addr = addr
        self.timeout = timeout
        self._invoke = 0
        self.last: dict[str, Any] = {}

    def request(self, command: int, data: bytes = b"", what: str = "", port: int | None = None) -> bytes:
        """Send one ADS command; returns the response data after the result code."""
        what = what or f"ADS command {command}"
        self._invoke = (self._invoke + 1) & 0xFFFFFFFF
        inv = self._invoke
        addr = self.addr if port is None else AmsAddr(self.addr.target_netid, port, self.addr.source_netid, self.addr.source_port)
        frame = ams_frame(addr, command, data, inv)
        res = self.conn.transact(frame, timeout=self.timeout, complete=complete, strip_echo=False)
        rx = res["rx"]
        self.last = {"tx": frame.hex(" "), "rx": rx.hex(" "), "elapsed_ms": res["elapsed_ms"]}
        if not rx:
            # The reader thread notices a closed socket asynchronously; give it a moment under load.
            for _ in range(25):
                if not self.conn.is_open:
                    break
                time.sleep(0.02)
            if not self.conn.is_open:
                raise AdsError(
                    f"the target closed the TCP connection after the {what}. This is what TwinCAT does when there is no ADS route "
                    f"for our NetId {addr.source_netid}: add a route on the PLC for this PC's IP with that NetId (see ads docstring), "
                    "then open a new TCP connection."
                )
            raise AdsError(f"no ADS reply to the {what} within {self.timeout}s: check target NetId {addr.target_netid}, the route on the PLC, and AMS port {addr.target_port}")
        pkt = parse_ams(rx)
        if pkt.invoke_id != inv:
            raise AdsError(f"reply invoke id {pkt.invoke_id} does not match {inv}")
        if pkt.error:
            raise AdsError(f"{what}: {error_text(pkt.error)} (AMS header)", pkt.error)
        if len(pkt.data) < 4:
            raise AdsError(f"{what}: reply has no ADS result code: {rx.hex(' ')}")
        result = struct.unpack("<I", pkt.data[:4])[0]
        if result:
            raise AdsError(f"{what}: {error_text(result)}", result)
        return pkt.data[4:]

    def device_info(self, port: int | None = None) -> dict[str, Any]:
        d = self.request(CMD_READ_DEVICE_INFO, b"", "read device info", port)
        if len(d) < 4:
            raise AdsError(f"short device info reply: {d.hex(' ')}")
        major, minor, build = d[0], d[1], struct.unpack("<H", d[2:4])[0]
        return {"name": d[4:20].split(b"\x00")[0].decode("latin-1", "replace"), "version": f"{major}.{minor}.{build}"}

    def read_state(self, port: int | None = None) -> dict[str, Any]:
        d = self.request(CMD_READ_STATE, b"", "read state", port)
        ads_state, dev_state = struct.unpack("<HH", d[:4])
        return {"ads_state": ADS_STATES.get(ads_state, str(ads_state)), "ads_state_code": ads_state, "device_state": dev_state}

    def read(self, index_group: int, index_offset: int, length: int) -> bytes:
        d = self.request(CMD_READ, struct.pack("<III", index_group, index_offset, length), f"read 0x{index_group:X}/0x{index_offset:X}")
        n = struct.unpack("<I", d[:4])[0]
        return d[4 : 4 + n]

    def write(self, index_group: int, index_offset: int, data: bytes) -> None:
        self.request(CMD_WRITE, struct.pack("<III", index_group, index_offset, len(data)) + data, f"write 0x{index_group:X}/0x{index_offset:X}")

    def read_write(self, index_group: int, index_offset: int, read_length: int, data: bytes, what: str = "") -> bytes:
        d = self.request(CMD_READ_WRITE, struct.pack("<IIII", index_group, index_offset, read_length, len(data)) + data, what or f"read/write 0x{index_group:X}")
        n = struct.unpack("<I", d[:4])[0]
        return d[4 : 4 + n]

    # ------------------------------------------------------------- symbols
    def get_handle(self, name: str) -> int:
        d = self.read_write(IG_SYM_HNDBYNAME, 0, 4, name.encode("latin-1") + b"\x00", f"get handle for {name!r}")
        if len(d) < 4:
            raise AdsError(f"no handle returned for {name!r}")
        return struct.unpack("<I", d[:4])[0]

    def release_handle(self, handle: int) -> None:
        self.write(IG_SYM_RELEASEHND, 0, struct.pack("<I", handle))

    def symbol_info(self, name: str) -> dict[str, Any]:
        d = self.read_write(IG_SYM_INFOBYNAMEEX, 0, 0xFFFF, name.encode("latin-1") + b"\x00", f"symbol info for {name!r}")
        return parse_symbol_entry(d)

    def read_by_name(self, name: str, size: int) -> bytes:
        h = self.get_handle(name)
        try:
            return self.read(IG_SYM_VALBYHND, h, size)
        finally:
            self.release_handle(h)

    def write_by_name(self, name: str, data: bytes) -> None:
        h = self.get_handle(name)
        try:
            self.write(IG_SYM_VALBYHND, h, data)
        finally:
            self.release_handle(h)
