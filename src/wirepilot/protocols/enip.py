"""EtherNet/IP encapsulation (ODVA CIP Vol 2) over a TCP Connection to port 44818.

Covers the encapsulation header, RegisterSession / UnRegisterSession, ListIdentity,
ListServices, SendRRData (unconnected, UCMM) and SendUnitData (connected, class 3) with
Common Packet Format (CPF) items. CIP itself (paths, services, status) is in cip.py.

Layouts used here (all little-endian):
  header  command UINT, length UINT, session UDINT, status UDINT, sender context 8 bytes, options UDINT
  RegisterSession data  protocol version UINT (1), option flags UINT (0)
  SendRRData data       interface handle UDINT (0), timeout UINT, CPF
  CPF                   item count UINT, then items: type UINT, length UINT, data
These are the well-known layouts from the ODVA spec and every open implementation
(pycomm3, pylogix, cpppo); the test file checks them against byte sequences that appear
in public captures.
"""

from __future__ import annotations

import itertools
import socket
import struct
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

PORT = 44818

COMMANDS = {
    0x0000: "NOP",
    0x0004: "ListServices",
    0x0063: "ListIdentity",
    0x0064: "ListInterfaces",
    0x0065: "RegisterSession",
    0x0066: "UnRegisterSession",
    0x006F: "SendRRData",
    0x0070: "SendUnitData",
}
NOP, LIST_SERVICES, LIST_IDENTITY, LIST_INTERFACES = 0x0000, 0x0004, 0x0063, 0x0064
REGISTER_SESSION, UNREGISTER_SESSION, SEND_RR_DATA, SEND_UNIT_DATA = 0x0065, 0x0066, 0x006F, 0x0070

#: Encapsulation status codes (CIP Vol 2, table 2-3.3).
STATUS = {
    0x0000: ("success", ""),
    0x0001: ("invalid or unsupported encapsulation command", "The device does not support this EtherNet/IP command."),
    0x0002: ("insufficient memory", "The device is out of resources: close other sessions/connections and retry."),
    0x0003: ("incorrect data", "The encapsulation data was malformed."),
    0x0064: ("invalid session handle", "The session is not registered (device restarted or dropped it): register again."),
    0x0065: ("invalid length", "The length field does not match the data."),
    0x0069: ("unsupported encapsulation protocol revision", "The device rejected protocol version 1."),
}

#: CPF item types.
ITEM_NULL = 0x0000
ITEM_IDENTITY = 0x000C
ITEM_CONNECTED_ADDRESS = 0x00A1
ITEM_CONNECTED_DATA = 0x00B1
ITEM_UNCONNECTED_DATA = 0x00B2
ITEM_LIST_SERVICES = 0x0100
ITEM_SOCKADDR_O_T = 0x8000
ITEM_SOCKADDR_T_O = 0x8001
ITEM_SEQUENCED_ADDRESS = 0x8002

VENDORS = {
    1: "Rockwell Automation/Allen-Bradley",
    5: "Rockwell Automation/Reliance Electric",
    40: "WAGO",
    47: "Omron",
    48: "Hilscher",
    50: "Bosch Rexroth",
    90: "HMS Industrial Networks",
    161: "Turck",
    283: "Schneider Electric",
    674: "Molex",
    808: "SICK",
    1250: "Siemens",
}

DEVICE_TYPES = {
    0x00: "generic",
    0x02: "AC drive",
    0x03: "motor overload",
    0x04: "limit switch",
    0x05: "inductive proximity switch",
    0x06: "photoelectric sensor",
    0x07: "general purpose discrete I/O",
    0x09: "resolver",
    0x0C: "communications adapter",
    0x0E: "programmable logic controller",
    0x10: "position controller",
    0x13: "DC drive",
    0x15: "contactor",
    0x16: "motor starter",
    0x17: "soft start",
    0x18: "human-machine interface",
    0x1A: "mass flow controller",
    0x1B: "pneumatic valve",
    0x1C: "vacuum pressure gauge",
    0x1D: "process control value",
    0x1E: "residual gas analyzer",
    0x20: "DC power generator",
    0x21: "RF power generator",
    0x22: "turbomolecular vacuum pump",
    0x23: "encoder",
    0x24: "safety discrete I/O",
    0x25: "fluid flow controller",
    0x26: "CIP motion drive",
    0x27: "CompoNet repeater",
    0x2B: "generic device (keyable)",
    0x96: "safety discrete I/O",
}


class EnipError(ProtocolError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


# --------------------------------------------------------------------------- encoding


def header(command: int, length: int, session: int = 0, status: int = 0, context: bytes = b"\x00" * 8, options: int = 0) -> bytes:
    return struct.pack("<HHII8sI", command, length, session, status, context[:8].ljust(8, b"\x00"), options)


def packet(command: int, data: bytes = b"", session: int = 0, context: bytes = b"\x00" * 8) -> bytes:
    return header(command, len(data), session, 0, context) + data


def parse_header(data: bytes) -> dict[str, Any]:
    if len(data) < 24:
        raise EnipError(f"EtherNet/IP reply too short ({len(data)} bytes, header is 24): not an EtherNet/IP device, or wrong port (use 44818)")
    cmd, length, session, status, ctx, options = struct.unpack("<HHII8sI", data[:24])
    return {"command": cmd, "length": length, "session": session, "status": status, "context": ctx, "options": options, "data": data[24 : 24 + length]}


def status_text(status: int) -> str:
    name, hint = STATUS.get(status, ("unknown encapsulation status", ""))
    return f"encapsulation status 0x{status:04X} {name}" + (f": {hint}" if hint else "")


def cpf(items: list[tuple[int, bytes]]) -> bytes:
    return struct.pack("<H", len(items)) + b"".join(struct.pack("<HH", t, len(d)) + d for t, d in items)


def parse_cpf(data: bytes) -> list[tuple[int, bytes]]:
    if len(data) < 2:
        raise EnipError("CPF data too short")
    count = struct.unpack("<H", data[:2])[0]
    i = 2
    items = []
    for _ in range(count):
        if i + 4 > len(data):
            raise EnipError("CPF item header truncated")
        t, ln = struct.unpack("<HH", data[i : i + 4])
        items.append((t, data[i + 4 : i + 4 + ln]))
        i += 4 + ln
    return items


def register_session_request(context: bytes = b"\x00" * 8) -> bytes:
    return packet(REGISTER_SESSION, struct.pack("<HH", 1, 0), 0, context)


def send_rr_data_body(cip: bytes, timeout: int = 0) -> bytes:
    """SendRRData payload: interface handle 0 (CIP), timeout, CPF [null address, unconnected data]."""
    return struct.pack("<IH", 0, timeout) + cpf([(ITEM_NULL, b""), (ITEM_UNCONNECTED_DATA, cip)])


def send_unit_data_body(connection_id: int, sequence: int, cip: bytes) -> bytes:
    """SendUnitData payload: interface 0, timeout 0, CPF [connected address, connected data (sequence + CIP)]."""
    return struct.pack("<IH", 0, 0) + cpf([(ITEM_CONNECTED_ADDRESS, struct.pack("<I", connection_id)), (ITEM_CONNECTED_DATA, struct.pack("<H", sequence & 0xFFFF) + cip)])


# --------------------------------------------------------------------------- ListIdentity / ListServices


def list_identity_request() -> bytes:
    return struct.pack("<HHII8sI", LIST_IDENTITY, 0, 0, 0, b"wirepilot\x00\x00", 0)


def parse_identity_item(item: bytes) -> dict[str, Any]:
    """CIP identity CPF item (type 0x0C): encap version UINT, socket address (16 bytes, big-endian
    sin_family/sin_port/sin_addr/zero), vendor, device type, product code, revision major/minor,
    status WORD, serial UDINT, product name SHORT_STRING, state USINT."""
    sin_port = struct.unpack(">H", item[4:6])[0]
    sin_addr = socket.inet_ntoa(item[6:10])
    vendor, dtype, product, rev_major, rev_minor, status, serial = struct.unpack("<HHHBBHI", item[18:32])
    nlen = item[32]
    name = item[33 : 33 + nlen].decode("latin-1", "replace")
    state = item[33 + nlen] if len(item) > 33 + nlen else None
    out = {
        "ip": sin_addr,
        "vendor_id": vendor,
        "vendor": VENDORS.get(vendor, ""),
        "device_type": f"0x{dtype:02X} {DEVICE_TYPES.get(dtype, '')}".strip(),
        "product_code": product,
        "revision": f"{rev_major}.{rev_minor:03d}",
        "status": f"0x{status:04X}",
        "serial": f"0x{serial:08X}",
        "product_name": name,
    }
    if sin_port and sin_port != PORT:
        out["tcp_port"] = sin_port
    if state is not None:
        out["state"] = state
    return out


def parse_list_identity(data: bytes) -> list[dict[str, Any]]:
    """Parse a complete ListIdentity reply (header + CPF) into identity dicts."""
    if len(data) < 4:
        raise ValueError("not a ListIdentity reply")
    cmd, length = struct.unpack("<HH", data[:4])
    if cmd != LIST_IDENTITY:
        raise ValueError("not a ListIdentity reply")
    body = data[24 : 24 + length]
    count = struct.unpack("<H", body[:2])[0]
    i = 2
    items = []
    for _ in range(count):
        typ, ln = struct.unpack("<HH", body[i : i + 4])
        item = body[i + 4 : i + 4 + ln]
        i += 4 + ln
        if typ != ITEM_IDENTITY:
            continue
        items.append(parse_identity_item(item))
    return items


def parse_list_services(data: bytes) -> list[dict[str, Any]]:
    """ListServices reply items (type 0x100): version UINT, capability flags UINT, name 16 bytes."""
    h = parse_header(data)
    out = []
    for t, d in parse_cpf(h["data"]):
        if t != ITEM_LIST_SERVICES or len(d) < 4:
            continue
        version, flags = struct.unpack("<HH", d[:4])
        name = d[4:20].split(b"\x00", 1)[0].decode("latin-1", "replace")
        out.append({"name": name, "version": version, "flags": f"0x{flags:04X}", "cip_over_tcp": bool(flags & 0x0020), "class0_1_over_udp": bool(flags & 0x0100)})
    return out


# --------------------------------------------------------------------------- session over a Connection


class EnipSession:
    """One EtherNet/IP session on an open TCP Connection. Not thread-safe across callers
    of the same connection (the Connection serialises each transact)."""

    _ctx = itertools.count(1)

    def __init__(self, conn: "Connection", timeout: float = 3.0):
        self.conn = conn
        self.timeout = timeout
        self.session = 0
        #: class 3 connection state after Forward Open (cip.forward_open fills it)
        self.connected: dict[str, Any] | None = None
        self.last: dict[str, Any] = {}

    @property
    def registered(self) -> bool:
        return self.session != 0

    def exchange(self, command: int, data: bytes = b"", session: int | None = None, timeout: float | None = None, check_status: bool = True) -> dict[str, Any]:
        """Send one encapsulation packet and return the parsed reply header (with .data)."""
        timeout = self.timeout if timeout is None else timeout
        ctx = struct.pack("<Q", next(self._ctx))
        pkt = packet(command, data, self.session if session is None else session, ctx)

        def complete(buf: bytes) -> bool:
            return len(buf) >= 24 and len(buf) >= 24 + struct.unpack("<H", buf[2:4])[0]

        r = self.conn.transact(pkt, timeout=timeout, complete=complete, strip_echo=False)
        rx = r["rx"]
        self.last = {"tx": pkt.hex(" "), "rx": rx.hex(" "), "elapsed_ms": r["elapsed_ms"]}
        if not rx:
            raise EnipError(f"no EtherNet/IP reply to {COMMANDS.get(command, hex(command))} within {timeout}s: check the IP address, that port 44818 is open (tcp_probe), and that the device speaks EtherNet/IP")
        h = parse_header(rx)
        if len(h["data"]) < h["length"]:
            raise EnipError(f"EtherNet/IP reply truncated: header says {h['length']} bytes, got {len(h['data'])}")
        if h["command"] != command:
            raise EnipError(f"reply command 0x{h['command']:04X} does not match request 0x{command:04X}")
        if h["context"] != ctx:
            raise EnipError("reply sender context does not match the request (a stale reply from an earlier request): retry")
        if check_status and h["status"]:
            raise EnipError(f"{COMMANDS.get(command, hex(command))} failed: {status_text(h['status'])}", h["status"])
        return h

    # -- session
    def register(self) -> int:
        self.session = 0
        self.connected = None
        h = self.exchange(REGISTER_SESSION, struct.pack("<HH", 1, 0), session=0)
        if not h["session"]:
            raise EnipError("RegisterSession returned session handle 0")
        self.session = h["session"]
        self.conn.note(f"EtherNet/IP session 0x{self.session:08X} registered")
        return self.session

    def unregister(self) -> None:
        if not self.session:
            return
        # The target closes the TCP connection and sends no reply.
        pkt = packet(UNREGISTER_SESSION, b"", self.session)
        self.conn.write(pkt)
        self.conn.note(f"EtherNet/IP session 0x{self.session:08X} unregistered")
        self.session = 0
        self.connected = None

    def ensure(self) -> None:
        if not self.session:
            self.register()

    # -- discovery over the open connection (no session needed)
    def list_identity(self) -> list[dict[str, Any]]:
        h = self.exchange(LIST_IDENTITY, b"", session=0)
        return parse_list_identity(header(LIST_IDENTITY, h["length"]) + h["data"])

    def list_services(self) -> list[dict[str, Any]]:
        h = self.exchange(LIST_SERVICES, b"", session=0)
        return parse_list_services(header(LIST_SERVICES, h["length"]) + h["data"])

    # -- CIP transport
    def send_rr_data(self, cip: bytes, timeout: float | None = None) -> bytes:
        """Unconnected CIP request (UCMM). Returns the CIP reply bytes."""
        self.ensure()
        h = self.exchange(SEND_RR_DATA, send_rr_data_body(cip), timeout=timeout)
        body = h["data"]
        if len(body) < 6:
            raise EnipError("SendRRData reply too short")
        for t, d in parse_cpf(body[6:]):
            if t == ITEM_UNCONNECTED_DATA:
                return d
        raise EnipError("SendRRData reply has no unconnected data item")

    def send_unit_data(self, cip: bytes, timeout: float | None = None) -> bytes:
        """Connected (class 3) CIP request on the Forward Open connection. Returns the CIP reply."""
        if not self.connected:
            raise EnipError("no class 3 connection open: call Forward Open first (cip_connect)")
        cx = self.connected
        cx["sequence"] = (cx["sequence"] + 1) & 0xFFFF
        seq = cx["sequence"]
        h = self.exchange(SEND_UNIT_DATA, send_unit_data_body(cx["o_t_id"], seq, cip), timeout=timeout)
        body = h["data"]
        items = parse_cpf(body[6:])
        for t, d in items:
            if t == ITEM_CONNECTED_DATA:
                if len(d) < 2:
                    raise EnipError("connected data item too short")
                rseq = struct.unpack("<H", d[:2])[0]
                if rseq != seq:
                    raise EnipError(f"connected reply sequence {rseq} does not match request {seq}")
                return d[2:]
        raise EnipError("SendUnitData reply has no connected data item")
