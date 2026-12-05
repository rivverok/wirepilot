"""CIP messaging (ODVA CIP Vol 1): EPATH encoding, message router requests and replies,
general/extended status names, Unconnected Send routing through the Connection Manager,
Multiple Service Packet, Forward Open / Forward Close for class 3 connected messaging,
and the Identity object.

A CipClient sends requests over an EnipSession (enip.py). `route` is the path from the
EtherNet/IP module to the target, given as port/link pairs:
  "1,0"           backplane (port 1), slot 0: ControlLogix CPU in slot 0, CompactLogix
  "1,3"           backplane slot 3
  "1,1,2,10.0.0.9,1,0"  slot 1 (a second EN2T), out its Ethernet port 2 to 10.0.0.9, its backplane slot 0
  ""              no routing: the request goes to the device that owns the IP address
                  (Micro800, MicroLogix, SLC 5/05, PowerFlex drives, adapters)
With a route the request is wrapped in Unconnected Send (0x52) to the Connection Manager.
"""

from __future__ import annotations

import os
import re
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .enip import DEVICE_TYPES, VENDORS

if TYPE_CHECKING:
    from .enip import EnipSession

# --------------------------------------------------------------------------- services and objects

GET_ATTRIBUTES_ALL = 0x01
SET_ATTRIBUTES_ALL = 0x02
GET_ATTRIBUTE_LIST = 0x03
SET_ATTRIBUTE_LIST = 0x04
RESET = 0x05
START = 0x06
STOP = 0x07
CREATE = 0x08
DELETE = 0x09
MULTIPLE_SERVICE = 0x0A
APPLY_ATTRIBUTES = 0x0D
GET_ATTRIBUTE_SINGLE = 0x0E
SET_ATTRIBUTE_SINGLE = 0x10
FIND_NEXT_OBJECT_INSTANCE = 0x11
GET_MEMBER = 0x18
FORWARD_CLOSE = 0x4E
UNCONNECTED_SEND = 0x52
FORWARD_OPEN = 0x54
LARGE_FORWARD_OPEN = 0x5B

SERVICES = {
    0x01: "Get_Attributes_All",
    0x02: "Set_Attributes_All",
    0x03: "Get_Attribute_List",
    0x04: "Set_Attribute_List",
    0x05: "Reset",
    0x06: "Start",
    0x07: "Stop",
    0x08: "Create",
    0x09: "Delete",
    0x0A: "Multiple_Service_Packet",
    0x0D: "Apply_Attributes",
    0x0E: "Get_Attribute_Single",
    0x10: "Set_Attribute_Single",
    0x11: "Find_Next_Object_Instance",
    0x18: "Get_Member",
    0x4B: "Execute_PCCC",
    0x4C: "Read_Tag",
    0x4D: "Write_Tag",
    0x4E: "Forward_Close / Read_Modify_Write_Tag",
    0x52: "Unconnected_Send / Read_Tag_Fragmented",
    0x53: "Write_Tag_Fragmented",
    0x54: "Forward_Open",
    0x55: "Get_Instance_Attribute_List",
    0x5B: "Large_Forward_Open",
}

CLASSES = {
    0x01: "Identity",
    0x02: "Message Router",
    0x04: "Assembly",
    0x06: "Connection Manager",
    0x0F: "Parameter",
    0x10: "Parameter Group",
    0x47: "Device Level Ring",
    0x48: "QoS",
    0x67: "PCCC",
    0x6B: "Symbol (Logix tags)",
    0x6C: "Template (Logix UDTs)",
    0x8E: "Controller (Logix)",
    0x93: "DPI Parameter (PowerFlex)",
    0xF4: "Port",
    0xF5: "TCP/IP Interface",
    0xF6: "Ethernet Link",
}

MESSAGE_ROUTER_PATH = bytes([0x20, 0x02, 0x24, 0x01])
CONNECTION_MANAGER_PATH = bytes([0x20, 0x06, 0x24, 0x01])

# --------------------------------------------------------------------------- status

#: General status codes (CIP Vol 1, Appendix B-1): name, what to check.
GENERAL_STATUS: dict[int, tuple[str, str]] = {
    0x00: ("success", ""),
    0x01: ("connection failure", "see the extended status"),
    0x02: ("resource unavailable", "the target is out of buffers or connections: retry, reduce the request size, close other connections"),
    0x03: ("invalid parameter value", "a value in the request is out of range"),
    0x04: ("path segment error", "the path could not be parsed or names something that does not exist: check the tag name spelling, program scope (Program:Name.Tag), array index, or class/instance/attribute"),
    0x05: ("path destination unknown", "the object, instance or route does not exist: check the slot number in the route path (CPU slot), and the class/instance numbers"),
    0x06: ("partial transfer", "only part of the data was returned; more follows (fragmented services continue at the next offset)"),
    0x07: ("connection lost", "the messaging connection was lost: reconnect"),
    0x08: ("service not supported", "this object or device does not implement the service (for example Logix tag services sent to a non-Logix device, or the wrong route)"),
    0x09: ("invalid attribute value", "the value written is not valid for the attribute"),
    0x0A: ("attribute list error", "an attribute in the list returned an error"),
    0x0B: ("already in requested mode/state", ""),
    0x0C: ("object state conflict", "the object is in a state that does not allow the service (for example controller mode)"),
    0x0D: ("object already exists", ""),
    0x0E: ("attribute not settable", "this attribute is read-only"),
    0x0F: ("privilege violation", "access denied: the tag may be read-only (External Access), or the device is locked / in the wrong mode"),
    0x10: ("device state conflict", "the device's mode or state forbids the service (keyswitch position, running, faulted)"),
    0x11: ("reply data too large", "the reply does not fit in the packet: read fewer elements or use the fragmented service"),
    0x12: ("fragmentation of a primitive value", ""),
    0x13: ("not enough data", "the request is missing data (for example a write without enough value bytes)"),
    0x14: ("attribute not supported", "the attribute number does not exist in this object"),
    0x15: ("too much data", "the request has more data than the service expects"),
    0x16: ("object does not exist", "the class or instance does not exist in this device"),
    0x17: ("service fragmentation sequence not in progress", ""),
    0x18: ("no stored attribute data", ""),
    0x19: ("store operation failure", ""),
    0x1A: ("routing failure, request packet too large", "make the request smaller"),
    0x1B: ("routing failure, response packet too large", "ask for less data per request"),
    0x1C: ("missing attribute list entry data", ""),
    0x1D: ("invalid attribute value list", ""),
    0x1E: ("embedded service error", "one or more services in a Multiple Service Packet failed: see the individual replies"),
    0x1F: ("vendor specific error", "see the extended status and the device manual"),
    0x20: ("invalid parameter", "a parameter of the request is invalid"),
    0x21: ("write-once value or medium already written", ""),
    0x22: ("invalid reply received", ""),
    0x23: ("buffer overflow", ""),
    0x24: ("message format error", ""),
    0x25: ("key failure in path", "electronic key in the path does not match the device"),
    0x26: ("path size invalid", "the path size field is wrong or the route is too long/short; for Micro800 and devices without a backplane use an empty route"),
    0x27: ("unexpected attribute in list", ""),
    0x28: ("invalid member ID", "the member/array index does not exist"),
    0x29: ("member not settable", ""),
    0x2A: ("group 2 only server general failure", ""),
    0x2B: ("unknown Modbus error", ""),
    0x2C: ("attribute not gettable", ""),
    0xFF: ("general error", "see the extended status"),
}

#: Extended status for general status 0x01 (Connection Manager, CIP Vol 1 table 3-5.29).
CONNECTION_EXTENDED: dict[int, str] = {
    0x0100: "connection in use or duplicate Forward Open",
    0x0103: "transport class and trigger combination not supported",
    0x0106: "ownership conflict",
    0x0107: "target connection not found",
    0x0108: "invalid network connection parameter",
    0x0109: "invalid connection size",
    0x0110: "target for connection not configured",
    0x0111: "RPI not supported",
    0x0113: "out of connections",
    0x0114: "vendor id or product code mismatch",
    0x0115: "device type mismatch",
    0x0116: "revision mismatch",
    0x0117: "invalid produced or consumed application path",
    0x0118: "invalid or inconsistent configuration application path",
    0x0119: "non-listen only connection not opened",
    0x011A: "target object out of connections",
    0x011B: "RPI is smaller than the production inhibit time",
    0x0203: "connection timed out",
    0x0204: "unconnected request timed out (nothing answered at the end of the route: wrong or empty slot)",
    0x0205: "parameter error in unconnected request service",
    0x0206: "message too large for unconnected send service",
    0x0207: "unconnected acknowledge without reply",
    0x0301: "no buffer memory available",
    0x0302: "network bandwidth not available for data",
    0x0303: "no consumed connection ID filter available",
    0x0304: "not configured to send scheduled priority data",
    0x0305: "schedule signature mismatch",
    0x0306: "schedule signature validation not possible",
    0x0311: "port not available (the route names a port the module does not have)",
    0x0312: "link address not valid (no module at that slot/address)",
    0x0315: "invalid segment in connection path",
    0x0316: "error in Forward Close service connection path",
    0x0317: "scheduling not specified",
    0x0318: "link address to self invalid",
    0x0319: "secondary resources unavailable",
    0x031A: "rack connection already established",
    0x031B: "module connection already established",
    0x031C: "miscellaneous",
    0x031D: "redundant connection mismatch",
    0x031E: "no more user configurable link consumer resources",
    0x031F: "no user configurable link consumer resources configured",
    0x0800: "network link offline",
    0x0810: "no target application data available",
    0x0811: "no originator application data available",
    0x0812: "node address has changed since the network was scheduled",
    0x0813: "not configured for off-subnet multicast",
}

#: Logix extended status (1756-PM020, Logix data access, error codes), mostly with general status 0xFF.
LOGIX_EXTENDED: dict[int, str] = {
    0x2101: "keyswitch position does not allow the request (controller in RUN/PROG lock)",
    0x2104: "offset is beyond the end of the requested tag",
    0x2105: "number of elements extends beyond the end of the requested tag",
    0x2107: "data type in the request does not match the tag's data type",
    0x2108: "controller in upload or download mode",
    0x2802: "safety memory is unsafe",
}

# Hints keyed by (general, extended) override the general hint.
_COMBO_HINTS = {
    (0x01, 0x0204): "the route reached a slot or address where nothing answered: check the slot number in the route path",
    (0x01, 0x0312): "no module at that link address: check the slot number in the route path",
    (0x01, 0x0311): "the module has no such port: backplane is port 1, the front Ethernet port of an EN2T/ENBT is port 2",
    (0x01, 0x0113): "the target is out of CIP connections: close RSLinx/other clients or use unconnected messaging",
}


def status_name(general: int) -> str:
    return GENERAL_STATUS.get(general, ("unknown status", ""))[0]


def extended_name(general: int, ext: int) -> str:
    if general == 0x01:
        return CONNECTION_EXTENDED.get(ext, "")
    return LOGIX_EXTENDED.get(ext, "") or CONNECTION_EXTENDED.get(ext, "")


class CipError(ProtocolError):
    def __init__(self, message: str, general: int | None = None, extended: list[int] | None = None, reply: "CipReply | None" = None):
        super().__init__(message)
        self.general = general
        self.extended = extended or []
        self.reply = reply


def describe_status(general: int, extended: list[int] | None = None, service: int | None = None) -> str:
    name, hint = GENERAL_STATUS.get(general, ("unknown status", "check the device manual"))
    msg = f"CIP status 0x{general:02X} {name}"
    ext = extended or []
    if ext:
        en = extended_name(general, ext[0])
        msg += f" (extended 0x{ext[0]:04X}" + (f" {en}" if en else "") + ")"
        hint = _COMBO_HINTS.get((general, ext[0]), hint)
    if service is not None:
        msg += f" for service 0x{service:02X} {SERVICES.get(service, '')}".rstrip()
    if hint:
        msg += f": {hint}"
    return msg


# --------------------------------------------------------------------------- EPATH


def _logical(kind: int, value: int, allow_32: bool = True) -> bytes:
    """Logical segment. kind: 0x20 class, 0x24 instance, 0x28 member/element, 0x2C connection point, 0x30 attribute."""
    if value < 0:
        raise ValueError("logical segment value must be >= 0")
    if value <= 0xFF:
        return bytes([kind, value])
    if value <= 0xFFFF:
        return bytes([kind | 1, 0]) + struct.pack("<H", value)
    if allow_32:
        return bytes([kind | 2, 0]) + struct.pack("<I", value)
    raise ValueError(f"value {value} too large for this segment")


def class_segment(cls: int) -> bytes:
    return _logical(0x20, cls, allow_32=False)


def instance_segment(inst: int) -> bytes:
    return _logical(0x24, inst)


def attribute_segment(attr: int) -> bytes:
    return _logical(0x30, attr, allow_32=False)


def element_segment(index: int) -> bytes:
    return _logical(0x28, index)


def logical_path(cls: int, instance: int | None = None, attribute: int | None = None) -> bytes:
    p = class_segment(cls)
    if instance is not None:
        p += instance_segment(instance)
    if attribute is not None:
        p += attribute_segment(attribute)
    return p


def symbolic_segment(name: str) -> bytes:
    """ANSI extended symbolic segment: 0x91, length, ASCII, pad to an even length."""
    raw = name.encode("ascii")
    if not raw or len(raw) > 255:
        raise ValueError(f"symbol {name!r} must be 1..255 ASCII characters")
    seg = bytes([0x91, len(raw)]) + raw
    return seg + (b"\x00" if len(raw) % 2 else b"")


def port_segment(port: int, link: int | str) -> bytes:
    """Port segment: port number and link address (slot number, node address, or IP string)."""
    if isinstance(link, str) and not link.isdigit():
        addr = link.encode("ascii")
        big_port = port > 14
        first = 0x10 | (0x0F if big_port else port)
        seg = bytes([first, len(addr)]) + (struct.pack("<H", port) if big_port else b"") + addr
        return seg + (b"\x00" if len(seg) % 2 else b"")
    link = int(link)
    if port > 14:
        if link > 0xFF:
            raise ValueError("link address > 255 with extended port not supported")
        return bytes([0x0F]) + struct.pack("<H", port) + bytes([link])
    if link > 0xFF:
        raise ValueError("numeric link address must be 0..255")
    return bytes([port, link])


def parse_route(route: str | list | bytes | None) -> bytes:
    """Route text "1,0" / "1/0" / "1,1,2,10.0.0.9,1,0" (port, link pairs) -> encoded port segments.
    bytes pass through (already encoded); a list of [port, link] pairs is accepted too."""
    if route is None or route == "" or route == []:
        return b""
    if isinstance(route, (bytes, bytearray)):
        return bytes(route)
    if isinstance(route, list):
        pairs = route if route and isinstance(route[0], (list, tuple)) else list(zip(route[::2], route[1::2]))
        if not isinstance(route[0], (list, tuple)) and len(route) % 2:
            raise ValueError("route list needs port, link pairs")
    else:
        parts = [p.strip() for p in re.split(r"[,/\s]+", str(route).strip()) if p.strip()]
        if len(parts) % 2:
            raise ValueError(f"route {route!r} must be port,link pairs, e.g. '1,0' for backplane slot 0")
        pairs = list(zip(parts[::2], parts[1::2]))
    out = b""
    for port, link in pairs:
        try:
            p = int(port)
        except ValueError:
            raise ValueError(f"route port {port!r} must be a number (1 = backplane, 2 = Ethernet/second port)") from None
        out += port_segment(p, link if isinstance(link, int) else str(link))
    return out


def route_text(route: bytes) -> str:
    """Encoded port segments back to "port,link" text (for messages)."""
    out = []
    i = 0
    while i < len(route):
        b = route[i]
        port = b & 0x0F
        if b & 0x10:
            ln = route[i + 1]
            j = i + 2
            if port == 0x0F:
                port = struct.unpack("<H", route[j : j + 2])[0]
                j += 2
            link = route[j : j + ln].decode("ascii", "replace")
            i = j + ln + ((j + ln - i) % 2)
        elif port == 0x0F:
            port = struct.unpack("<H", route[i + 1 : i + 3])[0]
            link = str(route[i + 3])
            i += 4
        else:
            link = str(route[i + 1])
            i += 2
        out += [str(port), link]
    return ",".join(out) or "(no route)"


def path_words(path: bytes) -> int:
    if len(path) % 2:
        raise ValueError("EPATH must be an even number of bytes")
    return len(path) // 2


def parse_path_spec(spec: str) -> bytes:
    """Path given by a person: hex ("20 01 24 01") or "class/instance[/attribute]" with numbers
    in decimal or 0x hex ("1/1", "0x0F/41/1")."""
    s = spec.strip()
    if "/" in s:
        nums = [int(x, 0) for x in s.split("/") if x]
        if not 1 <= len(nums) <= 3:
            raise ValueError("path spec must be class[/instance[/attribute]]")
        return logical_path(*nums)
    raw = bytes.fromhex(re.sub(r"[\s,]", "", s))
    return raw


# --------------------------------------------------------------------------- messages


def request(service: int, path: bytes, data: bytes = b"") -> bytes:
    return bytes([service, path_words(path)]) + path + data


@dataclass
class CipReply:
    service: int
    general: int
    extended: list[int] = field(default_factory=list)
    data: bytes = b""

    @property
    def ok(self) -> bool:
        return self.general == 0

    def describe(self) -> str:
        return describe_status(self.general, self.extended, self.service & 0x7F)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"service": f"0x{self.service:02X}", "status": f"0x{self.general:02X}", "status_name": status_name(self.general), "data": self.data.hex(" ")}
        if self.extended:
            out["extended_status"] = [f"0x{e:04X}" for e in self.extended]
        if self.general:
            out["error"] = self.describe()
        return out


def parse_reply(data: bytes) -> CipReply:
    """Message router reply: service|0x80, reserved, general status, additional status size (words), additional status, data."""
    if len(data) < 4:
        raise CipError(f"CIP reply too short: {data.hex(' ')}")
    service, _res, general, ext_words = data[0], data[1], data[2], data[3]
    if not service & 0x80:
        raise CipError(f"not a CIP reply (service byte 0x{service:02X} lacks the reply bit)")
    ext = [struct.unpack("<H", data[4 + 2 * i : 6 + 2 * i])[0] for i in range(ext_words) if 6 + 2 * i <= len(data)]
    return CipReply(service, general, ext, data[4 + 2 * ext_words :])


def unconnected_send(message: bytes, route: bytes, priority_tick: int = 0x0A, timeout_ticks: int = 0x05) -> bytes:
    """Wrap a CIP request in Unconnected Send (0x52) to the Connection Manager (class 6 instance 1).
    priority/tick 0x0A = tick 1024 ms, 5 ticks = ~5 s for the target to answer.
    Data: priority/time tick, timeout ticks, message size UINT, message, pad to even, route path size (words), reserved, route."""
    body = bytes([priority_tick, timeout_ticks]) + struct.pack("<H", len(message)) + message
    if len(message) % 2:
        body += b"\x00"
    body += bytes([path_words(route), 0]) + route
    return request(UNCONNECTED_SEND, CONNECTION_MANAGER_PATH, body)


def multiple_service(requests: list[bytes]) -> bytes:
    """Multiple Service Packet (0x0A) to the Message Router: count, offsets (from the count field), requests."""
    return request(MULTIPLE_SERVICE, MESSAGE_ROUTER_PATH, multiple_service_body(requests))


def multiple_service_body(requests: list[bytes]) -> bytes:
    n = len(requests)
    offsets = []
    pos = 2 + 2 * n
    for r in requests:
        offsets.append(pos)
        pos += len(r)
    return struct.pack("<H", n) + b"".join(struct.pack("<H", o) for o in offsets) + b"".join(requests)


def parse_multiple_reply(data: bytes) -> list[CipReply]:
    n = struct.unpack("<H", data[:2])[0]
    offsets = [struct.unpack("<H", data[2 + 2 * i : 4 + 2 * i])[0] for i in range(n)] + [len(data)]
    return [parse_reply(data[offsets[i] : offsets[i + 1]]) for i in range(n)]


# --------------------------------------------------------------------------- client


class CipClient:
    """CIP requests over an EnipSession: unconnected (SendRRData, optionally routed through
    Unconnected Send) or connected (SendUnitData after forward_open)."""

    def __init__(self, session: "EnipSession", route: str | bytes | list | None = "", timeout: float = 3.0, connected: bool | None = None):
        self.session = session
        self.route = parse_route(route)
        self.timeout = timeout
        #: None = use the class 3 connection when one is open for this route.
        self.connected = connected
        self.last: dict[str, Any] = {}

    def _use_connected(self) -> bool:
        cx = self.session.connected
        if self.connected is False or not cx:
            return False
        return cx.get("route") == self.route

    def send(self, message: bytes) -> CipReply:
        """Send one CIP request; returns the reply (status not checked)."""
        if self._use_connected():
            raw = self.session.send_unit_data(message, timeout=self.timeout)
            self.last = {"cip_tx": message.hex(" "), "cip_rx": raw.hex(" "), "mode": "connected"}
            return parse_reply(raw)
        wrapped = unconnected_send(message, self.route) if self.route else message
        raw = self.session.send_rr_data(wrapped, timeout=self.timeout)
        self.last = {"cip_tx": wrapped.hex(" "), "cip_rx": raw.hex(" "), "mode": "unconnected" + (" routed" if self.route else "")}
        rep = parse_reply(raw)
        # A 0xD2 reply comes from the Connection Manager when routing failed. Read Tag Fragmented
        # is also service 0x52, so for it only a connection-failure status (0x01) means routing.
        if self.route and rep.service == (UNCONNECTED_SEND | 0x80) and rep.general and (message[0] != UNCONNECTED_SEND or rep.general == 0x01):
            raise CipError("Unconnected Send failed while routing to " + route_text(self.route) + ": " + describe_status(rep.general, rep.extended), rep.general, rep.extended, rep)
        return rep

    def request(self, service: int, path: bytes, data: bytes = b"", ok_status: tuple[int, ...] = (0,)) -> CipReply:
        rep = self.send(request(service, path, data))
        if rep.general not in ok_status:
            raise CipError(describe_status(rep.general, rep.extended, service), rep.general, rep.extended, rep)
        return rep

    # -- generic services
    def get_attribute_single(self, cls: int, instance: int, attribute: int) -> bytes:
        return self.request(GET_ATTRIBUTE_SINGLE, logical_path(cls, instance, attribute)).data

    def set_attribute_single(self, cls: int, instance: int, attribute: int, value: bytes) -> bytes:
        return self.request(SET_ATTRIBUTE_SINGLE, logical_path(cls, instance, attribute), value).data

    def get_attributes_all(self, cls: int, instance: int) -> bytes:
        return self.request(GET_ATTRIBUTES_ALL, logical_path(cls, instance)).data

    def multiple(self, requests: list[bytes]) -> list[CipReply]:
        rep = self.request(MULTIPLE_SERVICE, MESSAGE_ROUTER_PATH, multiple_service_body(requests), ok_status=(0, 0x1E))
        return parse_multiple_reply(rep.data)

    def identity(self) -> dict[str, Any]:
        return decode_identity(self.get_attributes_all(1, 1))

    # -- class 3 connection
    def forward_open(self, connection_size: int = 500, rpi_us: int = 2_000_000, vendor_id: int = 0x0A1C, originator_serial: int | None = None, timeout_multiplier: int = 1) -> dict[str, Any]:
        """Open a class 3 (explicit, connected) connection to the Message Router along `route`.
        Large Forward Open (0x5B) is used when connection_size > 511."""
        serial = int.from_bytes(os.urandom(2), "little")
        orig_serial = originator_serial if originator_serial is not None else int.from_bytes(os.urandom(4), "little")
        t_o_id = int.from_bytes(os.urandom(4), "little") | 1
        large = connection_size > 511
        conn_path = self.route + MESSAGE_ROUTER_PATH
        if large:
            params = struct.pack("<I", 0x42000000 | connection_size)
        else:
            params = struct.pack("<H", 0x4200 | connection_size)
        body = (
            bytes([0x0A, 0x05])
            + struct.pack("<IIHHIB", 0, t_o_id, serial, vendor_id, orig_serial, timeout_multiplier & 0xFF)
            + b"\x00\x00\x00"
            + struct.pack("<I", rpi_us)
            + params
            + struct.pack("<I", rpi_us)
            + params
            + bytes([0xA3, path_words(conn_path)])
            + conn_path
        )
        svc = LARGE_FORWARD_OPEN if large else FORWARD_OPEN
        # Forward Open goes unconnected and unrouted: the route is inside the connection path.
        raw = self.session.send_rr_data(request(svc, CONNECTION_MANAGER_PATH, body), timeout=self.timeout)
        rep = parse_reply(raw)
        if rep.general:
            raise CipError("Forward Open failed: " + rep.describe(), rep.general, rep.extended, rep)
        o_t_id, t_o_back, ser, ven, oser, o_t_api, t_o_api = struct.unpack("<IIHHIII", rep.data[:24])
        self.session.connected = {
            "o_t_id": o_t_id,
            "t_o_id": t_o_back,
            "serial": serial,
            "vendor_id": vendor_id,
            "originator_serial": orig_serial,
            "route": self.route,
            "size": connection_size,
            "sequence": 0,
            "large": large,
            "o_t_api_us": o_t_api,
            "t_o_api_us": t_o_api,
        }
        self.session.conn.note(f"CIP class 3 connection open, O->T id 0x{o_t_id:08X}")
        return {"o_t_connection_id": f"0x{o_t_id:08X}", "t_o_connection_id": f"0x{t_o_back:08X}", "connection_size": connection_size, "large_forward_open": large, "o_t_api_us": o_t_api, "t_o_api_us": t_o_api}

    def forward_close(self) -> dict[str, Any]:
        cx = self.session.connected
        if not cx:
            return {"closed": False, "note": "no class 3 connection open"}
        conn_path = cx["route"] + MESSAGE_ROUTER_PATH
        body = bytes([0x0A, 0x05]) + struct.pack("<HHI", cx["serial"], cx["vendor_id"], cx["originator_serial"]) + bytes([path_words(conn_path), 0]) + conn_path
        self.session.connected = None
        raw = self.session.send_rr_data(request(FORWARD_CLOSE, CONNECTION_MANAGER_PATH, body), timeout=self.timeout)
        rep = parse_reply(raw)
        if rep.general:
            raise CipError("Forward Close failed: " + rep.describe(), rep.general, rep.extended, rep)
        self.session.conn.note("CIP class 3 connection closed")
        return {"closed": True}


# --------------------------------------------------------------------------- Identity object


IDENTITY_STATUS_BITS = {0: "owned", 2: "configured", 8: "minor recoverable fault", 9: "minor unrecoverable fault", 10: "major recoverable fault", 11: "major unrecoverable fault"}


def decode_identity(data: bytes) -> dict[str, Any]:
    """Identity object (class 1) Get_Attributes_All: vendor UINT, device type UINT, product code UINT,
    revision USINT.USINT, status WORD, serial UDINT, product name SHORT_STRING, [state USINT]."""
    if len(data) < 15:
        raise CipError(f"identity reply too short ({len(data)} bytes)")
    vendor, dtype, product, major, minor, status, serial = struct.unpack("<HHHBBHI", data[:14])
    nlen = data[14]
    name = data[15 : 15 + nlen].decode("latin-1", "replace")
    flags = [n for b, n in IDENTITY_STATUS_BITS.items() if status >> b & 1]
    out: dict[str, Any] = {
        "vendor_id": vendor,
        "vendor": VENDORS.get(vendor, ""),
        "device_type": f"0x{dtype:02X} {DEVICE_TYPES.get(dtype, '')}".strip(),
        "product_code": product,
        "revision": f"{major}.{minor:03d}",
        "status": f"0x{status:04X}",
        "status_flags": flags,
        "serial": f"0x{serial:08X}",
        "product_name": name,
    }
    ext = (status >> 4) & 0x0F
    ext_names = {0: "self-testing or unknown", 1: "firmware update in progress", 2: "at least one faulted I/O connection", 3: "no I/O connections established", 4: "non-volatile configuration bad", 5: "major fault", 6: "at least one I/O connection in run mode", 7: "at least one I/O connection established, all in idle mode"}
    out["extended_device_status"] = ext_names.get(ext, f"{ext} (vendor specific)")
    if len(data) > 15 + nlen:
        out["state"] = data[15 + nlen]
    return out
