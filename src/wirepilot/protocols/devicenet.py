"""DeviceNet (ODVA, CIP over CAN): 11-bit identifiers at 125, 250 or 500 kbit/s, MAC ids 0-63.

Identifier layout (DeviceNet specification Vol. 3, chapter 2):
  Group 1  0 MMMM SSSSSS     id 0x000-0x3FF  message id M (4 bits), source MAC S
  Group 2  10 SSSSSS MMM     id 0x400-0x5FF  MAC S (destination or source, see below), message id M
  Group 3  11 MMM SSSSSS     id 0x600-0x7BF  message id M (0-6), source MAC S
  Group 4  11111 MMMMMM      id 0x7C0-0x7EF  message id M (0x2C-0x2F used)
  0x7F0-0x7FF are invalid.

Predefined Master/Slave Connection Set (Group 2), used here:
  msg 3  slave's explicit / unconnected response           (MAC = slave, source)
  msg 4  master's explicit request on the allocated connection (MAC = slave, destination)
  msg 6  Group 2 only unconnected explicit request            (MAC = slave, destination)
  msg 7  duplicate MAC id check                               (MAC = sender)

Explicit message body: byte 0 header = Frag(bit 7) | XID(bit 6) | MAC id (bits 5-0, the master's
MAC on Group 2 messages); byte 1 = service (bit 7 set in responses); then class, instance
(8 bits each in the default 8/8 body format), attribute and data. Messages longer than 8
bytes use the fragmentation protocol: byte 1 = fragment type (bits 7-6: 0 first, 1 middle,
2 last, 3 ack) | fragment count (bits 5-0), up to 6 data bytes per fragment, each fragment
acknowledged by the receiver.

Written from the public descriptions of the DeviceNet specification (ODVA "DeviceNet
Specification" summaries, Rockwell DeviceNet manuals, open-source stacks such as the
opendevicenet notes). Not tested against real hardware: Group 1 message-id meanings in
particular should be confirmed with a bus analyser.
"""

from __future__ import annotations

import struct
import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

GROUP1_MSG = {
    0xC: "slave's I/O multicast poll response",
    0xD: "slave's I/O change of state or cyclic message",
    0xE: "slave's I/O bit-strobe response",
    0xF: "slave's I/O poll response or change of state/cyclic acknowledge",
}
GROUP2_MSG = {
    0: "master's I/O bit-strobe command (MAC = master)",
    1: "master's I/O multicast poll command (MAC = group)",
    2: "master's change of state or cyclic acknowledge",
    3: "slave's explicit / unconnected response",
    4: "master's explicit request",
    5: "master's I/O poll command / change of state / cyclic",
    6: "Group 2 only unconnected explicit request",
    7: "duplicate MAC id check",
}
GROUP3_MSG = {5: "unconnected explicit response", 6: "unconnected explicit request"}
GROUP4_MSG = {0x2C: "communication faulted response", 0x2D: "communication faulted request", 0x2E: "offline ownership response", 0x2F: "offline ownership request"}

SERVICES = {
    0x01: "Get_Attributes_All",
    0x05: "Reset",
    0x0E: "Get_Attribute_Single",
    0x10: "Set_Attribute_Single",
    0x14: "Error_Response",
    0x15: "Restore",
    0x16: "Save",
    0x4B: "Allocate_Master/Slave_Connection_Set",
    0x4C: "Release_Group_2_Identifier_Set",
}
GENERAL_STATUS = {
    0x00: "success",
    0x01: "connection failure",
    0x02: "resource unavailable",
    0x03: "invalid parameter value",
    0x04: "path segment error",
    0x05: "path destination unknown",
    0x08: "service not supported",
    0x09: "invalid attribute value",
    0x0B: "already in requested mode/state",
    0x0C: "object state conflict (already allocated by another master?)",
    0x0E: "attribute not settable",
    0x0F: "privilege violation",
    0x10: "device state conflict",
    0x11: "reply data too large",
    0x13: "not enough data",
    0x14: "attribute not supported",
    0x15: "too much data",
    0x16: "object does not exist",
    0x1F: "vendor specific error",
    0x20: "invalid parameter",
}
DEVICE_TYPES = {
    0x00: "generic device",
    0x02: "AC drive",
    0x03: "motor overload",
    0x04: "limit switch",
    0x05: "inductive proximity switch",
    0x06: "photoelectric sensor",
    0x07: "general purpose discrete I/O",
    0x09: "resolver",
    0x0A: "general purpose analog I/O",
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
    0x22: "encoder",
}
VENDORS = {1: "Rockwell Automation/Allen-Bradley"}

ALLOC_EXPLICIT = 0x01
ALLOC_POLL = 0x02
ALLOC_STROBE = 0x04
ALLOC_COS = 0x10
ALLOC_CYCLIC = 0x20


class DeviceNetError(ProtocolError):
    pass


class CipStatusError(DeviceNetError):
    def __init__(self, general: int, additional: int | None, service: int):
        self.general = general
        self.additional = additional
        add = "" if additional in (None, 0xFF) else f", additional code 0x{additional:02X}"
        super().__init__(f"{SERVICES.get(service, f'service 0x{service:02X}')} failed: status 0x{general:02X} {GENERAL_STATUS.get(general, 'unknown')}{add}")


# ---------------------------------------------------------------------- identifiers
def group2_id(mac: int, msg: int) -> int:
    return 0x400 | (mac & 0x3F) << 3 | (msg & 7)


def decode_id(can_id: int) -> dict[str, Any]:
    if can_id < 0 or can_id > 0x7FF:
        return {"group": None, "error": "not an 11-bit identifier"}
    if not can_id & 0x400:
        msg, mac = (can_id >> 6) & 0xF, can_id & 0x3F
        return {"group": 1, "message_id": msg, "mac_id": mac, "mac_role": "source", "meaning": GROUP1_MSG.get(msg, "Group 1 message (connection-specific)")}
    if can_id & 0x600 == 0x400:
        mac, msg = (can_id >> 3) & 0x3F, can_id & 7
        role = "source" if msg in (0, 3, 7) else "destination"
        return {"group": 2, "message_id": msg, "mac_id": mac, "mac_role": role, "meaning": GROUP2_MSG[msg]}
    if can_id < 0x7C0:
        msg, mac = (can_id >> 6) & 7, can_id & 0x3F
        return {"group": 3, "message_id": msg, "mac_id": mac, "mac_role": "source", "meaning": GROUP3_MSG.get(msg, "Group 3 message")}
    if can_id < 0x7F0:
        msg = can_id & 0x3F
        return {"group": 4, "message_id": msg, "meaning": GROUP4_MSG.get(msg, "reserved Group 4 message")}
    return {"group": None, "error": "0x7F0-0x7FF are invalid DeviceNet identifiers"}


def decode_dup_mac(data: bytes) -> dict[str, Any] | None:
    """Duplicate MAC id check message body: byte 0 bit 7 = response flag, bits 0-6 physical port;
    vendor id (UINT) and serial number (UDINT), little-endian."""
    if len(data) != 7:
        return None
    vendor, serial = struct.unpack("<HI", data[1:7])
    return {"response": bool(data[0] & 0x80), "physical_port": data[0] & 0x7F, "vendor_id": vendor, "vendor": VENDORS.get(vendor, ""), "serial_number": f"0x{serial:08X}"}


def describe_frame(can_id: int, data: bytes) -> dict[str, Any]:
    out = decode_id(can_id)
    if out.get("group") == 2 and out["message_id"] == 7:
        dm = decode_dup_mac(data)
        if dm:
            out["duplicate_mac_check"] = dm
    elif out.get("group") == 2 and out["message_id"] in (3, 4, 6) and len(data) >= 2:
        frag = bool(data[0] & 0x80)
        out["explicit"] = {"fragmented": frag, "other_mac": data[0] & 0x3F}
        if frag:
            out["explicit"]["fragment_type"] = ["first", "middle", "last", "ack"][data[1] >> 6]
            out["explicit"]["fragment_count"] = data[1] & 0x3F
        else:
            svc = data[1] & 0x7F
            out["explicit"]["service"] = SERVICES.get(svc, f"0x{svc:02X}")
            out["explicit"]["response"] = bool(data[1] & 0x80)
    return out


# ---------------------------------------------------------------------- CIP data helpers
def decode_identity(attrs: dict[int, bytes]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if 1 in attrs and len(attrs[1]) >= 2:
        v = int.from_bytes(attrs[1][:2], "little")
        out["vendor_id"] = v
        if v in VENDORS:
            out["vendor"] = VENDORS[v]
    if 2 in attrs and len(attrs[2]) >= 2:
        v = int.from_bytes(attrs[2][:2], "little")
        out["device_type"] = v
        out["device_type_name"] = DEVICE_TYPES.get(v, "")
    if 3 in attrs and len(attrs[3]) >= 2:
        out["product_code"] = int.from_bytes(attrs[3][:2], "little")
    if 4 in attrs and len(attrs[4]) >= 2:
        out["revision"] = f"{attrs[4][0]}.{attrs[4][1]:03d}"
    if 5 in attrs and len(attrs[5]) >= 2:
        out["status"] = f"0x{int.from_bytes(attrs[5][:2], 'little'):04X}"
    if 6 in attrs and len(attrs[6]) >= 4:
        out["serial_number"] = f"0x{int.from_bytes(attrs[6][:4], 'little'):08X}"
    if 7 in attrs and attrs[7]:
        n = attrs[7][0]
        out["product_name"] = attrs[7][1 : 1 + n].decode("latin-1")
    return out


# ---------------------------------------------------------------------- explicit messaging
class DeviceNetMaster:
    """A minimal client ("master") for one slave, using the Predefined Master/Slave Connection
    Set: allocate the explicit connection, exchange (fragmented) explicit messages, release."""

    def __init__(self, conn: "Connection", slave_mac: int, master_mac: int = 0, timeout: float = 0.5):
        if not 0 <= slave_mac <= 63 or not 0 <= master_mac <= 63:
            raise ValueError("MAC ids are 0-63")
        if slave_mac == master_mac:
            raise ValueError("master_mac must differ from the slave's MAC id")
        self.conn = conn
        self.slave = slave_mac
        self.master = master_mac
        self.timeout = timeout
        self.body_format = 0  # 0 = 8/8 (class 8 bit, instance 8 bit)
        self.allocated = False

    # -------------------------------------------------------------- low level
    def _rx(self, deadline: float) -> bytes | None:
        rid = group2_id(self.slave, 3)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            for f in self.conn.read_frames(max_frames=1, timeout=remaining, can_id=rid):
                if len(f.data) >= 2 and (f.data[0] & 0x3F) == self.master:
                    return f.data

    def _send(self, msg_id: int, data: bytes) -> None:
        self.conn.write(data, can_id=group2_id(self.slave, msg_id), extended=False)

    def _check(self, rsp: bytes, service: int) -> bytes:
        svc = rsp[1] & 0x7F
        if svc == 0x14:  # error response: general status, additional code
            raise CipStatusError(rsp[2] if len(rsp) > 2 else 0xFF, rsp[3] if len(rsp) > 3 else None, service)
        if svc != service or not rsp[1] & 0x80:
            raise DeviceNetError(f"unexpected reply {rsp.hex(' ')} to service 0x{service:02X}")
        return rsp[2:]

    def unconnected(self, body: bytes) -> bytes:
        """Group 2 only unconnected explicit request (msg 6) -> response (msg 3)."""
        self.conn.flush_input()
        self._send(6, bytes([self.master]) + body)
        rsp = self._rx(time.monotonic() + self.timeout)
        if rsp is None:
            raise DeviceNetError(
                f"no reply from MAC {self.slave} to the unconnected request (node absent, wrong bitrate 125/250/500k, "
                "node not Group 2 only server, or already owned by a scanner that is online)"
            )
        return rsp

    def allocate(self, choice: int = ALLOC_EXPLICIT) -> dict[str, Any]:
        """Allocate_Master/Slave_Connection_Set (service 0x4B, DeviceNet object class 3 instance 1)."""
        rsp = self.unconnected(bytes([0x4B, 0x03, 0x01, choice, self.master]))
        body = self._check(rsp, 0x4B)
        self.body_format = body[0] & 0x0F if body else 0
        self.allocated = True
        return {"allocated": choice, "message_body_format": {0: "8/8", 1: "8/16", 2: "16/16", 3: "16/8"}.get(self.body_format, self.body_format)}

    def release(self, choice: int = ALLOC_EXPLICIT) -> None:
        try:
            rsp = self.unconnected(bytes([0x4C, 0x03, 0x01, choice]))
            self._check(rsp, 0x4C)
        finally:
            self.allocated = False

    def _path(self, cls: int, inst: int) -> bytes:
        cfmt = "<H" if self.body_format in (2, 3) else "<B"
        ifmt = "<H" if self.body_format in (1, 2) else "<B"
        return struct.pack(cfmt, cls) + struct.pack(ifmt, inst)

    def explicit(self, service: int, cls: int, inst: int, extra: bytes = b"") -> bytes:
        """Connected explicit request (msg 4) with fragmentation both ways. Returns the response
        service data (after the service byte)."""
        if not self.allocated:
            self.allocate()
        body = bytes([service]) + self._path(cls, inst) + extra
        self.conn.flush_input()
        if len(body) <= 7:
            self._send(4, bytes([self.master]) + body)
        else:
            self._send_fragmented(body)
        rsp = self._receive_message()
        return self._check(rsp, service)

    def _send_fragmented(self, body: bytes) -> None:
        chunks = [body[i : i + 6] for i in range(0, len(body), 6)]
        for n, chunk in enumerate(chunks):
            ftype = 0 if n == 0 else (2 if n == len(chunks) - 1 else 1)
            self._send(4, bytes([0x80 | self.master, (ftype << 6) | (n & 0x3F)]) + chunk)
            ack = self._rx(time.monotonic() + self.timeout)
            if ack is None or not ack[0] & 0x80 or ack[1] >> 6 != 3 or (ack[1] & 0x3F) != (n & 0x3F):
                raise DeviceNetError(f"no fragment acknowledge from MAC {self.slave} for fragment {n}")
            if len(ack) > 2 and ack[2] != 0:
                raise DeviceNetError(f"MAC {self.slave} rejected fragment {n} (ack status 0x{ack[2]:02X}: too much data)")

    def _receive_message(self) -> bytes:
        """Return the full explicit message (header byte + service + data), reassembling fragments."""
        deadline = time.monotonic() + self.timeout
        buf = bytearray()
        expect = 0
        header = None
        while True:
            f = self._rx(deadline)
            if f is None:
                if buf:
                    raise DeviceNetError(f"fragmented reply from MAC {self.slave} stopped after {len(buf)} bytes")
                raise DeviceNetError(f"no explicit reply from MAC {self.slave} (connection timed out or released?)")
            if not f[0] & 0x80:
                return bytes(f)
            ftype, count = f[1] >> 6, f[1] & 0x3F
            if ftype == 3:
                continue
            if ftype == 0:
                buf = bytearray()
                expect = count
                header = f[0] & 0x7F
            elif count != expect:
                raise DeviceNetError(f"fragment {count} received, expected {expect}")
            buf.extend(f[2:])
            # acknowledge on the master's explicit request connection
            self._send(4, bytes([0x80 | self.master, 0xC0 | count, 0x00]))
            expect = (count + 1) & 0x3F
            deadline = time.monotonic() + self.timeout
            if ftype == 2:
                return bytes([header or self.master]) + bytes(buf)

    # -------------------------------------------------------------- services
    def get_attribute(self, cls: int, inst: int, attr: int) -> bytes:
        return self.explicit(0x0E, cls, inst, bytes([attr]))

    def set_attribute(self, cls: int, inst: int, attr: int, value: bytes) -> bytes:
        return self.explicit(0x10, cls, inst, bytes([attr]) + value)

    def identity(self) -> dict[str, Any]:
        attrs: dict[int, bytes] = {}
        errors: dict[str, str] = {}
        for a in range(1, 8):
            try:
                attrs[a] = self.get_attribute(0x01, 0x01, a)
            except CipStatusError as e:
                errors[f"attribute {a}"] = str(e)
        out = decode_identity(attrs)
        if errors:
            out["errors"] = errors
        return out


def check_mac(conn: "Connection", mac: int, vendor_id: int = 0, serial: int = 0, timeout: float = 1.0) -> dict[str, Any]:
    """Send a Duplicate MAC ID check request for `mac` and report any node answering for it.
    A node that owns this MAC answers with a check response (and its vendor/serial)."""
    conn.flush_input()
    rid = group2_id(mac, 7)
    conn.write(bytes([0x00]) + struct.pack("<HI", vendor_id, serial), can_id=rid, extended=False)
    found = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for f in conn.read_frames(max_frames=10, timeout=max(deadline - time.monotonic(), 0.001), can_id=rid):
            d = decode_dup_mac(f.data)
            if d:
                found.append(d)
    return {"mac": mac, "in_use": bool(found), "answers": found}


def scan(conn: "Connection", macs: range = range(0, 64), master_mac: int = 0, timeout: float = 0.2, identity: bool = True) -> list[dict[str, Any]]:
    """Try to allocate the explicit connection on each MAC id; read the identity of nodes that
    answer, then release. Nodes owned by another master answer with an error (still listed)."""
    found = []
    for mac in macs:
        if mac == master_mac:
            continue
        m = DeviceNetMaster(conn, mac, master_mac, timeout)
        try:
            m.allocate()
        except CipStatusError as e:
            found.append({"mac": mac, "note": str(e)})
            continue
        except DeviceNetError:
            continue
        item: dict[str, Any] = {"mac": mac}
        if identity:
            try:
                item.update(m.identity())
            except DeviceNetError as e:
                item["identity_error"] = str(e)
        try:
            m.release()
        except DeviceNetError:
            pass
        found.append(item)
    return found
