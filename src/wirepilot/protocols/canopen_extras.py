"""CANopen extras on top of protocols/canopen.py: PDO mapping read-out (CiA 301), EDS parsing
(CiA 306) and Layer Setting Services, LSS (CiA 305).

PDO objects (CiA 301):
  RPDO n communication 0x1400+n-1, mapping 0x1600+n-1
  TPDO n communication 0x1800+n-1, mapping 0x1A00+n-1
  communication sub 1 COB-ID (bit 31 = PDO not valid, bit 30 = no RTR, bit 29 = 29-bit id),
  sub 2 transmission type, sub 3 inhibit time (100 us), sub 5 event timer (ms)
  mapping sub 0 = number of entries, sub 1..64 = index(16) | subindex(8) | bit length(8)

LSS (CiA 305): master -> slaves on 0x7E5, slaves -> master on 0x7E4, 8-byte frames,
byte 0 = command specifier. Fastscan (0x51) finds one unconfigured slave's 128-bit identity
(vendor, product, revision, serial) bit by bit; the found slave is left in configuration state.
Command specifiers and the fastscan algorithm follow CiA 305 as implemented in the open-source
python-canopen (canopen.lss) and CANopenNode projects.
"""

from __future__ import annotations

import configparser
import re
import struct
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .canopen import CANopenError, sdo_upload

if TYPE_CHECKING:
    from ..connection import Connection

DATA_TYPES = {
    0x0001: ("BOOLEAN", 1),
    0x0002: ("INTEGER8", 8),
    0x0003: ("INTEGER16", 16),
    0x0004: ("INTEGER32", 32),
    0x0005: ("UNSIGNED8", 8),
    0x0006: ("UNSIGNED16", 16),
    0x0007: ("UNSIGNED32", 32),
    0x0008: ("REAL32", 32),
    0x0009: ("VISIBLE_STRING", 0),
    0x000A: ("OCTET_STRING", 0),
    0x000B: ("UNICODE_STRING", 0),
    0x000C: ("TIME_OF_DAY", 48),
    0x000D: ("TIME_DIFFERENCE", 48),
    0x000F: ("DOMAIN", 0),
    0x0010: ("INTEGER24", 24),
    0x0011: ("REAL64", 64),
    0x0015: ("INTEGER64", 64),
    0x0016: ("UNSIGNED24", 24),
    0x0018: ("UNSIGNED40", 40),
    0x001B: ("UNSIGNED64", 64),
}

# Well-known CiA 402 (drives) objects, used to name mapped entries when no EDS is given.
KNOWN_OBJECTS = {
    (0x6040, 0): "controlword",
    (0x6041, 0): "statusword",
    (0x6060, 0): "modes of operation",
    (0x6061, 0): "modes of operation display",
    (0x6064, 0): "position actual value",
    (0x606C, 0): "velocity actual value",
    (0x6071, 0): "target torque",
    (0x6077, 0): "torque actual value",
    (0x607A, 0): "target position",
    (0x60FF, 0): "target velocity",
    (0x603F, 0): "error code",
    (0x1001, 0): "error register",
}

TRANSMISSION_TYPES = {0: "synchronous acyclic", 0xFC: "RTR only, synchronous", 0xFD: "RTR only, event-driven", 0xFE: "event-driven (manufacturer specific)", 0xFF: "event-driven (device profile)"}


class LssError(ProtocolError):
    pass


# ---------------------------------------------------------------------- EDS
def parse_eds(path: str | Path) -> dict[str, Any]:
    """Parse an EDS/DCF file (INI format, CiA 306). Returns {"device": {...}, "objects": {"0x6041": {...}}}
    with subindex entries keyed "0x1018sub1"."""
    text = Path(path).read_text(encoding="latin-1")
    cp = configparser.ConfigParser(strict=False, interpolation=None, comment_prefixes=(";", "#"), inline_comment_prefixes=(";",))
    cp.optionxform = str  # keep key case
    cp.read_string(text)
    lower = {s.lower(): s for s in cp.sections()}

    def sect(name: str) -> dict[str, str]:
        s = lower.get(name.lower())
        return dict(cp.items(s)) if s else {}

    di = sect("DeviceInfo")
    device = {k: di[k] for k in ("VendorName", "VendorNumber", "ProductName", "ProductNumber", "RevisionNumber", "OrderCode") if k in di}
    fi = sect("FileInfo")
    if fi.get("FileName"):
        device["FileName"] = fi["FileName"]
    objects: dict[str, Any] = {}
    for s in cp.sections():
        m = re.fullmatch(r"([0-9A-Fa-f]{4})(?:sub([0-9A-Fa-f]{1,2}))?", s)
        if not m:
            continue
        idx = int(m.group(1), 16)
        sub = int(m.group(2), 16) if m.group(2) else None
        e = {k.lower(): v for k, v in cp.items(s)}
        item: dict[str, Any] = {"name": e.get("parametername", "")}
        if "datatype" in e:
            try:
                dt = int(e["datatype"], 0)
                item["data_type"] = DATA_TYPES.get(dt, (f"0x{dt:04X}", 0))[0]
            except ValueError:
                item["data_type"] = e["datatype"]
        for k_src, k_dst in (("accesstype", "access"), ("defaultvalue", "default"), ("pdomapping", "pdo_mappable"), ("objecttype", "object_type"), ("lowlimit", "low"), ("highlimit", "high")):
            if k_src in e and e[k_src] != "":
                item[k_dst] = e[k_src]
        key = f"0x{idx:04X}" + (f"sub{sub}" if sub is not None else "")
        objects[key] = item
    return {"device": device, "objects": objects}


def eds_name(eds: dict[str, Any] | None, index: int, sub: int) -> str | None:
    if eds:
        objs = eds["objects"]
        e = objs.get(f"0x{index:04X}sub{sub}")
        parent = objs.get(f"0x{index:04X}")
        if e and parent and parent.get("name") and e.get("name"):
            return f"{parent['name']} / {e['name']}"
        if e and e.get("name"):
            return e["name"]
        if parent and parent.get("name") and sub == 0:
            return parent["name"]
    return KNOWN_OBJECTS.get((index, sub))


# ---------------------------------------------------------------------- PDO mapping
def decode_mapping_entry(v: int) -> dict[str, Any]:
    return {"index": f"0x{(v >> 16) & 0xFFFF:04X}", "subindex": (v >> 8) & 0xFF, "bits": v & 0xFF}


def read_pdo(conn: "Connection", node: int, kind: str, number: int, eds: dict[str, Any] | None = None, timeout: float = 0.5) -> dict[str, Any]:
    """Read one PDO's communication and mapping parameters by SDO."""
    if kind not in ("tpdo", "rpdo"):
        raise ValueError("kind must be tpdo or rpdo")
    comm = (0x1800 if kind == "tpdo" else 0x1400) + number - 1
    mapi = (0x1A00 if kind == "tpdo" else 0x1600) + number - 1
    out: dict[str, Any] = {"pdo": f"{kind.upper()}{number}", "communication_object": f"0x{comm:04X}", "mapping_object": f"0x{mapi:04X}"}
    cob = int.from_bytes(sdo_upload(conn, node, comm, 1, timeout), "little")
    out["cob_id"] = f"0x{cob & 0x1FFFFFFF:X}" if cob & 0x20000000 else f"0x{cob & 0x7FF:03X}"
    out["cob_id_raw"] = f"0x{cob:08X}"
    out["valid"] = not bool(cob & 0x80000000)
    out["rtr_allowed"] = not bool(cob & 0x40000000)
    try:
        tt = sdo_upload(conn, node, comm, 2, timeout)[0]
        if 1 <= tt <= 240:
            out["transmission_type"] = f"{tt}: synchronous, every {tt} SYNC"
        else:
            out["transmission_type"] = f"{tt}: {TRANSMISSION_TYPES.get(tt, 'reserved')}"
    except CANopenError as e:
        out["transmission_type"] = f"({e})"
    for sub, key, scale in ((3, "inhibit_time_ms", 0.1), (5, "event_timer_ms", 1)):
        try:
            out[key] = int.from_bytes(sdo_upload(conn, node, comm, sub, timeout), "little") * scale
        except CANopenError:
            pass
    count = sdo_upload(conn, node, mapi, 0, timeout)[0]
    entries = []
    bit = 0
    for sub in range(1, min(count, 64) + 1):
        v = int.from_bytes(sdo_upload(conn, node, mapi, sub, timeout), "little")
        e = decode_mapping_entry(v)
        e["start_bit"] = bit
        e["byte_offset"] = bit // 8
        bit += e["bits"]
        nm = eds_name(eds, (v >> 16) & 0xFFFF, (v >> 8) & 0xFF)
        if nm:
            e["name"] = nm
        if (v >> 16) & 0xFFFF < 0x1000 and (v >> 16) & 0xFFFF != 0:
            e["note"] = "dummy entry (data type index): padding"
        entries.append(e)
    out["mapped"] = entries
    out["total_bits"] = bit
    if bit > 64:
        out["warning"] = "more than 64 bits mapped: invalid for classic CAN"
    return out


def split_pdo(data: bytes, mapped: list[dict[str, Any]], signed: bool = False) -> list[dict[str, Any]]:
    """Cut a PDO frame into its mapped values (little-endian bit fields, unsigned unless signed)."""
    v = int.from_bytes(data, "little")
    out = []
    for e in mapped:
        n = e["bits"]
        raw = (v >> e["start_bit"]) & ((1 << n) - 1)
        if signed and n and raw >> (n - 1):
            raw -= 1 << n
        out.append({"index": e["index"], "subindex": e["subindex"], "name": e.get("name", ""), "value": raw if e["start_bit"] + n <= len(data) * 8 else None})
    return out


def pdo_map(conn: "Connection", node: int, kind: str = "tpdo", numbers: list[int] | None = None, eds_path: str | None = None, listen_s: float = 0.0, timeout: float = 0.5) -> dict[str, Any]:
    eds = parse_eds(eds_path) if eds_path else None
    pdos = []
    for n in numbers or [1, 2, 3, 4]:
        try:
            pdos.append(read_pdo(conn, node, kind, n, eds, timeout))
        except CANopenError as e:
            pdos.append({"pdo": f"{kind.upper()}{n}", "error": str(e)})
            if "no SDO response" in str(e):
                break
    if listen_s > 0 and kind == "tpdo":
        wanted = {int(p["cob_id"], 16): p for p in pdos if p.get("valid") and p.get("mapped")}
        deadline = time.monotonic() + listen_s
        while wanted and time.monotonic() < deadline:
            for f in conn.read_frames(max_frames=50, timeout=min(0.1, max(deadline - time.monotonic(), 0.001))):
                p = wanted.pop(f.meta.get("can_id"), None)
                if p is not None:
                    p["sample"] = {"data": f.data.hex(" "), "values": split_pdo(f.data, p["mapped"])}
    out: dict[str, Any] = {"node": node, "kind": kind, "pdos": pdos}
    if eds:
        out["eds_device"] = eds["device"]
    return out


# ---------------------------------------------------------------------- LSS
LSS_TX = 0x7E5  # master -> slave
LSS_RX = 0x7E4  # slave -> master

CS_SWITCH_GLOBAL = 0x04
CS_CONFIGURE_NODE_ID = 0x11
CS_CONFIGURE_BIT_TIMING = 0x13
CS_ACTIVATE_BIT_TIMING = 0x15
CS_STORE = 0x17
CS_SWITCH_SEL_VENDOR = 0x40
CS_SWITCH_SEL_PRODUCT = 0x41
CS_SWITCH_SEL_REVISION = 0x42
CS_SWITCH_SEL_SERIAL = 0x43
CS_SWITCH_SEL_RESPONSE = 0x44
CS_IDENTIFY_VENDOR = 0x46
CS_IDENTIFY_SLAVE = 0x4F
CS_IDENTIFY_NON_CONFIGURED = 0x4C
CS_IDENTIFY_NON_CONFIGURED_RESPONSE = 0x50
CS_FASTSCAN = 0x51
CS_INQUIRE_VENDOR = 0x5A
CS_INQUIRE_PRODUCT = 0x5B
CS_INQUIRE_REVISION = 0x5C
CS_INQUIRE_SERIAL = 0x5D
CS_INQUIRE_NODE_ID = 0x5E

CONFIG_ERRORS = {CS_CONFIGURE_NODE_ID: {0: "ok", 1: "node id out of range"}, CS_STORE: {0: "ok", 1: "store configuration not supported", 2: "storage media access error"}, CS_CONFIGURE_BIT_TIMING: {0: "ok", 1: "bit timing not supported"}}
BIT_TIMING_TABLE = {0: 1000000, 1: 800000, 2: 500000, 3: 250000, 4: 125000, 6: 50000, 7: 20000, 8: 10000}


def _lss_send(conn: "Connection", cs: int, payload: bytes = b"") -> None:
    conn.write(bytes([cs]) + payload.ljust(7, b"\x00"), can_id=LSS_TX, extended=False)


def _lss_wait(conn: "Connection", cs: int | None, timeout: float) -> bytes | None:
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        for f in conn.read_frames(max_frames=1, timeout=remaining, can_id=LSS_RX):
            if cs is None or (f.data and f.data[0] == cs):
                return f.data


def lss_exchange(conn: "Connection", cs: int, payload: bytes, rsp_cs: int | None, timeout: float) -> bytes | None:
    conn.flush_input()
    _lss_send(conn, cs, payload)
    if rsp_cs is None:
        return None
    return _lss_wait(conn, rsp_cs, timeout)


def switch_global(conn: "Connection", configuration: bool) -> None:
    """Switch state global: all LSS slaves to configuration (True) or waiting (False). No reply."""
    _lss_send(conn, CS_SWITCH_GLOBAL, bytes([1 if configuration else 0]))


def switch_selective(conn: "Connection", vendor: int, product: int, revision: int, serial: int, timeout: float = 0.5) -> bool:
    """Put the one slave with this identity into configuration state. True if it answered."""
    conn.flush_input()
    for cs, v in ((CS_SWITCH_SEL_VENDOR, vendor), (CS_SWITCH_SEL_PRODUCT, product), (CS_SWITCH_SEL_REVISION, revision)):
        _lss_send(conn, cs, struct.pack("<I", v))
    _lss_send(conn, CS_SWITCH_SEL_SERIAL, struct.pack("<I", serial))
    return _lss_wait(conn, CS_SWITCH_SEL_RESPONSE, timeout) is not None


def inquire(conn: "Connection", timeout: float = 0.5) -> dict[str, Any]:
    """Inquire identity and node id of the slave(s) in configuration state. Only meaningful with
    exactly one slave in configuration state (several would answer at once)."""
    out: dict[str, Any] = {}
    for cs, key in ((CS_INQUIRE_VENDOR, "vendor_id"), (CS_INQUIRE_PRODUCT, "product_code"), (CS_INQUIRE_REVISION, "revision"), (CS_INQUIRE_SERIAL, "serial")):
        r = lss_exchange(conn, cs, b"", cs, timeout)
        out[key] = None if r is None else f"0x{struct.unpack('<I', r[1:5])[0]:08X}"
    r = lss_exchange(conn, CS_INQUIRE_NODE_ID, b"", CS_INQUIRE_NODE_ID, timeout)
    if r is not None:
        out["node_id"] = r[1]
        if r[1] == 0xFF:
            out["node_id_note"] = "0xFF: not configured"
    else:
        out["node_id"] = None
    return out


def identify_remote(conn: "Connection", vendor: int, product: int, rev_low: int = 0, rev_high: int = 0xFFFFFFFF, serial_low: int = 0, serial_high: int = 0xFFFFFFFF, timeout: float = 0.3) -> bool:
    """LSS identify remote slave: True if any slave with vendor/product and revision/serial in the
    given ranges exists (all matching slaves answer 0x4F)."""
    conn.flush_input()
    for i, v in enumerate((vendor, product, rev_low, rev_high, serial_low, serial_high)):
        _lss_send(conn, CS_IDENTIFY_VENDOR + i, struct.pack("<I", v & 0xFFFFFFFF))
    return _lss_wait(conn, CS_IDENTIFY_SLAVE, timeout) is not None


def identify_non_configured(conn: "Connection", timeout: float = 0.3) -> bool:
    r = lss_exchange(conn, CS_IDENTIFY_NON_CONFIGURED, b"", CS_IDENTIFY_NON_CONFIGURED_RESPONSE, timeout)
    return r is not None


def _fastscan_msg(conn: "Connection", id_number: int, bit_checked: int, sub: int, nxt: int, timeout: float) -> bool:
    r = lss_exchange(conn, CS_FASTSCAN, struct.pack("<IBBB", id_number & 0xFFFFFFFF, bit_checked, sub, nxt), CS_IDENTIFY_SLAVE, timeout)
    return r is not None


def fastscan(conn: "Connection", timeout: float = 0.05) -> dict[str, Any] | None:
    """LSS fastscan (CiA 305): find one non-configured slave's identity. Returns None when no
    non-configured slave answers. The found slave is left in LSS configuration state."""
    if not _fastscan_msg(conn, 0, 0x80, 0, 0, timeout):
        return None
    ids = [0, 0, 0, 0]
    for sub in range(4):
        for bit in range(31, -1, -1):
            if not _fastscan_msg(conn, ids[sub], bit, sub, sub, timeout):
                ids[sub] |= 1 << bit
        nxt = (sub + 1) & 3
        if not _fastscan_msg(conn, ids[sub], 0, sub, nxt, timeout):
            raise LssError(f"fastscan lost the slave while confirming part {sub} (two slaves answering, or a timeout of {timeout}s is too short)")
    return {"vendor_id": f"0x{ids[0]:08X}", "product_code": f"0x{ids[1]:08X}", "revision": f"0x{ids[2]:08X}", "serial": f"0x{ids[3]:08X}", "raw": ids}


def configure_node_id(conn: "Connection", node_id: int, timeout: float = 0.5) -> str:
    r = lss_exchange(conn, CS_CONFIGURE_NODE_ID, bytes([node_id]), CS_CONFIGURE_NODE_ID, timeout)
    if r is None:
        raise LssError("no answer to LSS configure node id (no slave in configuration state?)")
    msg = CONFIG_ERRORS[CS_CONFIGURE_NODE_ID].get(r[1], f"manufacturer error {r[1]}/{r[2]}")
    if r[1] != 0:
        raise LssError(f"configure node id refused: {msg}")
    return msg


def store_configuration(conn: "Connection", timeout: float = 1.0) -> str:
    r = lss_exchange(conn, CS_STORE, b"", CS_STORE, timeout)
    if r is None:
        raise LssError("no answer to LSS store configuration")
    msg = CONFIG_ERRORS[CS_STORE].get(r[1], f"manufacturer error {r[1]}/{r[2]}")
    if r[1] != 0:
        raise LssError(f"store configuration refused: {msg}")
    return msg
