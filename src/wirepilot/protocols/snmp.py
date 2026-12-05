"""SNMP v1 / v2c manager (UDP 161): BER codec, GET, GETNEXT, GETBULK, SET, WALK.

Message = SEQUENCE { version INTEGER (0 = v1, 1 = v2c), community OCTET STRING, PDU }
PDU     = [tag] { request-id, error-status (non-repeaters for GETBULK),
                  error-index (max-repetitions for GETBULK), SEQUENCE OF { name OID, value } }
Tags: A0 GetRequest, A1 GetNextRequest, A2 Response, A3 SetRequest, A5 GetBulkRequest,
      A7 SNMPv2-Trap, A4 v1 Trap. Values: 02 INTEGER, 04 OCTET STRING, 05 NULL, 06 OID,
      40 IpAddress, 41 Counter32, 42 Gauge32, 43 TimeTicks, 44 Opaque, 46 Counter64,
      80 noSuchObject, 81 noSuchInstance, 82 endOfMibView.
SNMPv3 (users, auth, privacy) is not implemented.
"""

from __future__ import annotations

import socket
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

DEFAULT_PORT = 161


class SnmpError(ProtocolError):
    pass


INTEGER, OCTET_STRING, NULL, OID, SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
IPADDRESS, COUNTER32, GAUGE32, TIMETICKS, OPAQUE, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW = 0x80, 0x81, 0x82
GET, GETNEXT, RESPONSE, SET, TRAP1, GETBULK, INFORM, TRAP2, REPORT = 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8

PDU_NAMES = {GET: "GetRequest", GETNEXT: "GetNextRequest", RESPONSE: "Response", SET: "SetRequest", TRAP1: "Trap-v1", GETBULK: "GetBulkRequest", INFORM: "InformRequest", TRAP2: "SNMPv2-Trap", REPORT: "Report"}
TYPE_NAMES = {INTEGER: "INTEGER", OCTET_STRING: "OCTET STRING", NULL: "NULL", OID: "OBJECT IDENTIFIER", IPADDRESS: "IpAddress", COUNTER32: "Counter32", GAUGE32: "Gauge32", TIMETICKS: "TimeTicks", OPAQUE: "Opaque", COUNTER64: "Counter64", NO_SUCH_OBJECT: "noSuchObject", NO_SUCH_INSTANCE: "noSuchInstance", END_OF_MIB_VIEW: "endOfMibView"}
ERRORS = {
    0: "noError", 1: "tooBig", 2: "noSuchName", 3: "badValue", 4: "readOnly", 5: "genErr", 6: "noAccess",
    7: "wrongType", 8: "wrongLength", 9: "wrongEncoding", 10: "wrongValue", 11: "noCreation",
    12: "inconsistentValue", 13: "resourceUnavailable", 14: "commitFailed", 15: "undoFailed",
    16: "authorizationError", 17: "notWritable", 18: "inconsistentName",
}
ERROR_HINTS = {
    "tooBig": "reply would be too large: ask for fewer OIDs or lower max_repetitions",
    "noSuchName": "OID not in the agent's MIB (v1), or not writable with this community",
    "readOnly": "the object is read-only",
    "noAccess": "the community does not allow this (read-only community used for SET?)",
    "notWritable": "the object cannot be written",
    "wrongType": "wrong value type for this object (check the MIB: INTEGER vs OCTET STRING vs Gauge32)",
    "authorizationError": "community not allowed for this operation",
}

# Common OIDs (MIB-2 RFC 1213, IF-MIB RFC 2863, UPS-MIB RFC 1628). Columns are table entries.
NAMES: dict[str, str] = {
    "1.3.6.1.2.1.1": "system",
    "1.3.6.1.2.1.1.1": "sysDescr",
    "1.3.6.1.2.1.1.2": "sysObjectID",
    "1.3.6.1.2.1.1.3": "sysUpTime",
    "1.3.6.1.2.1.1.4": "sysContact",
    "1.3.6.1.2.1.1.5": "sysName",
    "1.3.6.1.2.1.1.6": "sysLocation",
    "1.3.6.1.2.1.1.7": "sysServices",
    "1.3.6.1.2.1.2.1": "ifNumber",
    "1.3.6.1.2.1.2.2": "ifTable",
    "1.3.6.1.2.1.2.2.1": "ifEntry",
    "1.3.6.1.2.1.4.20": "ipAddrTable",
    "1.3.6.1.2.1.4.20.1.1": "ipAdEntAddr",
    "1.3.6.1.2.1.4.20.1.2": "ipAdEntIfIndex",
    "1.3.6.1.2.1.4.20.1.3": "ipAdEntNetMask",
    "1.3.6.1.2.1.31.1.1": "ifXTable",
    "1.3.6.1.2.1.31.1.1.1.1": "ifName",
    "1.3.6.1.2.1.31.1.1.1.6": "ifHCInOctets",
    "1.3.6.1.2.1.31.1.1.1.10": "ifHCOutOctets",
    "1.3.6.1.2.1.31.1.1.1.15": "ifHighSpeed",
    "1.3.6.1.2.1.31.1.1.1.18": "ifAlias",
    "1.3.6.1.2.1.33": "upsMIB",
    "1.3.6.1.2.1.33.1.1.1": "upsIdentManufacturer",
    "1.3.6.1.2.1.33.1.1.2": "upsIdentModel",
    "1.3.6.1.2.1.33.1.1.3": "upsIdentUPSSoftwareVersion",
    "1.3.6.1.2.1.33.1.1.4": "upsIdentAgentSoftwareVersion",
    "1.3.6.1.2.1.33.1.1.5": "upsIdentName",
    "1.3.6.1.2.1.33.1.2.1": "upsBatteryStatus",
    "1.3.6.1.2.1.33.1.2.2": "upsSecondsOnBattery",
    "1.3.6.1.2.1.33.1.2.3": "upsEstimatedMinutesRemaining",
    "1.3.6.1.2.1.33.1.2.4": "upsEstimatedChargeRemaining",
    "1.3.6.1.2.1.33.1.2.5": "upsBatteryVoltage",
    "1.3.6.1.2.1.33.1.2.6": "upsBatteryCurrent",
    "1.3.6.1.2.1.33.1.2.7": "upsBatteryTemperature",
    "1.3.6.1.2.1.33.1.3.1": "upsInputLineBads",
    "1.3.6.1.2.1.33.1.3.2": "upsInputNumLines",
    "1.3.6.1.2.1.33.1.3.3.1.2": "upsInputFrequency",
    "1.3.6.1.2.1.33.1.3.3.1.3": "upsInputVoltage",
    "1.3.6.1.2.1.33.1.3.3.1.4": "upsInputCurrent",
    "1.3.6.1.2.1.33.1.3.3.1.5": "upsInputTruePower",
    "1.3.6.1.2.1.33.1.4.1": "upsOutputSource",
    "1.3.6.1.2.1.33.1.4.2": "upsOutputFrequency",
    "1.3.6.1.2.1.33.1.4.3": "upsOutputNumLines",
    "1.3.6.1.2.1.33.1.4.4.1.2": "upsOutputVoltage",
    "1.3.6.1.2.1.33.1.4.4.1.3": "upsOutputCurrent",
    "1.3.6.1.2.1.33.1.4.4.1.4": "upsOutputPower",
    "1.3.6.1.2.1.33.1.4.4.1.5": "upsOutputPercentLoad",
    "1.3.6.1.2.1.33.1.6.1": "upsAlarmsPresent",
    "1.3.6.1.4.1": "enterprises",
}
IF_COLUMNS = ["ifIndex", "ifDescr", "ifType", "ifMtu", "ifSpeed", "ifPhysAddress", "ifAdminStatus", "ifOperStatus", "ifLastChange", "ifInOctets", "ifInUcastPkts", "ifInNUcastPkts", "ifInDiscards", "ifInErrors", "ifInUnknownProtos", "ifOutOctets", "ifOutUcastPkts", "ifOutNUcastPkts", "ifOutDiscards", "ifOutErrors", "ifOutQLen", "ifSpecific"]
for _i, _n in enumerate(IF_COLUMNS, 1):
    NAMES[f"1.3.6.1.2.1.2.2.1.{_i}"] = _n
NAME_TO_OID = {v: k for k, v in NAMES.items()}

ENUMS = {
    "ifAdminStatus": {1: "up", 2: "down", 3: "testing"},
    "ifOperStatus": {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"},
    "upsBatteryStatus": {1: "unknown", 2: "batteryNormal", 3: "batteryLow", 4: "batteryDepleted"},
    "upsOutputSource": {1: "other", 2: "none", 3: "normal", 4: "bypass", 5: "battery", 6: "booster", 7: "reducer"},
}
# Enterprise numbers (IANA) for vendors common in industrial networks. From memory; check
# https://www.iana.org/assignments/enterprise-numbers when it matters.
ENTERPRISES = {9: "Cisco", 11: "HP", 248: "Hirschmann", 318: "APC (Schneider Electric)", 534: "Eaton (Powerware)", 3808: "CyberPower", 4329: "Siemens", 4526: "Netgear", 8691: "Moxa", 13742: "Raritan", 14988: "MikroTik", 41112: "Ubiquiti"}

UPS_SCALING = {"upsBatteryVoltage": (0.1, "V"), "upsBatteryCurrent": (0.1, "A"), "upsInputFrequency": (0.1, "Hz"), "upsOutputFrequency": (0.1, "Hz"), "upsOutputCurrent": (0.1, "A"), "upsInputCurrent": (0.1, "A")}


# --------------------------------------------------------------------------- BER


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def enc_int(n: int, tag: int = INTEGER) -> bytes:
    size = max(1, ((n if n >= 0 else ~n).bit_length() + 8) // 8)
    return tlv(tag, n.to_bytes(size, "big", signed=True))


def enc_uint(n: int, tag: int) -> bytes:
    """Counter32/Gauge32/TimeTicks/Counter64: unsigned, with a leading 0 when the top bit is set."""
    if n < 0:
        raise ValueError("unsigned SNMP value must be >= 0")
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return tlv(tag, b)


def parse_oid(oid: str) -> list[int]:
    s = oid.strip().lstrip(".")
    if s and not s[0].isdigit():
        name, _, rest = s.partition(".")
        if name not in NAME_TO_OID:
            raise ValueError(f"unknown OID name {name!r}; use dotted numbers (1.3.6.1.2.1.1.1.0) or one of: sysDescr, sysName, sysUpTime, ifTable, upsMIB ...")
        s = NAME_TO_OID[name] + ("." + rest if rest else "")
    try:
        parts = [int(x) for x in s.split(".") if x != ""]
    except ValueError:
        raise ValueError(f"bad OID {oid!r}: expected dotted numbers like 1.3.6.1.2.1.1.5.0") from None
    if len(parts) < 2 or parts[0] > 2:
        raise ValueError(f"bad OID {oid!r}: needs at least two arcs and must start with 0, 1 or 2")
    return parts


def enc_oid(oid: str | list[int]) -> bytes:
    parts = parse_oid(oid) if isinstance(oid, str) else oid
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p < 0x80:
            out.append(p)
        else:
            chunk = []
            while p:
                chunk.append(p & 0x7F)
                p >>= 7
            out += bytes(c | 0x80 for c in reversed(chunk[1:])) + bytes([chunk[0]])
    return tlv(OID, bytes(out))


def dec_oid(b: bytes) -> str:
    if not b:
        return ""
    parts = [b[0] // 40 if b[0] < 80 else 2, b[0] % 40 if b[0] < 80 else b[0] - 80]
    n = 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(n)
            n = 0
    return ".".join(str(p) for p in parts)


def read_tlv(b: bytes, i: int) -> tuple[int, bytes, int]:
    if i + 2 > len(b):
        raise SnmpError("BER data truncated")
    tag = b[i]
    ln = b[i + 1]
    i += 2
    if ln & 0x80:
        nb = ln & 0x7F
        if nb == 0 or nb > 4:
            raise SnmpError("unsupported BER length form")
        ln = int.from_bytes(b[i : i + nb], "big")
        i += nb
    if i + ln > len(b):
        raise SnmpError("BER value runs past the end of the datagram")
    return tag, b[i : i + ln], i + ln


def decode_value(tag: int, v: bytes) -> Any:
    if tag == INTEGER:
        return int.from_bytes(v, "big", signed=True) if v else 0
    if tag in (COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
        return int.from_bytes(v, "big") if v else 0
    if tag == OCTET_STRING:
        if v and all(32 <= c < 127 or c in (9, 10, 13) for c in v.rstrip(b"\x00")):
            return v.rstrip(b"\x00").decode("ascii")
        return v.hex(":") if len(v) == 6 else v.hex(" ")
    if tag == OID:
        return dec_oid(v)
    if tag == IPADDRESS and len(v) == 4:
        return socket.inet_ntoa(v)
    if tag == NULL:
        return None
    if tag in (NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW):
        return TYPE_NAMES[tag]
    return v.hex(" ")


def encode_value(value: Any, kind: str) -> bytes:
    """kind: i/integer, u/gauge, c/counter, t/timeticks, s/string, x/hex, o/oid, a/ipaddress, n/null."""
    k = kind.lower()
    if k in ("i", "integer", "int"):
        return enc_int(int(value))
    if k in ("u", "gauge", "gauge32", "unsigned"):
        return enc_uint(int(value), GAUGE32)
    if k in ("c", "counter", "counter32"):
        return enc_uint(int(value), COUNTER32)
    if k in ("t", "timeticks"):
        return enc_uint(int(value), TIMETICKS)
    if k in ("s", "string", "octet-string"):
        return tlv(OCTET_STRING, str(value).encode("utf-8"))
    if k in ("x", "hex"):
        return tlv(OCTET_STRING, bytes.fromhex(str(value).replace(" ", "").replace(":", "")))
    if k in ("o", "oid"):
        return enc_oid(str(value))
    if k in ("a", "ipaddress", "ip"):
        return tlv(IPADDRESS, socket.inet_aton(str(value)))
    if k in ("n", "null"):
        return tlv(NULL, b"")
    raise ValueError(f"unknown SNMP value type {kind!r}: use i (INTEGER), u (Gauge32), c (Counter32), t (TimeTicks), s (string), x (hex string), o (OID), a (IpAddress)")


# --------------------------------------------------------------------------- messages


def build_message(pdu_tag: int, request_id: int, varbinds: list[tuple[str, bytes]], community: str = "public", version: str = "2c", non_repeaters: int = 0, max_repetitions: int = 0) -> bytes:
    ver = {"1": 0, "v1": 0, "2c": 1, "v2c": 1, "2": 1}.get(str(version).lower())
    if ver is None:
        raise ValueError("version must be 1 or 2c (SNMPv3 is not supported)")
    if pdu_tag == GETBULK and ver == 0:
        raise ValueError("GETBULK needs SNMP v2c")
    vbl = b"".join(tlv(SEQUENCE, enc_oid(o) + v) for o, v in varbinds)
    if pdu_tag == GETBULK:
        fields = enc_int(request_id) + enc_int(non_repeaters) + enc_int(max_repetitions)
    else:
        fields = enc_int(request_id) + enc_int(0) + enc_int(0)
    pdu = tlv(pdu_tag, fields + tlv(SEQUENCE, vbl))
    return tlv(SEQUENCE, enc_int(ver) + tlv(OCTET_STRING, community.encode()) + pdu)


def parse_message(data: bytes) -> dict[str, Any]:
    tag, body, _ = read_tlv(data, 0)
    if tag != SEQUENCE:
        raise SnmpError("SNMP message must be a SEQUENCE")
    t, v, i = read_tlv(body, 0)
    version = int.from_bytes(v, "big")
    if version == 3:
        raise SnmpError("SNMPv3 message (not supported here)")
    t, comm, i = read_tlv(body, i)
    pdu_tag, pdu, _ = read_tlv(body, i)
    out: dict[str, Any] = {"version": {0: "1", 1: "2c"}.get(version, str(version)), "community": comm.decode("latin-1"), "pdu": PDU_NAMES.get(pdu_tag, f"0x{pdu_tag:02X}"), "pdu_tag": pdu_tag}
    if pdu_tag == TRAP1:
        out["note"] = "SNMPv1 trap (fields not decoded)"
        return out
    j = 0
    _, rid, j = read_tlv(pdu, j)
    _, es, j = read_tlv(pdu, j)
    _, ei, j = read_tlv(pdu, j)
    out["request_id"] = int.from_bytes(rid, "big", signed=True)
    a, b = int.from_bytes(es, "big", signed=True), int.from_bytes(ei, "big", signed=True)
    if pdu_tag == GETBULK:
        out["non_repeaters"], out["max_repetitions"] = a, b
    else:
        out["error_status"] = ERRORS.get(a, str(a))
        out["error_index"] = b
    _, vbl, _ = read_tlv(pdu, j)
    vbs = []
    k = 0
    while k < len(vbl):
        _, vb, k = read_tlv(vbl, k)
        _, oidb, m = read_tlv(vb, 0)
        vt, vv, _ = read_tlv(vb, m)
        oid = dec_oid(oidb)
        vbs.append(_varbind(oid, vt, vv))
    out["varbinds"] = vbs
    return out


def name_of(oid: str) -> str:
    """sysDescr.0, ifDescr.3, or the number when unknown (longest known prefix)."""
    parts = oid.split(".")
    if oid.startswith("1.3.6.1.4.1.") and len(parts) > 6 and parts[6].isdigit() and int(parts[6]) in ENTERPRISES:
        rest = ".".join(parts[7:])
        return f"enterprises.{parts[6]} ({ENTERPRISES[int(parts[6])]})" + ("." + rest if rest else "")
    for n in range(len(parts), 1, -1):
        p = ".".join(parts[:n])
        if p in NAMES:
            rest = ".".join(parts[n:])
            return NAMES[p] + ("." + rest if rest else "")
    return oid


def _varbind(oid: str, vt: int, vv: bytes) -> dict[str, Any]:
    val = decode_value(vt, vv)
    name = name_of(oid)
    d: dict[str, Any] = {"oid": oid, "name": name, "type": TYPE_NAMES.get(vt, f"0x{vt:02X}"), "value": val}
    base = name.split(".")[0]
    if base in ENUMS and isinstance(val, int):
        d["meaning"] = ENUMS[base].get(val, str(val))
    if vt == TIMETICKS:
        s = val // 100
        d["uptime"] = f"{s // 86400}d {s % 86400 // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"
    if vt == OID and isinstance(val, str):
        d["value_name"] = name_of(val)
    if base in UPS_SCALING and isinstance(val, int):
        f, unit = UPS_SCALING[base]
        d["scaled"] = f"{val * f:g} {unit}"
    return d


def oid_in_subtree(oid: str, root: str) -> bool:
    return oid == root or oid.startswith(root + ".")


# --------------------------------------------------------------------------- client


class SnmpClient:
    def __init__(self, conn: "Connection", community: str = "public", version: str = "2c", timeout: float = 2.0, retries: int = 1):
        self.conn = conn
        self.community = community
        self.version = version
        self.timeout = timeout
        self.retries = retries
        self._rid = 0x1000

    def request(self, pdu_tag: int, varbinds: list[tuple[str, bytes]], community: str | None = None, non_repeaters: int = 0, max_repetitions: int = 0) -> dict[str, Any]:
        self._rid = (self._rid + 1) & 0x7FFFFFFF
        rid = self._rid
        msg = build_message(pdu_tag, rid, varbinds, community or self.community, self.version, non_repeaters, max_repetitions)

        def match(f: Any) -> bool:
            try:
                p = parse_message(f.data)
                return p.get("request_id") == rid and p["pdu_tag"] == RESPONSE
            except (SnmpError, IndexError, ValueError):
                return False

        frame = None
        for _ in range(self.retries + 1):
            frame = self.conn.exchange_frame(msg, timeout=self.timeout, match=match)
            if frame is not None:
                break
        if frame is None:
            raise SnmpError(
                f"no SNMP reply within {self.timeout}s x {self.retries + 1}: wrong community (agents stay silent on a bad community), "
                "SNMP disabled on the device, wrong version (try version='1'), wrong IP/port 161, or a firewall"
            )
        p = parse_message(frame.data)
        if p.get("error_status", "noError") != "noError":
            es = p["error_status"]
            idx = p.get("error_index", 0)
            bad = p["varbinds"][idx - 1]["oid"] if 0 < idx <= len(p["varbinds"]) else ""
            raise SnmpError(f"SNMP error {es}{' at ' + bad if bad else ''}: {ERROR_HINTS.get(es, '')}".rstrip(": "))
        return p

    def get(self, oids: list[str]) -> list[dict[str, Any]]:
        return self.request(GET, [(o, tlv(NULL, b"")) for o in oids])["varbinds"]

    def get_next(self, oids: list[str]) -> list[dict[str, Any]]:
        return self.request(GETNEXT, [(o, tlv(NULL, b"")) for o in oids])["varbinds"]

    def get_bulk(self, oids: list[str], non_repeaters: int = 0, max_repetitions: int = 10) -> list[dict[str, Any]]:
        return self.request(GETBULK, [(o, tlv(NULL, b"")) for o in oids], non_repeaters=non_repeaters, max_repetitions=max_repetitions)["varbinds"]

    def set(self, oid: str, value: Any, kind: str, community: str | None = None) -> list[dict[str, Any]]:
        return self.request(SET, [(oid, encode_value(value, kind))], community=community)["varbinds"]

    def walk(self, root: str, max_rows: int = 500, bulk: int = 20) -> tuple[list[dict[str, Any]], bool]:
        """Returns (rows, complete). Uses GETBULK on v2c, GETNEXT on v1."""
        root_n = ".".join(str(x) for x in parse_oid(root))
        rows: list[dict[str, Any]] = []
        cur = root_n
        use_bulk = str(self.version).lower() not in ("1", "v1") and bulk > 1
        while len(rows) < max_rows:
            try:
                vbs = self.get_bulk([cur], 0, min(bulk, max_rows - len(rows))) if use_bulk else self.get_next([cur])
            except SnmpError as e:
                if "noSuchName" in str(e):  # v1 end of MIB
                    return rows, True
                raise
            if not vbs:
                return rows, True
            for vb in vbs:
                if vb["type"] == "endOfMibView" or not oid_in_subtree(vb["oid"], root_n):
                    return rows, True
                if rows and vb["oid"] == rows[-1]["oid"]:
                    raise SnmpError(f"agent returned the same OID twice ({vb['oid']}): broken agent, walk stopped")
                rows.append(vb)
                if len(rows) >= max_rows:
                    break
            cur = rows[-1]["oid"]
        return rows, False


def summarize_if_table(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Turn walked ifTable rows into one dict per interface."""
    by_if: dict[str, dict[str, Any]] = {}
    for r in rows:
        parts = r["name"].split(".")
        if len(parts) == 2 and parts[0] in IF_COLUMNS:
            d = by_if.setdefault(parts[1], {})
            d[parts[0]] = r.get("meaning", r["value"])
    keep = ("ifIndex", "ifDescr", "ifType", "ifSpeed", "ifPhysAddress", "ifAdminStatus", "ifOperStatus", "ifInErrors", "ifOutErrors", "ifInOctets", "ifOutOctets")
    return [{k: v for k, v in d.items() if k in keep} for _, d in sorted(by_if.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 0)]


__all__ = ["SnmpClient", "SnmpError", "build_message", "parse_message"]
