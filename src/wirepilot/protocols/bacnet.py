"""BACnet/IP (ASHRAE 135, Annex J) client: BVLC, NPDU, APDU, tag codec, Who-Is/I-Am,
ReadProperty, ReadPropertyMultiple, WriteProperty, error/reject/abort decoding.

Packet on UDP 47808 (0xBAC0):
    BVLC   81 func len(2)          func 0A original-unicast, 0B original-broadcast, 04 forwarded (+6 byte address)
    NPDU   01 control [DNET(2) DLEN DADR] [SNET(2) SLEN SADR] [hop count]
    APDU   type<<4 | flags, ...    0 confirmed request, 1 unconfirmed, 2 simple ACK, 3 complex ACK,
                                   4 segment ACK, 5 error, 6 reject, 7 abort

Tags: tag byte = tag number << 4 | class (0x08 = context) | LVT. LVT 5 = extended length
in the next byte (254 -> 2 bytes, 255 -> 4 bytes); context LVT 6/7 = opening/closing tag.

We never accept segmented responses (the "segmented response accepted" bit is 0), so a
device with a long reply (big object-list) aborts with segmentation-not-supported; the
tools then read arrays element by element. Name tables cover the common values only;
other numbers are shown as numbers. Written from the standard as remembered and the
enumerations used by bacpypes; checked here only against our own encoder and a fake device.
"""

from __future__ import annotations

import socket
import struct
import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

DEFAULT_PORT = 47808


class BacnetError(ProtocolError):
    pass


# --------------------------------------------------------------------------- name tables

OBJECT_TYPES = {
    0: "analog-input", 1: "analog-output", 2: "analog-value", 3: "binary-input", 4: "binary-output",
    5: "binary-value", 6: "calendar", 7: "command", 8: "device", 9: "event-enrollment", 10: "file",
    11: "group", 12: "loop", 13: "multi-state-input", 14: "multi-state-output", 15: "notification-class",
    16: "program", 17: "schedule", 18: "averaging", 19: "multi-state-value", 20: "trend-log",
    21: "life-safety-point", 22: "life-safety-zone", 23: "accumulator", 24: "pulse-converter",
    25: "event-log", 26: "global-group", 27: "trend-log-multiple", 28: "load-control",
    29: "structured-view", 30: "access-door", 31: "timer", 32: "access-credential", 33: "access-point",
    34: "access-rights", 35: "access-user", 36: "access-zone", 37: "credential-data-input",
    38: "network-security", 39: "bitstring-value", 40: "characterstring-value", 41: "date-pattern-value",
    42: "date-value", 43: "datetime-pattern-value", 44: "datetime-value", 45: "integer-value",
    46: "large-analog-value", 47: "octetstring-value", 48: "positive-integer-value",
    49: "time-pattern-value", 50: "time-value", 51: "notification-forwarder", 52: "alert-enrollment",
    53: "channel", 54: "lighting-output", 55: "binary-lighting-output", 56: "network-port",
}
OBJECT_ABBREV = {"ai": 0, "ao": 1, "av": 2, "bi": 3, "bo": 4, "bv": 5, "dev": 8, "msi": 13, "mso": 14, "msv": 19, "tl": 20, "sch": 17, "nc": 15, "cal": 6, "iv": 45, "csv": 40, "np": 56}

PROPERTIES = {
    4: "active-text", 8: "all", 11: "apdu-timeout", 12: "application-software-version", 22: "cov-increment",
    25: "deadband", 28: "description", 30: "device-address-binding", 36: "event-state", 44: "firmware-revision",
    45: "high-limit", 46: "inactive-text", 56: "local-date", 57: "local-time", 58: "location", 59: "low-limit",
    62: "max-apdu-length-accepted", 63: "max-info-frames", 64: "max-master", 65: "max-pres-value",
    69: "min-pres-value", 70: "model-name", 73: "number-of-apdu-retries", 74: "number-of-states",
    75: "object-identifier", 76: "object-list", 77: "object-name", 79: "object-type", 80: "optional",
    81: "out-of-service", 84: "polarity", 85: "present-value", 87: "priority-array", 96: "protocol-object-types-supported",
    97: "protocol-services-supported", 98: "protocol-version", 103: "reliability", 104: "relinquish-default",
    105: "required", 106: "resolution", 107: "segmentation-supported", 110: "state-text", 111: "status-flags",
    112: "system-status", 117: "units", 120: "vendor-identifier", 121: "vendor-name", 139: "protocol-revision",
    155: "database-revision", 167: "max-segments-accepted",
}
PROPERTY_IDS = {v: k for k, v in PROPERTIES.items()}

UNITS = {
    0: "square-meters", 2: "milliamperes", 3: "amperes", 4: "ohms", 5: "volts", 6: "kilovolts", 8: "volt-amperes",
    9: "kilovolt-amperes", 11: "volt-amperes-reactive", 12: "kilovolt-amperes-reactive", 15: "power-factor",
    16: "joules", 17: "kilojoules", 18: "watt-hours", 19: "kilowatt-hours", 20: "btus", 27: "hertz",
    29: "percent-relative-humidity", 30: "millimeters", 31: "meters", 32: "inches", 33: "feet", 36: "lumens",
    37: "luxes", 39: "kilograms", 40: "pounds-mass", 47: "watts", 48: "kilowatts", 49: "megawatts",
    50: "btus-per-hour", 51: "horsepower", 52: "tons-refrigeration", 53: "pascals", 54: "kilopascals",
    55: "bars", 56: "pounds-force-per-square-inch", 57: "centimeters-of-water", 58: "inches-of-water",
    62: "degrees-celsius", 63: "degrees-kelvin", 64: "degrees-fahrenheit", 67: "years", 68: "months",
    69: "weeks", 70: "days", 71: "hours", 72: "minutes", 73: "seconds", 74: "meters-per-second",
    75: "kilometers-per-hour", 76: "feet-per-second", 77: "feet-per-minute", 78: "miles-per-hour",
    79: "cubic-feet", 80: "cubic-meters", 82: "liters", 83: "us-gallons", 84: "cubic-feet-per-minute",
    85: "cubic-meters-per-second", 87: "liters-per-second", 88: "liters-per-minute", 89: "us-gallons-per-minute",
    90: "degrees-angular", 95: "no-units", 96: "parts-per-million", 97: "parts-per-billion", 98: "percent",
    104: "revolutions-per-minute",
}
ERROR_CLASSES = {0: "device", 1: "object", 2: "property", 3: "resources", 4: "security", 5: "services", 6: "vt", 7: "communication"}
ERROR_CODES = {
    0: "other", 2: "configuration-in-progress", 3: "device-busy", 5: "file-access-denied", 7: "inconsistent-parameters",
    9: "invalid-data-type", 13: "invalid-parameter-data-type", 16: "missing-required-parameter",
    20: "no-space-to-write-property", 25: "operational-problem", 27: "read-access-denied",
    29: "service-request-denied", 30: "timeout", 31: "unknown-object", 32: "unknown-property",
    36: "unsupported-object-type", 37: "value-out-of-range", 40: "write-access-denied",
    41: "character-set-not-supported", 42: "invalid-array-index", 44: "not-cov-property",
    45: "optional-functionality-not-supported", 47: "datatype-not-supported", 50: "property-is-not-an-array",
}
REJECT_REASONS = {0: "other", 1: "buffer-overflow", 2: "inconsistent-parameters", 3: "invalid-parameter-data-type", 4: "invalid-tag", 5: "missing-required-parameter", 6: "parameter-out-of-range", 7: "too-many-arguments", 8: "undefined-enumeration", 9: "unrecognized-service"}
ABORT_REASONS = {0: "other", 1: "buffer-overflow", 2: "invalid-apdu-in-this-state", 3: "preempted-by-higher-priority-task", 4: "segmentation-not-supported", 5: "security-error", 6: "insufficient-security", 7: "window-size-out-of-range", 8: "application-exceeded-reply-time", 9: "out-of-resources", 10: "tsm-timeout", 11: "apdu-too-long"}
SEGMENTATION = {0: "segmented-both", 1: "segmented-transmit", 2: "segmented-receive", 3: "no-segmentation"}
EVENT_STATE = {0: "normal", 1: "fault", 2: "offnormal", 3: "high-limit", 4: "low-limit", 5: "life-safety-alarm"}
RELIABILITY = {0: "no-fault-detected", 1: "no-sensor", 2: "over-range", 3: "under-range", 4: "open-loop", 5: "shorted-loop", 6: "no-output", 7: "unreliable-other", 8: "process-error", 9: "multi-state-fault", 10: "configuration-error", 12: "communication-failure"}
SYSTEM_STATUS = {0: "operational", 1: "operational-read-only", 2: "download-required", 3: "download-in-progress", 4: "non-operational", 5: "backup-in-progress"}
BINARY_PV = {0: "inactive", 1: "active"}
POLARITY = {0: "normal", 1: "reverse"}
STATUS_FLAGS = ["in-alarm", "fault", "overridden", "out-of-service"]
CONFIRMED_SERVICES = {0: "acknowledgeAlarm", 1: "confirmedCOVNotification", 5: "subscribeCOV", 6: "atomicReadFile", 7: "atomicWriteFile", 8: "addListElement", 9: "removeListElement", 10: "createObject", 11: "deleteObject", 12: "readProperty", 14: "readPropertyMultiple", 15: "writeProperty", 16: "writePropertyMultiple", 17: "deviceCommunicationControl", 18: "confirmedPrivateTransfer", 20: "reinitializeDevice", 26: "readRange"}
UNCONFIRMED_SERVICES = {0: "i-Am", 1: "i-Have", 2: "unconfirmedCOVNotification", 3: "unconfirmedEventNotification", 4: "unconfirmedPrivateTransfer", 5: "unconfirmedTextMessage", 6: "timeSynchronization", 7: "who-Has", 8: "who-Is", 9: "utcTimeSynchronization", 10: "writeGroup"}
BVLC_FUNCTIONS = {0x00: "BVLC-Result", 0x01: "Write-BDT", 0x02: "Read-BDT", 0x03: "Read-BDT-Ack", 0x04: "Forwarded-NPDU", 0x05: "Register-Foreign-Device", 0x06: "Read-FDT", 0x07: "Read-FDT-Ack", 0x08: "Delete-FDT-Entry", 0x09: "Distribute-Broadcast-To-Network", 0x0A: "Original-Unicast-NPDU", 0x0B: "Original-Broadcast-NPDU", 0x0C: "Secure-BVLL"}
NETWORK_MESSAGES = {0: "Who-Is-Router-To-Network", 1: "I-Am-Router-To-Network", 2: "I-Could-Be-Router-To-Network", 3: "Reject-Message-To-Network", 4: "Router-Busy-To-Network", 5: "Router-Available-To-Network", 6: "Initialize-Routing-Table", 7: "Initialize-Routing-Table-Ack", 8: "Establish-Connection-To-Network", 9: "Disconnect-Connection-To-Network", 0x12: "What-Is-Network-Number", 0x13: "Network-Number-Is"}
MAX_APDU = {0: 50, 1: 128, 2: 206, 3: 480, 4: 1024, 5: 1476}

# Application tag numbers
NULL, BOOLEAN, UNSIGNED, SIGNED, REAL, DOUBLE, OCTETS, CHARSTRING, BITSTRING, ENUMERATED, DATE, TIME, OBJECTID = range(13)
APP_TAG_NAMES = ["null", "boolean", "unsigned", "signed", "real", "double", "octet-string", "character-string", "bit-string", "enumerated", "date", "time", "object-identifier"]


def object_type_id(t: str | int) -> int:
    if isinstance(t, int):
        return t
    s = str(t).strip().lower().replace("_", "-").replace(" ", "-")
    if s.isdigit():
        return int(s)
    if s in OBJECT_ABBREV:
        return OBJECT_ABBREV[s]
    for k, v in OBJECT_TYPES.items():
        if v == s or v.replace("-", "") == s.replace("-", ""):
            return k
    raise ValueError(f"unknown BACnet object type {t!r}: use a name like analog-input, binary-output, device, or AI/AO/AV/BI/BO/BV/MSV, or a number")


def property_id(p: str | int) -> int:
    if isinstance(p, int):
        return p
    s = str(p).strip().lower().replace("_", "-").replace(" ", "-")
    if s.isdigit():
        return int(s)
    if s in PROPERTY_IDS:
        return PROPERTY_IDS[s]
    raise ValueError(f"unknown BACnet property {p!r}: use a name such as present-value, object-name, object-list, units, description, or the number")


def object_name(t: int) -> str:
    if t in OBJECT_TYPES:
        return OBJECT_TYPES[t]
    return f"proprietary-{t}" if t >= 128 else f"object-type-{t}"


def property_name(p: int) -> str:
    return PROPERTIES.get(p, f"property-{p}")


# --------------------------------------------------------------------------- tag encoding


def _tag(tag: int, context: bool, length: int) -> bytes:
    cls = 0x08 if context else 0
    if tag <= 14:
        first, extra = tag << 4 | cls, b""
    else:
        first, extra = 0xF0 | cls, bytes([tag])
    if length <= 4:
        return bytes([first | length]) + extra
    if length <= 253:
        return bytes([first | 5]) + extra + bytes([length])
    if length <= 0xFFFF:
        return bytes([first | 5]) + extra + bytes([254]) + struct.pack(">H", length)
    return bytes([first | 5]) + extra + bytes([255]) + struct.pack(">I", length)


def _uint_bytes(n: int) -> bytes:
    if n < 0:
        raise ValueError("unsigned value must be >= 0")
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _sint_bytes(n: int) -> bytes:
    for size in (1, 2, 3, 4, 8):
        lo, hi = -(1 << (8 * size - 1)), (1 << (8 * size - 1)) - 1
        if lo <= n <= hi:
            return n.to_bytes(size, "big", signed=True)
    raise ValueError("signed value out of range")


def opening(tag: int) -> bytes:
    return bytes([tag << 4 | 0x0E]) if tag <= 14 else bytes([0xFE, tag])


def closing(tag: int) -> bytes:
    return bytes([tag << 4 | 0x0F]) if tag <= 14 else bytes([0xFF, tag])


def ctx_unsigned(tag: int, n: int) -> bytes:
    b = _uint_bytes(n)
    return _tag(tag, True, len(b)) + b


def ctx_enumerated(tag: int, n: int) -> bytes:
    return ctx_unsigned(tag, n)


def objid_value(obj_type: int, instance: int) -> int:
    if not 0 <= instance <= 0x3FFFFF:
        raise ValueError("object instance must be 0 .. 4194303")
    return (obj_type & 0x3FF) << 22 | instance


def ctx_objid(tag: int, obj_type: int, instance: int) -> bytes:
    return _tag(tag, True, 4) + struct.pack(">I", objid_value(obj_type, instance))


def app_encode(value: Any, kind: str) -> bytes:
    """Encode an application-tagged value. kind: null, boolean, unsigned, signed, real,
    double, octet-string (hex text), character-string, bit-string (list of bools),
    enumerated, date ("YYYY-MM-DD"), time ("HH:MM:SS[.hh]"), object-identifier ("type:instance")."""
    k = kind.lower()
    if k == "null":
        return b"\x00"
    if k == "boolean":
        return bytes([0x10 | (1 if value else 0)])
    if k == "unsigned":
        b = _uint_bytes(int(value))
        return _tag(UNSIGNED, False, len(b)) + b
    if k == "signed":
        b = _sint_bytes(int(value))
        return _tag(SIGNED, False, len(b)) + b
    if k == "real":
        return _tag(REAL, False, 4) + struct.pack(">f", float(value))
    if k == "double":
        return _tag(DOUBLE, False, 8) + struct.pack(">d", float(value))
    if k == "octet-string":
        b = bytes.fromhex(str(value).replace(" ", "")) if isinstance(value, str) else bytes(value)
        return _tag(OCTETS, False, len(b)) + b
    if k == "character-string":
        b = b"\x00" + str(value).encode("utf-8")
        return _tag(CHARSTRING, False, len(b)) + b
    if k == "bit-string":
        bits = list(value)
        nbytes = (len(bits) + 7) // 8
        out = bytearray(nbytes)
        for i, bit in enumerate(bits):
            if bit:
                out[i // 8] |= 0x80 >> (i % 8)
        b = bytes([nbytes * 8 - len(bits)]) + bytes(out)
        return _tag(BITSTRING, False, len(b)) + b
    if k == "enumerated":
        b = _uint_bytes(int(value))
        return _tag(ENUMERATED, False, len(b)) + b
    if k == "date":
        y, m, d = (int(x) for x in str(value).split("-"))
        import datetime as _dt

        dow = _dt.date(y, m, d).isoweekday()
        return _tag(DATE, False, 4) + bytes([y - 1900, m, d, dow])
    if k == "time":
        hms, _, hund = str(value).partition(".")
        h, mi, s = (int(x) for x in hms.split(":"))
        return _tag(TIME, False, 4) + bytes([h, mi, s, int(hund or 0)])
    if k == "object-identifier":
        t, _, inst = str(value).rpartition(":")
        return _tag(OBJECTID, False, 4) + struct.pack(">I", objid_value(object_type_id(t), int(inst)))
    raise ValueError(f"unknown value type {kind!r}; use one of {', '.join(APP_TAG_NAMES)}")


# --------------------------------------------------------------------------- tag decoding


class Tag:
    __slots__ = ("number", "context", "kind", "data")

    def __init__(self, number: int, context: bool, kind: str, data: bytes):
        self.number = number
        self.context = context
        self.kind = kind  # "primitive", "open", "close"
        self.data = data

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Tag({self.number}, ctx={self.context}, {self.kind}, {self.data.hex()})"


def read_tag(buf: bytes, i: int) -> tuple[Tag, int]:
    if i >= len(buf):
        raise BacnetError("tag expected but data ended")
    b = buf[i]
    i += 1
    num = b >> 4
    ctx = bool(b & 0x08)
    lvt = b & 0x07
    if num == 0x0F:
        num = buf[i]
        i += 1
    if ctx and lvt == 6:
        return Tag(num, True, "open", b""), i
    if ctx and lvt == 7:
        return Tag(num, True, "close", b""), i
    if not ctx and num == BOOLEAN:
        return Tag(num, False, "primitive", bytes([lvt])), i
    length = lvt
    if lvt == 5:
        length = buf[i]
        i += 1
        if length == 254:
            length = struct.unpack(">H", buf[i : i + 2])[0]
            i += 2
        elif length == 255:
            length = struct.unpack(">I", buf[i : i + 4])[0]
            i += 4
    if i + length > len(buf):
        raise BacnetError(f"tag length {length} runs past the end of the data")
    return Tag(num, ctx, "primitive", buf[i : i + length]), i + length


def decode_unsigned(b: bytes) -> int:
    return int.from_bytes(b, "big") if b else 0


def decode_objid(b: bytes) -> dict[str, Any]:
    v = struct.unpack(">I", b[:4])[0]
    t, inst = v >> 22, v & 0x3FFFFF
    return {"type": object_name(t), "type_id": t, "instance": inst, "id": f"{object_name(t)}:{inst}"}


def _date(b: bytes) -> str:
    y = "????" if b[0] == 255 else str(b[0] + 1900)
    m = "??" if b[1] in (255, 13, 14) else f"{b[1]:02d}"
    d = "??" if b[2] in (255, 32, 33, 34) else f"{b[2]:02d}"
    return f"{y}-{m}-{d}"


def _time(b: bytes) -> str:
    parts = ["??" if x == 255 else f"{x:02d}" for x in b[:4]]
    return f"{parts[0]}:{parts[1]}:{parts[2]}.{parts[3]}"


def decode_app(tag: Tag) -> Any:
    n, b = tag.number, tag.data
    if n == NULL:
        return None
    if n == BOOLEAN:
        return bool(b[0])
    if n in (UNSIGNED, ENUMERATED):
        return decode_unsigned(b)
    if n == SIGNED:
        return int.from_bytes(b, "big", signed=True) if b else 0
    if n == REAL:
        return struct.unpack(">f", b)[0]
    if n == DOUBLE:
        return struct.unpack(">d", b)[0]
    if n == OCTETS:
        return b.hex(" ")
    if n == CHARSTRING:
        cs = b[0] if b else 0
        raw = b[1:]
        enc = {0: "utf-8", 4: "utf-16-be", 3: "utf-32-be", 5: "latin-1"}.get(cs, "latin-1")
        return raw.decode(enc, "replace")
    if n == BITSTRING:
        unused = b[0] if b else 0
        bits = []
        for byte in b[1:]:
            bits += [bool(byte & (0x80 >> k)) for k in range(8)]
        return bits[: len(bits) - unused] if unused else bits
    if n == DATE:
        return _date(b)
    if n == TIME:
        return _time(b)
    if n == OBJECTID:
        return decode_objid(b)
    return b.hex(" ")


def decode_values(buf: bytes, i: int = 0, until_close: int | None = None) -> tuple[list[Any], int]:
    """Decode a sequence of tagged values up to the closing tag `until_close` (or the end).
    Application values become Python values; context primitives become
    {"context": n, "raw": hex}; constructed values become {"context": n, "values": [...]}."""
    out: list[Any] = []
    while i < len(buf):
        tag, j = read_tag(buf, i)
        if tag.kind == "close":
            if until_close is not None and tag.number == until_close:
                return out, j
            raise BacnetError(f"unexpected closing tag {tag.number}")
        if tag.kind == "open":
            inner, j = decode_values(buf, j, tag.number)
            out.append({"context": tag.number, "values": inner})
        elif tag.context:
            out.append({"context": tag.number, "raw": tag.data.hex(" "), "unsigned": decode_unsigned(tag.data) if len(tag.data) <= 8 else None})
        else:
            out.append(decode_app(tag))
        i = j
    if until_close is not None:
        raise BacnetError(f"closing tag {until_close} missing")
    return out, i


def pretty_value(prop: int, obj_type: int | None, v: Any) -> Any:
    """Name enumerations of well-known properties."""
    if isinstance(v, list) and prop not in (111,):
        return [pretty_value(prop, obj_type, x) for x in v]
    if not isinstance(v, int) or isinstance(v, bool):
        if prop == 111 and isinstance(v, list):
            return {name: bool(v[i]) if i < len(v) else False for i, name in enumerate(STATUS_FLAGS)}
        return v
    table = {117: UNITS, 79: OBJECT_TYPES, 107: SEGMENTATION, 36: EVENT_STATE, 103: RELIABILITY, 112: SYSTEM_STATUS, 84: POLARITY}.get(prop)
    if table is None and prop in (85, 104) and obj_type in (3, 4, 5):
        table = BINARY_PV
    if table and v in table:
        return table[v]
    return v


# --------------------------------------------------------------------------- packets


def npdu(expect_reply: bool = False, dnet: int | None = None, dadr: bytes = b"", priority: int = 0, hop_count: int = 255) -> bytes:
    control = (0x04 if expect_reply else 0) | (priority & 3)
    out = bytearray([0x01, 0])
    if dnet is not None:
        control |= 0x20
        out += struct.pack(">H", dnet) + bytes([len(dadr)]) + dadr
    out[1] = control
    if dnet is not None:
        out.append(hop_count)
    return bytes(out)


def bvlc(payload: bytes, broadcast: bool = False) -> bytes:
    return bytes([0x81, 0x0B if broadcast else 0x0A]) + struct.pack(">H", 4 + len(payload)) + payload


def confirmed_request(invoke_id: int, service: int, body: bytes, max_apdu_code: int = 5) -> bytes:
    # byte 0: type 0, SEG=0, MOR=0, SA=0 (segmented response not accepted)
    # byte 1: max segments 0 (unspecified) | max APDU code
    return bytes([0x00, max_apdu_code & 0x0F, invoke_id & 0xFF, service]) + body


def who_is(low: int | None = None, high: int | None = None) -> bytes:
    body = b""
    if low is not None or high is not None:
        lo = 0 if low is None else low
        hi = 0x3FFFFF if high is None else high
        body = ctx_unsigned(0, lo) + ctx_unsigned(1, hi)
    return bytes([0x10, 8]) + body


def read_property_body(obj_type: int, instance: int, prop: int, array_index: int | None = None) -> bytes:
    b = ctx_objid(0, obj_type, instance) + ctx_enumerated(1, prop)
    if array_index is not None:
        b += ctx_unsigned(2, array_index)
    return b


def rpm_body(specs: list[tuple[int, int, list[tuple[int, int | None]]]]) -> bytes:
    out = b""
    for obj_type, inst, props in specs:
        out += ctx_objid(0, obj_type, inst) + opening(1)
        for p, idx in props:
            out += ctx_enumerated(0, p)
            if idx is not None:
                out += ctx_unsigned(1, idx)
        out += closing(1)
    return out


def write_property_body(obj_type: int, instance: int, prop: int, value: bytes, priority: int | None = None, array_index: int | None = None) -> bytes:
    b = ctx_objid(0, obj_type, instance) + ctx_enumerated(1, prop)
    if array_index is not None:
        b += ctx_unsigned(2, array_index)
    b += opening(3) + value + closing(3)
    if priority is not None:
        if not 1 <= priority <= 16:
            raise ValueError("BACnet write priority must be 1..16 (8 = manual operator, 16 = lowest)")
        b += ctx_unsigned(4, priority)
    return b


def parse_npdu(b: bytes, i: int = 0) -> tuple[dict[str, Any], int]:
    if len(b) < i + 2 or b[i] != 0x01:
        raise BacnetError(f"NPDU version must be 1, got {b[i:i + 2].hex(' ')}")
    c = b[i + 1]
    i += 2
    out: dict[str, Any] = {"expecting_reply": bool(c & 0x04), "priority": c & 3}
    if c & 0x20:
        dnet, dlen = struct.unpack(">HB", b[i : i + 3])
        out["dnet"] = dnet
        out["dadr"] = b[i + 3 : i + 3 + dlen].hex(" ")
        i += 3 + dlen
    if c & 0x08:
        snet, slen = struct.unpack(">HB", b[i : i + 3])
        out["snet"] = snet
        out["sadr"] = b[i + 3 : i + 3 + slen].hex(" ")
        i += 3 + slen
    if c & 0x20:
        out["hop_count"] = b[i]
        i += 1
    if c & 0x80:
        mt = b[i]
        out["network_message"] = NETWORK_MESSAGES.get(mt, f"message type 0x{mt:02X}")
        i += 1
        if mt >= 0x80:
            i += 2
        out["network_message_data"] = b[i:].hex(" ")
        i = len(b)
    return out, i


def parse_apdu(b: bytes) -> dict[str, Any]:
    if not b:
        return {"type": "none"}
    t = b[0] >> 4
    if t == 0:
        seg = bool(b[0] & 0x08)
        off = 4 + (2 if seg else 0)
        svc = b[off - 1]
        out = {"type": "confirmed-request", "invoke_id": b[2], "service": CONFIRMED_SERVICES.get(svc, f"service {svc}"), "service_id": svc, "max_apdu": MAX_APDU.get(b[1] & 0x0F), "segmented_response_accepted": bool(b[0] & 0x02)}
        out.update(_service_request(svc, b[off:]))
        return out
    if t == 1:
        svc = b[1]
        out = {"type": "unconfirmed-request", "service": UNCONFIRMED_SERVICES.get(svc, f"service {svc}"), "service_id": svc}
        if svc == 0:
            out.update(parse_i_am(b[2:]))
        elif svc == 8:
            vals, _ = decode_values(b[2:])
            if len(vals) == 2:
                out["low"] = vals[0]["unsigned"]
                out["high"] = vals[1]["unsigned"]
        else:
            out["data"] = b[2:].hex(" ")
        return out
    if t == 2:
        return {"type": "simple-ack", "invoke_id": b[1], "service": CONFIRMED_SERVICES.get(b[2], f"service {b[2]}"), "service_id": b[2]}
    if t == 3:
        seg = bool(b[0] & 0x08)
        off = 3 + (2 if seg else 0)
        svc = b[off - 1]
        out = {"type": "complex-ack", "invoke_id": b[1], "service": CONFIRMED_SERVICES.get(svc, f"service {svc}"), "service_id": svc, "segmented": seg, "more_follows": bool(b[0] & 0x04)}
        if seg:
            out["note"] = "segmented reply (not reassembled); read array elements one at a time instead"
            out["data"] = b[off:].hex(" ")
            return out
        if svc == 12:
            out.update(parse_read_property_ack(b[off:]))
        elif svc == 14:
            out["results"] = parse_rpm_ack(b[off:])
        else:
            out["data"] = b[off:].hex(" ")
        return out
    if t == 4:
        return {"type": "segment-ack", "invoke_id": b[1], "sequence": b[2], "window": b[3]}
    if t == 5:
        svc = b[2]
        vals, _ = decode_values(b[3:])
        out = {"type": "error", "invoke_id": b[1], "service": CONFIRMED_SERVICES.get(svc, f"service {svc}"), "service_id": svc}
        flat = [v for v in vals if isinstance(v, int)]
        if len(flat) >= 2:
            out["error_class"] = ERROR_CLASSES.get(flat[0], flat[0])
            out["error_code"] = ERROR_CODES.get(flat[1], flat[1])
        else:
            out["values"] = vals
        return out
    if t == 6:
        return {"type": "reject", "invoke_id": b[1], "reason": REJECT_REASONS.get(b[2], b[2])}
    if t == 7:
        return {"type": "abort", "invoke_id": b[1], "from_server": bool(b[0] & 1), "reason": ABORT_REASONS.get(b[2], b[2])}
    return {"type": f"apdu type {t}", "data": b.hex(" ")}


def _service_request(svc: int, body: bytes) -> dict[str, Any]:
    try:
        vals, _ = decode_values(body)
    except BacnetError as e:
        return {"data": body.hex(" "), "decode_error": str(e)}
    out: dict[str, Any] = {}
    if svc in (12, 15) and len(vals) >= 2 and isinstance(vals[0], dict) and "raw" in vals[0]:
        oid = decode_objid(bytes.fromhex(vals[0]["raw"]))
        out["object"] = oid["id"]
        out["property"] = property_name(vals[1]["unsigned"])
        for v in vals[2:]:
            if isinstance(v, dict) and v.get("context") == 2 and "raw" in v:
                out["array_index"] = v["unsigned"]
            if isinstance(v, dict) and v.get("context") == 3:
                out["value"] = v["values"]
            if isinstance(v, dict) and v.get("context") == 4 and "raw" in v:
                out["priority"] = v["unsigned"]
    else:
        out["values"] = vals
    return out


def parse_i_am(body: bytes) -> dict[str, Any]:
    vals, _ = decode_values(body)
    if len(vals) < 4 or not isinstance(vals[0], dict) or "instance" not in vals[0]:
        raise BacnetError(f"malformed I-Am: {body.hex(' ')}")
    return {
        "device_instance": vals[0]["instance"],
        "max_apdu": vals[1],
        "segmentation": SEGMENTATION.get(vals[2], vals[2]),
        "vendor_id": vals[3],
    }


def parse_read_property_ack(body: bytes) -> dict[str, Any]:
    tag, i = read_tag(body, 0)
    if not (tag.context and tag.number == 0):
        raise BacnetError("ReadProperty-ACK must start with the object identifier")
    oid = decode_objid(tag.data)
    tag, i = read_tag(body, i)
    prop = decode_unsigned(tag.data)
    out: dict[str, Any] = {"object": oid["id"], "property": property_name(prop), "property_id": prop}
    tag, j = read_tag(body, i)
    if tag.context and tag.number == 2 and tag.kind == "primitive":
        out["array_index"] = decode_unsigned(tag.data)
        tag, j = read_tag(body, j)
    if not (tag.kind == "open" and tag.number == 3):
        raise BacnetError("ReadProperty-ACK value is not enclosed in context tag 3")
    vals, _ = decode_values(body, j, 3)
    out["values"] = [pretty_value(prop, oid["type_id"], v) for v in vals]
    out["value"] = out["values"][0] if len(out["values"]) == 1 else out["values"]
    if prop == 111 and len(vals) == 1:
        out["value"] = pretty_value(111, oid["type_id"], vals[0])
    return out


def parse_rpm_ack(body: bytes) -> list[dict[str, Any]]:
    results = []
    i = 0
    while i < len(body):
        tag, i = read_tag(body, i)
        if not (tag.context and tag.number == 0):
            raise BacnetError("ReadPropertyMultiple-ACK: object identifier expected")
        oid = decode_objid(tag.data)
        tag, i = read_tag(body, i)
        if tag.kind != "open" or tag.number != 1:
            raise BacnetError("ReadPropertyMultiple-ACK: list of results expected")
        props: dict[str, Any] = {}
        while True:
            tag, i = read_tag(body, i)
            if tag.kind == "close" and tag.number == 1:
                break
            prop = decode_unsigned(tag.data)
            name = property_name(prop)
            tag, i = read_tag(body, i)
            if tag.context and tag.number == 3 and tag.kind == "primitive":
                name += f"[{decode_unsigned(tag.data)}]"
                tag, i = read_tag(body, i)
            if tag.kind == "open" and tag.number == 4:
                vals, i = decode_values(body, i, 4)
                pv = [pretty_value(prop, oid["type_id"], v) for v in vals]
                props[name] = pretty_value(111, None, vals[0]) if prop == 111 and len(vals) == 1 else (pv[0] if len(pv) == 1 else pv)
            elif tag.kind == "open" and tag.number == 5:
                vals, i = decode_values(body, i, 5)
                ec = [v for v in vals if isinstance(v, int)]
                props[name] = {"error": f"{ERROR_CLASSES.get(ec[0], ec[0])}/{ERROR_CODES.get(ec[1], ec[1])}" if len(ec) >= 2 else vals}
            else:
                raise BacnetError("ReadPropertyMultiple-ACK: property value or error expected")
        results.append({"object": oid["id"], "properties": props})
    return results


def parse_packet(data: bytes) -> dict[str, Any]:
    """Decode a BACnet/IP datagram (BVLC + NPDU + APDU)."""
    if len(data) < 4 or data[0] != 0x81:
        raise BacnetError(f"not BACnet/IP (BVLC type must be 0x81): {data[:4].hex(' ')}")
    func = data[1]
    ln = struct.unpack(">H", data[2:4])[0]
    out: dict[str, Any] = {"bvlc": BVLC_FUNCTIONS.get(func, f"0x{func:02X}"), "length": ln}
    if ln != len(data):
        out["length_mismatch"] = f"BVLC says {ln}, datagram is {len(data)}"
    i = 4
    if func == 0x04:
        out["original_source"] = f"{socket.inet_ntoa(data[4:8])}:{struct.unpack('>H', data[8:10])[0]}"
        i = 10
    elif func == 0x00:
        out["result_code"] = struct.unpack(">H", data[4:6])[0]
        return out
    elif func not in (0x0A, 0x0B, 0x09):
        out["data"] = data[4:].hex(" ")
        return out
    n, i = parse_npdu(data, i)
    out["npdu"] = n
    if "network_message" not in n:
        out["apdu"] = parse_apdu(data[i:])
    return out


def parse_npdu_apdu(data: bytes) -> dict[str, Any]:
    """Decode NPDU + APDU without BVLC (MS/TP data frames carry this)."""
    n, i = parse_npdu(data, 0)
    out: dict[str, Any] = {"npdu": n}
    if "network_message" not in n:
        out["apdu"] = parse_apdu(data[i:])
    return out


# --------------------------------------------------------------------------- client


class BacnetClient:
    """Confirmed services over a UDP Connection (open_udp host 47808)."""

    def __init__(self, conn: "Connection", timeout: float = 3.0, retries: int = 1):
        self.conn = conn
        self.timeout = timeout
        self.retries = retries
        self._invoke = 0
        self.last: dict[str, str] = {}

    def confirmed(self, service: int, body: bytes, dnet: int | None = None, dadr: bytes = b"") -> dict[str, Any]:
        self._invoke = (self._invoke + 1) & 0xFF
        inv = self._invoke
        pkt = bvlc(npdu(True, dnet, dadr) + confirmed_request(inv, service, body))

        def match(f: Any) -> bool:
            try:
                if len(f.data) < 4 or f.data[0] != 0x81 or f.data[1] not in (0x0A, 0x0B, 0x04):
                    return False
                i = 10 if f.data[1] == 0x04 else 4
                n, j = parse_npdu(f.data, i)
                if "network_message" in n or j >= len(f.data):
                    return False
                t = f.data[j] >> 4
                return t in (2, 3, 5, 6, 7) and f.data[j + 1] == inv
            except (BacnetError, IndexError, struct.error):
                return False

        frame = None
        for _ in range(self.retries + 1):
            frame = self.conn.exchange_frame(pkt, timeout=self.timeout, match=match)
            if frame is not None:
                break
        self.last = {"tx": pkt.hex(" "), "rx": frame.data.hex(" ") if frame else ""}
        if frame is None:
            raise BacnetError(
                f"no reply to {CONFIRMED_SERVICES.get(service, service)} within {self.timeout}s: check the IP and UDP port 47808, "
                "firewall (Windows blocks inbound UDP by default), and for MS/TP devices behind a router give dnet/dadr"
            )
        p = parse_packet(frame.data)
        a = p.get("apdu", {})
        if a.get("type") == "error":
            raise BacnetError(f"BACnet error: {a.get('error_class')}/{a.get('error_code')}" + _error_hint(a.get("error_code")))
        if a.get("type") == "reject":
            raise BacnetError(f"BACnet reject: {a.get('reason')} (the device did not understand the request)")
        if a.get("type") == "abort":
            raise BacnetAbort(f"BACnet abort: {a.get('reason')}", a.get("reason"))
        return p

    def read_property(self, obj_type: int, instance: int, prop: int, array_index: int | None = None, dnet: int | None = None, dadr: bytes = b"") -> dict[str, Any]:
        p = self.confirmed(12, read_property_body(obj_type, instance, prop, array_index), dnet, dadr)
        a = p["apdu"]
        if a.get("segmented"):
            raise BacnetAbort("reply is segmented; read the array element by element", "segmentation-not-supported")
        return a

    def read_multiple(self, specs: list[tuple[int, int, list[tuple[int, int | None]]]], dnet: int | None = None, dadr: bytes = b"") -> list[dict[str, Any]]:
        p = self.confirmed(14, rpm_body(specs), dnet, dadr)
        return p["apdu"].get("results", [])

    def write_property(self, obj_type: int, instance: int, prop: int, value: bytes, priority: int | None = None, array_index: int | None = None, dnet: int | None = None, dadr: bytes = b"") -> dict[str, Any]:
        p = self.confirmed(15, write_property_body(obj_type, instance, prop, value, priority, array_index), dnet, dadr)
        return p["apdu"]


class BacnetAbort(BacnetError):
    def __init__(self, message: str, reason: Any = None):
        super().__init__(message)
        self.reason = reason


def _error_hint(code: Any) -> str:
    return {
        "unknown-object": " (no such object in this device: list objects with bacnet_object_list)",
        "unknown-property": " (this object does not have that property)",
        "write-access-denied": " (property is read-only, or the object needs out-of-service=true first)",
        "value-out-of-range": " (value outside the allowed range)",
        "invalid-data-type": " (wrong value type: e.g. present-value of AO/AV is real, of BO/BV is enumerated 0/1, of MSV is unsigned)",
        "invalid-array-index": " (array index beyond the array size; index 0 holds the size)",
    }.get(str(code), "")


def default_value_type(obj_type: int, prop: int, value: Any) -> str:
    if value is None:
        return "null"
    if prop in (85, 104):
        if obj_type in (0, 1, 2, 46):
            return "real"
        if obj_type in (3, 4, 5):
            return "enumerated"
        if obj_type in (13, 14, 19, 48):
            return "unsigned"
        if obj_type == 45:
            return "signed"
        if obj_type == 40:
            return "character-string"
    if prop in (77, 28, 58, 4, 46):
        return "character-string"
    if prop == 81:
        return "boolean"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, float):
        return "real"
    if isinstance(value, int):
        return "unsigned" if value >= 0 else "signed"
    return "character-string"


# --------------------------------------------------------------------------- discovery


def discover(target: str = "255.255.255.255", port: int = DEFAULT_PORT, low: int | None = None, high: int | None = None, timeout: float = 3.0, local_port: int = DEFAULT_PORT, bind_ip: str = "") -> dict[str, Any]:
    """Send Who-Is and collect I-Am replies on a short-lived socket.

    Many devices broadcast I-Am to port 47808 regardless of where Who-Is came from, so
    the socket binds local_port 47808 when it is free and falls back to any port
    (then only devices that answer unicast are heard)."""
    broadcast = target.endswith(".255") or target == "<broadcast>"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    notes = []
    try:
        if broadcast:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            s.bind((bind_ip, local_port))
        except OSError as e:
            notes.append(f"could not bind UDP {local_port} ({e}); listening on a random port, so devices that broadcast I-Am to 47808 are not heard. Close other BACnet software and retry.")
            s.bind((bind_ip, 0))
        s.settimeout(0.1)
        pkt = bvlc(npdu(False) + who_is(low, high), broadcast)
        s.sendto(pkt, (target, port))
        found: dict[str, dict[str, Any]] = {}
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = s.recvfrom(2048)
            except (socket.timeout, ConnectionResetError):
                continue
            try:
                p = parse_packet(data)
            except (BacnetError, IndexError, struct.error):
                continue
            a = p.get("apdu", {})
            if a.get("service") != "i-Am":
                continue
            src = p.get("original_source") or f"{addr[0]}:{addr[1]}"
            dev = {k: v for k, v in a.items() if k in ("device_instance", "max_apdu", "segmentation", "vendor_id")}
            dev["address"] = src
            if "snet" in p.get("npdu", {}):
                dev["snet"] = p["npdu"]["snet"]
                dev["sadr"] = p["npdu"]["sadr"]
                dev["note"] = "behind a BACnet router: pass dnet=snet and dadr=sadr to the read/write tools"
            found[f"{src}/{dev['device_instance']}"] = dev
        out: dict[str, Any] = {"devices": sorted(found.values(), key=lambda d: d["device_instance"]), "sent": pkt.hex(" "), "local_port": s.getsockname()[1]}
        if notes:
            out["notes"] = notes
        return out
    finally:
        s.close()
