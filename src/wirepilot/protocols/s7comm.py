"""Siemens S7comm over ISO-on-TCP (RFC 1006, TCP port 102).

Layers, outermost first:

* TPKT (RFC 1006): ``03 00 <length:2 BE>``, length includes the 4-byte TPKT header.
* COTP (ISO 8073 class 0): a Connection Request (``E0``) with the TPDU size and the
  calling/called TSAPs, answered by a Connection Confirm (``D0``); then every S7 PDU travels
  in a Data TPDU ``02 F0 80`` (length 2, DT, EOT).
* S7 header: ``32 <ROSCTR> 00 00 <PDU ref:2> <param len:2> <data len:2>`` plus, in an
  Ack_Data (ROSCTR 3), ``<error class> <error code>``.

Connection sequence: COTP CR/CC, then Setup Communication (function F0) which negotiates
the PDU size (240 on S7-300 and LOGO!, 480 on S7-1200, 960 on S7-1500 and S7-400).

TSAPs: our (local) TSAP is 0x0100. The PLC (remote) TSAP is
``(connection type << 8) | (rack * 0x20 + slot)`` with connection type 1 = PG,
2 = OP, 3 = S7 basic. S7-300: rack 0 slot 2; S7-1200/1500: rack 0 slot 1 (slot 0 is also
accepted by most 1200/1500 CPUs); S7-400: slot of the CPU in the rack.

S7-1200/1500 need, in TIA Portal: CPU properties > Protection & Security > "Permit access
with PUT/GET communication from remote partner", and every DB that is read must have
"Optimized block access" switched off (DB properties > Attributes). Without PUT/GET the
CPU answers error 0x8104 (function not available); an optimized DB gives item code 0x05
(address out of range) or 0x0A (object does not exist).

LOGO! 8 and S7-200 SMART speak the same protocol but use fixed TSAPs instead of
rack/slot: LOGO! 8 as a server is usually reached with local TSAP 0x0100 and remote TSAP
0x0200 (some set-ups configure 0x0300); S7-200 SMART usually accepts remote TSAP 0x0301
(S7 basic, rack 0 slot 1) or 0x0101. These TSAP values come from community practice with
snap7, not from a Siemens document, and are not verified here.

The byte layouts below follow the open implementations snap7 / python-snap7 and libnodave
and the Wireshark S7comm dissector. The COTP CR and Setup Communication bytes are checked
in the tests against the telegrams snap7 sends.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

PORT = 102

CONNECTION_TYPES = {"pg": 1, "op": 2, "basic": 3, "s7_basic": 3}

# Area codes (snap7 S7AreaPE/PA/MK/DB/CT/TM).
AREAS = {"I": 0x81, "Q": 0x82, "M": 0x83, "DB": 0x84, "C": 0x1C, "T": 0x1D}
AREA_NAMES = {v: k for k, v in AREAS.items()}

# Transport sizes used in request items.
TS_BIT, TS_BYTE, TS_WORD, TS_DWORD, TS_COUNTER, TS_TIMER = 0x01, 0x02, 0x04, 0x06, 0x1C, 0x1D
# Transport sizes in data items (responses and write data).
DTS_BIT, DTS_BYTE, DTS_INT, DTS_REAL, DTS_OCTET = 0x03, 0x04, 0x05, 0x07, 0x09

RETURN_CODES = {
    0x00: ("reserved", ""),
    0x01: ("hardware fault", "The CPU reported a hardware fault for this item."),
    0x03: ("accessing the object not allowed", "Access denied: protection level or the area is not readable/writable this way."),
    0x05: ("address out of range", "The address is beyond the end of the area or DB. On S7-1200/1500 this is also what an optimized DB gives: switch off 'Optimized block access' in the DB attributes and download."),
    0x06: ("data type not supported", "The transport size is not accepted for this area."),
    0x07: ("data type inconsistent", "Write data length does not match the item length."),
    0x0A: ("object does not exist", "The DB (or area) does not exist in the CPU. Check the DB number; on S7-1200/1500 the DB may be optimized or not downloaded."),
    0xFF: ("success", ""),
}

ERROR_CLASSES = {
    0x00: "no error",
    0x81: "application relationship error",
    0x82: "object definition error",
    0x83: "no resources available",
    0x84: "error on service processing",
    0x85: "error on supplies",
    0x87: "access error",
}

# Error class+code pairs whose meaning is known from snap7 and field experience.
ERROR_CODES = {
    0x8104: "function not available / not allowed. On S7-1200/1500: enable 'Permit access with PUT/GET communication' in the CPU protection settings and download the hardware configuration",
    0x8500: "PDU size exceeded (request or reply larger than the negotiated PDU)",
    0xD209: "SZL item not available (the CPU does not support this SZL id/index)",
    0xD241: "password required (the CPU is protected)",
    0xD401: "invalid parameters",
    0xD602: "invalid password",
}

CPU_MODES = {
    0x00: "unknown",
    0x01: "STOP (update)",
    0x02: "STOP (memory reset)",
    0x03: "STOP (self initialization)",
    0x04: "STOP",
    0x05: "STARTUP (complete restart)",
    0x06: "STARTUP (cold restart)",
    0x07: "STARTUP (hot restart)",
    0x08: "RUN",
    0x09: "RUN (redundant)",
    0x0A: "HALT",
}

# SZL 0x001C (component identification) record index -> field.
SZL_1C_FIELDS = {
    1: "as_name",
    2: "module_name",
    3: "plant_id",
    4: "copyright",
    5: "serial_number",
    7: "module_type_name",
    8: "memory_card_serial",
    9: "manufacturer_profile",
    10: "oem_id",
    11: "location_id",
}

MAX_ITEMS = 20  # snap7 MaxVars: CPUs accept at most about 20 items per request


class S7Error(ProtocolError):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- TSAP / COTP


def remote_tsap(rack: int = 0, slot: int = 1, connection_type: str | int = "pg") -> int:
    ct = CONNECTION_TYPES.get(str(connection_type).lower()) if not isinstance(connection_type, int) else connection_type
    if ct is None:
        raise ValueError(f"connection_type must be one of {sorted(CONNECTION_TYPES)} or 1..3")
    if not (0 <= rack <= 7 and 0 <= slot <= 31):
        raise ValueError("rack must be 0..7 and slot 0..31")
    return (ct << 8) | (rack * 0x20 + slot)


def tpkt(payload: bytes) -> bytes:
    return struct.pack(">BBH", 3, 0, len(payload) + 4) + payload


def cotp_cr(local_tsap: int = 0x0100, remote: int = 0x0102, tpdu_size_code: int = 0x0A) -> bytes:
    """TPKT + COTP Connection Request. tpdu_size_code 0x0A = 1024 bytes."""
    body = bytes([0xE0, 0x00, 0x00, 0x00, 0x01, 0x00])  # CR, dst ref 0, src ref 1, class 0
    body += bytes([0xC0, 1, tpdu_size_code])
    body += bytes([0xC1, 2]) + struct.pack(">H", local_tsap)
    body += bytes([0xC2, 2]) + struct.pack(">H", remote)
    return tpkt(bytes([len(body)]) + body)


def cotp_dt(s7: bytes) -> bytes:
    return tpkt(b"\x02\xf0\x80" + s7)


def split_tpkt(buf: bytes) -> tuple[list[bytes], int]:
    """Complete TPKT packets in buf (payload after the TPKT header) and bytes consumed."""
    out, i = [], 0
    while len(buf) - i >= 4:
        if buf[i] != 3:
            raise S7Error(f"not a TPKT packet (first byte 0x{buf[i]:02X}, expected 0x03): is this really an S7 port 102 device?")
        n = struct.unpack(">H", buf[i + 2 : i + 4])[0]
        if n < 7 or len(buf) - i < n:
            break
        out.append(buf[i + 4 : i + n])
        i += n
    return out, i


def tpkt_complete(buf: bytes) -> bool:
    """True when buf holds a COTP CC/DR, or a DT whose EOT flag ends the S7 PDU."""
    try:
        pkts, _ = split_tpkt(buf)
    except S7Error:
        return True
    for p in pkts:
        if len(p) >= 2 and p[1] != 0xF0:
            return True  # CC, DR, ER
        if len(p) >= 3 and p[2] & 0x80:
            return True
    return False


def s7_payload(rx: bytes) -> bytes:
    """Reassemble the S7 PDU from one or more COTP DT TPDUs."""
    pkts, _ = split_tpkt(rx)
    if not pkts:
        raise S7Error(f"incomplete TPKT reply: {rx.hex(' ')}")
    out = b""
    for p in pkts:
        if len(p) < 3 or p[1] != 0xF0:
            if len(p) >= 2 and p[1] == 0x80:
                raise S7Error("the PLC sent a COTP disconnect request: it closed the S7 connection (wrong TSAP/rack/slot, or too many connections)")
            raise S7Error(f"unexpected COTP TPDU type 0x{p[1]:02X} in {p.hex(' ')}")
        out += p[3:]
        if p[2] & 0x80:
            break
    return out


# --------------------------------------------------------------------------- S7 header


def s7_header(rosctr: int, pdu_ref: int, param: bytes, data: bytes = b"") -> bytes:
    return struct.pack(">BBHHHH", 0x32, rosctr, 0, pdu_ref & 0xFFFF, len(param), len(data)) + param + data


@dataclass
class S7Pdu:
    rosctr: int
    pdu_ref: int
    error_class: int
    error_code: int
    param: bytes
    data: bytes


def parse_s7(pdu: bytes) -> S7Pdu:
    if len(pdu) < 10 or pdu[0] != 0x32:
        raise S7Error(f"not an S7 PDU (expected protocol id 0x32): {pdu[:16].hex(' ')}")
    rosctr = pdu[1]
    ref, plen, dlen = struct.unpack(">HHH", pdu[4:10])
    hl = 12 if rosctr in (2, 3) else 10
    ec = pdu[10] if hl == 12 and len(pdu) >= 12 else 0
    ecode = pdu[11] if hl == 12 and len(pdu) >= 12 else 0
    param = pdu[hl : hl + plen]
    data = pdu[hl + plen : hl + plen + dlen]
    return S7Pdu(rosctr, ref, ec, ecode, param, data)


def header_error_text(error_class: int, error_code: int) -> str:
    full = (error_class << 8) | error_code
    cls = ERROR_CLASSES.get(error_class, "unknown error class")
    detail = ERROR_CODES.get(full)
    return f"S7 error class 0x{error_class:02X} ({cls}), code 0x{error_code:02X}" + (f": {detail}" if detail else "")


def return_code_text(code: int) -> str:
    name, hint = RETURN_CODES.get(code, ("unknown return code", ""))
    return f"item return code 0x{code:02X} ({name})" + (f". {hint}" if hint else "")


# --------------------------------------------------------------------------- setup communication


def setup_comm_param(pdu_size: int = 960, max_amq: int = 1) -> bytes:
    return struct.pack(">BBHHH", 0xF0, 0, max_amq, max_amq, pdu_size)


def setup_comm_request(pdu_ref: int = 0x0400, pdu_size: int = 960) -> bytes:
    return cotp_dt(s7_header(1, pdu_ref, setup_comm_param(pdu_size)))


# --------------------------------------------------------------------------- addresses


@dataclass
class S7Address:
    area: str  # I Q M DB T C
    db: int
    start: int  # byte offset (or timer/counter number)
    bit: int | None  # bit 0..7 for X access
    size: str  # X B W D (T and C: element of 2 bytes)
    text: str

    @property
    def area_code(self) -> int:
        return AREAS[self.area]

    @property
    def nbytes(self) -> int:
        return {"X": 1, "B": 1, "W": 2, "D": 4, "T": 2, "C": 2}[self.size]


_AREA_ALIASES = {"I": "I", "E": "I", "Q": "Q", "A": "Q", "M": "M", "F": "M"}
_RE_DB = re.compile(r"^DB(\d+)\.DB([XBWD])(\d+)(?:\.(\d))?$")
_RE_DB_SHORT = re.compile(r"^DB(\d+)\.([XBWD])(\d+)(?:\.(\d))?$")
_RE_AREA = re.compile(r"^([IEQAMF])([BWD]?)(\d+)(?:\.(\d))?$")
_RE_TC = re.compile(r"^([TCZ])(\d+)$")


def parse_address(text: str) -> S7Address:
    """Parse STEP 7 style addresses (English and German mnemonics).

    DB1.DBX0.3 (bit), DB1.DBB0 (byte), DB1.DBW2 (word), DB1.DBD4 (double word),
    M0.1 / MB0 / MW10 / MD20, I0.0 / IB0 / IW2 (E for German), Q0.0 / QB0 / QW4 (A for German),
    T5 (timer), C3 / Z3 (counter).
    """
    s = text.strip().upper().replace(" ", "")
    m = _RE_DB.match(s) or _RE_DB_SHORT.match(s)
    if m:
        db, size, start, bit = int(m.group(1)), m.group(2), int(m.group(3)), m.group(4)
        return _check(S7Address("DB", db, start, int(bit) if bit is not None else None, size, text))
    m = _RE_TC.match(s)
    if m:
        area = "T" if m.group(1) == "T" else "C"
        return S7Address(area, 0, int(m.group(2)), None, area, text)
    m = _RE_AREA.match(s)
    if m:
        area = _AREA_ALIASES[m.group(1)]
        size = m.group(2) or "X"
        bit = m.group(4)
        if size == "X" and bit is None:
            raise ValueError(f"{text!r}: a bit address needs .bit (e.g. M0.1), or use MB/MW/MD for byte/word/dword")
        return _check(S7Address(area, 0, int(m.group(3)), int(bit) if bit is not None else None, size, text))
    raise ValueError(
        f"cannot parse S7 address {text!r}. Examples: DB1.DBX0.3, DB1.DBB0, DB1.DBW2, DB1.DBD4, M0.1, MW10, IB0, QW4, T5, C3"
    )


def _check(a: S7Address) -> S7Address:
    if a.size == "X":
        if a.bit is None or not 0 <= a.bit <= 7:
            raise ValueError(f"{a.text!r}: bit number must be 0..7")
    elif a.bit is not None:
        raise ValueError(f"{a.text!r}: only X (bit) addresses take a .bit suffix")
    return a


# --------------------------------------------------------------------------- data types

DTYPES = {
    # name: (struct format, size)
    "bool": ("?", 1),
    "byte": (">B", 1),
    "usint": (">B", 1),
    "sint": (">b", 1),
    "char": ("c", 1),
    "word": (">H", 2),
    "uint": (">H", 2),
    "int": (">h", 2),
    "dword": (">I", 4),
    "udint": (">I", 4),
    "dint": (">i", 4),
    "real": (">f", 4),
    "lreal": (">d", 8),
    "time": (">i", 4),
}

DEFAULT_DTYPE = {"X": "bool", "B": "byte", "W": "word", "D": "dword"}


def decode(raw: bytes, dtype: str, count: int) -> list[Any]:
    dtype = dtype.lower()
    if dtype == "hex":
        return [raw.hex(" ")]
    if dtype == "string":
        return [decode_s7_string(raw)]
    if dtype not in DTYPES:
        raise ValueError(f"unknown dtype {dtype!r}; known: {', '.join(sorted(DTYPES))}, string, hex, s5time, bcd")
    fmt, size = DTYPES[dtype]
    out = []
    for i in range(count):
        chunk = raw[i * size : (i + 1) * size]
        if len(chunk) < size:
            break
        if dtype == "bool":
            out.append(bool(chunk[0] & 1))
        elif dtype == "char":
            out.append(chunk.decode("latin-1"))
        else:
            out.append(struct.unpack(fmt, chunk)[0])
    return out


def encode(values: list[Any], dtype: str) -> bytes:
    dtype = dtype.lower()
    if dtype not in DTYPES or dtype == "char":
        if dtype == "char":
            return "".join(str(v) for v in values).encode("latin-1")
        raise ValueError(f"cannot write dtype {dtype!r}; known: {', '.join(sorted(DTYPES))}")
    fmt, _ = DTYPES[dtype]
    out = b""
    for v in values:
        if dtype == "bool":
            out += b"\x01" if v else b"\x00"
        elif dtype in ("real", "lreal"):
            out += struct.pack(fmt, float(v))
        else:
            out += struct.pack(fmt, int(v))
    return out


def decode_s7_string(raw: bytes) -> dict[str, Any]:
    """S7 STRING: max length byte, current length byte, characters."""
    if len(raw) < 2:
        return {"text": "", "max_length": 0}
    mx, cur = raw[0], raw[1]
    return {"text": raw[2 : 2 + min(cur, mx, len(raw) - 2)].decode("latin-1"), "max_length": mx, "length": cur}


def decode_s5time(word: int) -> int | None:
    """S5TIME (timer value): bits 12-13 time base (10 ms, 100 ms, 1 s, 10 s), bits 0-11 three BCD digits.
    Returns milliseconds, or None if the BCD is invalid."""
    base = (10, 100, 1000, 10000)[(word >> 12) & 3]
    digits = [(word >> 8) & 0xF, (word >> 4) & 0xF, word & 0xF]
    if any(d > 9 for d in digits):
        return None
    return (digits[0] * 100 + digits[1] * 10 + digits[2]) * base


def decode_bcd_counter(word: int) -> int | None:
    digits = [(word >> 8) & 0xF, (word >> 4) & 0xF, word & 0xF]
    if any(d > 9 for d in digits):
        return None
    return digits[0] * 100 + digits[1] * 10 + digits[2]


# --------------------------------------------------------------------------- items


@dataclass
class ReadItem:
    """One request item: area/db/start in bytes (or timer/counter number) and length in elements."""

    area: int
    db: int
    start: int
    length: int  # bytes for byte access; elements for T/C; 1 for bit
    bit: int | None = None  # bit access when not None

    @property
    def transport(self) -> int:
        if self.bit is not None:
            return TS_BIT
        if self.area == AREAS["T"]:
            return TS_TIMER
        if self.area == AREAS["C"]:
            return TS_COUNTER
        return TS_BYTE

    @property
    def reply_bytes(self) -> int:
        if self.bit is not None:
            return 1
        if self.area in (AREAS["T"], AREAS["C"]):
            return self.length * 2
        return self.length

    def spec(self) -> bytes:
        if self.bit is not None:
            addr = self.start * 8 + self.bit
        elif self.area in (AREAS["T"], AREAS["C"]):
            addr = self.start
        else:
            addr = self.start * 8
        return bytes([0x12, 0x0A, 0x10, self.transport]) + struct.pack(">HH", self.length, self.db) + bytes([self.area]) + addr.to_bytes(3, "big")


def read_var_param(items: list[ReadItem]) -> bytes:
    return bytes([0x04, len(items)]) + b"".join(i.spec() for i in items)


def write_var_param_data(items: list[tuple[ReadItem, bytes]]) -> tuple[bytes, bytes]:
    param = bytes([0x05, len(items)]) + b"".join(i.spec() for i, _ in items)
    data = b""
    for n, (item, payload) in enumerate(items):
        if item.bit is not None:
            ts, ln = DTS_BIT, 1
        elif item.area in (AREAS["T"], AREAS["C"]):
            ts, ln = DTS_OCTET, len(payload)
        else:
            ts, ln = DTS_BYTE, len(payload) * 8
        data += bytes([0x00, ts]) + struct.pack(">H", ln) + payload
        if len(payload) % 2 and n < len(items) - 1:
            data += b"\x00"
    return param, data


def parse_read_data(data: bytes, n_items: int) -> list[tuple[int, bytes]]:
    """Read Var response data part -> [(return_code, payload)]."""
    out, i = [], 0
    for k in range(n_items):
        if i + 4 > len(data):
            raise S7Error(f"read reply too short: got {len(out)} of {n_items} items")
        rc, ts = data[i], data[i + 1]
        ln = struct.unpack(">H", data[i + 2 : i + 4])[0]
        if ts in (DTS_BYTE, DTS_INT):
            ln = (ln + 7) // 8  # length given in bits
        payload = data[i + 4 : i + 4 + ln] if rc == 0xFF else b""
        out.append((rc, payload))
        i += 4 + (ln if rc == 0xFF else 0)
        if ln % 2 and k < n_items - 1 and rc == 0xFF:
            i += 1
    return out


# --------------------------------------------------------------------------- planning


def plan_reads(items: list[ReadItem], pdu_size: int) -> list[list[tuple[int, ReadItem]]]:
    """Split items into requests that fit the PDU, breaking large items into chunks.

    Returns a list of requests; each request is a list of (item index, chunk item).
    Request size: 12 + 12 per item (param 2 + header 10). Reply size: 14 + per item
    4 + bytes (+1 pad). Single-item chunks use the snap7 limit of PDU - 18 bytes.
    """
    max_chunk = pdu_size - 18
    if max_chunk < 1:
        raise S7Error(f"PDU size {pdu_size} too small")
    chunks: list[tuple[int, ReadItem]] = []
    for idx, it in enumerate(items):
        if it.bit is not None:
            chunks.append((idx, it))
            continue
        elem = 2 if it.area in (AREAS["T"], AREAS["C"]) else 1
        per = max(max_chunk // elem, 1)
        done = 0
        while done < it.length:
            n = min(per, it.length - done)
            chunks.append((idx, ReadItem(it.area, it.db, it.start + done, n)))
            done += n
    requests: list[list[tuple[int, ReadItem]]] = []
    cur: list[tuple[int, ReadItem]] = []
    req_len, rsp_len = 12, 14
    for c in chunks:
        add_req = 12
        add_rsp = 4 + c[1].reply_bytes + (c[1].reply_bytes & 1)
        if cur and (len(cur) >= MAX_ITEMS or req_len + add_req > pdu_size or rsp_len + add_rsp > pdu_size):
            requests.append(cur)
            cur, req_len, rsp_len = [], 12, 14
        cur.append(c)
        req_len += add_req
        rsp_len += add_rsp
    if cur:
        requests.append(cur)
    return requests


# --------------------------------------------------------------------------- client


@dataclass
class S7Session:
    local_tsap: int
    remote_tsap: int
    pdu_size: int
    max_amq_calling: int = 1
    max_amq_called: int = 1
    pdu_ref: int = 0
    info: dict[str, Any] = field(default_factory=dict)


class S7Client:
    """S7comm client over a TCP Connection (opened with open_tcp host:102)."""

    def __init__(self, conn: "Connection", session: S7Session | None = None, timeout: float = 2.0):
        self.conn = conn
        self.session = session
        self.timeout = timeout
        self.last: dict[str, Any] = {}

    # ------------------------------------------------------------- transport
    def _exchange(self, frame: bytes, what: str) -> bytes:
        res = self.conn.transact(frame, timeout=self.timeout, complete=tpkt_complete, strip_echo=False)
        rx = res["rx"]
        self.last = {"tx": frame.hex(" "), "rx": rx.hex(" "), "elapsed_ms": res["elapsed_ms"]}
        if not rx:
            if not self.conn.is_open:
                raise S7Error(f"the PLC closed the TCP connection after the {what}. Usual causes: wrong rack/slot or TSAP, all connection resources in use, or the port is not an S7 server. Open a new TCP connection before retrying.")
            raise S7Error(f"no reply to the {what} within {self.timeout}s (is this an S7 PLC on TCP 102? firewall?)")
        return rx

    def connect(self, rack: int = 0, slot: int = 1, connection_type: str | int = "pg", local_tsap: int | None = None, remote_tsap_value: int | None = None, pdu_size: int = 960) -> S7Session:
        lt = 0x0100 if local_tsap is None else local_tsap
        rt = remote_tsap(rack, slot, connection_type) if remote_tsap_value is None else remote_tsap_value
        self.conn.note(f"S7: COTP connect local TSAP 0x{lt:04X} remote TSAP 0x{rt:04X}")
        rx = self._exchange(cotp_cr(lt, rt), "COTP connection request")
        pkts, _ = split_tpkt(rx)
        if not pkts or len(pkts[0]) < 2:
            raise S7Error(f"bad reply to COTP connection request: {rx.hex(' ')}")
        p = pkts[0]
        if p[1] != 0xD0:
            if p[1] == 0x80:
                raise S7Error(f"the PLC refused the COTP connection (disconnect request) for remote TSAP 0x{rt:04X}. Check rack/slot (S7-300: slot 2, S7-1200/1500: slot 1), connection type, or the fixed TSAPs of LOGO!/S7-200 SMART.")
            raise S7Error(f"expected COTP connection confirm (0xD0), got TPDU type 0x{p[1]:02X}: {rx.hex(' ')}")
        self.session = S7Session(lt, rt, pdu_size)
        self.conn.note(f"S7: setup communication, asking PDU {pdu_size}")
        r = self.request(setup_comm_param(pdu_size), b"", "setup communication")
        if len(r.param) < 8 or r.param[0] != 0xF0:
            raise S7Error(f"bad setup communication reply: {r.param.hex(' ')}")
        _, _, calling, called, neg = struct.unpack(">BBHHH", r.param[:8])
        self.session = S7Session(lt, rt, neg, calling, called)
        self.conn.note(f"S7: negotiated PDU {neg}")
        return self.session

    def _next_ref(self) -> int:
        assert self.session is not None
        self.session.pdu_ref = (self.session.pdu_ref + 1) & 0xFFFF or 1
        return self.session.pdu_ref

    def request(self, param: bytes, data: bytes, what: str, rosctr: int = 1) -> S7Pdu:
        if self.session is None:
            raise S7Error("not connected: run s7_connect first (COTP + setup communication)")
        ref = self._next_ref()
        rx = self._exchange(cotp_dt(s7_header(rosctr, ref, param, data)), what)
        r = parse_s7(s7_payload(rx))
        if r.pdu_ref != ref:
            raise S7Error(f"reply PDU reference {r.pdu_ref} does not match request {ref}")
        if r.error_class or r.error_code:
            raise S7Error(f"{what}: {header_error_text(r.error_class, r.error_code)}", (r.error_class << 8) | r.error_code)
        return r

    # ------------------------------------------------------------- read / write
    def read_items(self, items: list[ReadItem]) -> list[dict[str, Any]]:
        """Read several items; returns per item {"ok", "data" (bytes) or "error", "code"}."""
        if self.session is None:
            raise S7Error("not connected: run s7_connect first")
        parts: list[list[tuple[int, bytes]]] = [[] for _ in items]
        errors: dict[int, int] = {}
        frames = []
        for req in plan_reads(items, self.session.pdu_size):
            r = self.request(read_var_param([c for _, c in req]), b"", "read var")
            frames.append(self.last)
            if len(r.param) < 2 or r.param[0] != 0x04:
                raise S7Error(f"unexpected read var reply parameter {r.param.hex(' ')}")
            results = parse_read_data(r.data, len(req))
            for (idx, chunk), (rc, payload) in zip(req, results):
                if rc != 0xFF:
                    errors.setdefault(idx, rc)
                else:
                    parts[idx].append((chunk.start, payload))
        self.last = {"frames": frames} if len(frames) > 1 else (frames[0] if frames else {})
        out = []
        for idx in range(len(items)):
            if idx in errors:
                out.append({"ok": False, "code": errors[idx], "error": return_code_text(errors[idx])})
            else:
                out.append({"ok": True, "data": b"".join(p for _, p in sorted(parts[idx]))})
        return out

    def read(self, item: ReadItem) -> bytes:
        r = self.read_items([item])[0]
        if not r["ok"]:
            raise S7Error(r["error"], r["code"])
        return r["data"]

    def write_item(self, item: ReadItem, payload: bytes) -> None:
        if self.session is None:
            raise S7Error("not connected: run s7_connect first")
        frames = []
        if item.bit is not None:
            chunks = [(item, payload[:1])]
        else:
            elem = 2 if item.area in (AREAS["T"], AREAS["C"]) else 1
            per = max((self.session.pdu_size - 35) // elem, 1)  # snap7: PDU - 35 for writes
            chunks = []
            for off in range(0, len(payload) // elem, per):
                n = min(per, len(payload) // elem - off)
                chunks.append((ReadItem(item.area, item.db, item.start + off, n), payload[off * elem : (off + n) * elem]))
        for chunk, data in chunks:
            param, dpart = write_var_param_data([(chunk, data)])
            r = self.request(param, dpart, "write var")
            frames.append(self.last)
            codes = list(r.data[: len(r.data)])
            if not codes:
                raise S7Error("write var reply has no return code")
            if codes[0] != 0xFF:
                raise S7Error(return_code_text(codes[0]), codes[0])
        self.last = {"frames": frames} if len(frames) > 1 else frames[0]

    # ------------------------------------------------------------- SZL
    def read_szl(self, szl_id: int, index: int = 0) -> dict[str, Any]:
        """Read a System Status List; returns header fields and records (bytes)."""
        param = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00])
        data = bytes([0xFF, 0x09]) + struct.pack(">HHH", 4, szl_id, index)
        r = self.request(param, data, f"SZL read 0x{szl_id:04X}", rosctr=7)
        blob, frames = b"", [self.last]
        for _ in range(64):
            if len(r.param) < 12:
                raise S7Error(f"short SZL reply parameter {r.param.hex(' ')}")
            seq, last_unit = r.param[7], r.param[9]
            err = struct.unpack(">H", r.param[10:12])[0]
            if err:
                raise S7Error(f"SZL 0x{szl_id:04X} index 0x{index:04X}: error 0x{err:04X} ({ERROR_CODES.get(err, 'unknown')})", err)
            if len(r.data) < 4 or r.data[0] != 0xFF:
                rc = r.data[0] if r.data else 0
                raise S7Error(f"SZL 0x{szl_id:04X} index 0x{index:04X}: {return_code_text(rc)}", rc)
            ln = struct.unpack(">H", r.data[2:4])[0]
            chunk = r.data[4 : 4 + ln]
            blob += chunk
            if last_unit == 0:
                break
            nparam = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x44, 0x01, seq, 0x00, 0x00, 0x00, 0x00])
            r = self.request(nparam, bytes([0x0A, 0x00, 0x00, 0x00]), f"SZL read 0x{szl_id:04X} (next part)", rosctr=7)
            frames.append(self.last)
        self.last = {"frames": frames} if len(frames) > 1 else frames[0]
        if len(blob) < 8:
            raise S7Error(f"SZL reply too short: {blob.hex(' ')}")
        rid, ridx, lenthdr, ndr = struct.unpack(">HHHH", blob[:8])
        recs = [blob[8 + i * lenthdr : 8 + (i + 1) * lenthdr] for i in range(ndr)] if lenthdr else []
        return {"szl_id": rid, "index": ridx, "record_length": lenthdr, "count": ndr, "records": recs}

    def order_code(self) -> dict[str, Any]:
        s = self.read_szl(0x0011, 0)
        out: dict[str, Any] = {}
        for rec in s["records"]:
            if len(rec) < 22:
                continue
            idx = struct.unpack(">H", rec[:2])[0]
            text = _text(rec[2:22])
            if idx == 1 and "order_number" not in out:
                out["order_number"] = text
            if idx == 7 and len(rec) >= 28:
                # snap7 GetOrderCode takes the firmware version from the last 3 bytes of the data.
                out["firmware"] = f"V{rec[25]}.{rec[26]}.{rec[27]}"
            out.setdefault("modules", []).append({"index": idx, "order_number": text})
        if "order_number" not in out and out.get("modules"):
            out["order_number"] = out["modules"][0]["order_number"]
        return out

    def cpu_info(self) -> dict[str, Any]:
        s = self.read_szl(0x001C, 0)
        out: dict[str, Any] = {}
        for rec in s["records"]:
            if len(rec) < 3:
                continue
            idx = struct.unpack(">H", rec[:2])[0]
            name = SZL_1C_FIELDS.get(idx, f"index_{idx}")
            out[name] = _text(rec[2:])
        return out

    def cpu_state(self) -> dict[str, Any]:
        s = self.read_szl(0x0424, 0)
        if not s["records"] or len(s["records"][0]) < 4:
            raise S7Error("SZL 0x0424 returned no status record")
        rec = s["records"][0]
        mode = rec[3] & 0x0F
        return {"state": CPU_MODES.get(mode, f"mode 0x{mode:X}"), "run": mode in (8, 9), "mode_code": mode, "previous_mode_code": rec[3] >> 4, "record": rec.hex(" ")}


def _text(b: bytes) -> str:
    return b.split(b"\x00")[0].decode("latin-1", "replace").strip()


def address_item(a: S7Address, count: int = 1) -> ReadItem:
    """Item that reads `count` elements of the address's size starting at it."""
    if a.size == "X":
        if count != 1:
            raise ValueError("bit addresses read one bit; read the byte (e.g. MB0 / DB1.DBB0) for several bits")
        return ReadItem(a.area_code, a.db, a.start, 1, a.bit)
    if a.area in ("T", "C"):
        return ReadItem(a.area_code, 0, a.start, count)
    return ReadItem(a.area_code, a.db, a.start, a.nbytes * count)
