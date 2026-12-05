"""IEC 60870-5-104 client (TCP 2404) and the ASDU codec shared with IEC 60870-5-101.

APDU = APCI + optional ASDU:
    68 LEN C1 C2 C3 C4 [ASDU]       LEN = 4 + len(ASDU), at most 253
    I format: C1 bit0 = 0. N(S) = (C1 | C2 << 8) >> 1, N(R) = (C3 | C4 << 8) >> 1
    S format: C1 = 01, C2 = 00, N(R) in C3/C4
    U format: C1 = 03 | function: STARTDT act 07 / con 0B, STOPDT act 13 / con 23, TESTFR act 43 / con 83

ASDU: type id, variable structure qualifier (SQ bit 0x80 + number of objects), cause of
transmission (6-bit cause, P/N 0x40 negative confirm, T 0x80 test) + originator address
(the originator byte exists when the COT field is 2 bytes, as in 104), common address
(2 bytes in 104), then information objects: IOA (3 bytes in 104) + elements. With SQ=1
only the first object carries an IOA; the following elements use consecutive IOAs.

Element formats follow IEC 60870-5-101/104 as remembered and as implemented by lib60870;
the type identifiers listed in TYPES are the ones decoded. Others are returned raw.
"""

from __future__ import annotations

import struct
import time
from collections import deque
from datetime import datetime
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

DEFAULT_PORT = 2404


class Iec104Error(ProtocolError):
    pass


# --------------------------------------------------------------------------- tables

TYPES: dict[int, tuple[str, str]] = {
    1: ("M_SP_NA_1", "single-point information"),
    3: ("M_DP_NA_1", "double-point information"),
    5: ("M_ST_NA_1", "step position information"),
    7: ("M_BO_NA_1", "bitstring of 32 bit"),
    9: ("M_ME_NA_1", "measured value, normalized"),
    11: ("M_ME_NB_1", "measured value, scaled"),
    13: ("M_ME_NC_1", "measured value, short floating point"),
    15: ("M_IT_NA_1", "integrated totals (counter)"),
    20: ("M_PS_NA_1", "packed single-point with status change detection"),
    21: ("M_ME_ND_1", "measured value, normalized, without quality"),
    30: ("M_SP_TB_1", "single-point with CP56Time2a"),
    31: ("M_DP_TB_1", "double-point with CP56Time2a"),
    32: ("M_ST_TB_1", "step position with CP56Time2a"),
    33: ("M_BO_TB_1", "bitstring of 32 bit with CP56Time2a"),
    34: ("M_ME_TD_1", "measured value, normalized with CP56Time2a"),
    35: ("M_ME_TE_1", "measured value, scaled with CP56Time2a"),
    36: ("M_ME_TF_1", "measured value, short float with CP56Time2a"),
    37: ("M_IT_TB_1", "integrated totals with CP56Time2a"),
    45: ("C_SC_NA_1", "single command"),
    46: ("C_DC_NA_1", "double command"),
    47: ("C_RC_NA_1", "regulating step command"),
    48: ("C_SE_NA_1", "set point command, normalized"),
    49: ("C_SE_NB_1", "set point command, scaled"),
    50: ("C_SE_NC_1", "set point command, short float"),
    51: ("C_BO_NA_1", "bitstring of 32 bit command"),
    58: ("C_SC_TA_1", "single command with CP56Time2a"),
    59: ("C_DC_TA_1", "double command with CP56Time2a"),
    60: ("C_RC_TA_1", "regulating step command with CP56Time2a"),
    61: ("C_SE_TA_1", "set point normalized with CP56Time2a"),
    62: ("C_SE_TB_1", "set point scaled with CP56Time2a"),
    63: ("C_SE_TC_1", "set point short float with CP56Time2a"),
    64: ("C_BO_TA_1", "bitstring command with CP56Time2a"),
    70: ("M_EI_NA_1", "end of initialization"),
    100: ("C_IC_NA_1", "interrogation command"),
    101: ("C_CI_NA_1", "counter interrogation command"),
    102: ("C_RD_NA_1", "read command"),
    103: ("C_CS_NA_1", "clock synchronization command"),
    104: ("C_TS_NA_1", "test command (101 only)"),
    105: ("C_RP_NA_1", "reset process command"),
    107: ("C_TS_TA_1", "test command with CP56Time2a"),
}
TYPE_IDS = {v[0]: k for k, v in TYPES.items()}

COT: dict[int, str] = {
    1: "periodic",
    2: "background scan",
    3: "spontaneous",
    4: "initialized",
    5: "request",
    6: "activation",
    7: "activation confirmation",
    8: "deactivation",
    9: "deactivation confirmation",
    10: "activation termination",
    11: "return information, remote command",
    12: "return information, local command",
    13: "file transfer",
    20: "interrogated by station interrogation",
    37: "requested by general counter request",
    44: "unknown type identification",
    45: "unknown cause of transmission",
    46: "unknown common address of ASDU",
    47: "unknown information object address",
}
for _g in range(1, 17):
    COT[20 + _g] = f"interrogated by group {_g} interrogation"
for _g in range(1, 5):
    COT[37 + _g] = f"requested by group {_g} counter request"

COT_HINTS = {
    44: "the outstation does not support this type id",
    45: "the outstation does not accept this cause of transmission for the command",
    46: "wrong common address (station address): check common_address",
    47: "wrong information object address: the IOA does not exist or is not a command point",
}

QDS_BITS = [(0x01, "OV overflow"), (0x10, "BL blocked"), (0x20, "SB substituted"), (0x40, "NT not topical"), (0x80, "IV invalid")]
SIQ_BITS = QDS_BITS[1:]
DPI = {0: "indeterminate/intermediate", 1: "off", 2: "on", 3: "indeterminate"}

U_FUNCS = {0x07: "STARTDT act", 0x0B: "STARTDT con", 0x13: "STOPDT act", 0x23: "STOPDT con", 0x43: "TESTFR act", 0x83: "TESTFR con"}
U_CODES = {v: k for k, v in U_FUNCS.items()}


def quality(q: int, bits: list[tuple[int, str]] = QDS_BITS) -> list[str]:
    return [name for mask, name in bits if q & mask]


# --------------------------------------------------------------------------- CP56Time2a


def cp56_decode(b: bytes) -> dict[str, Any]:
    ms = b[0] | b[1] << 8
    minute = b[2] & 0x3F
    hour = b[3] & 0x1F
    day = b[4] & 0x1F
    month = b[5] & 0x0F
    year = 2000 + (b[6] & 0x7F)
    out: dict[str, Any] = {}
    try:
        out["time"] = datetime(year, month, day, hour, minute, ms // 1000, (ms % 1000) * 1000).isoformat(timespec="milliseconds")
    except ValueError:
        out["time"] = f"invalid {b[:7].hex(' ')}"
    if b[2] & 0x80:
        out["time_invalid"] = True
    if b[3] & 0x80:
        out["summer_time"] = True
    if b[4] >> 5:
        out["day_of_week"] = b[4] >> 5
    return out


def cp56_encode(dt: datetime | None = None, invalid: bool = False) -> bytes:
    """Encode a time (local time of the caller unless a tz-aware datetime is given in the zone wanted)."""
    dt = dt or datetime.now()
    ms = dt.second * 1000 + dt.microsecond // 1000
    return bytes([ms & 0xFF, ms >> 8, dt.minute | (0x80 if invalid else 0), dt.hour, dt.day | (dt.isoweekday() << 5), dt.month, dt.year % 100])


# --------------------------------------------------------------------------- elements

# type -> element size (without IOA). None = unknown here.
ELEMENT_SIZE = {
    1: 1, 3: 1, 5: 2, 7: 5, 9: 3, 11: 3, 13: 5, 15: 5, 20: 5, 21: 2,
    30: 8, 31: 8, 32: 9, 33: 12, 34: 10, 35: 10, 36: 12, 37: 12,
    45: 1, 46: 1, 47: 1, 48: 3, 49: 3, 50: 5, 51: 4,
    58: 8, 59: 8, 60: 8, 61: 10, 62: 10, 63: 12, 64: 11,
    70: 1, 100: 1, 101: 1, 102: 0, 103: 7, 104: 2, 105: 1, 107: 9,
}


def _cmd_qualifier(b: int, double: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {"select": bool(b & 0x80), "qualifier": (b >> 2) & 0x1F}
    if double:
        out["value"] = {0: "not permitted", 1: "off", 2: "on", 3: "not permitted"}[b & 0x03]
    else:
        out["value"] = bool(b & 0x01)
    return out


def decode_element(tid: int, e: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if tid in (1, 30):
        out["value"] = bool(e[0] & 1)
        out["quality"] = quality(e[0], SIQ_BITS)
    elif tid in (3, 31):
        out["value"] = DPI[e[0] & 3]
        out["quality"] = quality(e[0], SIQ_BITS)
    elif tid in (5, 32):
        v = e[0] & 0x7F
        out["value"] = v - 128 if v & 0x40 else v
        out["transient"] = bool(e[0] & 0x80)
        out["quality"] = quality(e[1])
    elif tid in (7, 33):
        out["value"] = f"0x{struct.unpack('<I', e[:4])[0]:08X}"
        out["quality"] = quality(e[4])
    elif tid in (9, 34):
        raw = struct.unpack("<h", e[:2])[0]
        out["value"] = round(raw / 32768, 6)
        out["raw"] = raw
        out["quality"] = quality(e[2])
    elif tid == 21:
        raw = struct.unpack("<h", e[:2])[0]
        out["value"] = round(raw / 32768, 6)
        out["raw"] = raw
    elif tid in (11, 35):
        out["value"] = struct.unpack("<h", e[:2])[0]
        out["quality"] = quality(e[2])
    elif tid in (13, 36):
        out["value"] = struct.unpack("<f", e[:4])[0]
        out["quality"] = quality(e[4])
    elif tid in (15, 37):
        out["value"] = struct.unpack("<i", e[:4])[0]
        s = e[4]
        out["sequence"] = s & 0x1F
        out["quality"] = [n for m, n in ((0x20, "CY carry"), (0x40, "CA adjusted"), (0x80, "IV invalid")) if s & m]
    elif tid == 20:
        st, cd = struct.unpack("<HH", e[:4])
        out["status"] = [bool(st >> i & 1) for i in range(16)]
        out["changed"] = [bool(cd >> i & 1) for i in range(16)]
        out["quality"] = quality(e[4])
    elif tid in (45, 58):
        out.update(_cmd_qualifier(e[0]))
    elif tid in (46, 59):
        out.update(_cmd_qualifier(e[0], double=True))
    elif tid in (47, 60):
        out["value"] = {1: "lower", 2: "higher"}.get(e[0] & 3, "not permitted")
        out["select"] = bool(e[0] & 0x80)
    elif tid in (48, 61):
        out["value"] = round(struct.unpack("<h", e[:2])[0] / 32768, 6)
        out["select"] = bool(e[2] & 0x80)
    elif tid in (49, 62):
        out["value"] = struct.unpack("<h", e[:2])[0]
        out["select"] = bool(e[2] & 0x80)
    elif tid in (50, 63):
        out["value"] = struct.unpack("<f", e[:4])[0]
        out["select"] = bool(e[4] & 0x80)
    elif tid in (51, 64):
        out["value"] = f"0x{struct.unpack('<I', e[:4])[0]:08X}"
    elif tid == 70:
        out["cause"] = {0: "local power switch on", 1: "local manual reset", 2: "remote reset"}.get(e[0] & 0x7F, f"cause {e[0] & 0x7F}")
        out["after_parameter_change"] = bool(e[0] & 0x80)
    elif tid == 100:
        q = e[0]
        out["qoi"] = q
        out["meaning"] = "station interrogation" if q == 20 else (f"group {q - 20} interrogation" if 21 <= q <= 36 else "not used")
    elif tid == 101:
        out["rqt"] = e[0] & 0x3F
        out["frz"] = {0: "read", 1: "freeze without reset", 2: "freeze with reset", 3: "reset"}[e[0] >> 6]
    elif tid == 103:
        out.update(cp56_decode(e))
    elif tid == 104:
        out["fbp"] = f"0x{struct.unpack('<H', e[:2])[0]:04X}"
    elif tid == 105:
        out["qrp"] = e[0]
    elif tid == 107:
        out["tsc"] = struct.unpack("<H", e[:2])[0]
        out.update(cp56_decode(e[2:9]))
    else:
        out["raw"] = e.hex(" ")
    # time tag at the end of the element for the time-tagged types
    if tid in (30, 31, 32, 33, 34, 35, 36, 37, 58, 59, 60, 61, 62, 63, 64):
        out.update(cp56_decode(e[-7:]))
    return out


# --------------------------------------------------------------------------- ASDU


def parse_asdu(data: bytes, cot_size: int = 2, ca_size: int = 2, ioa_size: int = 3) -> dict[str, Any]:
    """Decode an ASDU. Defaults are the 104 sizes; IEC 101 commonly uses cot 1, ca 1-2, ioa 2."""
    hdr = 2 + cot_size + ca_size
    if len(data) < hdr:
        raise Iec104Error(f"ASDU too short ({len(data)} bytes): check the configured COT/common address sizes")
    tid, vsq, cot_b = data[0], data[1], data[2]
    sq = bool(vsq & 0x80)
    n = vsq & 0x7F
    out: dict[str, Any] = {
        "type_id": tid,
        "type": TYPES.get(tid, (f"type {tid}", ""))[0],
        "description": TYPES.get(tid, ("", "unknown type"))[1],
        "sq": sq,
        "count": n,
        "cot": cot_b & 0x3F,
        "cause": COT.get(cot_b & 0x3F, f"cause {cot_b & 0x3F}"),
        "negative": bool(cot_b & 0x40),
        "test": bool(cot_b & 0x80),
    }
    if (cot_b & 0x3F) in COT_HINTS:
        out["hint"] = COT_HINTS[cot_b & 0x3F]
    if cot_size == 2:
        out["originator"] = data[3]
    out["common_address"] = int.from_bytes(data[2 + cot_size : hdr], "little")
    size = ELEMENT_SIZE.get(tid)
    body = data[hdr:]
    objs: list[dict[str, Any]] = []
    if size is None:
        out["raw_objects"] = body.hex(" ")
        out["note"] = "type id not decoded here"
        out["objects"] = objs
        return out
    i = 0
    ioa = 0
    for k in range(n):
        if not sq or k == 0:
            if len(body) < i + ioa_size:
                out["note"] = "truncated (check IOA size)"
                break
            ioa = int.from_bytes(body[i : i + ioa_size], "little")
            i += ioa_size
        else:
            ioa += 1
        e = body[i : i + size]
        if len(e) < size:
            out["note"] = "truncated element (check COT/common address/IOA sizes)"
            break
        i += size
        objs.append({"ioa": ioa, **decode_element(tid, e)})
    if i < len(body) and "note" not in out:
        out["note"] = f"{len(body) - i} extra bytes after the objects (check COT/common address/IOA sizes)"
    out["objects"] = objs
    return out


def build_asdu(
    tid: int,
    cot: int,
    common_address: int,
    objects: list[tuple[int, bytes]],
    originator: int = 0,
    negative: bool = False,
    test: bool = False,
    sq: bool = False,
    cot_size: int = 2,
    ca_size: int = 2,
    ioa_size: int = 3,
) -> bytes:
    cot_b = (cot & 0x3F) | (0x40 if negative else 0) | (0x80 if test else 0)
    out = bytearray([tid, (0x80 if sq else 0) | len(objects), cot_b])
    if cot_size == 2:
        out.append(originator & 0xFF)
    out += common_address.to_bytes(ca_size, "little")
    for k, (ioa, elem) in enumerate(objects):
        if not sq or k == 0:
            out += ioa.to_bytes(ioa_size, "little")
        out += elem
    return bytes(out)


def interrogation_asdu(common_address: int, qoi: int = 20, **sizes: Any) -> bytes:
    return build_asdu(100, 6, common_address, [(0, bytes([qoi]))], **sizes)


def counter_interrogation_asdu(common_address: int, qcc: int = 5, **sizes: Any) -> bytes:
    return build_asdu(101, 6, common_address, [(0, bytes([qcc]))], **sizes)


def clock_sync_asdu(common_address: int, dt: datetime | None = None, **sizes: Any) -> bytes:
    return build_asdu(103, 6, common_address, [(0, cp56_encode(dt))], **sizes)


def command_element(kind: str, value: Any, select: bool, qualifier: int = 0) -> tuple[int, bytes]:
    """(type id, element) for single/double commands and set points."""
    se = 0x80 if select else 0
    if kind == "single":
        return 45, bytes([se | (qualifier & 0x1F) << 2 | (1 if value else 0)])
    if kind == "double":
        if isinstance(value, str):
            dcs = {"off": 1, "on": 2}.get(value.lower())
            if dcs is None:
                raise ValueError("double command value must be 'on'/'off' or true/false")
        else:
            dcs = 2 if value else 1
        return 46, bytes([se | (qualifier & 0x1F) << 2 | dcs])
    if kind == "setpoint_normalized":
        v = float(value)
        if not -1.0 <= v < 1.0:
            raise ValueError("normalized set point must be in -1.0 .. +0.99997")
        return 48, struct.pack("<h", int(round(v * 32768))) + bytes([se | (qualifier & 0x7F)])
    if kind == "setpoint_scaled":
        return 49, struct.pack("<h", int(value)) + bytes([se | (qualifier & 0x7F)])
    if kind == "setpoint_float":
        return 50, struct.pack("<f", float(value)) + bytes([se | (qualifier & 0x7F)])
    raise ValueError("kind must be single, double, setpoint_normalized, setpoint_scaled or setpoint_float")


# --------------------------------------------------------------------------- APCI


def apci_u(name: str) -> bytes:
    return bytes([0x68, 4, U_CODES[name], 0, 0, 0])


def apci_s(nr: int) -> bytes:
    return bytes([0x68, 4, 0x01, 0]) + struct.pack("<H", (nr << 1) & 0xFFFF)


def apci_i(ns: int, nr: int, asdu: bytes) -> bytes:
    if len(asdu) > 249:
        raise ValueError("ASDU longer than 249 bytes does not fit in one 104 APDU")
    return bytes([0x68, 4 + len(asdu)]) + struct.pack("<HH", (ns << 1) & 0xFFFF, (nr << 1) & 0xFFFF) + asdu


def parse_apdu(frame: bytes, decode: bool = True, **sizes: Any) -> dict[str, Any]:
    if len(frame) < 6 or frame[0] != 0x68:
        raise Iec104Error(f"not an IEC 104 APDU: {frame[:8].hex(' ')}")
    c1, c2, c3, c4 = frame[2:6]
    if c1 & 1 == 0:
        out: dict[str, Any] = {"format": "I", "ns": (c1 | c2 << 8) >> 1, "nr": (c3 | c4 << 8) >> 1}
        asdu = frame[6 : 2 + frame[1]]
        if decode:
            try:
                out["asdu"] = parse_asdu(asdu, **sizes)
            except Iec104Error as e:
                out["asdu_error"] = str(e)
        else:
            out["asdu_raw"] = asdu
        return out
    if c1 & 3 == 1:
        return {"format": "S", "nr": (c3 | c4 << 8) >> 1}
    return {"format": "U", "function": U_FUNCS.get(c1, f"unknown 0x{c1:02X}")}


def split_apdus(buf: bytearray) -> tuple[list[bytes], list[str]]:
    """Take complete APDUs out of `buf` in place."""
    out: list[bytes] = []
    problems: list[str] = []
    while buf:
        if buf[0] != 0x68:
            j = buf.find(b"\x68")
            problems.append(f"{j if j > 0 else len(buf)} bytes outside APDUs dropped")
            if j < 0:
                buf.clear()
                break
            del buf[:j]
            continue
        if len(buf) < 2:
            break
        ln = buf[1]
        if ln < 4:
            problems.append(f"APDU length {ln} < 4, skipping start byte")
            del buf[:1]
            continue
        if len(buf) < 2 + ln:
            break
        out.append(bytes(buf[: 2 + ln]))
        del buf[: 2 + ln]
    return out, problems


def decode_stream(data: bytes, **sizes: Any) -> dict[str, Any]:
    buf = bytearray(data)
    frames, problems = split_apdus(buf)
    if buf:
        problems.append(f"{len(buf)} bytes at the end are an incomplete APDU")
    out: dict[str, Any] = {"apdus": [{"hex": f.hex(" "), **parse_apdu(f, **sizes)} for f in frames]}
    if problems:
        out["problems"] = problems
    return out


# --------------------------------------------------------------------------- client


class Iec104Client:
    """IEC 104 controlling station over a TCP Connection.

    Keeps send/receive sequence numbers, acknowledges received I-frames with an S-frame
    after `w` frames and at the end of every call, answers TESTFR act, and stops sending
    I-frames when `k` are unacknowledged. ASDUs that arrive outside a request (spontaneous,
    periodic) are kept in `events` for iec104_listen.
    """

    def __init__(self, conn: "Connection", common_address: int = 1, originator: int = 0, k: int = 12, w: int = 8, timeout: float = 5.0):
        self.conn = conn
        self.common_address = common_address
        self.originator = originator
        self.k = k
        self.w = w
        self.timeout = timeout
        self.vs = 0
        self.vr = 0
        self.ack_vs = 0  # oldest unacknowledged send sequence
        self.unacked_rx = 0
        self.started = False
        self._buf = bytearray()
        self._asdus: deque[dict[str, Any]] = deque()
        self._u: deque[str] = deque()
        self.events: deque[dict[str, Any]] = deque(maxlen=5000)
        self.problems: list[str] = []

    def _write(self, frame: bytes) -> None:
        self.conn.write(frame)

    def _pump(self, wait: float) -> None:
        self._buf += self.conn.read(timeout=wait, idle=0.005)
        frames, problems = split_apdus(self._buf)
        self.problems += problems
        for f in frames:
            p = parse_apdu(f)
            if p["format"] == "I":
                if p["ns"] != self.vr:
                    self.problems.append(f"receive sequence N(S)={p['ns']} but expected {self.vr} (frames lost or duplicated)")
                self.vr = (p["ns"] + 1) & 0x7FFF
                self.ack_vs = p["nr"]
                self.unacked_rx += 1
                if "asdu" in p:
                    p["asdu"]["received_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    self._asdus.append(p["asdu"])
                else:
                    self.problems.append(p.get("asdu_error", "undecodable ASDU"))
                if self.unacked_rx >= self.w:
                    self.ack()
            elif p["format"] == "S":
                self.ack_vs = p["nr"]
            else:
                fn = p["function"]
                if fn == "TESTFR act":
                    self._write(apci_u("TESTFR con"))
                elif fn == "STARTDT act":
                    self._write(apci_u("STARTDT con"))  # unusual: we are the client; answer anyway
                else:
                    self._u.append(fn)

    def ack(self) -> None:
        if self.unacked_rx:
            self._write(apci_s(self.vr))
            self.unacked_rx = 0

    def _wait_u(self, name: str, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            while self._u:
                if self._u.popleft() == name:
                    return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._pump(min(remaining, 0.05))

    def u_command(self, act: str, timeout: float | None = None) -> bool:
        con = act.replace("act", "con")
        self._u.clear()
        self._write(apci_u(act))
        return self._wait_u(con, self.timeout if timeout is None else timeout)

    def start(self) -> None:
        self._pump(0)
        if not self.u_command("STARTDT act"):
            raise Iec104Error("no STARTDT con: is this an IEC 104 server on port 2404, and is another client already connected (many RTUs allow one)?")
        self.started = True

    def stop(self) -> bool:
        ok = self.u_command("STOPDT act")
        self.started = False
        return ok

    def send_asdu(self, asdu: bytes) -> None:
        if not self.started:
            self.start()
        unacked = (self.vs - self.ack_vs) & 0x7FFF
        if unacked >= self.k:
            deadline = time.monotonic() + self.timeout
            while (self.vs - self.ack_vs) & 0x7FFF >= self.k and time.monotonic() < deadline:
                self._pump(0.05)
            if (self.vs - self.ack_vs) & 0x7FFF >= self.k:
                raise Iec104Error(f"{self.k} I-frames unacknowledged by the server (k limit); the session is stalled, reconnect")
        self._write(apci_i(self.vs, self.vr, asdu))
        self.unacked_rx = 0  # the I-frame carries our N(R)
        self.vs = (self.vs + 1) & 0x7FFF

    def collect(self, done: Any, timeout: float) -> tuple[list[dict[str, Any]], bool]:
        """Gather ASDUs until done(asdu) is true or timeout. Returns (asdus, finished)."""
        got: list[dict[str, Any]] = []
        deadline = time.monotonic() + timeout
        while True:
            while self._asdus:
                a = self._asdus.popleft()
                got.append(a)
                if done(a):
                    self.ack()
                    return got, True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.ack()
                return got, False
            self._pump(min(remaining, 0.05))

    def _ca(self, ca: int | None) -> int:
        return self.common_address if ca is None else ca

    def interrogation(self, qoi: int = 20, common_address: int | None = None, timeout: float | None = None, counter: bool = False) -> dict[str, Any]:
        ca = self._ca(common_address)
        tid = 101 if counter else 100
        asdu = counter_interrogation_asdu(ca, qoi, originator=self.originator) if counter else interrogation_asdu(ca, qoi, originator=self.originator)
        self._pump(0)
        self._take_events()
        self.send_asdu(asdu)
        state: dict[str, Any] = {"confirmed": None}

        def done(a: dict[str, Any]) -> bool:
            if a["type_id"] == tid and a["cot"] == 7:
                state["confirmed"] = not a["negative"]
                return a["negative"]
            if a["type_id"] == tid and a["cot"] in (44, 45, 46, 47):
                state["confirmed"] = False
                return True
            return a["type_id"] == tid and a["cot"] == 10

        asdus, finished = self.collect(done, self.timeout if timeout is None else timeout)
        if state["confirmed"] is None and not asdus:
            raise Iec104Error(f"no answer to {'counter ' if counter else ''}interrogation (common address {ca}): check common_address and that STARTDT was accepted")
        if state["confirmed"] is False:
            bad = next((a for a in asdus if a["type_id"] == tid), {})
            raise Iec104Error(f"interrogation rejected: {bad.get('cause', 'negative confirmation')} {bad.get('hint', '')}".strip())
        data = [a for a in asdus if a["type_id"] != tid]
        return {"confirmed": bool(state["confirmed"]), "terminated": finished, "asdus": data}

    def _take_events(self) -> None:
        while self._asdus:
            self.events.append(self._asdus.popleft())

    def command(self, ioa: int, kind: str, value: Any, mode: str = "select_execute", qualifier: int = 0, common_address: int | None = None, timeout: float | None = None) -> dict[str, Any]:
        ca = self._ca(common_address)
        timeout = self.timeout if timeout is None else timeout
        steps = []
        self._pump(0)
        self._take_events()
        phases = [True, False] if mode == "select_execute" else [False]
        if mode not in ("select_execute", "direct"):
            raise ValueError("mode must be select_execute or direct")
        for select in phases:
            tid, elem = command_element(kind, value, select, qualifier)
            self.send_asdu(build_asdu(tid, 6, ca, [(ioa, elem)], originator=self.originator))

            def con(a: dict[str, Any], tid: int = tid) -> bool:
                return a["type_id"] == tid and a["cot"] in (7, 44, 45, 46, 47) and (not a["objects"] or a["objects"][0]["ioa"] == ioa)

            asdus, ok = self.collect(con, timeout)
            reply = asdus[-1] if ok else None
            for a in asdus[:-1] if ok else asdus:
                self.events.append(a)
            phase = "select" if select else "execute"
            if not ok:
                raise Iec104Error(f"no activation confirmation to {phase} of IOA {ioa} within {timeout}s")
            if reply["negative"] or reply["cot"] != 7:
                raise Iec104Error(f"{phase} of IOA {ioa} rejected: {reply['cause']}{' (negative confirmation)' if reply['negative'] else ''}. {reply.get('hint', '')}".strip())
            steps.append({"phase": phase, "confirmation": reply})
        # activation termination is optional (sent by many servers after execution)
        asdus, ok = self.collect(lambda a: a["cot"] == 10 and a["type_id"] in (45, 46, 48, 49, 50), min(1.0, timeout))
        for a in asdus[:-1] if ok else asdus:
            self.events.append(a)
        return {"steps": steps, "terminated": ok}

    def clock_sync(self, common_address: int | None = None, timeout: float | None = None) -> dict[str, Any]:
        ca = self._ca(common_address)
        now = datetime.now()
        self._pump(0)
        self._take_events()
        self.send_asdu(clock_sync_asdu(ca, now, originator=self.originator))
        asdus, ok = self.collect(lambda a: a["type_id"] == 103 and a["cot"] in (7, 44, 45, 46, 47), self.timeout if timeout is None else timeout)
        for a in asdus[:-1] if ok else asdus:
            self.events.append(a)
        if not ok:
            raise Iec104Error("no confirmation to clock synchronization")
        reply = asdus[-1]
        if reply["negative"] or reply["cot"] != 7:
            raise Iec104Error(f"clock synchronization rejected: {reply['cause']}")
        return {"sent_time": now.isoformat(timespec="milliseconds"), "confirmation": reply}

    def listen(self, seconds: float) -> list[dict[str, Any]]:
        if not self.started:
            self.start()
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self._pump(min(0.05, max(deadline - time.monotonic(), 0)))
        self._take_events()
        self.ack()
        out = list(self.events)
        self.events.clear()
        return out


def flatten_points(asdus: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per information object: ioa, type, value, quality, time, cause."""
    rows = []
    for a in asdus:
        for o in a.get("objects", []):
            rows.append({"ca": a.get("common_address"), "type": a["type"], "cause": a["cause"], **o})
    return rows
