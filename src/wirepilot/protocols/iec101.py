"""IEC 60870-5-101 unbalanced master over FT1.2 serial frames, plus a small
IEC 60870-5-103 (protection relay) layer on the same link.

FT1.2 frames (IEC 60870-5-1/-2):
    single character    E5                              (positive ACK / no data)
    fixed length        10 C A.. CS 16                  CS = sum(C, A..) mod 256
    variable length     68 L L 68 C A.. ASDU CS 16      L = len(C + A.. + ASDU), CS over the same bytes
The link address field A is 0, 1 or 2 bytes (little endian), fixed per system.

Control field C, primary (PRM = 0x40) frames from the master:
    bit 5 FCB, bit 4 FCV, function: 0 reset of remote link, 1 reset of user process,
    3 user data SEND/CONFIRM, 4 user data SEND/NO REPLY, 9 request status of link,
    10 request user data class 1, 11 request user data class 2
Secondary frames from the outstation: bit 5 ACD (class 1 data waiting), bit 4 DFC,
    function: 0 ACK, 1 NACK, 8 user data, 9 NACK no data, 11 status of link,
    14 link service not functioning, 15 not implemented

The ASDU format is that of IEC 104 with configurable field sizes (cot_size 1 or 2,
ca_size 1 or 2, ioa_size 1, 2 or 3); the decoder is iec104.parse_asdu.

IEC 103 uses the same FT1.2 link (address 1 byte; in 103 function 0 is "reset of
communication unit" and 7 is "reset FCB"), with its own ASDUs: here only general
interrogation (type 7), its termination (type 8), identification (type 5), time-tagged
messages (types 1 and 2) and measurands (types 3 and 9) are decoded. Not tested against a
real relay. FUN/INF numbers outside the "compatible range" are vendor specific.
"""

from __future__ import annotations

import struct
import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .iec104 import COT, build_asdu, clock_sync_asdu, command_element, interrogation_asdu, parse_asdu

if TYPE_CHECKING:
    from ..connection import Connection


class Iec101Error(ProtocolError):
    pass


PRM = 0x40
FCB = 0x20
FCV = 0x10
ACD = 0x20
DFC = 0x10

PRIMARY_101 = {0: "reset of remote link", 1: "reset of user process", 2: "test function for link", 3: "user data SEND/CONFIRM", 4: "user data SEND/NO REPLY", 8: "request for access demand", 9: "request status of link", 10: "request user data class 1", 11: "request user data class 2"}
PRIMARY_103 = {0: "reset of communication unit", 3: "user data SEND/CONFIRM", 4: "user data SEND/NO REPLY", 7: "reset frame count bit", 9: "request status of link", 10: "request user data class 1", 11: "request user data class 2"}
SECONDARY = {0: "ACK", 1: "NACK (message not accepted, link busy)", 8: "user data", 9: "NACK (requested data not available)", 11: "status of link", 14: "link service not functioning", 15: "link service not implemented"}


def checksum(data: bytes) -> int:
    return sum(data) & 0xFF


def fixed_frame(control: int, address: int, addr_size: int = 1) -> bytes:
    body = bytes([control]) + address.to_bytes(addr_size, "little")
    return b"\x10" + body + bytes([checksum(body), 0x16])


def variable_frame(control: int, address: int, asdu: bytes, addr_size: int = 1) -> bytes:
    body = bytes([control]) + address.to_bytes(addr_size, "little") + asdu
    if len(body) > 255:
        raise ValueError("FT1.2 variable frame user data longer than 255 bytes")
    return bytes([0x68, len(body), len(body), 0x68]) + body + bytes([checksum(body), 0x16])


def frame_length(buf: bytes, addr_size: int = 1) -> int | None:
    """Length of the frame starting at buf[0], or None if not known yet / not a frame start."""
    if not buf:
        return None
    if buf[0] == 0xE5:
        return 1
    if buf[0] == 0x10:
        return 4 + addr_size
    if buf[0] == 0x68:
        if len(buf) < 4:
            return None
        if buf[1] != buf[2] or buf[3] != 0x68:
            return None
        return buf[1] + 6
    return None


def parse_frame(frame: bytes, addr_size: int = 1) -> dict[str, Any]:
    """Decode one FT1.2 frame (checksum and end byte checked). Returns control fields
    and the raw ASDU (bytes) for variable frames."""
    if frame[:1] == b"\xe5":
        return {"kind": "single_char_ack"}
    if frame[:1] == b"\x10":
        n = 4 + addr_size
        if len(frame) < n:
            raise Iec101Error("fixed frame truncated")
        body = frame[1 : 2 + addr_size]
        if frame[n - 1] != 0x16:
            raise Iec101Error(f"fixed frame does not end with 16: {frame.hex(' ')} (check link address size)")
        if checksum(body) != frame[n - 2]:
            raise Iec101Error(f"bad checksum in fixed frame {frame.hex(' ')}")
        out = _control(body[0])
        out.update({"kind": "fixed", "address": int.from_bytes(body[1:], "little")})
        return out
    if frame[:1] == b"\x68":
        if len(frame) < 6 or frame[1] != frame[2] or frame[3] != 0x68:
            raise Iec101Error(f"bad variable frame header {frame[:4].hex(' ')}")
        ln = frame[1]
        if len(frame) < ln + 6:
            raise Iec101Error("variable frame truncated")
        body = frame[4 : 4 + ln]
        if frame[4 + ln + 1] != 0x16:
            raise Iec101Error("variable frame does not end with 16")
        if checksum(body) != frame[4 + ln]:
            raise Iec101Error(f"bad checksum in variable frame {frame[: 6 + ln].hex(' ')}")
        out = _control(body[0])
        out.update({"kind": "variable", "address": int.from_bytes(body[1 : 1 + addr_size], "little"), "asdu": body[1 + addr_size :]})
        return out
    raise Iec101Error(f"not an FT1.2 frame: {frame[:6].hex(' ')}")


def _control(c: int, profile: str = "101") -> dict[str, Any]:
    prm = bool(c & PRM)
    fc = c & 0x0F
    out: dict[str, Any] = {"control": f"0x{c:02X}", "prm": prm, "function_code": fc}
    if prm:
        names = PRIMARY_103 if profile == "103" else PRIMARY_101
        out["function"] = names.get(fc, f"function {fc}")
        if c & FCV:
            out["fcb"] = int(bool(c & FCB))
        if c & 0x80:
            out["dir"] = 1  # balanced mode only
    else:
        out["function"] = SECONDARY.get(fc, f"function {fc}")
        out["acd"] = bool(c & ACD)
        out["dfc"] = bool(c & DFC)
    return out


def split_frames(buf: bytearray, addr_size: int = 1) -> tuple[list[bytes], list[str]]:
    out: list[bytes] = []
    problems: list[str] = []
    while buf:
        n = frame_length(bytes(buf[:4]), addr_size)
        if n is None:
            if buf[0] == 0x68 and len(buf) < 4:
                break
            problems.append(f"byte 0x{buf[0]:02X} outside a frame dropped")
            del buf[:1]
            continue
        if len(buf) < n:
            break
        out.append(bytes(buf[:n]))
        del buf[:n]
    return out, problems


def decode_stream(data: bytes, addr_size: int = 1, cot_size: int = 1, ca_size: int = 1, ioa_size: int = 2, profile: str = "101") -> dict[str, Any]:
    buf = bytearray(data)
    frames, problems = split_frames(buf, addr_size)
    if buf:
        problems.append(f"{len(buf)} bytes at the end are an incomplete frame")
    out_frames = []
    for f in frames:
        item: dict[str, Any] = {"hex": f.hex(" ")}
        try:
            p = parse_frame(f, addr_size)
            if "control" in p:
                p.update(_control(int(p["control"], 16), profile))
            asdu = p.pop("asdu", None)
            item.update(p)
            if asdu:
                try:
                    item["asdu"] = parse_asdu_103(asdu) if profile == "103" else parse_asdu(asdu, cot_size, ca_size, ioa_size)
                except ProtocolError as e:
                    item["asdu_error"] = str(e)
        except Iec101Error as e:
            item["error"] = str(e)
        out_frames.append(item)
    res: dict[str, Any] = {"frames": out_frames}
    if problems:
        res["problems"] = problems
    return res


# --------------------------------------------------------------------------- master


class Iec101Master:
    """Unbalanced FT1.2 master (101 or 103 profile) over a serial Connection."""

    def __init__(
        self,
        conn: "Connection",
        link_address: int = 1,
        addr_size: int = 1,
        cot_size: int = 1,
        ca_size: int = 1,
        ioa_size: int = 2,
        common_address: int | None = None,
        timeout: float = 1.0,
        profile: str = "101",
    ):
        self.conn = conn
        self.link_address = link_address
        self.addr_size = addr_size
        self.cot_size = cot_size
        self.ca_size = ca_size
        self.ioa_size = ioa_size
        self.common_address = link_address if common_address is None else common_address
        self.timeout = timeout
        self.profile = profile
        self.fcb = False
        self.trace: list[dict[str, str]] = []
        self.acd = False

    @property
    def sizes(self) -> dict[str, int]:
        return {"cot_size": self.cot_size, "ca_size": self.ca_size, "ioa_size": self.ioa_size}

    def _complete(self, buf: bytes) -> bool:
        n = frame_length(buf[:4], self.addr_size)
        return n is not None and len(buf) >= n

    def transact(self, frame: bytes, expect: bool = True) -> dict[str, Any] | None:
        r = self.conn.transact(frame, timeout=self.timeout, complete=self._complete, idle=0.05)
        rx = r["rx"]
        self.trace.append({"tx": frame.hex(" "), "rx": rx.hex(" ")})
        if not expect:
            return None
        if not rx:
            raise Iec101Error(
                f"no reply from link address {self.link_address} within {self.timeout}s: check baud rate and parity "
                "(101/103 normally use 8E1), the link address and its size, and RS-232/485 wiring"
            )
        n = frame_length(rx[:4], self.addr_size)
        if n is None:
            raise Iec101Error(f"reply is not an FT1.2 frame: {rx[:16].hex(' ')} (wrong baud/parity, or link address size)")
        p = parse_frame(rx[:n], self.addr_size)
        if p["kind"] != "single_char_ack" and p.get("prm"):
            raise Iec101Error(f"reply is a primary frame ({p['function']}): another master on the line, or balanced mode")
        if p["kind"] != "single_char_ack" and p["address"] != self.link_address:
            raise Iec101Error(f"reply from link address {p['address']}, expected {self.link_address}")
        self.acd = bool(p.get("acd"))
        return p

    def _fixed(self, fc: int, fcv: bool) -> dict[str, Any] | None:
        c = PRM | fc
        if fcv:
            self.fcb = not self.fcb
            c |= FCV | (FCB if self.fcb else 0)
        return self.transact(fixed_frame(c, self.link_address, self.addr_size))

    def request_status(self) -> dict[str, Any]:
        return self._fixed(9, False) or {}

    def reset_link(self) -> dict[str, Any]:
        """101: reset of remote link (function 0). 103: reset of communication unit (also 0)."""
        p = self._fixed(0, False) or {}
        self.fcb = False  # the first FCV frame after reset carries FCB = 1
        if p.get("kind") == "fixed" and p.get("function_code") not in (0,):
            raise Iec101Error(f"reset answered with {p.get('function')}")
        return p

    def poll(self, klass: int = 2) -> dict[str, Any]:
        """Request class 1 or 2 data; returns the reply with the decoded ASDU if there was one."""
        if klass not in (1, 2):
            raise ValueError("class must be 1 or 2")
        p = self._fixed(10 if klass == 1 else 11, True) or {}
        return self._decode(p)

    def _decode(self, p: dict[str, Any]) -> dict[str, Any]:
        asdu = p.pop("asdu", None)
        if asdu:
            try:
                p["asdu"] = parse_asdu_103(asdu) if self.profile == "103" else parse_asdu(asdu, **self.sizes)
            except ProtocolError as e:
                p["asdu_error"] = str(e)
                p["asdu_raw"] = asdu.hex(" ")
        return p

    def send_confirmed(self, asdu: bytes) -> dict[str, Any]:
        self.fcb = not self.fcb
        c = PRM | FCV | (FCB if self.fcb else 0) | 3
        p = self.transact(variable_frame(c, self.link_address, asdu, self.addr_size)) or {}
        if p.get("kind") == "fixed" and p.get("function_code") != 0:
            raise Iec101Error(f"user data not accepted: {p.get('function')}")
        return p

    def init_link(self, polls: int = 5) -> dict[str, Any]:
        status = self.request_status()
        reset = self.reset_link()
        events = []
        for _ in range(polls):
            if not self.acd:
                break
            r = self.poll(1)
            if "asdu" in r:
                events.append(r["asdu"])
        return {"status": status, "reset": reset, "class1_after_reset": events}

    def collect(self, done: Any, timeout: float, max_polls: int = 200) -> tuple[list[dict[str, Any]], bool]:
        """Poll class 1 while ACD is set (otherwise class 2) until done(asdu) or timeout."""
        out: list[dict[str, Any]] = []
        deadline = time.monotonic() + timeout
        polls = 0
        while time.monotonic() < deadline and polls < max_polls:
            polls += 1
            r = self.poll(1 if self.acd or polls == 1 else 2)
            a = r.get("asdu")
            if a:
                out.append(a)
                if done(a):
                    return out, True
            elif not self.acd:
                time.sleep(0.05)
        return out, False

    def interrogation(self, qoi: int = 20, timeout: float = 10.0) -> dict[str, Any]:
        if self.profile == "103":
            return self.interrogation_103(timeout=timeout)
        self.send_confirmed(interrogation_asdu(self.common_address, qoi, **_asdu_sizes(self)))
        state = {"confirmed": None}

        def done(a: dict[str, Any]) -> bool:
            if a.get("type_id") == 100 and a["cot"] == 7:
                state["confirmed"] = not a["negative"]
                return a["negative"]
            return a.get("type_id") == 100 and a["cot"] in (10, 44, 45, 46, 47)

        asdus, finished = self.collect(done, timeout)
        neg = [a for a in asdus if a.get("type_id") == 100 and (a["negative"] or a["cot"] in (44, 45, 46, 47))]
        if neg:
            raise Iec101Error(f"interrogation rejected: {neg[0]['cause']} {neg[0].get('hint', '')}".strip())
        return {"confirmed": state["confirmed"], "terminated": finished, "asdus": [a for a in asdus if a.get("type_id") != 100]}

    def clock_sync(self, timeout: float = 5.0) -> dict[str, Any]:
        self.send_confirmed(clock_sync_asdu(self.common_address, **_asdu_sizes(self)))
        asdus, ok = self.collect(lambda a: a.get("type_id") == 103 and a["cot"] in (7, 44, 45, 46, 47), timeout)
        return {"confirmed": ok and not asdus[-1]["negative"] and asdus[-1]["cot"] == 7, "asdus": asdus}

    def command(self, ioa: int, kind: str, value: Any, mode: str = "select_execute", qualifier: int = 0, timeout: float = 5.0) -> dict[str, Any]:
        steps = []
        for select in [True, False] if mode == "select_execute" else [False]:
            tid, elem = command_element(kind, value, select, qualifier)
            self.send_confirmed(build_asdu(tid, 6, self.common_address, [(ioa, elem)], **_asdu_sizes(self)))
            asdus, ok = self.collect(lambda a, tid=tid: a.get("type_id") == tid and a["cot"] in (7, 44, 45, 46, 47), timeout)
            phase = "select" if select else "execute"
            if not ok:
                raise Iec101Error(f"no activation confirmation to {phase} of IOA {ioa}")
            rep = asdus[-1]
            if rep["negative"] or rep["cot"] != 7:
                raise Iec101Error(f"{phase} of IOA {ioa} rejected: {rep['cause']}")
            steps.append({"phase": phase, "confirmation": rep})
        return {"steps": steps}

    # ------------------------------------------------------------ IEC 103
    def interrogation_103(self, scan: int = 1, timeout: float = 10.0) -> dict[str, Any]:
        self.send_confirmed(gi_asdu_103(self.common_address, scan))
        asdus, finished = self.collect(lambda a: a.get("type_id") == 8, timeout)
        return {"terminated": finished, "asdus": asdus}


def _asdu_sizes(m: Iec101Master) -> dict[str, int]:
    return {"cot_size": m.cot_size, "ca_size": m.ca_size, "ioa_size": m.ioa_size}


# --------------------------------------------------------------------------- IEC 103 ASDUs

TYPES_103 = {
    1: "time-tagged message",
    2: "time-tagged message with relative time",
    3: "measurands I",
    4: "time-tagged measurands with relative time",
    5: "identification",
    6: "time synchronization",
    7: "general interrogation",
    8: "general interrogation termination",
    9: "measurands II",
    10: "generic data",
    11: "generic identification",
    20: "general command",
    23: "list of recorded disturbances",
}
COT_103 = {
    1: "spontaneous",
    2: "cyclic",
    3: "reset frame count bit",
    4: "reset communication unit",
    5: "start/restart",
    6: "power on",
    7: "test mode",
    8: "time synchronization",
    9: "general interrogation",
    10: "termination of general interrogation",
    11: "local operation",
    12: "remote operation",
    20: "positive acknowledgement of command",
    21: "negative acknowledgement of command",
    31: "transmission of disturbance data",
    40: "positive acknowledgement of generic write",
    41: "negative acknowledgement of generic write",
    42: "valid data response to generic read",
    43: "invalid data response to generic read",
    44: "generic write confirmation",
}


def cp32_decode(b: bytes) -> dict[str, Any]:
    ms = b[0] | b[1] << 8
    return {"time": f"{b[3] & 0x1F:02d}:{b[2] & 0x3F:02d}:{ms // 1000:02d}.{ms % 1000:03d}", "time_invalid": bool(b[2] & 0x80), "summer_time": bool(b[3] & 0x80)}


def gi_asdu_103(common_address: int, scan: int = 1) -> bytes:
    """Type 7 general interrogation: TYP VSQ COT CA FUN=255 INF=0 SCN."""
    return bytes([7, 0x81, 9, common_address & 0xFF, 255, 0, scan & 0xFF])


def parse_asdu_103(data: bytes) -> dict[str, Any]:
    if len(data) < 6:
        raise Iec101Error(f"IEC 103 ASDU too short: {data.hex(' ')}")
    tid, vsq, cot, ca, fun, inf = data[:6]
    out: dict[str, Any] = {
        "type_id": tid,
        "type": TYPES_103.get(tid, f"type {tid}"),
        "count": vsq & 0x7F,
        "cot": cot,
        "cause": COT_103.get(cot, f"cause {cot}"),
        "common_address": ca,
        "fun": fun,
        "inf": inf,
    }
    b = data[6:]
    try:
        if tid == 1 and len(b) >= 6:
            out.update({"value": {0: "not used", 1: "off", 2: "on", 3: "not used"}[b[0] & 3], **cp32_decode(b[1:5]), "sin": b[5]})
        elif tid == 2 and len(b) >= 10:
            ret, fan = struct.unpack("<HH", b[1:5])
            out.update({"value": {0: "not used", 1: "off", 2: "on", 3: "not used"}[b[0] & 3], "relative_ms": ret, "fault_number": fan, **cp32_decode(b[5:9]), "sin": b[9]})
        elif tid == 5 and len(b) >= 13:
            out.update({"compatibility_level": b[0], "ascii": b[1:9].decode("latin-1").strip(), "software_id": b[9:13].hex(" ")})
        elif tid == 8 and len(b) >= 1:
            out["scan_number"] = b[0]
        elif tid in (3, 9):
            vals = []
            for k in range(0, len(b) - 1, 2):
                raw = struct.unpack("<H", b[k : k + 2])[0]
                m = raw >> 3
                if m & 0x1000:
                    m -= 0x2000
                vals.append({"fraction_of_full_scale": round(m / 4096, 5), "overflow": bool(raw & 1), "error": bool(raw & 2)})
            out["measurands"] = vals
            out["note"] = "fraction relative to 1.2 or 2.4 times the rated value, depending on the measurand (see the relay manual)"
        elif tid == 6 and len(b) >= 7:
            from .iec104 import cp56_decode

            out.update(cp56_decode(b[:7]))
        else:
            out["raw"] = b.hex(" ")
    except (IndexError, struct.error, KeyError):
        out["raw"] = b.hex(" ")
        out["note"] = "could not decode the information elements"
    return out


__all__ = ["Iec101Master", "Iec101Error", "fixed_frame", "variable_frame", "parse_frame", "decode_stream", "parse_asdu_103", "gi_asdu_103", "COT"]
