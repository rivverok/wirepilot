"""Siemens PPI (S7-200 point-to-point interface), read-only master.

PPI is PROFIBUS FDL on RS-485 at 9600 8E1 (also 19200 / 187500). Frames:
  SD1  10 DA SA FC FCS 16                    fixed length, no data
  SD2  68 LE LEr 68 DA SA FC data FCS 16     variable length; LE = 3 + len(data)
  SD4  DC DA SA                              token
  SC   E5                                    short acknowledgement
FCS = (DA + SA + FC + data) mod 256.

A read follows libnodave's PPI exchange (nodave.c, _daveExchangePPI / _daveGetResponsePPI):
  1. master sends SD2 with FC 0x6C (SRD) carrying the S7 job PDU (no DSAP/SSAP):
       68 1B 1B 68 02 00 6C 32 01 00 00 00 00 00 0E 00 00 04 01 12 0A 10 02 ... FCS 16
  2. PLC answers E5.
  3. master polls with SD1 FC 0x5C:  10 02 00 5C 5E 16  (FC alternates 0x7C / 0x5C while
     the PLC keeps answering E5: response not ready yet).
  4. PLC answers SD2 (FC 0x08) with the S7 ack-data PDU.
S7 read-var item: 12 0A 10 <transport size 02 = BYTE> <count> <DB number> <area> <bit address(3)>.
S7-200 areas: V memory = DB 1 in area 0x84, I 0x81, Q 0x82, M 0x83, SM 0x05 (libnodave
daveSysFlags), AI 0x06, AQ 0x07.

Limits of this implementation: it is a single master. It does not take part in token
passing, so with another master on the bus (HMI, TD 200, a second PC) its frames can
collide; disconnect other masters or expect retries. Default addresses: PLC 2, PC 0.
Writes are deliberately not implemented. Not yet exercised against a real S7-200.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .serial_exchange import exchange, line_settings

if TYPE_CHECKING:
    from ..connection import Connection

SD1, SD2, SD4, SC, ED = 0x10, 0x68, 0xDC, 0xE5, 0x16
FC_SRD = 0x6C
FC_POLL = (0x5C, 0x7C)
FC_FDL_STATUS = 0x49
DEFAULT_LINE = "9600 8E1"

#: area -> (S7 area code, DB number)
AREAS = {"V": (0x84, 1), "VB": (0x84, 1), "I": (0x81, 0), "E": (0x81, 0), "Q": (0x82, 0), "A": (0x82, 0), "M": (0x83, 0), "SM": (0x05, 0), "AI": (0x06, 0), "AQ": (0x07, 0)}

#: S7 data item return codes
ITEM_RC = {
    0xFF: "success",
    0x01: "hardware fault",
    0x03: "object access not allowed",
    0x05: "address out of range",
    0x06: "data type not supported",
    0x07: "data type inconsistent",
    0x0A: "object does not exist",
}


class PPIError(ProtocolError):
    pass


def fcs(data: bytes) -> int:
    return sum(data) & 0xFF


def sd1(da: int, sa: int, fc: int) -> bytes:
    body = bytes([da, sa, fc])
    return bytes([SD1]) + body + bytes([fcs(body), ED])


def sd2(da: int, sa: int, fc: int, data: bytes) -> bytes:
    body = bytes([da, sa, fc]) + data
    le = len(body)
    if le > 249:
        raise ValueError("SD2 frame too long")
    return bytes([SD2, le, le, SD2]) + body + bytes([fcs(body), ED])


def s7_read_pdu(area: str, offset: int, length: int, pdu_ref: int = 0) -> bytes:
    try:
        code, db = AREAS[area.upper()]
    except KeyError:
        raise ValueError(f"PPI area must be one of {', '.join(AREAS)}") from None
    params = bytes([0x04, 0x01, 0x12, 0x0A, 0x10, 0x02]) + struct.pack(">HHB", length, db, code) + (offset * 8).to_bytes(3, "big")
    return struct.pack(">BBHHHH", 0x32, 0x01, 0, pdu_ref, len(params), 0) + params


def parse_frame(buf: bytes) -> dict[str, Any] | None:
    """Parse one frame at the start of buf. None if incomplete. Raises on a bad frame."""
    if not buf:
        return None
    t = buf[0]
    if t == SC:
        return {"type": "SC", "len": 1}
    if t == SD1:
        if len(buf) < 6:
            return None
        if buf[5] != ED or fcs(buf[1:4]) != buf[4]:
            raise PPIError(f"bad SD1 frame {buf[:6].hex(' ')}")
        return {"type": "SD1", "da": buf[1], "sa": buf[2], "fc": buf[3], "len": 6}
    if t == SD2:
        if len(buf) < 4:
            return None
        le = buf[1]
        if buf[2] != le or buf[3] != SD2:
            raise PPIError(f"bad SD2 header {buf[:4].hex(' ')}")
        n = le + 6
        if len(buf) < n:
            return None
        body = buf[4 : 4 + le]
        if fcs(body) != buf[4 + le] or buf[n - 1] != ED:
            raise PPIError(f"bad SD2 FCS/end in {buf[:n].hex(' ')}")
        return {"type": "SD2", "da": body[0], "sa": body[1], "fc": body[2], "data": body[3:], "len": n}
    if t == SD4:
        if len(buf) < 3:
            return None
        return {"type": "SD4", "da": buf[1], "sa": buf[2], "len": 3}
    raise PPIError(f"unexpected start byte 0x{t:02X}: wrong baud/parity (PPI is {DEFAULT_LINE}) or noise")


def _complete(buf: bytes) -> bool:
    try:
        return parse_frame(buf) is not None
    except PPIError:
        return True


def parse_read_response(pdu: bytes) -> bytes:
    if len(pdu) < 12 or pdu[0] != 0x32:
        raise PPIError(f"not an S7 PDU: {pdu.hex(' ')}")
    rosctr = pdu[1]
    plen, dlen = struct.unpack(">HH", pdu[6:10])
    if rosctr not in (2, 3):
        raise PPIError(f"S7 PDU type {rosctr} is not an ack")
    err_class, err_code = pdu[10], pdu[11]
    if err_class or err_code:
        raise PPIError(f"S7 error class 0x{err_class:02X} code 0x{err_code:02X}")
    params = pdu[12 : 12 + plen]
    data = pdu[12 + plen : 12 + plen + dlen]
    if len(params) < 2 or params[0] != 0x04:
        raise PPIError(f"S7 response is not a read-var ack: {params.hex(' ')}")
    if len(data) < 4:
        raise PPIError("S7 read response has no data item")
    rc, ts = data[0], data[1]
    n = struct.unpack(">H", data[2:4])[0]
    if rc != 0xFF:
        raise PPIError(f"S7 item error 0x{rc:02X} {ITEM_RC.get(rc, '')}: check the area and address exist on this CPU")
    nbytes = (n + 7) // 8 if ts in (0x03, 0x04, 0x05) else n
    return data[4 : 4 + nbytes]


class PPIClient:
    def __init__(self, conn: "Connection", plc: int = 2, local: int = 0, timeout: float = 1.0, polls: int = 20):
        if not (0 <= plc <= 126 and 0 <= local <= 126):
            raise ValueError("PPI addresses are 0-126")
        self.c, self.plc, self.local, self.timeout, self.polls = conn, plc, local, timeout, polls

    def _hint(self) -> str:
        return (
            f"Check: line settings (now {line_settings(self.c)}, S7-200 default {DEFAULT_LINE}), PLC address (default 2), "
            "RS-485 wiring on the 9-pin port (pin 3 = B / D+, pin 8 = A / D-, pin 5 = ground), "
            "the port is in PPI mode (not Freeport from the user program), and no other master on the bus."
        )

    def _x(self, frame: bytes) -> dict[str, Any]:
        raw = exchange(self.c, frame, complete=_complete, timeout=self.timeout)
        if not raw:
            raise PPIError(f"no reply from PPI station {self.plc}. " + self._hint())
        f = parse_frame(raw)
        if f is None:
            raise PPIError(f"incomplete PPI reply {raw.hex(' ')}")
        return f

    def read(self, area: str, offset: int, length: int) -> bytes:
        if not 1 <= length <= 200:
            raise ValueError("read 1-200 bytes per request (S7-200 PDU limit)")
        f = self._x(sd2(self.plc, self.local, FC_SRD, s7_read_pdu(area, offset, length)))
        if f["type"] != "SC":
            raise PPIError(f"PLC answered the request with {f['type']} instead of E5")
        for i in range(self.polls):
            fc = FC_POLL[0] if i == 0 else FC_POLL[i % 2]
            r = self._x(sd1(self.plc, self.local, fc))
            if r["type"] == "SC":
                continue  # not ready yet
            if r["type"] == "SD2":
                if r["sa"] != self.plc:
                    raise PPIError(f"response from station {r['sa']}, expected {self.plc}")
                return parse_read_response(r["data"])
            raise PPIError(f"unexpected {r['type']} frame while polling for the response")
        raise PPIError(f"PLC kept answering E5 to {self.polls} polls: response never became ready")

    def probe(self, address: int, timeout: float = 0.2) -> dict[str, Any] | None:
        """FDL status request (SD1 FC 0x49). Returns the station type or None if silent."""
        raw = exchange(self.c, sd1(address, self.local, FC_FDL_STATUS), complete=_complete, timeout=timeout)
        if not raw:
            return None
        try:
            f = parse_frame(raw)
        except PPIError as e:
            return {"address": address, "reply": raw.hex(" "), "error": str(e)}
        if f is None:
            return {"address": address, "reply": raw.hex(" "), "error": "incomplete"}
        out: dict[str, Any] = {"address": address, "reply": raw.hex(" "), "frame": f["type"]}
        if f["type"] == "SD1":
            st = (f["fc"] >> 4) & 0x03
            out["station_type"] = {0: "slave", 1: "master not ready", 2: "master ready for token ring", 3: "master in token ring"}[st]
        return out
