"""LIN (Local Interconnect Network) 1.3 / 2.x through a UART and a LIN transceiver.

Hardware: a USB-serial UART plus a LIN transceiver (TJA1020/1021/1027, MCP2003/2004) with
the 12 V LIN supply, or a USB-LIN adapter that presents a plain serial port and passes
bytes and breaks through. Adapters with their own command protocol (most commercial
USB-LIN interfaces) are not covered. The LIN wire is single-wire, so the UART reads back
everything on the bus, including our own header; this module uses that.

Frame (LIN 2.2A specification, section 2):
  header:   BREAK (>= 13 bit times dominant) + break delimiter (>= 1 bit recessive)
            + SYNC 0x55 + PROTECTED IDENTIFIER (6-bit id + parity P0, P1)
  response: 1..8 data bytes + checksum (sent by the master or one slave)
  P0 = id0 ^ id1 ^ id2 ^ id4,  P1 = not(id1 ^ id3 ^ id4 ^ id5)
  checksum: inverted 8-bit sum with carry wrap-around. Classic (LIN 1.x) over the data
  only; enhanced (LIN 2.x) over the protected id + data. Diagnostic frames 0x3C (master
  request) and 0x3D (slave response) always use the classic checksum.
  LIN 1.x data length from the id: 0-31 -> 2 bytes, 32-47 -> 4, 48-63 -> 8.

Baud rate is 1000-20000 (19200, 10417 and 9600 are common), 8N1.

Break timing: pyserial's break is set/cleared by driver calls, so on USB adapters it
lasts ~1 ms or more instead of 13 bit times (0.68 ms at 19200). Slaves accept a long
break, but the header-length limit (1.4 x nominal) can then be exceeded and strict slaves
may not answer. break_method="baud" instead sends 0x00 at baud x 9/13 (9 low bits =
13 nominal bit times, stop bit = delimiter); switching baud is a USB request too.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .serial_break import baud_break, send_break

if TYPE_CHECKING:
    from ..connection import Connection

SYNC = 0x55
DIAG_REQUEST, DIAG_RESPONSE = 0x3C, 0x3D

#: ISO 17987 / LIN 2.x diagnostic service ids used in 0x3C/0x3D frames.
DIAG_SERVICES = {0xB0: "AssignNAD", 0xB1: "AssignFrameIdentifier", 0xB2: "ReadByIdentifier", 0xB3: "ConditionalChangeNAD", 0xB4: "DataDump", 0xB5: "AssignNAD via SNPD", 0xB6: "SaveConfiguration", 0xB7: "AssignFrameIdentifierRange", 0x22: "ReadDataByIdentifier (UDS)", 0x2E: "WriteDataByIdentifier (UDS)", 0x10: "DiagnosticSessionControl (UDS)", 0x11: "ECUReset (UDS)"}
NEGATIVE_RESPONSE = 0x7F


class LinError(ProtocolError):
    pass


def protected_id(frame_id: int) -> int:
    if not 0 <= frame_id <= 0x3F:
        raise ValueError("LIN frame id must be 0-63 (0x00-0x3F)")
    b = [(frame_id >> i) & 1 for i in range(6)]
    p0 = b[0] ^ b[1] ^ b[2] ^ b[4]
    p1 = 1 - (b[1] ^ b[3] ^ b[4] ^ b[5])
    return frame_id | (p0 << 6) | (p1 << 7)


def id_from_pid(pid: int) -> int | None:
    """Frame id if the parity bits are right, else None."""
    fid = pid & 0x3F
    return fid if protected_id(fid) == pid else None


def checksum(data: bytes, pid: int | None = None, enhanced: bool = True) -> int:
    s = pid if (enhanced and pid is not None and (pid & 0x3F) not in (DIAG_REQUEST, DIAG_RESPONSE)) else 0
    for b in data:
        s += b
        if s > 0xFF:
            s -= 0xFF
    return (~s) & 0xFF


def lin1_length(frame_id: int) -> int:
    return 2 if frame_id < 32 else (4 if frame_id < 48 else 8)


def build_header(frame_id: int) -> bytes:
    """SYNC + PID (the break is sent separately)."""
    return bytes([SYNC, protected_id(frame_id)])


def build_response(frame_id: int, data: bytes, enhanced: bool = True) -> bytes:
    if not 1 <= len(data) <= 8:
        raise ValueError("LIN data is 1-8 bytes")
    return bytes(data) + bytes([checksum(data, protected_id(frame_id), enhanced)])


def decode_frame(pid: int, payload: bytes) -> dict[str, Any]:
    """Decode a response (data + checksum) for a protected id."""
    fid = id_from_pid(pid)
    out: dict[str, Any] = {"pid": f"0x{pid:02X}", "id": f"0x{pid & 0x3F:02X}", "parity_ok": fid is not None}
    if len(payload) < 2:
        out["data"] = payload.hex(" ")
        out["note"] = "no response (header only)" if not payload else "response too short"
        return out
    data, cs = payload[:-1], payload[-1]
    out["data"] = data.hex(" ")
    out["checksum"] = f"0x{cs:02X}"
    classic = checksum(data, pid, enhanced=False)
    enhanced = checksum(data, pid, enhanced=True)
    if cs == enhanced and (pid & 0x3F) not in (DIAG_REQUEST, DIAG_RESPONSE):
        out["checksum_model"] = "enhanced (LIN 2.x)"
    elif cs == classic:
        out["checksum_model"] = "classic (LIN 1.x or diagnostic)"
    else:
        out["checksum_model"] = None
        out["checksum_error"] = f"neither classic 0x{classic:02X} nor enhanced 0x{enhanced:02X}"
    if (pid & 0x3F) in (DIAG_REQUEST, DIAG_RESPONSE) and len(data) == 8:
        out["diagnostic"] = decode_diag(data, request=(pid & 0x3F) == DIAG_REQUEST)
    return out


def decode_diag(data: bytes, request: bool) -> dict[str, Any]:
    """Single-frame transport layer PDU: NAD, PCI, SID/RSID, data (ISO 17987-2)."""
    nad, pci = data[0], data[1]
    out: dict[str, Any] = {"nad": f"0x{nad:02X}", "pci": f"0x{pci:02X}"}
    ftype = pci >> 4
    if ftype == 0:  # single frame
        n = pci & 0x0F
        sid = data[2]
        body = data[3 : 2 + n]
        if request:
            out.update(service=DIAG_SERVICES.get(sid, f"0x{sid:02X}"), sid=f"0x{sid:02X}", data=body.hex(" "))
        elif sid == NEGATIVE_RESPONSE:
            out.update(negative_response=True, rejected_sid=f"0x{body[0]:02X}" if body else None, nrc=f"0x{body[1]:02X}" if len(body) > 1 else None)
        else:
            out.update(rsid=f"0x{sid:02X}", service=DIAG_SERVICES.get(sid - 0x40, f"0x{sid - 0x40:02X}") + " positive response", data=body.hex(" "))
    elif ftype == 1:
        out.update(frame="first frame", length=((pci & 0x0F) << 8) | data[2])
    elif ftype == 2:
        out.update(frame="consecutive frame", sequence=pci & 0x0F)
    return out


def find_frames(buf: bytes) -> list[dict[str, Any]]:
    """Sniffer: split a captured byte stream into LIN frames.

    A break normally arrives as a 0x00 byte (with a framing error). Headers are 0x00 0x55 PID
    with valid parity; the response is the bytes up to the next header. When the next header
    is missing, LIN 1.x lengths and checksum matching are used to find the end."""
    heads = [i for i in range(len(buf) - 2) if buf[i] == 0x00 and buf[i + 1] == SYNC and id_from_pid(buf[i + 2]) is not None]
    frames = []
    for k, h in enumerate(heads):
        pid = buf[h + 2]
        end = heads[k + 1] if k + 1 < len(heads) else len(buf)
        payload = buf[h + 3 : end]
        if len(payload) > 9:
            # pick the longest prefix (2..9 bytes) whose last byte is a valid checksum
            for n in range(9, 1, -1):
                d, cs = payload[: n - 1], payload[n - 1]
                if cs in (checksum(d, pid, False), checksum(d, pid, True)):
                    payload = payload[:n]
                    break
            else:
                payload = payload[: lin1_length(pid & 0x3F) + 1]
        f = decode_frame(pid, payload)
        f["offset"] = h
        frames.append(f)
    return frames


class LinMaster:
    def __init__(self, conn: "Connection", baudrate: int | None = None, break_method: str = "condition"):
        self.conn = conn
        if break_method not in ("condition", "control", "baud"):
            raise ValueError("break_method must be condition, control or baud")
        self.break_method = break_method
        desc = conn.transport.describe()
        self.baud = int(baudrate or desc.get("baudrate") or 19200)
        if baudrate or desc.get("framing") != "8N1":
            try:
                conn.transport.configure(baudrate=self.baud, framing="8N1")
            except Exception as e:
                raise LinError(f"cannot set {self.baud} baud 8N1 ({e}); LIN needs a serial port") from e

    def _break(self) -> dict[str, Any]:
        if self.break_method == "baud":
            return baud_break(self.conn, int(self.baud * 9 / 13), self.baud, "8N1")
        return send_break(self.conn, 13.0 / self.baud, "control" if self.break_method == "control" else "auto")

    def frame(self, frame_id: int, data: bytes | None = None, length: int | None = None, enhanced: bool = True, timeout: float = 0.1) -> dict[str, Any]:
        """Send a header; with `data`, also send the response (master publishes); otherwise read
        `length` bytes + checksum from the slave. Returns the decoded frame and what came back."""
        pid = protected_id(frame_id)
        if data is not None and frame_id in (DIAG_REQUEST, DIAG_RESPONSE):
            enhanced = False
        self.conn.flush_input()
        brk = self._break()
        hdr = build_header(frame_id)
        tx = hdr + (build_response(frame_id, data, enhanced) if data is not None else b"")
        self.conn.write(tx)
        n_resp = None if data is not None else ((length if length is not None else lin1_length(frame_id)) + 1)
        bit = 1.0 / self.baud
        expect_total = len(tx) + (n_resp or 0)
        deadline = time.monotonic() + timeout + expect_total * 10 * bit + 0.05
        rx = bytearray()
        while time.monotonic() < deadline:
            rx.extend(self.conn.read(timeout=0.01))
            pos = bytes(rx).find(hdr)
            if pos >= 0 and n_resp is not None and len(rx) >= pos + 2 + n_resp:
                break
            if pos >= 0 and n_resp is None and len(rx) >= pos + len(tx):
                break
        rx_b = bytes(rx)
        out: dict[str, Any] = {"id": f"0x{frame_id:02X}", "pid": f"0x{pid:02X}", "sent": tx.hex(" "), "received": rx_b.hex(" "), "break": brk}
        pos = rx_b.find(hdr)
        if pos < 0:
            out["warning"] = (
                "our own header was not read back. A LIN transceiver returns everything on the bus; without it check: transceiver powered (12 V on VBAT/LIN supply), "
                "TX/RX wiring to the UART, baud rate, and that the adapter passes breaks."
            )
            payload = rx_b[-(n_resp or 0):] if n_resp else b""
        else:
            payload = rx_b[pos + 2 : pos + 2 + (n_resp if n_resp is not None else len(tx) - 2)]
        if n_resp is not None:
            if not payload:
                raise LinError(f"no slave response to id 0x{frame_id:02X} (PID 0x{pid:02X}). No node publishes this id, wrong baud, or the slave needs a wake-up / is asleep.")
            out.update(decode_frame(pid, payload))
            if len(payload) < n_resp:
                out["note"] = f"expected {n_resp - 1} data bytes + checksum, got {len(payload)} bytes; give the right `length`"
        else:
            out["published"] = data.hex(" ") if data else ""
            if pos >= 0 and payload != tx[2:]:
                out["warning"] = "read-back of our response differs from what was sent: a collision or bus fault"
        return out

    def diagnostic(self, nad: int, sid: int, data: bytes = b"", timeout: float = 0.2, response_delay: float = 0.05) -> dict[str, Any]:
        """Master request (0x3C) with a single-frame PDU, then a slave response header (0x3D)."""
        if len(data) > 5:
            raise ValueError("single-frame diagnostic data is at most 5 bytes after the SID")
        pdu = bytes([nad & 0xFF, 1 + len(data), sid & 0xFF]) + bytes(data)
        pdu = pdu + b"\xff" * (8 - len(pdu))
        req = self.frame(DIAG_REQUEST, pdu, enhanced=False)
        time.sleep(response_delay)
        rsp = self.frame(DIAG_RESPONSE, None, length=8, timeout=timeout)
        return {"request": req, "response": rsp}

    def read_by_identifier(self, nad: int, identifier: int = 0, supplier_id: int = 0x7FFF, function_id: int = 0xFFFF) -> dict[str, Any]:
        """Service 0xB2. Identifier 0 = LIN product identification (supplier id, function id, variant).
        Wildcards: supplier 0x7FFF, function 0xFFFF, NAD 0x7F."""
        data = bytes([identifier & 0xFF, supplier_id & 0xFF, supplier_id >> 8, function_id & 0xFF, function_id >> 8])
        r = self.diagnostic(nad, 0xB2, data)
        d = r["response"].get("diagnostic") or {}
        if identifier == 0 and d.get("rsid") == "0xF2":
            b = bytes.fromhex(d["data"])
            if len(b) >= 5:
                r["product_id"] = {"supplier_id": f"0x{b[0] | b[1] << 8:04X}", "function_id": f"0x{b[2] | b[3] << 8:04X}", "variant": b[4]}
        return r
