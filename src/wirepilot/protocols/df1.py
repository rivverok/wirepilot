"""Allen-Bradley DF1 link layer on RS-232 (Rockwell 1770-6.5.16, chapters 3-5).

Full duplex (point to point, MicroLogix/SLC channel 0 default):
  message   DLE STX <application data, every 0x10 doubled> DLE ETX <BCC or CRC>
  replies   DLE ACK (received OK), DLE NAK (bad check: sender retransmits),
            DLE ENQ (sender got no ACK/NAK: receiver repeats its last ACK/NAK)
  The application data is DST, SRC, CMD, STS, TNS (2 bytes), FNC, data (see pccc.py). The
  processor ACKs our command, then sends its reply message, which we ACK.
Half duplex (multidrop, master polls slaves):
  master message  DLE SOH STN DLE STX <data> DLE ETX <check over STN + data>
  poll            DLE ENQ STN BCC(STN)
  slave answers a poll with DLE EOT (nothing to send) or DLE STX STN <data> DLE ETX <check>
  and ACKs/NAKs each master message.

Checks:
  BCC  two's complement of the 8-bit sum of the application bytes (DLE stuffing removed;
       DLE STX/ETX not included).
  CRC  CRC-16 (polynomial 0x8005 bit-reflected = 0xA001, initial value 0, no final XOR; the
       catalogue name is CRC-16/ARC) over the application bytes plus the ETX byte, sent low byte first.

Confidence: the full-duplex framing, BCC and CRC definition are as in the manual and the open
DF1 drivers; the half-duplex slave reply layout (STN right after DLE STX) and the poll's BCC are
from memory and have not been checked against a capture from a real half-duplex slave.
"""

from __future__ import annotations

import struct
import time
from typing import TYPE_CHECKING, Any

from ..checksums import ALGORITHMS
from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

DLE, STX, ETX, ACK, NAK, ENQ, EOT, SOH = 0x10, 0x02, 0x03, 0x06, 0x15, 0x05, 0x04, 0x01
DLE_ACK = bytes([DLE, ACK])
DLE_NAK = bytes([DLE, NAK])
DLE_ENQ = bytes([DLE, ENQ])
DLE_EOT = bytes([DLE, EOT])

_crc16_arc = ALGORITHMS["crc16_arc"].fn


class Df1Error(ProtocolError):
    pass


def bcc(data: bytes) -> int:
    return (-sum(data)) & 0xFF


def crc(data: bytes) -> int:
    """DF1 CRC over application data; the ETX byte is appended here."""
    return _crc16_arc(bytes(data) + bytes([ETX]))


def stuff(data: bytes) -> bytes:
    return bytes(data).replace(b"\x10", b"\x10\x10")


def _check(data: bytes, checksum: str) -> bytes:
    if checksum == "crc":
        return struct.pack("<H", crc(data))
    if checksum == "bcc":
        return bytes([bcc(data)])
    raise ValueError("checksum must be 'crc' or 'bcc'")


def frame(app: bytes, checksum: str = "crc") -> bytes:
    """Full-duplex message frame."""
    return bytes([DLE, STX]) + stuff(app) + bytes([DLE, ETX]) + _check(app, checksum)


def frame_half_master(station: int, app: bytes, checksum: str = "crc") -> bytes:
    return bytes([DLE, SOH]) + stuff(bytes([station])) + bytes([DLE, STX]) + stuff(app) + bytes([DLE, ETX]) + _check(bytes([station]) + app, checksum)


def frame_half_slave(station: int, app: bytes, checksum: str = "crc") -> bytes:
    body = bytes([station]) + app
    return bytes([DLE, STX]) + stuff(body) + bytes([DLE, ETX]) + _check(body, checksum)


def poll(station: int) -> bytes:
    return bytes([DLE, ENQ]) + stuff(bytes([station])) + bytes([bcc(bytes([station]))])


class Df1Parser:
    """Turn a received byte stream into tokens:
    ("ack",), ("nak",), ("enq",), ("eot",), ("poll", station), ("noise", bytes),
    ("msg", data, check_ok, station) where station is set for DLE SOH (half-duplex master) frames.
    half_duplex_slave_side=True makes DLE ENQ consume the station and BCC of a poll."""

    def __init__(self, checksum: str = "crc", half_duplex_slave_side: bool = False):
        self.checksum = checksum
        self.polls = half_duplex_slave_side
        self.buf = bytearray()

    def feed(self, data: bytes) -> list[tuple]:
        self.buf += data
        out: list[tuple] = []
        while self.buf:
            i = self.buf.find(DLE)
            if i < 0:
                out.append(("noise", bytes(self.buf)))
                self.buf.clear()
                break
            if i > 0:
                out.append(("noise", bytes(self.buf[:i])))
                del self.buf[:i]
            if len(self.buf) < 2:
                break
            c = self.buf[1]
            if c == ACK:
                out.append(("ack",))
                del self.buf[:2]
            elif c == NAK:
                out.append(("nak",))
                del self.buf[:2]
            elif c == EOT:
                out.append(("eot",))
                del self.buf[:2]
            elif c == ENQ:
                if not self.polls:
                    out.append(("enq",))
                    del self.buf[:2]
                    continue
                st, j = self._unstuffed_byte(2)
                if st is None or j >= len(self.buf):
                    break
                out.append(("poll", st, self.buf[j] == bcc(bytes([st]))))
                del self.buf[: j + 1]
            elif c in (STX, SOH):
                r = self._message()
                if r is None:
                    break
                out.append(r)
            else:
                out.append(("noise", bytes(self.buf[:2])))
                del self.buf[:2]
        return out

    def _unstuffed_byte(self, j: int) -> tuple[int | None, int]:
        if j >= len(self.buf):
            return None, j
        b = self.buf[j]
        if b == DLE:
            if j + 1 >= len(self.buf):
                return None, j
            if self.buf[j + 1] != DLE:
                return -1, j
            return DLE, j + 2
        return b, j + 1

    def _message(self) -> tuple | None:
        station = None
        j = 2
        if self.buf[1] == SOH:
            st, j = self._unstuffed_byte(2)
            if st is None:
                return None
            if st < 0 or j + 1 >= len(self.buf):
                if st < 0:
                    del self.buf[:2]
                    return ("noise", b"\x10\x01")
                return None
            if self.buf[j] != DLE or self.buf[j + 1] != STX:
                del self.buf[:2]
                return ("noise", b"\x10\x01")
            station = st
            j += 2
        data = bytearray()
        while True:
            if j >= len(self.buf):
                return None
            b = self.buf[j]
            if b != DLE:
                data.append(b)
                j += 1
                continue
            if j + 1 >= len(self.buf):
                return None
            n = self.buf[j + 1]
            if n == DLE:
                data.append(DLE)
                j += 2
            elif n == ETX:
                j += 2
                break
            else:
                # frame broken by another control sequence: drop what we have and resync there
                bad = bytes(self.buf[:j])
                del self.buf[:j]
                return ("noise", bad)
        clen = 2 if self.checksum == "crc" else 1
        if len(self.buf) < j + clen:
            return None
        got = bytes(self.buf[j : j + clen])
        del self.buf[: j + clen]
        covered = (bytes([station]) if station is not None else b"") + bytes(data)
        ok = got == _check(covered, self.checksum)
        return ("msg", bytes(data), ok, station)


class Df1Link:
    """DF1 master on a serial Connection; implements pccc.PcccLink.

    duplex "full": point-to-point (MicroLogix/SLC channel 0 default DF1 Full Duplex).
    duplex "half": we are the half-duplex master polling slave `station`.
    dst/src: DF1 node addresses in the application header (MicroLogix default node 1; we are 0).
    """

    def __init__(
        self,
        conn: "Connection",
        dst: int = 1,
        src: int = 0,
        checksum: str = "crc",
        duplex: str = "full",
        station: int | None = None,
        ack_timeout: float = 0.5,
        reply_timeout: float = 3.0,
        retries: int = 3,
    ):
        if checksum not in ("crc", "bcc"):
            raise ValueError("checksum must be 'crc' or 'bcc'")
        if duplex not in ("full", "half"):
            raise ValueError("duplex must be 'full' or 'half'")
        self.conn = conn
        self.dst = dst
        self.src = src
        self.checksum = checksum
        self.duplex = duplex
        self.station = dst if station is None else station
        self.ack_timeout = ack_timeout
        self.reply_timeout = reply_timeout
        self.retries = retries
        self.stats = {"messages": 0, "naks_received": 0, "enqs_sent": 0, "retransmits": 0, "bad_checks": 0, "naks_sent": 0, "duplicates": 0, "stray_messages": 0, "noise_bytes": 0, "polls": 0}
        self._last_rx_key: tuple | None = None
        self._last_response = DLE_NAK
        self.last: dict[str, Any] = {}

    def settings(self) -> dict[str, Any]:
        return {"duplex": self.duplex, "checksum": self.checksum, "dst": self.dst, "src": self.src, "station": self.station, "ack_timeout": self.ack_timeout, "reply_timeout": self.reply_timeout, "retries": self.retries}

    def _read(self, wait: float = 0.02) -> bytes:
        return self.conn.read(timeout=wait, idle=0.005)

    def _send(self, data: bytes) -> None:
        self.conn.write(data)

    def _matches(self, packet: bytes, app: bytes) -> bool:
        # reply app: DST SRC CMD STS TNS(2) ...; packet: CMD STS TNS(2) FNC ...
        return len(app) >= 6 and app[2] == packet[0] | 0x40 and app[4:6] == packet[2:4]

    def _accept(self, app: bytes, packet: bytes) -> bytes | None:
        """Duplicate detection and matching for a received good message (already ACKed)."""
        key = (app[1:2], app[2:3], app[4:6]) if len(app) >= 6 else (app,)
        if key == self._last_rx_key:
            self.stats["duplicates"] += 1
            return None
        self._last_rx_key = key
        if self._matches(packet, app):
            return app
        self.stats["stray_messages"] += 1
        return None

    def exchange(self, packet: bytes, timeout: float | None = None) -> bytes:
        app = bytes([self.dst, self.src]) + packet
        self.stats["messages"] += 1
        self.conn.flush_input()
        rep = self._full(app, packet, timeout) if self.duplex == "full" else self._half(app, packet, timeout)
        return rep[2:]

    # -- full duplex
    def _full(self, app: bytes, packet: bytes, timeout: float | None) -> bytes:
        parser = Df1Parser(self.checksum)
        msg = frame(app, self.checksum)
        self.last = {"tx_frame": msg.hex(" ")}
        reply_timeout = timeout or self.reply_timeout
        self._send(msg)
        naks = enqs = 0
        acked = False
        ack_deadline = time.monotonic() + self.ack_timeout
        reply_deadline = time.monotonic() + self.ack_timeout + reply_timeout
        while True:
            for tok in parser.feed(self._read()):
                kind = tok[0]
                if kind == "ack":
                    if not acked:
                        acked = True
                        reply_deadline = time.monotonic() + reply_timeout
                elif kind == "nak" and not acked:
                    naks += 1
                    self.stats["naks_received"] += 1
                    if naks > self.retries:
                        raise Df1Error(f"DF1: the processor NAKed the command {naks} times: our frames arrive corrupted. Check the error check setting (CRC vs BCC must match the channel configuration), baud rate and parity")
                    self.stats["retransmits"] += 1
                    self._send(msg)
                    ack_deadline = time.monotonic() + self.ack_timeout
                elif kind == "enq":
                    self._send(self._last_response)
                elif kind == "noise":
                    self.stats["noise_bytes"] += len(tok[1])
                elif kind == "msg":
                    _, data, ok, _st = tok
                    if not ok:
                        self.stats["bad_checks"] += 1
                        self.stats["naks_sent"] += 1
                        self._last_response = DLE_NAK
                        self._send(DLE_NAK)
                        continue
                    self._last_response = DLE_ACK
                    self._send(DLE_ACK)
                    got = self._accept(data, packet)
                    if got is not None:
                        self.last["rx_app"] = got.hex(" ")
                        return got
            now = time.monotonic()
            if not acked and now >= ack_deadline:
                enqs += 1
                if enqs > self.retries:
                    raise Df1Error(
                        f"DF1: no ACK from the processor after {enqs - 1} ENQ retries: check the cable (null modem for a PC to MicroLogix/SLC DB9), "
                        "baud rate (default 19200), parity (8N1), that the channel is DF1 Full Duplex, and the error check (CRC default)"
                    )
                self.stats["enqs_sent"] += 1
                self._send(DLE_ENQ)
                ack_deadline = now + self.ack_timeout
            if now >= reply_deadline:
                if acked:
                    raise Df1Error(f"DF1: the processor ACKed the command but sent no reply within {reply_timeout}s: check DST node address ({self.dst}) and that the command is supported")
                raise Df1Error("DF1: no response")

    # -- half duplex master
    def _half(self, app: bytes, packet: bytes, timeout: float | None) -> bytes:
        parser = Df1Parser(self.checksum)
        msg = frame_half_master(self.station, app, self.checksum)
        self.last = {"tx_frame": msg.hex(" ")}
        reply_timeout = timeout or self.reply_timeout
        acked = False
        for attempt in range(self.retries + 1):
            if attempt:
                self.stats["retransmits"] += 1
            self._send(msg)
            deadline = time.monotonic() + self.ack_timeout
            while time.monotonic() < deadline and not acked:
                for tok in parser.feed(self._read()):
                    if tok[0] == "ack":
                        acked = True
                    elif tok[0] == "nak":
                        self.stats["naks_received"] += 1
                        deadline = 0
                    elif tok[0] == "noise":
                        self.stats["noise_bytes"] += len(tok[1])
            if acked:
                break
        if not acked:
            raise Df1Error(f"DF1 half duplex: station {self.station} did not ACK the command: check the station address, baud rate, error check (CRC/BCC) and that the channel is DF1 Half-Duplex Slave")
        end = time.monotonic() + reply_timeout
        while time.monotonic() < end:
            self.stats["polls"] += 1
            self._send(poll(self.station))
            poll_deadline = time.monotonic() + self.ack_timeout
            answered = False
            while time.monotonic() < poll_deadline and not answered:
                for tok in parser.feed(self._read()):
                    if tok[0] == "eot":
                        answered = True
                    elif tok[0] == "msg":
                        answered = True
                        _, data, ok, _st = tok
                        if not ok:
                            self.stats["bad_checks"] += 1
                            self._send(DLE_NAK)
                            continue
                        self._send(DLE_ACK)
                        if not data or data[0] != self.station:
                            self.stats["stray_messages"] += 1
                            continue
                        got = self._accept(data[1:], packet)
                        if got is not None:
                            self.last["rx_app"] = got.hex(" ")
                            return got
                    elif tok[0] == "noise":
                        self.stats["noise_bytes"] += len(tok[1])
            if answered:
                time.sleep(0.02)
        raise Df1Error(f"DF1 half duplex: station {self.station} ACKed the command but no reply arrived in {reply_timeout}s of polling")
