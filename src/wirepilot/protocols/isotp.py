"""ISO-TP (ISO 15765-2) transport over a CAN Connection.

Frame types (protocol control information, PCI, in the first data byte, or the second byte
with extended addressing):

  SF  single frame       0x0L          L = length 1..7 (classic CAN)
                         0x00 LL       CAN FD escape: length 8..62 in the next byte
  FF  first frame        0x1L LL       12-bit total length (8..4095)
                         0x10 00 + 4 bytes   32-bit length (> 4095, ISO 15765-2:2016)
  CF  consecutive frame  0x2N          N = sequence number, 1,2..15,0,1..
  FC  flow control       0x3S BS ST    S: 0 continue to send, 1 wait, 2 overflow;
                                       BS: frames before the next FC (0 = no more FC);
                                       ST (STmin): 0x00-0x7F ms, 0xF1-0xF9 100-900 us

Addressing:
  normal 11-bit         e.g. OBD-II 0x7E0 -> 0x7E8, functional 0x7DF
  normal fixed 29-bit   0x18DA<TA><SA> physical, 0x18DB<TA><SA> functional (priority 6)
  extended              the first data byte of every frame carries a target address byte

The Reassembler class is pure (feed it frame payloads, it returns completed messages and the
flow-control frame to send), so the same code serves the live link, functional (one-to-many)
requests and ELM327 text output.

Written from ISO 15765-2:2016 as summarised in public sources (Wikipedia "ISO 15765-2",
python-can-isotp documentation). Not a certified implementation: timing parameters N_As, N_Ar,
N_Bs, N_Cr are all covered by one `timeout` value.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

FD_LENGTHS = (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64)
FLOW_STATUS = {0: "continue to send", 1: "wait", 2: "overflow/abort"}


class IsoTpError(ProtocolError):
    pass


def normal_fixed_id(target: int, source: int, functional: bool = False, priority: int = 6) -> int:
    """29-bit normal fixed addressing id (ISO 15765-2 / J1939 PGN 0xDA00 physical, 0xDB00 functional)."""
    pf = 0xDB if functional else 0xDA
    return (priority & 7) << 26 | pf << 16 | (target & 0xFF) << 8 | (source & 0xFF)


def parse_normal_fixed(can_id: int) -> dict[str, Any] | None:
    pf = (can_id >> 16) & 0xFF
    if pf not in (0xDA, 0xDB) or can_id > 0x1FFFFFFF:
        return None
    return {"target": (can_id >> 8) & 0xFF, "source": can_id & 0xFF, "functional": pf == 0xDB, "priority": (can_id >> 26) & 7}


def stmin_seconds(st: int) -> float:
    """STmin byte to seconds. Reserved values are treated as 127 ms (ISO 15765-2 requires the
    sender to use the longest STmin when it receives a reserved value)."""
    if st <= 0x7F:
        return st / 1000.0
    if 0xF1 <= st <= 0xF9:
        return (st - 0xF0) / 10000.0
    return 0.127


def _pad(frame: bytes, padding: int | None, fd: bool) -> bytes:
    n = len(frame)
    if fd and n > 8:
        target = next(x for x in FD_LENGTHS if x >= n)
        return frame + bytes([0xCC if padding is None else padding]) * (target - n)
    if padding is not None and n < 8:
        return frame + bytes([padding]) * (8 - n)
    return frame


def segment(payload: bytes, tx_dl: int = 8, ext_addr: int | None = None, padding: int | None = 0xCC) -> list[bytes]:
    """Split a message into SF or FF + CFs (flow control is the caller's business).
    tx_dl: 8 for classic CAN, 12..64 for CAN FD."""
    if tx_dl not in FD_LENGTHS or tx_dl < 8:
        raise IsoTpError(f"tx_dl must be 8 (classic CAN) or one of 12,16,20,24,32,48,64 (CAN FD), not {tx_dl}")
    fd = tx_dl > 8
    pre = b"" if ext_addr is None else bytes([ext_addr & 0xFF])
    off = len(pre)
    n = len(payload)
    if n == 0:
        raise IsoTpError("ISO-TP cannot send an empty message")
    if n <= 7 - off:
        return [_pad(pre + bytes([n]) + payload, padding, fd)]
    if fd and n <= tx_dl - 2 - off:
        return [_pad(pre + bytes([0x00, n]) + payload, padding, fd)]
    if n <= 4095:
        head = pre + bytes([0x10 | (n >> 8), n & 0xFF])
    else:
        if n > 0xFFFFFFFF:
            raise IsoTpError("message too long for ISO-TP")
        head = pre + bytes([0x10, 0x00]) + n.to_bytes(4, "big")
    first = tx_dl - len(head)
    frames = [head + payload[:first]]
    pos, sn = first, 1
    step = tx_dl - 1 - off
    while pos < n:
        frames.append(_pad(pre + bytes([0x20 | sn]) + payload[pos : pos + step], padding, fd))
        pos += step
        sn = (sn + 1) & 0x0F
    return frames


def flow_control(status: int = 0, block_size: int = 0, st_min: int = 0, ext_addr: int | None = None, padding: int | None = 0xCC, fd: bool = False) -> bytes:
    pre = b"" if ext_addr is None else bytes([ext_addr & 0xFF])
    return _pad(pre + bytes([0x30 | (status & 0x0F), block_size & 0xFF, st_min & 0xFF]), padding, fd)


def parse_pci(data: bytes, ext_addr: bool = False) -> dict[str, Any]:
    """Describe one ISO-TP frame. Returns {"type": "SF"|"FF"|"CF"|"FC"|"invalid", ...}."""
    off = 1 if ext_addr else 0
    out: dict[str, Any] = {}
    if ext_addr:
        if not data:
            return {"type": "invalid", "reason": "empty frame"}
        out["address_extension"] = data[0]
    d = data[off:]
    if not d:
        return {**out, "type": "invalid", "reason": "no PCI byte"}
    kind = d[0] >> 4
    if kind == 0:
        ln = d[0] & 0x0F
        if ln == 0:
            if len(d) < 2 or d[1] < 8 or d[1] > len(d) - 2:
                return {**out, "type": "invalid", "reason": "SF length 0 without a valid CAN FD escape length"}
            return {**out, "type": "SF", "length": d[1], "data": bytes(d[2 : 2 + d[1]])}
        if ln > len(d) - 1:
            return {**out, "type": "invalid", "reason": f"SF says {ln} bytes but frame holds {len(d) - 1}"}
        return {**out, "type": "SF", "length": ln, "data": bytes(d[1 : 1 + ln])}
    if kind == 1:
        if len(d) < 2:
            return {**out, "type": "invalid", "reason": "short FF"}
        ln = (d[0] & 0x0F) << 8 | d[1]
        if ln == 0:
            if len(d) < 6:
                return {**out, "type": "invalid", "reason": "short 32-bit FF"}
            return {**out, "type": "FF", "length": int.from_bytes(d[2:6], "big"), "data": bytes(d[6:])}
        return {**out, "type": "FF", "length": ln, "data": bytes(d[2:])}
    if kind == 2:
        return {**out, "type": "CF", "sn": d[0] & 0x0F, "data": bytes(d[1:])}
    if kind == 3:
        if len(d) < 3:
            return {**out, "type": "invalid", "reason": "short FC"}
        fs = d[0] & 0x0F
        return {**out, "type": "FC", "flow_status": fs, "flow_status_name": FLOW_STATUS.get(fs, "reserved"), "block_size": d[1], "st_min": d[2], "st_min_s": stmin_seconds(d[2])}
    return {**out, "type": "invalid", "reason": f"PCI type {kind} is not defined"}


class Reassembler:
    """Receive side of one ISO-TP stream. feed(frame_data) returns (message or None, FC frame
    to transmit or None). Raises IsoTpError on sequence errors."""

    def __init__(self, rx_ext_addr: int | None = None, block_size: int = 0, st_min: int = 0, fc_ext_addr: int | None = None, padding: int | None = 0xCC, fd: bool = False, max_length: int = 1 << 20):
        self.rx_ext_addr = rx_ext_addr
        self.block_size = block_size
        self.st_min = st_min
        self.fc_ext_addr = fc_ext_addr
        self.padding = padding
        self.fd = fd
        self.max_length = max_length
        self.reset()

    def reset(self) -> None:
        self.total: int | None = None
        self.buf = bytearray()
        self.next_sn = 1
        self.in_block = 0

    @property
    def busy(self) -> bool:
        return self.total is not None

    def _fc(self, status: int = 0) -> bytes:
        return flow_control(status, self.block_size, self.st_min, self.fc_ext_addr, self.padding, self.fd)

    def feed(self, data: bytes) -> tuple[bytes | None, bytes | None]:
        if self.rx_ext_addr is not None:
            if not data or data[0] != self.rx_ext_addr:
                return None, None
        p = parse_pci(data, self.rx_ext_addr is not None)
        t = p["type"]
        if t == "SF":
            self.reset()  # an SF in the middle of a multi-frame message aborts it (ISO 15765-2 9.8.3)
            return p["data"], None
        if t == "FF":
            if p["length"] > self.max_length:
                self.reset()
                return None, self._fc(2)
            self.reset()
            self.total = p["length"]
            self.buf.extend(p["data"][: self.total])
            return None, self._fc(0)
        if t == "CF":
            if self.total is None:
                return None, None  # stray CF: ignored as the standard requires
            if p["sn"] != self.next_sn:
                exp = self.next_sn
                self.reset()
                raise IsoTpError(f"ISO-TP sequence error: expected CF {exp}, got {p['sn']} (frames lost: bus load, filter, or another tester on the bus?)")
            self.next_sn = (self.next_sn + 1) & 0x0F
            self.buf.extend(p["data"][: self.total - len(self.buf)])
            if len(self.buf) >= self.total:
                msg = bytes(self.buf)
                self.reset()
                return msg, None
            self.in_block += 1
            if self.block_size and self.in_block >= self.block_size:
                self.in_block = 0
                return None, self._fc(0)
        return None, None


@dataclass
class IsoTpConfig:
    """One ISO-TP link. tx_id: our requests; rx_id: the other side's replies (and its FC frames)."""

    tx_id: int
    rx_id: int
    extended: bool | None = None  # 29-bit ids; None = decide from the id value
    tx_ext_addr: int | None = None  # extended addressing: first byte of frames we send
    rx_ext_addr: int | None = None  # expected first byte of frames we receive
    padding: int | None = 0xCC
    fd: bool = False
    tx_dl: int = 8
    block_size: int = 0  # BS we ask the sender to use
    st_min: int = 0  # STmin we ask the sender to use
    timeout: float = 1.0  # N_Bs (waiting for FC) and N_Cr (waiting for the next CF)
    max_wait_frames: int = 10  # FC.WAIT frames accepted in a row (N_WFTmax)

    def __post_init__(self) -> None:
        if self.extended is None:
            self.extended = self.tx_id > 0x7FF or self.rx_id > 0x7FF
        if self.fd and self.tx_dl == 8:
            self.tx_dl = 64

    def write_meta(self, can_id: int | None = None) -> dict[str, Any]:
        meta: dict[str, Any] = {"can_id": self.tx_id if can_id is None else can_id, "extended": bool(self.extended)}
        if self.fd:
            meta["fd"] = True
        return meta

    def reassembler(self) -> Reassembler:
        return Reassembler(self.rx_ext_addr, self.block_size, self.st_min, self.tx_ext_addr, self.padding, self.fd)


def _next_frame(conn: "Connection", can_id: int | None, deadline: float, accept: Callable[[Any], bool] | None = None):
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        frames = conn.read_frames(max_frames=1, timeout=remaining, can_id=can_id)
        for f in frames:
            if accept is None or accept(f):
                return f


def send(conn: "Connection", cfg: IsoTpConfig, payload: bytes, can_id: int | None = None) -> int:
    """Send one message, honouring the receiver's flow control (BS, STmin, WAIT, overflow).
    can_id overrides cfg.tx_id (functional requests). Returns the number of frames sent."""
    frames = segment(payload, cfg.tx_dl, cfg.tx_ext_addr, cfg.padding)
    meta = cfg.write_meta(can_id)
    conn.write(frames[0], **meta)
    if len(frames) == 1:
        return 1
    idx = 1
    while idx < len(frames):
        waits = 0
        while True:
            f = _next_frame(conn, cfg.rx_id, time.monotonic() + cfg.timeout, lambda fr: _is_fc(fr.data, cfg.rx_ext_addr))
            if f is None:
                raise IsoTpError(
                    f"no ISO-TP flow control from 0x{cfg.rx_id:X} within {cfg.timeout} s after the first frame "
                    "(check rx_id, 11/29-bit addressing, that the ECU is awake, and padding: some ECUs ignore frames shorter than 8 bytes)"
                )
            fc = parse_pci(f.data, cfg.rx_ext_addr is not None)
            if fc["flow_status"] == 0:
                break
            if fc["flow_status"] == 1:
                waits += 1
                if waits > cfg.max_wait_frames:
                    raise IsoTpError(f"receiver sent more than {cfg.max_wait_frames} FC.WAIT frames in a row")
                continue
            raise IsoTpError(f"receiver refused the message (flow status {fc['flow_status']} {fc['flow_status_name']}): message of {len(payload)} bytes is larger than its buffer")
        bs, gap = fc["block_size"], fc["st_min_s"]
        sent = 0
        while idx < len(frames) and (bs == 0 or sent < bs):
            if sent and gap:
                time.sleep(gap)
            conn.write(frames[idx], **meta)
            idx += 1
            sent += 1
    return len(frames)


def _is_fc(data: bytes, ext: int | None) -> bool:
    off = 0 if ext is None else 1
    if ext is not None and (not data or data[0] != ext):
        return False
    return len(data) > off and data[off] >> 4 == 3


def receive(conn: "Connection", cfg: IsoTpConfig, timeout: float | None = None) -> bytes:
    """Wait for one message from cfg.rx_id; sends flow control frames to cfg.tx_id.
    timeout: time allowed for the first frame (cfg.timeout between later frames)."""
    r = cfg.reassembler()
    deadline = time.monotonic() + (cfg.timeout if timeout is None else timeout)
    while True:
        f = _next_frame(conn, cfg.rx_id, deadline)
        if f is None:
            if r.busy:
                raise IsoTpError(f"ISO-TP message from 0x{cfg.rx_id:X} stopped after {len(r.buf)} of {r.total} bytes (consecutive frame timeout)")
            raise IsoTpError(f"no reply from 0x{cfg.rx_id:X} (check ids, 11/29-bit addressing, bitrate, ignition on)")
        msg, fc = r.feed(f.data)
        if fc is not None:
            conn.write(fc, **cfg.write_meta())
            deadline = time.monotonic() + cfg.timeout
        if msg is not None:
            return msg
        if r.busy:
            deadline = time.monotonic() + cfg.timeout


def request(conn: "Connection", cfg: IsoTpConfig, payload: bytes, timeout: float | None = None, flush: bool = True) -> bytes:
    """Send a message and return the reply message."""
    if flush:
        conn.flush_input()
    send(conn, cfg, payload)
    return receive(conn, cfg, timeout)


def request_functional(
    conn: "Connection",
    payload: bytes,
    functional_id: int,
    rx_ids: dict[int, int] | Callable[[int], int | None],
    extended: bool = False,
    padding: int | None = 0xCC,
    window: float = 0.3,
    timeout: float = 1.0,
    max_messages: int | None = None,
) -> list[tuple[int, bytes]]:
    """One-to-many request (OBD-II functional addressing). Sends a single frame to functional_id and
    collects reply messages for `window` seconds from every id in rx_ids. rx_ids maps a reply id to
    the physical id that its flow control frames must go to (or is a function doing the same).
    Returns [(reply_id, message)] in arrival order."""
    frames = segment(payload, 8, None, padding)
    if len(frames) != 1:
        raise IsoTpError("functional requests must fit in one single frame (7 bytes)")
    lookup = rx_ids if callable(rx_ids) else rx_ids.get
    conn.flush_input()
    conn.write(frames[0], can_id=functional_id, extended=extended)
    streams: dict[int, Reassembler] = {}
    out: list[tuple[int, bytes]] = []
    window_end = time.monotonic() + window
    deadline = window_end
    while True:
        f = _next_frame(conn, None, deadline)
        if f is None:
            break
        cid = f.meta.get("can_id")
        if bool(f.meta.get("extended")) != bool(extended):
            continue
        fc_id = lookup(cid)
        if fc_id is None:
            continue
        r = streams.setdefault(cid, Reassembler(padding=padding))
        try:
            msg, fc = r.feed(f.data)
        except IsoTpError:
            continue
        if fc is not None:
            conn.write(fc, can_id=fc_id, extended=extended)
        if msg is not None:
            out.append((cid, msg))
            if max_messages and len(out) >= max_messages:
                break
        # while a multi-frame reply is in progress wait up to `timeout` for its next frame,
        # otherwise only until the end of the response window
        deadline = time.monotonic() + timeout if any(s.busy for s in streams.values()) else window_end
    return out


def describe(data: bytes, ext_addr: bool = False) -> dict[str, Any]:
    """JSON-friendly description of one frame's ISO-TP meaning."""
    p = parse_pci(data, ext_addr)
    if "data" in p:
        p["data"] = p["data"].hex(" ")
    return p
