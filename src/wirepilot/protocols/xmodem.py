"""XMODEM (checksum, CRC-16 and 1K) and YMODEM batch file transfer.

For loading firmware or configuration into older equipment (and pulling files out of it)
over a serial line. Byte-level protocol, as in Chuck Forsberg's "XMODEM/YMODEM Protocol
Reference" (1988) and Ward Christensen's original XMODEM description:

  block:  SOH (128 data bytes) or STX (1024 data bytes), block number, 255 - block number,
          data, then a 1-byte arithmetic checksum or a 2-byte CRC-16/XMODEM (high byte first)
  receiver starts with NAK (checksum mode) or 'C' (CRC mode), ACKs good blocks, NAKs bad
  sender ends with EOT; CAN CAN aborts. The last block is padded with 0x1A (CPMEOF).

YMODEM: CRC mode, block 0 carries "filename NUL size(decimal) [mtime(octal) ...]" padded
with NUL; after its ACK the receiver sends 'C' again for the data. End of file: the
receiver NAKs the first EOT and ACKs the second, then sends 'C' for the next block 0. An
empty block 0 ends the batch.

Plain XMODEM has no file length, so received files end with the 0x1A padding unless
`strip_padding` is set (which also removes genuine trailing 0x1A bytes).

The line must be 8-bit clean (8N1, no XON/XOFF) and must not echo our own bytes.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any, Callable

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

SOH, STX, EOT, ACK, NAK, CAN, CRC_C, PAD = 0x01, 0x02, 0x04, 0x06, 0x15, 0x18, 0x43, 0x1A


class XmodemError(ProtocolError):
    pass


def crc16_xmodem(data: bytes, crc: int = 0) -> int:
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def make_block(number: int, data: bytes, crc: bool = True, size: int | None = None, pad: int = PAD) -> bytes:
    size = size or (1024 if len(data) > 128 else 128)
    if len(data) > size:
        raise ValueError("block data longer than block size")
    payload = bytes(data) + bytes([pad]) * (size - len(data))
    head = bytes([STX if size == 1024 else SOH, number & 0xFF, 0xFF - (number & 0xFF)])
    tail = crc16_xmodem(payload).to_bytes(2, "big") if crc else bytes([sum(payload) & 0xFF])
    return head + payload + tail


def ymodem_header(name: str, size: int, mtime: int | None = None) -> bytes:
    info = f"{size}" + (f" {mtime:o}" if mtime is not None else "")
    return name.encode("utf-8") + b"\0" + info.encode("ascii") + b"\0"


def parse_ymodem_header(data: bytes) -> dict[str, Any] | None:
    """Block 0 contents -> {"name", "size", "mtime"}; None for the empty end-of-batch block."""
    if not data or data[0] == 0:
        return None
    name, _, rest = data.partition(b"\0")
    fields = rest.split(b"\0", 1)[0].split()
    out: dict[str, Any] = {"name": name.decode("utf-8", "replace"), "size": None, "mtime": None}
    if fields:
        try:
            out["size"] = int(fields[0])
        except ValueError:
            pass
    if len(fields) > 1:
        try:
            out["mtime"] = int(fields[1], 8)
        except ValueError:
            pass
    return out


# ----------------------------------------------------------------------------- helpers


class _Link:
    """Byte reads/writes over a Connection with a progress record."""

    def __init__(self, conn: "Connection", progress: Callable[[dict[str, Any]], None] | None = None):
        self.conn = conn
        self.progress = progress
        self.stats: dict[str, Any] = {"blocks": 0, "bytes": 0, "retries": 0, "naks": 0, "events": []}
        self.t0 = time.monotonic()

    def event(self, text: str) -> None:
        ev = self.stats["events"]
        if len(ev) < 40:
            ev.append(f"{time.monotonic() - self.t0:7.2f}s {text}")
        elif len(ev) == 40:
            ev.append("... (more events omitted)")

    def tick(self) -> None:
        if self.progress:
            self.progress(dict(self.stats, elapsed_s=round(time.monotonic() - self.t0, 2)))

    def read_byte(self, timeout: float) -> int | None:
        b = self.conn.read(max_bytes=1, timeout=timeout)
        return b[0] if b else None

    def read_exact(self, n: int, timeout: float) -> bytes:
        out = bytearray()
        deadline = time.monotonic() + timeout
        while len(out) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            out.extend(self.conn.read(max_bytes=n - len(out), timeout=remaining))
        return bytes(out)

    def write(self, data: bytes) -> None:
        self.conn.write(data)

    def purge(self, quiet: float = 0.2) -> None:
        """Discard input until the line has been quiet for `quiet` seconds."""
        while self.conn.read(timeout=quiet, idle=quiet):
            pass

    def cancel(self) -> None:
        self.conn.write(bytes([CAN] * 3))


# ----------------------------------------------------------------------------- send


def _wait_start(link: _Link, timeout: float, want_crc: bool | None) -> bool:
    """Wait for the receiver's NAK or 'C'. Returns True for CRC mode."""
    deadline = time.monotonic() + timeout
    cans = 0
    while time.monotonic() < deadline:
        b = link.read_byte(min(1.0, max(deadline - time.monotonic(), 0.01)))
        if b is None:
            continue
        if b == CRC_C and want_crc is not False:
            return True
        if b == NAK and want_crc is not True:
            return False
        if b == CAN:
            cans += 1
            if cans >= 2:
                raise XmodemError("receiver cancelled the transfer (CAN CAN)")
        else:
            cans = 0
    raise XmodemError(
        f"no start signal from the receiver within {timeout:g} s (expected NAK or 'C'). Start the receive on the device first "
        "(its 'download'/'receive XMODEM' menu), check baud/8N1, and that nothing else (XON/XOFF, echo) is on the line."
    )


def _send_block(link: _Link, block: bytes, number: int, max_retries: int, timeout: float) -> None:
    for attempt in range(max_retries + 1):
        link.write(block)
        b = link.read_byte(timeout)
        while b is not None and b not in (ACK, NAK, CAN):
            b = link.read_byte(timeout)  # ignore line noise between blocks
        if b == ACK:
            link.stats["blocks"] += 1
            return
        if b == CAN:
            b2 = link.read_byte(1.0)
            if b2 == CAN:
                raise XmodemError(f"receiver cancelled the transfer at block {number} (CAN CAN)")
        link.stats["retries"] += 1
        if b == NAK:
            link.stats["naks"] += 1
        link.event(f"block {number}: {'NAK' if b == NAK else 'no answer'}, retry {attempt + 1}")
    link.cancel()
    raise XmodemError(f"block {number} was not acknowledged after {max_retries} retries. Line errors or a receiver that stopped; check baud and cable.")


def _send_eot(link: _Link, timeout: float, max_retries: int, ymodem: bool) -> None:
    for _ in range(max_retries + 1):
        link.write(bytes([EOT]))
        b = link.read_byte(timeout)
        while b is not None and b not in (ACK, NAK, CAN):
            b = link.read_byte(timeout)
        if b == ACK:
            return
        if b == NAK and ymodem:
            continue  # YMODEM receivers NAK the first EOT
        link.event(f"EOT answered with {b!r}")
    raise XmodemError("end of transmission (EOT) was not acknowledged; the file may still have arrived. Check on the device.")


def send(
    conn: "Connection",
    data: bytes,
    block_size: int = 128,
    mode: str = "auto",
    start_timeout: float = 60.0,
    block_timeout: float = 10.0,
    max_retries: int = 10,
    progress: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """XMODEM send. mode: auto (follow the receiver: 'C' = CRC, NAK = checksum), crc, checksum.
    block_size 1024 = XMODEM-1K (needs CRC mode)."""
    if block_size not in (128, 1024):
        raise ValueError("block_size must be 128 or 1024")
    link = _Link(conn, progress)
    want = {"auto": None, "crc": True, "checksum": False}[mode]
    conn.flush_input()
    crc = _wait_start(link, start_timeout, want)
    if block_size == 1024 and not crc:
        link.event("receiver asked for checksum mode: falling back to 128-byte blocks")
        block_size = 128
    link.event(f"receiver ready, {'CRC-16' if crc else 'checksum'} mode")
    n = 1
    for off in range(0, max(len(data), 1), block_size):
        chunk = data[off : off + block_size]
        size = 128 if (block_size == 1024 and len(chunk) <= 128) else block_size
        _send_block(link, make_block(n, chunk, crc, size), n, max_retries, block_timeout)
        link.stats["bytes"] += len(chunk)
        n += 1
        link.tick()
    _send_eot(link, block_timeout, max_retries, ymodem=False)
    link.event("EOT acknowledged")
    return _result(link, crc=crc, block_size=block_size, sent_bytes=len(data))


def ymodem_send(
    conn: "Connection",
    files: list[tuple[str, bytes]],
    start_timeout: float = 60.0,
    block_timeout: float = 10.0,
    max_retries: int = 10,
    block_size: int = 1024,
    progress: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    link = _Link(conn, progress)
    conn.flush_input()
    sent = []
    for name, data in files:
        if not _wait_start(link, start_timeout if not sent else block_timeout * 3, True):
            raise XmodemError("YMODEM needs CRC mode but the receiver sent NAK (it may expect plain XMODEM: use xmodem_send)")
        _send_block(link, make_block(0, ymodem_header(name, len(data), int(time.time())), True, 128, pad=0), 0, max_retries, block_timeout)
        _wait_start(link, block_timeout, True)
        n = 1
        for off in range(0, len(data), block_size):
            chunk = data[off : off + block_size]
            size = 128 if len(chunk) <= 128 else block_size
            _send_block(link, make_block(n, chunk, True, size), n, max_retries, block_timeout)
            link.stats["bytes"] += len(chunk)
            n += 1
            link.tick()
        _send_eot(link, block_timeout, max_retries, ymodem=True)
        link.event(f"{name}: {len(data)} bytes sent")
        sent.append({"name": name, "bytes": len(data)})
    _wait_start(link, block_timeout * 3, True)
    _send_block(link, make_block(0, b"", True, 128, pad=0), 0, max_retries, block_timeout)
    link.event("batch closed (empty block 0)")
    return _result(link, crc=True, files=sent)


# ----------------------------------------------------------------------------- receive


def _receive_file(link: _Link, crc: bool, first: int | None, expect: int, block_timeout: float, max_retries: int, max_bytes: int, ymodem: bool) -> tuple[bytes, bool]:
    """Receive blocks numbered from `expect` until EOT. `first` is an already-read header byte.
    Returns (data, ended_by_eot)."""
    out = bytearray()
    errors = 0
    eot_seen = 0
    b = first
    while True:
        if b is None:
            b = link.read_byte(block_timeout)
        if b in (SOH, STX):
            size = 1024 if b == STX else 128
            rest = link.read_exact(2 + size + (2 if crc else 1), block_timeout)
            ok = len(rest) == 2 + size + (2 if crc else 1) and rest[0] == 0xFF - rest[1]
            payload = rest[2 : 2 + size] if ok else b""
            if ok:
                if crc:
                    ok = crc16_xmodem(payload) == int.from_bytes(rest[2 + size : 4 + size], "big")
                else:
                    ok = sum(payload) & 0xFF == rest[2 + size]
            if not ok:
                errors += 1
                link.stats["naks"] += 1
                link.event(f"bad block (expected {expect & 0xFF}), NAK")
                if errors > max_retries:
                    link.cancel()
                    raise XmodemError("too many bad blocks; line errors or wrong baud rate")
                link.purge(0.1)
                link.write(bytes([NAK]))
                b = None
                continue
            num = rest[0]
            if num == (expect & 0xFF):
                out.extend(payload)
                if len(out) > max_bytes:
                    link.cancel()
                    raise XmodemError(f"file larger than the limit of {max_bytes} bytes; transfer cancelled")
                expect += 1
                errors = 0
                link.stats["blocks"] += 1
                link.stats["bytes"] = len(out)
                link.write(bytes([ACK]))
                link.tick()
            elif num == ((expect - 1) & 0xFF):
                link.write(bytes([ACK]))  # duplicate: our ACK was lost
                link.event(f"duplicate block {num}, ACK again")
            else:
                link.cancel()
                raise XmodemError(f"block sequence lost (got {num}, expected {expect & 0xFF}); transfer cancelled")
            b = None
            continue
        if b == EOT:
            if ymodem and eot_seen == 0:
                eot_seen = 1
                link.write(bytes([NAK]))
                b = link.read_byte(block_timeout)
                if b is None:
                    link.write(bytes([ACK]))  # some senders only send one EOT
                    return bytes(out), True
                continue
            link.write(bytes([ACK]))
            return bytes(out), True
        if b == CAN:
            if link.read_byte(1.0) == CAN:
                raise XmodemError("sender cancelled the transfer (CAN CAN)")
            b = None
            continue
        if b is None:
            errors += 1
            link.stats["retries"] += 1
            link.event("timeout waiting for a block, NAK")
            if errors > max_retries:
                link.cancel()
                raise XmodemError("sender stopped sending (timeouts); transfer cancelled")
            link.write(bytes([NAK]))
            continue
        b = None  # noise byte between blocks


def _start_receive(link: _Link, crc: bool, start_timeout: float, retry_s: float = 3.0, fallback: bool = False) -> tuple[bool, int]:
    """Send 'C' (or NAK) until the sender's first block header arrives. With `fallback`, after
    half the time in CRC mode switch to checksum mode (as XMODEM receivers traditionally do)."""
    deadline = time.monotonic() + start_timeout
    fallback_at = time.monotonic() + start_timeout / 2
    while time.monotonic() < deadline:
        if crc and fallback and time.monotonic() > fallback_at:
            crc = False
            link.event("no answer to 'C': falling back to checksum mode (NAK)")
        link.write(bytes([CRC_C if crc else NAK]))
        end = min(time.monotonic() + retry_s, deadline)
        while time.monotonic() < end:
            b = link.read_byte(min(0.5, max(end - time.monotonic(), 0.01)))
            if b in (SOH, STX, EOT):
                return crc, b
            if b == CAN and link.read_byte(1.0) == CAN:
                raise XmodemError("sender cancelled before the transfer started")
    raise XmodemError(f"no data from the sender within {start_timeout:g} s. Start the send on the device ('upload'/'send XMODEM') after calling this, check baud/8N1.")


def receive(
    conn: "Connection",
    mode: str = "crc",
    start_timeout: float = 60.0,
    block_timeout: float = 10.0,
    max_retries: int = 10,
    max_bytes: int = 16 * 1024 * 1024,
    strip_padding: bool = False,
    progress: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """XMODEM receive (128 and 1K blocks are both accepted). mode: crc, checksum, or auto
    (CRC first, checksum after half of start_timeout without an answer)."""
    if mode not in ("crc", "checksum", "auto"):
        raise ValueError("mode must be crc, checksum or auto")
    link = _Link(conn, progress)
    conn.flush_input()
    crc, first = _start_receive(link, mode != "checksum", start_timeout, fallback=mode == "auto")
    data, _ = _receive_file(link, crc, first, 1, block_timeout, max_retries, max_bytes, ymodem=False)
    if strip_padding:
        data = data.rstrip(bytes([PAD]))
    return data, _result(link, crc=crc, received_bytes=len(data))


def ymodem_receive(
    conn: "Connection",
    start_timeout: float = 60.0,
    block_timeout: float = 10.0,
    max_retries: int = 10,
    max_bytes: int = 16 * 1024 * 1024,
    max_files: int = 32,
    progress: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """YMODEM batch receive. Returns ([{"name", "size", "mtime", "data"}], stats)."""
    link = _Link(conn, progress)
    conn.flush_input()
    files: list[dict[str, Any]] = []
    timeout = start_timeout
    while len(files) < max_files:
        _, first = _start_receive(link, True, timeout)
        timeout = block_timeout * 3
        if first not in (SOH, STX):
            link.write(bytes([ACK]))
            continue
        size = 1024 if first == STX else 128
        rest = link.read_exact(2 + size + 2, block_timeout)
        if len(rest) < 4 + size or rest[0] != 0 or rest[1] != 0xFF or crc16_xmodem(rest[2 : 2 + size]) != int.from_bytes(rest[2 + size : 4 + size], "big"):
            link.purge(0.1)
            link.event("bad block 0, asking again")
            link.stats["naks"] += 1
            continue
        hdr = parse_ymodem_header(rest[2 : 2 + size])
        link.write(bytes([ACK]))
        if hdr is None:
            link.event("end of batch")
            break
        link.event(f"file {hdr['name']!r} size {hdr['size']}")
        link.write(bytes([CRC_C]))
        data, _ = _receive_file(link, True, None, 1, block_timeout, max_retries, max_bytes, ymodem=True)
        if hdr["size"] is not None:
            data = data[: hdr["size"]]
        files.append({**hdr, "data": data})
    return files, _result(link, crc=True, files=[{"name": f["name"], "bytes": len(f["data"])} for f in files])


def _result(link: _Link, **extra: Any) -> dict[str, Any]:
    elapsed = time.monotonic() - link.t0
    st = link.stats
    return {
        **extra,
        "blocks": st["blocks"],
        "payload_bytes": st["bytes"],
        "retries": st["retries"],
        "naks": st["naks"],
        "elapsed_s": round(elapsed, 2),
        "throughput_Bps": round(st["bytes"] / elapsed) if elapsed > 0 else None,
        "events": st["events"],
    }
