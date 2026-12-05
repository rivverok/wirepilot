"""DMX512 (ANSI E1.11 / DMX512-A) transmit.

Two adapter styles:

open  FTDI-based USB-RS485 cable or Enttec Open DMX USB: the PC makes the whole signal.
      250000 baud 8N2; each packet is BREAK (>= 92 us transmitted, receivers accept
      >= 88 us) + MARK AFTER BREAK (>= 12 us transmitted, >= 8 us received) + start code
      0x00 + 1..512 slots. Fixtures expect the packet to repeat continuously (typically
      20-44 Hz); many go dark or freeze when the stream stops (fixture setting).
pro   Enttec DMX USB Pro (and compatibles with the same API): the adapter's own
      microcontroller makes the DMX timing and repeats the last packet by itself. The PC
      sends messages 0x7E, label, length LSB, length MSB, data, 0xE7; label 6 = "Output Only
      Send DMX Packet" whose data is the start code followed by the slots (Enttec DMX USB
      Pro API specification).

Break timing with "open" adapters, and why it matters:
pyserial makes a break by setting and clearing the break state with two driver calls. On
Windows ``Serial.send_break`` sleeps between them with ``time.sleep``; on Linux it calls
``tcsendbreak`` which always gives 0.25-0.5 s. This module instead sets
``break_condition`` and busy-waits, but on a USB adapter each change is a USB control
request, so the real break and the mark-after-break are each roughly 1-16 ms (USB frame,
FTDI latency timer) instead of ~100 us, with jitter. That is inside the standard (break
and MAB may be up to 1 s), and most fixtures accept it, but:
- the refresh rate falls (a 512-slot packet is ~23 ms of data, plus the slow break),
- fixtures with strict or old receivers may flicker or ignore packets,
- jitter between packets is visible on fast strobes/dimmers.
"baud" break method: switch to 90000 baud, send 0x00 (9 low bits = 100 us), switch back.
The low time is exact, but switching baud is also a USB request, so the mark after it is
still long. For reliable timing use a "pro" style adapter or a native UART.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .serial_break import baud_break, send_break

if TYPE_CHECKING:
    from ..connection import Connection

BAUD = 250000
FRAMING = "8N2"
SLOT_TIME_S = 11 / BAUD  # start + 8 data + 2 stop = 44 us
PRO_SOM, PRO_EOM, PRO_LABEL_SEND_DMX = 0x7E, 0xE7, 6


class DmxError(ProtocolError):
    pass


def pro_message(label: int, data: bytes) -> bytes:
    return bytes([PRO_SOM, label, len(data) & 0xFF, len(data) >> 8]) + bytes(data) + bytes([PRO_EOM])


def packet(levels: list[int] | bytes, start_code: int = 0) -> bytes:
    """Start code + slots (1..512)."""
    if not 1 <= len(levels) <= 512:
        raise ValueError("a DMX packet carries 1-512 slots")
    if any(not 0 <= v <= 255 for v in levels):
        raise ValueError("DMX levels are 0-255")
    return bytes([start_code]) + bytes(levels)


def parse_pro_messages(data: bytes) -> list[dict[str, Any]]:
    out = []
    i = 0
    while i + 5 <= len(data):
        if data[i] == PRO_SOM:
            n = data[i + 2] | data[i + 3] << 8
            end = i + 4 + n
            if n <= 600 and end < len(data) and data[end] == PRO_EOM:
                out.append({"offset": i, "label": data[i + 1], "length": n, "data": data[i + 4 : end]})
                i = end + 1
                continue
        i += 1
    return out


class Universe:
    """512 slot levels kept per connection, so later calls change only some channels."""

    def __init__(self, size: int = 512):
        self.levels = bytearray(size)

    def set(self, start: int, values: list[int]) -> None:
        if start < 1 or start + len(values) - 1 > 512:
            raise ValueError("DMX channels are 1-512")
        need = start + len(values) - 1
        if need > len(self.levels):
            self.levels.extend(bytes(need - len(self.levels)))
        for i, v in enumerate(values):
            if not 0 <= int(v) <= 255:
                raise ValueError(f"channel {start + i}: level {v} outside 0-255")
            self.levels[start - 1 + i] = int(v)

    def resize(self, size: int) -> None:
        if not 1 <= size <= 512:
            raise ValueError("universe size must be 1-512")
        if size > len(self.levels):
            self.levels.extend(bytes(size - len(self.levels)))
        else:
            del self.levels[size:]


def configure_line(conn: "Connection") -> None:
    try:
        conn.transport.configure(baudrate=BAUD, framing=FRAMING)
    except Exception as e:
        raise DmxError(f"cannot set 250000 baud 8N2 on this connection ({e}). DMX needs an FTDI-based (or other 250 kbaud capable) USB-RS485 adapter.") from e


def transmit(
    conn: "Connection",
    levels: bytes,
    frames: int = 1,
    hold_s: float | None = None,
    adapter: str = "open",
    break_method: str = "condition",
    break_us: int = 120,
    mab_us: int = 20,
    refresh_hz: float = 30.0,
    start_code: int = 0,
) -> dict[str, Any]:
    """Send the packet `frames` times, or repeatedly for `hold_s` seconds."""
    pkt = packet(levels, start_code)
    if adapter == "pro":
        msg = pro_message(PRO_LABEL_SEND_DMX, pkt)
        conn.write(msg)
        if hold_s:
            time.sleep(min(hold_s, 600))
        return {"adapter": "pro", "slots": len(levels), "message_hex_head": msg[:12].hex(" "), "note": "The Pro repeats this packet by itself until it gets a new one or loses power."}
    if adapter != "open":
        raise ValueError("adapter must be open or pro")
    if break_method not in ("condition", "control", "baud"):
        raise ValueError("break_method must be condition, control or baud")
    if hold_s is not None and hold_s > 600:
        raise ValueError("hold_s is limited to 600 s per call")
    configure_line(conn)
    period = 1.0 / max(min(refresh_hz, 44.0), 0.5)
    t_start = time.perf_counter()
    sent = 0
    breaks: list[int] = []
    last_tx_end = 0.0
    starts: list[float] = []
    while True:
        t_frame = time.perf_counter()
        starts.append(t_frame)
        # Let the previous packet leave the UART before the next break cuts into it.
        wait = last_tx_end - t_frame
        if wait > 0:
            time.sleep(wait)
        if break_method == "baud":
            info = baud_break(conn, 90000, BAUD, FRAMING)
        else:
            info = send_break(conn, break_us / 1e6, "control" if break_method == "control" else "auto")
            breaks.append(info["host_measured_us"])
        if mab_us > 0:
            end = time.perf_counter() + mab_us / 1e6
            while time.perf_counter() < end:
                pass
        if sent == 0:
            conn.write(pkt)  # first packet goes into the traffic log
        else:
            conn.transport.write(pkt)  # later identical packets do not flood the log
        last_tx_end = time.perf_counter() + len(pkt) * SLOT_TIME_S
        sent += 1
        elapsed = time.perf_counter() - t_start
        if hold_s is None and sent >= frames:
            break
        if hold_s is not None and elapsed >= hold_s:
            break
        next_t = t_frame + period
        delay = next_t - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
    total = time.perf_counter() - t_start
    if sent > 1:
        conn.note(f"DMX: sent {sent} packets of {len(levels)} slots in {total:.2f} s")
    out: dict[str, Any] = {
        "adapter": "open",
        "frames_sent": sent,
        "slots": len(levels),
        "elapsed_s": round(total, 3),
        "achieved_hz": round((len(starts) - 1) / (starts[-1] - starts[0]), 1) if len(starts) > 1 and starts[-1] > starts[0] else None,
        "break_method": break_method,
    }
    if breaks:
        out["break_host_us"] = {"min": min(breaks), "max": max(breaks), "requested": break_us}
        out["break_note"] = "host-side duration; on USB adapters the break on the wire is set/cleared by USB requests and is longer (ms range), which DMX allows."
    return out
