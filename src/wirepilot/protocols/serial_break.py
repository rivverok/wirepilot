"""Break generation for protocols that start a frame with a break (DMX512, LIN, SDI-12).

Two methods:

- "condition": hold the TX line in break (space) with pyserial's ``break_condition`` and
  busy-wait the requested time with ``time.perf_counter``. Used when the transport is a
  pyserial port (``transport._ser``). This avoids ``Serial.send_break`` because on Linux
  pyserial implements that with ``tcsendbreak(fd, int(duration / 0.25))``, which for any
  duration under 0.25 s sends a 0.25-0.5 s break.
- "control": ``transport.control(send_break=seconds)``, the generic path (used for other
  transports and as fallback).
- "baud" (DMX/LIN only, see ``baud_break``): temporarily lower the baud rate and send 0x00,
  so the start bit plus 8 zero data bits form the break and the stop bit(s) the mark after it.

What the host measures is the time between the two driver calls. On USB adapters the break
on the wire is set and cleared by USB control requests, so the real break length and the
mark after it are longer and jitter by up to a USB frame (1 ms) or the adapter's latency
timer. Windows and Linux both behave like this; native UARTs are more precise.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection


class BreakError(ProtocolError):
    pass


def _spin(seconds: float) -> None:
    end = time.perf_counter() + seconds
    if seconds > 0.003:
        time.sleep(seconds - 0.002)
    while time.perf_counter() < end:
        pass


def send_break(conn: "Connection", seconds: float, method: str = "auto") -> dict[str, Any]:
    """Hold the line in break for `seconds`. Returns what was done and the host-side duration."""
    t = conn.transport
    ser = getattr(t, "_ser", None)
    if method in ("auto", "condition") and ser is not None and hasattr(type(ser), "break_condition"):
        t0 = time.perf_counter()
        try:
            ser.break_condition = True
            _spin(seconds)
            ser.break_condition = False
        except Exception as e:  # pyserial raises SerialException / OSError depending on the backend
            raise BreakError(f"cannot send a break on {t.describe().get('port')}: {e}. Some USB adapters and network serial servers do not support break.") from e
        return {"method": "break_condition", "requested_us": round(seconds * 1e6), "host_measured_us": round((time.perf_counter() - t0) * 1e6)}
    t0 = time.perf_counter()
    try:
        t.control(send_break=seconds)
    except Exception as e:
        raise BreakError(f"this connection cannot send a break ({e}). Use a serial port (open_serial), not a TCP socket or simulator.") from e
    return {"method": "control(send_break)", "requested_us": round(seconds * 1e6), "host_measured_us": round((time.perf_counter() - t0) * 1e6)}


def baud_break(conn: "Connection", break_baud: int, normal_baud: int, normal_framing: str, break_framing: str | None = None) -> dict[str, Any]:
    """Send 0x00 at `break_baud` (start bit + 8 zero bits = 9 bit times low), then restore
    `normal_baud`/`normal_framing`. The low time is 9 / break_baud seconds."""
    t = conn.transport
    try:
        t.configure(baudrate=break_baud, framing=break_framing or normal_framing)
        t.write(b"\x00")
        time.sleep(11.0 / break_baud + 0.0002)  # let the byte leave the UART before switching back
        t.configure(baudrate=normal_baud, framing=normal_framing)
    except Exception as e:
        raise BreakError(f"baud-rate break failed ({e}). The adapter must accept baud {break_baud}.") from e
    return {"method": "baud", "break_baud": break_baud, "low_us": round(9 / break_baud * 1e6)}
