"""SAE J1708 framing and a small SAE J1587 decoder (heavy-duty vehicle RS-485 data link).

J1708: 9600 8N1 on a two-wire RS-485-like bus (J1708 transceivers bias the idle bus; a
plain RS-485 adapter can listen, but should not transmit unless it matches J1708 levels).
Message: MID(1) data... checksum(1), at most 21 bytes; checksum = two's complement of the
8-bit sum of MID and data, so all bytes of a message sum to 0 mod 256.
Messages are separated by at least 10 bit times idle (plus 2 bit times x priority before
transmitting); characters inside a message are at most 2 bit times apart. USB adapters
deliver bytes in 1-16 ms chunks, so gaps this short cannot be seen here: the decoder
splits the stream using the J1587 parameter structure and the checksum instead.

J1587 parameter (PID) lengths: 0-127 one data byte, 128-191 two data bytes,
192-253 variable (next byte = count), 254 data link escape, 255 = next PID is on page 2
(PID + 256, same length rules).
The scale table below is a short subset of SAE J1587; values are as commonly published
(e.g. PID 84 road speed 0.5 mph/bit, PID 190 engine speed 0.25 rpm/bit). Verify against
SAE J1587 before relying on a value.
"""

from __future__ import annotations

from typing import Any

from . import ProtocolError

DEFAULT_LINE = "9600 8N1"
MAX_LEN = 21


class J1708Error(ProtocolError):
    pass


#: Message IDs (SAE J1587 MID table, subset).
MIDS = {128: "engine #1", 130: "transmission", 136: "brakes, antilock / traction control #1", 140: "instrument cluster", 172: "off-board diagnostics / service tool #1"}

#: PID -> (name, unit, scale, signed). Length follows from the PID number.
PIDS: dict[int, tuple[str, str, float, bool]] = {
    0: ("request parameter", "PID", 1, False),
    84: ("road speed", "mph", 0.5, False),
    91: ("accelerator pedal position", "%", 0.4, False),
    92: ("percent engine load", "%", 0.5, False),
    96: ("fuel level", "%", 0.5, False),
    100: ("engine oil pressure", "psi", 0.5, False),
    102: ("boost pressure", "psi", 0.125, False),
    105: ("intake manifold temperature", "degF", 1, False),
    110: ("engine coolant temperature", "degF", 1, False),
    168: ("battery potential (voltage)", "V", 0.05, False),
    171: ("ambient air temperature", "degF", 0.25, True),
    175: ("engine oil temperature", "degF", 0.25, True),
    190: ("engine speed", "rpm", 0.25, False),
    194: ("transmitter system diagnostic code and occurrence count table", "", 1, False),
    237: ("vehicle identification number", "ascii", 1, False),
    243: ("component identification", "ascii", 1, False),
    245: ("total vehicle distance", "mi", 0.1, False),
    247: ("total engine hours", "h", 0.05, False),
}


def checksum(data: bytes) -> int:
    return (-sum(data)) & 0xFF


def build(mid: int, data: bytes) -> bytes:
    msg = bytes([mid & 0xFF]) + data
    if len(msg) + 1 > MAX_LEN:
        raise ValueError("J1708 message at most 21 bytes including checksum")
    return msg + bytes([checksum(msg)])


def checksum_ok(msg: bytes) -> bool:
    return len(msg) >= 2 and sum(msg) & 0xFF == 0


def _pid_len(pid: int, buf: bytes, i: int) -> int | None:
    """Number of bytes (including the PID byte(s)) of the parameter starting at buf[i]."""
    base = pid % 256
    if base < 128:
        return 2
    if base < 192:
        return 3
    if base < 254:
        if i + 1 >= len(buf):
            return None
        return 2 + buf[i + 1]
    return None  # 254 escape / 255 page change handled by caller


def parse_params(data: bytes) -> list[dict[str, Any]]:
    """J1587 parameters of a message (data between MID and checksum)."""
    out = []
    i = 0
    page = 0
    while i < len(data):
        pid = data[i]
        if pid == 255:
            page = 256
            i += 1
            continue
        if pid == 254:
            out.append({"pid": 254, "name": "data link escape", "raw": data[i + 1 :].hex(" ")})
            break
        n = _pid_len(pid, data, i)
        if n is None or i + n > len(data):
            out.append({"pid": pid + page, "error": "parameter runs past the end of the message", "raw": data[i:].hex(" ")})
            break
        body = data[i + 1 : i + n]
        out.append(decode_param(pid + page, body))
        page = 0
        i += n
    return out


def decode_param(pid: int, body: bytes) -> dict[str, Any]:
    base = pid % 256
    raw = body[1:] if 192 <= base < 254 else body  # drop the count byte of variable-length PIDs
    d: dict[str, Any] = {"pid": pid, "raw": raw.hex(" ")}
    info = PIDS.get(pid)
    if not info:
        return d
    name, unit, scale, signed = info
    d["name"] = name
    if pid == 194:
        d["faults"] = decode_faults(raw)
    elif unit == "ascii":
        d["value"] = raw.decode("ascii", "replace").strip("\x00 *")
    elif unit == "PID":
        d["value"] = raw[0] if raw else None
    elif raw:
        n = int.from_bytes(raw, "little", signed=signed)
        d["value"] = round(n * scale, 4)
        d["unit"] = unit
    return d


def decode_faults(raw: bytes) -> list[dict[str, Any]]:
    """PID 194: per fault a PID/SID byte, a diagnostic code byte and, when its bit 7 is set,
    an occurrence count byte. Diagnostic code: bits 0-3 FMI, bit 4 = SID (else PID),
    bit 5 = inactive, bit 6 = page 2 (PID/SID + 256), bit 7 = count follows."""
    out = []
    i = 0
    while i + 1 < len(raw):
        ident, code = raw[i], raw[i + 1]
        i += 2
        f: dict[str, Any] = {"fmi": code & 0x0F, "type": "SID" if code & 0x10 else "PID", "id": ident + (256 if code & 0x40 else 0), "active": not code & 0x20}
        if code & 0x80 and i < len(raw):
            f["count"] = raw[i]
            i += 1
        out.append(f)
    return out


def _message_length(buf: bytes, i: int) -> int | None:
    """Length of the J1708 message starting at buf[i], found by walking J1587 parameters and
    stopping at the first parameter boundary where the next byte completes the checksum."""
    s = buf[i]
    j = i + 1
    page = 0
    while j < len(buf) and j - i < MAX_LEN:
        if (s + buf[j]) & 0xFF == 0 and j - i >= 2 and page == 0:
            # candidate checksum at a parameter boundary (J1587 messages carry at least one PID)
            return j - i + 1
        pid = buf[j]
        if pid == 255:
            s += pid
            j += 1
            page = 256
            continue
        if pid == 254:
            return None
        n = _pid_len(pid, buf, j)
        if n is None or j + n >= len(buf):
            return None
        s += sum(buf[j : j + n])
        j += n
        page = 0
    return None


def decode_stream(buf: bytes) -> dict[str, Any]:
    """Split a byte stream into J1708 messages. Returns messages and the count of skipped bytes."""
    msgs = []
    skipped = 0
    i = 0
    while i < len(buf) - 1:
        n = _message_length(buf, i)
        if n and n >= 2 and checksum_ok(buf[i : i + n]):
            msgs.append(decode_message(buf[i : i + n]))
            i += n
        else:
            skipped += 1
            i += 1
    return {"messages": msgs, "skipped_bytes": skipped + (len(buf) - i)}


def decode_message(msg: bytes) -> dict[str, Any]:
    if not checksum_ok(msg):
        raise J1708Error(f"bad J1708 checksum in {msg.hex(' ')}")
    mid = msg[0]
    return {"mid": mid, "source": MIDS.get(mid, ""), "hex": msg.hex(" "), "params": parse_params(msg[1:-1])}


def request(pid: int, mid: int = 172) -> bytes:
    """PID 0 request for `pid` (page 1 only)."""
    if not 0 <= pid <= 255:
        raise ValueError("request PID 0-255 (page 1)")
    return build(mid, bytes([0, pid]))

